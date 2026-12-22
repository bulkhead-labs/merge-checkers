package audit

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/verify"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// MirrorReadLoader loads the separate host-side read-only credentials file
// (secrets/mirror-read.sops.yaml) through the command boundary's sealed
// SOPS+age path. It returns a redacted credentials source and a destroy
// function that zeroes the decrypted bundle.
type MirrorReadLoader func(secretsDir, identityFile string) (s3.CredentialsSource, func(), error)

// pgSnapshot implements verify.PostgresSnapshot on one repeatable-read
// read-only transaction and verified org head.
type pgSnapshot struct {
	ctx  context.Context
	tx   pgx.Tx
	org  string
	seq  int64
	hash [32]byte
}

func (p *pgSnapshot) Head() (int64, [32]byte) { return p.seq, p.hash }

func (p *pgSnapshot) HashPage(ctx context.Context, afterSeq int64, limit int) ([]events.HashRow, error) {
	return events.ReadHashPage(ctx, p.tx, p.org, afterSeq, limit)
}

func runMirrorVerify(ctx context.Context, org, dsn, secretsDir, identityFile string, loader MirrorReadLoader, stdout, stderr io.Writer) int {
	if loader == nil {
		fmt.Fprintln(stderr, "mc audit verify: mirror credential loader is unavailable")
		return 2
	}
	s3cfg, err := settings.LoadMirrorS3(nil)
	if err != nil {
		fmt.Fprintf(stderr, "mc audit verify: %v\n", err)
		return 2
	}
	source, destroy, err := loader(secretsDir, identityFile)
	if err != nil {
		if destroy != nil {
			destroy()
		}
		fmt.Fprintf(stderr, "mc audit verify: %v\n", err)
		return 2
	}
	if source == nil {
		if destroy != nil {
			destroy()
		}
		fmt.Fprintln(stderr, "mc audit verify: mirror-read credentials are unavailable")
		return 2
	}
	client, newErr := s3.New(s3.Config{
		Endpoint:    s3cfg.Endpoint,
		Region:      s3cfg.Region,
		Bucket:      s3cfg.Bucket,
		Prefix:      s3cfg.Prefix,
		PathStyle:   s3cfg.PathStyle,
		Credentials: source,
	})
	if destroy != nil {
		destroy()
	}
	if newErr != nil {
		fmt.Fprintf(stderr, "mc audit verify: configure S3 client: %v\n", newErr)
		return 2
	}
	defer func() { _ = client.Close() }()

	bucket, err := verify.CheckBucketPrerequisites(ctx, client)
	if err != nil {
		writeMirrorOpError(stderr, err)
		return 2
	}
	if !bucket.PrerequisiteOK() {
		fmt.Fprintln(stdout, "FAIL reason=mirror_bucket_prerequisite")
		return 2
	}

	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		fmt.Fprintln(stderr, "mc audit verify: connect: invalid database connection string")
		return 2
	}
	// pgx reads ~/.pgpass by default during ParseConfig; refuse any password.
	poolCfg.ConnConfig.Password = ""
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		fmt.Fprintln(stderr, "mc audit verify: connect: database connection failed")
		return 2
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		fmt.Fprintln(stderr, "mc audit verify: connect: database connection failed")
		return 2
	}

	var orgs []string
	if org != "" {
		orgs = []string{org}
	} else {
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			writeMirrorOpError(stderr, err)
			return 2
		}
		orgs, err = queries.New(tx).ListOrgs(ctx)
		_ = tx.Rollback(context.Background())
		if err != nil {
			writeMirrorOpError(stderr, err)
			return 2
		}
	}

	code := 0
	for _, o := range orgs {
		orgCode, opErr := verifyMirrorOrg(ctx, client, s3cfg, pool, o, stdout)
		if opErr != nil {
			writeMirrorOpError(stderr, opErr)
			return 2
		}
		if orgCode > code {
			code = orgCode
		}
	}
	return code
}

func verifyMirrorOrg(ctx context.Context, client *s3.Client, s3cfg settings.MirrorS3, pool *pgxpool.Pool, org string, stdout io.Writer) (int, error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	rep, err := events.VerifyOrg(ctx, tx, org)
	if err != nil {
		return 0, err
	}
	if !rep.OK() {
		fmt.Fprintf(stdout, "FAIL org=%s first_bad_seq=%d reason=%s\n", quote(rep.Org), rep.FirstBad, rep.Reason)
		return 1, nil
	}
	snap := &pgSnapshot{ctx: ctx, tx: tx, org: org, seq: rep.Events, hash: rep.Head}
	res, err := verify.VerifyOrg(ctx, verify.Options{
		Client: client,
		Layout: format.KeyLayout{Prefix: s3cfg.Prefix},
	}, org, snap)
	if err != nil {
		return 0, err
	}
	code := 0
	if res.OK {
		fmt.Fprintf(stdout, "ok org=%s events=%d head=%x mirror_head=%d:%x\n",
			quote(org), res.Events, res.Head, res.MirrorHeadSeq, res.MirrorHeadHash)
	} else {
		code = 1
		if res.Reason == verify.ReasonBehind {
			fmt.Fprintf(stdout, "FAIL org=%s first_bad_seq=%d reason=%s behind_by=%d\n",
				quote(org), res.FirstBadSeq, res.Reason, res.BehindBy)
		} else {
			fmt.Fprintf(stdout, "FAIL org=%s first_bad_seq=%d reason=%s\n",
				quote(org), res.FirstBadSeq, res.Reason)
		}
	}
	for _, w := range res.Warnings {
		switch w.Kind {
		case "orphan":
			fmt.Fprintf(stdout, "WARN org=%s mirror_orphan_object_key=%s\n", quote(org), quote(w.Key))
		case "duplicate":
			fmt.Fprintf(stdout, "WARN org=%s mirror_duplicate_segment_key=%s\n", quote(org), quote(w.Key))
		}
	}
	return code, nil
}

func writeMirrorOpError(stderr io.Writer, err error) {
	var se *s3.Error
	if errors.As(err, &se) {
		fmt.Fprintf(stderr, "mc audit verify: mirror verification failed: %s\n", se.Error())
		return
	}
	if errors.Is(err, context.DeadlineExceeded) {
		fmt.Fprintln(stderr, "mc audit verify: mirror verification failed: deadline exceeded")
		return
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "mc audit verify: mirror verification failed: canceled")
		return
	}
	// Never echo dependency errors or raw text for operational failures.
	fmt.Fprintln(stderr, "mc audit verify: mirror verification failed")
}
