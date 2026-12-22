package audit_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/audit"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

const (
	s114Bucket      = "mirror-bucket"
	s114Region      = "us-east-1"
	s114ReadKey     = "AUDIT_READ_KEY_CANARY_1"
	s114ReadSecret  = "AUDIT_READ_SECRET_CANARY_2"
	s114ReadToken   = "AUDIT_READ_TOKEN_CANARY_3"
	s114AdminKey    = "AUDIT_ADMIN_KEY"
	s114AdminSecret = "AUDIT_ADMIN_SECRET_4"
	s114BodyCanary  = "AUDIT-BODY-CANARY-77a1"
	s114MirrorDecoy = "decoy mirror.sops.yaml marker must never be read"
)

type s114BundleSource struct {
	bundle *secrets.Bundle
}

func (s *s114BundleSource) Credentials() (s3.Credentials, error) {
	if s == nil || s.bundle == nil {
		return s3.Credentials{}, errors.New("mirror-read credentials are unavailable")
	}
	ak, err := s.bundle.Bytes(secrets.MirrorReadS3AccessKeyID)
	if err != nil {
		return s3.Credentials{}, fmt.Errorf("mirror-read access key unavailable: %w", secrets.ErrMissingKey)
	}
	defer clear(ak)
	sk, err := s.bundle.Bytes(secrets.MirrorReadS3SecretAccessKey)
	if err != nil {
		return s3.Credentials{}, fmt.Errorf("mirror-read secret unavailable: %w", secrets.ErrMissingKey)
	}
	defer clear(sk)
	if len(ak) == 0 || len(sk) == 0 {
		return s3.Credentials{}, errors.New("mirror-read credentials are empty")
	}
	var token []byte
	if tk, err := s.bundle.Bytes(secrets.MirrorReadS3SessionToken); err == nil {
		token = tk
		defer clear(token)
	} else if !errors.Is(err, secrets.ErrMissingKey) {
		return s3.Credentials{}, fmt.Errorf("mirror-read session token unavailable: %w", secrets.ErrMissingKey)
	}
	return s3.NewCredentials(string(ak), sk, token), nil
}

// s114LoadRead mirrors cmd/mc's sealed mirror-read loader for tests.
func s114LoadRead(secretsDir, identityFile string) (s3.CredentialsSource, func(), error) {
	if secretsDir == "" || identityFile == "" {
		return nil, nil, errors.New("mirror-read secrets directory and age identity are required")
	}
	ids, err := secrets.LoadIdentityFile(identityFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load mirror-read age identity: %w", err)
	}
	bundle, err := sopsage.Load(secretsDir, secrets.MirrorRead, ids)
	if err != nil {
		return nil, nil, fmt.Errorf("load mirror-read secrets: %w", err)
	}
	src := &s114BundleSource{bundle: bundle}
	probe, err := src.Credentials()
	if err != nil {
		bundle.Destroy()
		return nil, nil, fmt.Errorf("load mirror-read credentials: %w", err)
	}
	probe.Clear()
	return src, bundle.Destroy, nil
}

type s114Env struct {
	db          *pgtest.DB
	admin       *pgxpool.Pool
	app         *pgxpool.Pool
	fake        *s3fake.Server
	adminClient *s3.Client
	prefix      string
	secretsDir  string
	identity    string
	baseTime    time.Time
}

func s114HealthyBucket() s3fake.Bucket {
	return s3fake.Bucket{
		Name: s114Bucket, Versioning: true, ObjectLock: true,
		DefaultRetention: &s3fake.Retention{Mode: "COMPLIANCE", Days: 365},
	}
}

func s114SealRead(t *testing.T, dir, access, secret, token string) string {
	t.Helper()
	id := sopsagetest.NewIdentity(t)
	sealer := sopsagetest.Sealer(dir, id)
	if err := sealer.Set(secrets.MirrorRead, secrets.MirrorReadS3AccessKeyID, []byte(access)); err != nil {
		t.Fatalf("seal mirror-read access key: %v", err)
	}
	if err := sealer.Set(secrets.MirrorRead, secrets.MirrorReadS3SecretAccessKey, []byte(secret)); err != nil {
		t.Fatalf("seal mirror-read secret key: %v", err)
	}
	if token != "" {
		if err := sealer.Set(secrets.MirrorRead, secrets.MirrorReadS3SessionToken, []byte(token)); err != nil {
			t.Fatalf("seal mirror-read token: %v", err)
		}
	}
	return id.Path
}

func newS114EnvWithBucket(t *testing.T, prefix string, bucket s3fake.Bucket) *s114Env {
	t.Helper()
	db := pgtest.NewDB(t)
	fake, err := s3fake.NewServer(s3fake.Config{
		Region:  s114Region,
		Buckets: []s3fake.Bucket{bucket},
		Identities: []s3fake.Identity{
			{AccessKeyID: s114ReadKey, SecretAccessKey: s114ReadSecret, SessionToken: s114ReadToken, Role: s3fake.RoleMirrorRead, Prefix: prefix},
			{AccessKeyID: s114AdminKey, SecretAccessKey: s114AdminSecret, Role: s3fake.RoleAdmin},
		},
	})
	if err != nil {
		t.Fatalf("s3fake.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = fake.Close() })
	secretsDir := filepath.Join(t.TempDir(), "secrets")
	idPath := s114SealRead(t, secretsDir, s114ReadKey, s114ReadSecret, s114ReadToken)
	// A decoy plaintext mirror.sops.yaml must never be read by verify.
	if err := os.WriteFile(filepath.Join(secretsDir, "mirror.sops.yaml"), []byte(s114MirrorDecoy), 0o600); err != nil {
		t.Fatal(err)
	}
	adminClient, err := s3.New(s3.Config{
		Endpoint: fake.URL(), Region: s114Region, Bucket: s114Bucket, PathStyle: true,
		Credentials: s3.CredentialsFunc(func() (s3.Credentials, error) {
			return s3.NewCredentials(s114AdminKey, []byte(s114AdminSecret), nil), nil
		}),
	})
	if err != nil {
		t.Fatalf("admin s3.New: %v", err)
	}
	t.Cleanup(func() { _ = adminClient.Close() })
	return &s114Env{
		db: db, admin: db.Pool(t), app: db.PoolAs(t, store.RoleApp),
		fake: fake, adminClient: adminClient, prefix: prefix, secretsDir: secretsDir,
		identity: idPath, baseTime: time.Date(2026, 12, 22, 12, 0, 0, 123456000, time.UTC),
	}
}

func newS114Env(t *testing.T, prefix string) *s114Env {
	return newS114EnvWithBucket(t, prefix, s114HealthyBucket())
}

func (e *s114Env) configure(t *testing.T) {
	t.Helper()
	withoutPGPASSWORD(t)
	t.Setenv(settings.EnvMirrorS3Endpoint, e.fake.URL())
	t.Setenv(settings.EnvMirrorS3Region, s114Region)
	t.Setenv(settings.EnvMirrorS3Bucket, s114Bucket)
	t.Setenv(settings.EnvMirrorS3Prefix, e.prefix)
	t.Setenv(settings.EnvMirrorS3PathStyle, "true")
}

func (e *s114Env) appendEvents(t *testing.T, ctx context.Context, org string, n int) []events.Event {
	t.Helper()
	drafts := make([]events.Draft, n)
	for i := range drafts {
		drafts[i] = events.Draft{
			Type: "fixture.added", Actor: "tester", Subject: fmt.Sprintf("s-%d", i+1),
			Payload: map[string]any{"i": i + 1, "note": s114BodyCanary},
			At:      e.baseTime.Add(time.Duration(i) * time.Microsecond),
		}
	}
	tx, err := e.app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin append: %v", err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog()
	log.Clock = func() time.Time { return e.baseTime }
	evs, err := log.Append(ctx, tx, org, drafts...)
	if err != nil {
		t.Fatalf("append events: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit append: %v", err)
	}
	return evs
}

type s114Segment struct {
	data        []byte
	m           format.Manifest
	manifestKey string
	anchorKey   string
	mb          []byte
	ab          []byte
	anchor      format.Anchor
}

func (e *s114Env) buildSegment(t *testing.T, org string, evs []events.Event, segID string, sealedAt time.Time) s114Segment {
	t.Helper()
	var buf bytes.Buffer
	sw, err := format.NewSegmentWriter(&buf, format.WriterOptions{Org: org, SegmentID: segID})
	if err != nil {
		t.Fatalf("NewSegmentWriter: %v", err)
	}
	for _, ev := range evs {
		if err := sw.WriteEvent(ev); err != nil {
			t.Fatalf("WriteEvent seq %d: %v", ev.Seq, err)
		}
	}
	res, err := sw.Close()
	if err != nil {
		t.Fatalf("segment Close: %v", err)
	}
	layout := format.KeyLayout{Prefix: e.prefix}
	m, err := format.BuildManifest(res.Summary, res.ObjectBytes, res.ObjectSHA256, "mc 0.1.0", sealedAt, e.prefix)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	p, err := layout.ParseKey(m.ObjectKey)
	if err != nil {
		t.Fatalf("ParseKey data: %v", err)
	}
	manifestKey, err := layout.ManifestKey(org, m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
	if err != nil {
		t.Fatal(err)
	}
	anchorKey, err := layout.AnchorKey(org, m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
	if err != nil {
		t.Fatal(err)
	}
	mb, err := m.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	a, err := format.BuildAnchor(m, e.prefix)
	if err != nil {
		t.Fatal(err)
	}
	ab, err := a.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	return s114Segment{data: buf.Bytes(), m: m, manifestKey: manifestKey, anchorKey: anchorKey, mb: mb, ab: ab, anchor: a}
}

func (e *s114Env) put(t *testing.T, ctx context.Context, key string, data []byte) {
	t.Helper()
	if _, err := e.adminClient.PutObject(ctx, key, s3.BytesPayload(data), s3.PutOptions{}); err != nil {
		t.Fatalf("admin PutObject %s: %v", key, err)
	}
}

func (e *s114Env) uploadSegment(t *testing.T, ctx context.Context, org string, seg s114Segment) {
	t.Helper()
	e.put(t, ctx, seg.m.ObjectKey, seg.data)
	e.put(t, ctx, seg.manifestKey, seg.mb)
	e.put(t, ctx, seg.anchorKey, seg.ab)
}

func (e *s114Env) uploadMirror(t *testing.T, ctx context.Context, org string, evs []events.Event, perSeg int) []s114Segment {
	t.Helper()
	var out []s114Segment
	idx := 0
	for start := 0; start < len(evs); start += perSeg {
		end := start + perSeg
		if end > len(evs) {
			end = len(evs)
		}
		idx++
		segID := fmt.Sprintf("%032x", idx)
		sealed := e.baseTime.Add(10 * time.Second)
		seg := e.buildSegment(t, org, evs[start:end], segID, sealed)
		e.uploadSegment(t, ctx, org, seg)
		out = append(out, seg)
	}
	return out
}

func (e *s114Env) mirrorArgs(extra ...string) []string {
	return append([]string{
		"--mirror", "--dsn", e.db.DSN,
		"--secrets-dir", e.secretsDir, "--age-identity-file", e.identity,
	}, extra...)
}

func (e *s114Env) runAudit(t *testing.T, ctx context.Context, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := audit.RunWithMirrorLoader(ctx, args, &stdout, &stderr, s114LoadRead)
	return code, stdout.String(), stderr.String()
}

func s114AssertNoLeak(t *testing.T, out string) {
	t.Helper()
	for _, canary := range []string{s114ReadKey, s114ReadSecret, s114ReadToken, s114AdminSecret, s114BodyCanary, s114MirrorDecoy, "Authorization"} {
		if bytes.Contains([]byte(out), []byte(canary)) {
			t.Errorf("output leaked %q", canary)
		}
	}
}

func s114DisableTriggers(t *testing.T, ctx context.Context, admin *pgxpool.Pool) {
	t.Helper()
	if _, err := admin.Exec(ctx, `
		ALTER TABLE public.events DISABLE TRIGGER ALL;
		ALTER TABLE public.event_heads DISABLE TRIGGER ALL;`); err != nil {
		t.Fatalf("disable triggers: %v", err)
	}
}

// s114RewriteFrom rewrites the canonical payload at rewriteSeq and re-chains
// every later row so Postgres still verifies but differs from the mirror.
func s114RewriteFrom(t *testing.T, ctx context.Context, admin *pgxpool.Pool, org string, rewriteSeq int64, payload map[string]any) {
	t.Helper()
	s114DisableTriggers(t, ctx, admin)
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	var headSeq int64
	if err := tx.QueryRow(ctx, `SELECT seq FROM public.event_heads WHERE org_id=$1`, org).Scan(&headSeq); err != nil {
		t.Fatal(err)
	}
	var prev [32]byte
	if rewriteSeq > 1 {
		var prevBytes []byte
		if err := tx.QueryRow(ctx, `SELECT hash FROM public.events WHERE org_id=$1 AND seq=$2`, org, rewriteSeq-1).Scan(&prevBytes); err != nil {
			t.Fatal(err)
		}
		copy(prev[:], prevBytes)
	}
	type row struct {
		seq  int64
		body []byte
	}
	rows, err := tx.Query(ctx, `SELECT seq, body FROM public.events WHERE org_id=$1 AND seq>=$2 ORDER BY seq`, org, rewriteSeq)
	if err != nil {
		t.Fatal(err)
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.seq, &r.body); err != nil {
			t.Fatal(err)
		}
		list = append(list, r)
	}
	rows.Close()
	if len(list) == 0 {
		t.Fatalf("no rows from seq %d", rewriteSeq)
	}
	for _, r := range list {
		body := append([]byte(nil), r.body...)
		if r.seq == rewriteSeq {
			env, err := events.Decode(body)
			if err != nil {
				t.Fatal(err)
			}
			env.Payload = payload
			body, err = events.CanonicalBody(env)
			if err != nil {
				t.Fatal(err)
			}
		}
		hash := events.Hash(prev, body)
		if _, err := tx.Exec(ctx, `UPDATE public.events SET body=$1, prev_hash=$2, hash=$3 WHERE org_id=$4 AND seq=$5`, body, prev[:], hash[:], org, r.seq); err != nil {
			t.Fatalf("rewrite seq %d: %v", r.seq, err)
		}
		prev = hash
	}
	if _, err := tx.Exec(ctx, `UPDATE public.event_heads SET hash=$1 WHERE org_id=$2`, prev[:], org); err != nil {
		t.Fatalf("rewrite head: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func s114TruncatePostgres(t *testing.T, ctx context.Context, admin *pgxpool.Pool, org string, keep int64) {
	t.Helper()
	s114DisableTriggers(t, ctx, admin)
	if _, err := admin.Exec(ctx, `DELETE FROM public.events WHERE org_id=$1 AND seq>$2`, org, keep); err != nil {
		t.Fatalf("truncate events: %v", err)
	}
	if _, err := admin.Exec(ctx, `
		UPDATE public.event_heads
		SET seq=$2, hash=(SELECT hash FROM public.events WHERE org_id=$1 AND seq=$2)
		WHERE org_id=$1`, org, keep); err != nil {
		t.Fatalf("truncate head: %v", err)
	}
}

func s114HexHash(h [32]byte) string { return hex.EncodeToString(h[:]) }
