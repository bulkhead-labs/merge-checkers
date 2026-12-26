package mirror

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/verify"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

type mirrorSnapshot struct {
	pool *pgxpool.Pool
	org  string
	seq  int64
	hash [32]byte
}

func (s *mirrorSnapshot) Head() (int64, [32]byte) { return s.seq, s.hash }

func (s *mirrorSnapshot) HashPage(ctx context.Context, afterSeq int64, limit int) ([]events.HashRow, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	return events.ReadHashPage(ctx, tx, s.org, afterSeq, limit)
}

// TestS_199_12_MirrorAcceptsMcWorkerEvents exports a chain with an mc_worker
// run.recorded event, verifies it through internal/mirror/verify, and reads
// the Parquet segment back checking the writer column.
func TestS_199_12_MirrorAcceptsMcWorkerEvents(t *testing.T) {
	env := newMirrorEnv(t, "mirror-root")
	ctx := context.Background()

	appEvs := appendEvents(t, ctx, env.app, "acme", 1, testBaseTime)
	worker := env.db.PoolAs(t, store.RoleWorker)
	tx, err := worker.Begin(ctx)
	if err != nil {
		t.Fatalf("begin worker tx: %v", err)
	}
	log := events.NewLog()
	log.Clock = func() time.Time { return testBaseTime.Add(time.Microsecond) }
	workerEvs, err := log.Append(ctx, tx, "acme", events.Draft{
		Type:    "run.recorded",
		Actor:   "worker",
		Subject: "s",
		Payload: map[string]any{"i": 2},
		At:      testBaseTime.Add(time.Microsecond),
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("append worker event: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit worker event: %v", err)
	}
	if len(appEvs) != 1 || len(workerEvs) != 1 || workerEvs[0].Writer != "mc_worker" {
		t.Fatalf("unexpected appended events: app=%+v worker=%+v", appEvs, workerEvs)
	}

	m := testMirrorSettings(t, "mirror-root", nil)
	exp := env.exporter(t, m, nil)
	runExporterCancel(t, exp, func() bool {
		return readState(t, ctx, env.admin, "acme").lastSeq == 2
	})

	// The exported segment decodes with mc_worker writer.
	st := readState(t, ctx, env.admin, "acme")
	if st.lastManifestKey == "" {
		t.Fatal("missing last manifest key")
	}
	mf, err := format.DecodeManifest(objectBytes(t, ctx, env.adminClient, st.lastManifestKey), env.prefix)
	if err != nil {
		t.Fatalf("DecodeManifest: %v", err)
	}
	data := objectBytes(t, ctx, env.adminClient, mf.ObjectKey)
	sr, err := format.OpenSegment(bytes.NewReader(data), int64(len(data)), format.Limits{})
	if err != nil {
		t.Fatalf("OpenSegment: %v", err)
	}
	var writers []string
	for {
		row, err := sr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = sr.Close()
			t.Fatalf("Next: %v", err)
		}
		writers = append(writers, row.Writer)
	}
	_ = sr.Close()
	if fmt.Sprint(writers) != "[mc_app mc_worker]" {
		t.Errorf("segment writers = %v, want [mc_app mc_worker]", writers)
	}

	// verify.VerifyOrg accepts the mirror chain and Postgres head.
	var seq int64
	var hash []byte
	if err := env.admin.QueryRow(ctx, `SELECT seq, hash FROM public.event_heads WHERE org_id = 'acme'`).Scan(&seq, &hash); err != nil {
		t.Fatal(err)
	}
	var head [32]byte
	copy(head[:], hash)
	snap := &mirrorSnapshot{pool: env.admin, org: "acme", seq: seq, hash: head}
	res, err := verify.VerifyOrg(ctx, verify.Options{
		Client:  env.adminClient,
		Layout:  format.KeyLayout{Prefix: env.prefix},
		TempDir: t.TempDir(),
	}, "acme", snap)
	if err != nil {
		t.Fatalf("VerifyOrg: %v", err)
	}
	if !res.OK || res.Events != 2 || res.MirrorHeadSeq != 2 {
		t.Errorf("VerifyOrg = %+v, want OK events=2 mirror head=2", res)
	}
}
