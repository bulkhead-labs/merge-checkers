package events_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

var fixedTime = time.Date(2026, 12, 19, 12, 0, 0, 123456000, time.UTC)

func newLog(projectors ...events.Projector) *events.Log {
	l := events.NewLog(projectors...)
	l.Clock = func() time.Time { return fixedTime }
	return l
}

func draftFixture(i int) events.Draft {
	return events.Draft{
		Type:    "fixture.added",
		Actor:   "tester",
		Subject: "s",
		Payload: map[string]any{"i": i},
	}
}

func appendDrafts(t *testing.T, ctx context.Context, pool *pgxpool.Pool, log *events.Log, org string, drafts ...events.Draft) []events.Event {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin append tx: %v", err)
	}
	defer tx.Rollback(context.Background())
	evs, err := log.Append(ctx, tx, org, drafts...)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit append: %v", err)
	}
	return evs
}

func appendN(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string, n int) []events.Event {
	t.Helper()
	drafts := make([]events.Draft, n)
	for i := range drafts {
		drafts[i] = draftFixture(i + 1)
	}
	return appendDrafts(t, ctx, pool, newLog(), org, drafts...)
}

func headRow(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string) (int64, []byte, bool) {
	t.Helper()
	var seq int64
	var hash []byte
	err := pool.QueryRow(ctx, `SELECT seq, hash FROM public.event_heads WHERE org_id = $1`, org).Scan(&seq, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, false
	}
	if err != nil {
		t.Fatalf("read head: %v", err)
	}
	return seq, hash, true
}

func eventCount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id = $1`, org).Scan(&n); err != nil {
		t.Fatalf("count events: %v", err)
	}
	return n
}

func createFixtureProjection(t *testing.T, ctx context.Context, db interface {
	Pool(testing.TB) *pgxpool.Pool
}) {
	t.Helper()
	admin := db.Pool(t)
	_, err := admin.Exec(ctx, `
		CREATE TABLE public.fixture_projection (
			org_id text NOT NULL,
			subject text NOT NULL,
			n bigint NOT NULL,
			last_seq bigint NOT NULL,
			PRIMARY KEY (org_id, subject)
		);
		REVOKE ALL ON TABLE public.fixture_projection FROM PUBLIC;
		GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.fixture_projection TO mc_app;
		GRANT SELECT ON TABLE public.fixture_projection TO mc_signer;
	`)
	if err != nil {
		t.Fatalf("create fixture projection: %v", err)
	}
}

type fixtureProjector struct{}

func (fixtureProjector) Types() []string { return []string{"fixture.added"} }

func (fixtureProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO public.fixture_projection (org_id, subject, n, last_seq)
		VALUES ($1, $2, 1, $3)
		ON CONFLICT (org_id, subject) DO UPDATE
		SET n = public.fixture_projection.n + 1,
		    last_seq = EXCLUDED.last_seq`,
		ev.Org, ev.Subject, ev.Seq)
	return err
}

type failingProjector struct{}

func (failingProjector) Types() []string { return []string{"fixture.added"} }

func (failingProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := (fixtureProjector{}).Apply(ctx, tx, ev); err != nil {
		return err
	}
	return errors.New("projector failure")
}

type fixtureRow struct {
	OrgID   string
	Subject string
	N       int64
	LastSeq int64
}

func snapshotFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool) []fixtureRow {
	t.Helper()
	rows, err := pool.Query(ctx, `
		SELECT org_id, subject, n, last_seq
		FROM public.fixture_projection
		ORDER BY org_id, subject`)
	if err != nil {
		t.Fatalf("snapshot fixture: %v", err)
	}
	defer rows.Close()
	var out []fixtureRow
	for rows.Next() {
		var r fixtureRow
		if err := rows.Scan(&r.OrgID, &r.Subject, &r.N, &r.LastSeq); err != nil {
			t.Fatalf("scan fixture row: %v", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("snapshot fixture: %v", err)
	}
	return out
}

func disableTriggers(t *testing.T, ctx context.Context, admin *pgxpool.Pool) {
	t.Helper()
	if _, err := admin.Exec(ctx, `
		ALTER TABLE public.events DISABLE TRIGGER ALL;
		ALTER TABLE public.event_heads DISABLE TRIGGER ALL;
	`); err != nil {
		t.Fatalf("disable triggers: %v", err)
	}
}

type storedRow struct {
	OrgID    string
	Seq      int64
	At       time.Time
	Type     string
	Actor    string
	Subject  string
	Writer   string
	Body     []byte
	PrevHash []byte
	Hash     []byte
}

func getStored(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string, seq int64) storedRow {
	t.Helper()
	var r storedRow
	if err := pool.QueryRow(ctx, `
		SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
		FROM public.events WHERE org_id = $1 AND seq = $2`, org, seq,
	).Scan(&r.OrgID, &r.Seq, &r.At, &r.Type, &r.Actor, &r.Subject, &r.Writer, &r.Body, &r.PrevHash, &r.Hash); err != nil {
		t.Fatalf("read event %s/%d: %v", org, seq, err)
	}
	return r
}

func expectPgCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected Postgres error %s, got nil", code)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("error %v is not a Postgres error", err)
	}
	if pgErr.Code != code {
		t.Fatalf("Postgres error code = %s (%s), want %s", pgErr.Code, pgErr.Message, code)
	}
}

func expectPgMessage(t *testing.T, err error, code, message string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected Postgres error %s %q, got nil", code, message)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("error %v is not a Postgres error", err)
	}
	if pgErr.Code != code || pgErr.Message != message {
		t.Fatalf("Postgres error = %s %q, want %s %q", pgErr.Code, pgErr.Message, code, message)
	}
}

func rolePool(t *testing.T, ctx context.Context, dsn, role string, maxConns int32) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	cfg.ConnConfig.User = role
	if maxConns > 0 {
		cfg.MaxConns = maxConns
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open pool as %s: %v", role, err)
	}
	t.Cleanup(pool.Close)
	return pool
}

const (
	roleApp    = store.RoleApp
	roleSigner = store.RoleSigner
	roleWorker = store.RoleWorker
	roleOwner  = store.RoleOwner
)
