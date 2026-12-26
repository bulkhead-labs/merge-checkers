package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/db/migrations"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_199_Migration00022McWorkerUpDown(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin := db.Pool(t)

	raw, err := migrations.FS.ReadFile("00022_mc_worker.sql")
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	text := string(raw)
	const upMarker, downMarker = "-- +goose Up", "-- +goose Down"
	upStart := strings.Index(text, upMarker)
	downStart := strings.Index(text, downMarker)
	if upStart < 0 || downStart < 0 || downStart <= upStart {
		t.Fatal("migration markers invalid")
	}
	upSQL := text[upStart+len(upMarker) : downStart]
	downSQL := text[downStart+len(downMarker):]

	var applied int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM goose_db_version WHERE version_id = 22 AND is_applied`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Fatalf("goose version 22 applied count = %d, want 1", applied)
	}

	hasFunction := func(name string) bool {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `
			SELECT count(*) FROM pg_catalog.pg_proc p
			JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
			WHERE n.nspname = 'public' AND p.proname = $1`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	checkGrants := func(want bool) {
		t.Helper()
		for _, tc := range []struct {
			sql  string
			args []any
		}{
			{`SELECT pg_catalog.has_table_privilege('mc_worker', 'public.events', 'SELECT')`, nil},
			{`SELECT pg_catalog.has_table_privilege('mc_worker', 'public.events', 'INSERT')`, nil},
			{`SELECT pg_catalog.has_table_privilege('mc_worker', 'public.blobs', 'INSERT')`, nil},
			{`SELECT pg_catalog.has_table_privilege('mc_worker', 'public.runs', 'INSERT')`, nil},
			{`SELECT pg_catalog.has_table_privilege('mc_worker', 'public.verdicts', 'INSERT')`, nil},
			{`SELECT pg_catalog.has_table_privilege('mc_worker', 'public.decisions', 'SELECT')`, nil},
			{`SELECT pg_catalog.has_table_privilege('mc_worker', 'public.decisions', 'UPDATE')`, nil},
			{`SELECT pg_catalog.has_table_privilege('mc_worker', 'public.river_job', 'UPDATE')`, nil},
			{`SELECT pg_catalog.has_table_privilege('mc_worker', 'public.river_queue', 'UPDATE')`, nil},
			{`SELECT pg_catalog.has_sequence_privilege('mc_worker', 'public.river_job_id_seq', 'USAGE')`, nil},
			{`SELECT pg_catalog.has_function_privilege('mc_worker', 'public.mc_lock_head(text)', 'EXECUTE')`, nil},
			{`SELECT pg_catalog.has_function_privilege('mc_worker', 'public.mc_lock_decision(text, text)', 'EXECUTE')`, nil},
		} {
			if strings.Contains(tc.sql, "mc_lock_decision") && !hasFunction("mc_lock_decision") {
				continue
			}
			var got bool
			if err := admin.QueryRow(ctx, tc.sql, tc.args...).Scan(&got); err != nil {
				t.Fatalf("%s: %v", tc.sql, err)
			}
			wantVal := want
			// The update and lock_decision checks are always false except
			// where explicitly expected below.
			if strings.Contains(tc.sql, "decisions', 'UPDATE'") {
				wantVal = false
			}
			if got != wantVal {
				t.Errorf("%s = %v, want %v", tc.sql, got, wantVal)
			}
		}
	}

	if !hasFunction("mc_lock_decision") {
		t.Fatal("mc_lock_decision missing after up migration")
	}
	checkGrants(true)
	var schemaCreate bool
	if err := admin.QueryRow(ctx, `SELECT pg_catalog.has_schema_privilege('mc_worker', 'public', 'CREATE')`).Scan(&schemaCreate); err != nil {
		t.Fatal(err)
	}
	if schemaCreate {
		t.Error("mc_worker has CREATE on schema public")
	}

	appendEvent := func(role, org, typ string) error {
		t.Helper()
		pool := db.PoolAs(t, role)
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(context.Background())
		if _, err := events.NewLog().Append(ctx, tx, org, events.Draft{
			Type: typ, Actor: "tester", Subject: "s", Payload: map[string]any{},
		}); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}

	// Up: signer may not write policy.version, worker may not write anything
	// but run.recorded/verdict.recorded.
	requirePGCode(t, appendEvent(store.RoleSigner, "uporg", "policy.version"), "23514")
	requirePGCode(t, appendEvent(store.RoleWorker, "uporg", "policy.version"), "23514")
	requirePGCode(t, appendEvent(store.RoleWorker, "uporg", "key.recovery_started"), "23514")
	if err := appendEvent(store.RoleWorker, "uporg", "run.recorded"); err != nil {
		t.Fatalf("worker run.recorded after up: %v", err)
	}

	// Down restores the old trigger and removes the worker grants/function.
	if _, err := admin.Exec(ctx, downSQL); err != nil {
		t.Fatalf("apply down migration: %v", err)
	}
	if hasFunction("mc_lock_decision") {
		t.Error("down migration left mc_lock_decision")
	}
	checkGrants(false)
	if err := appendEvent(store.RoleSigner, "downorg", "policy.version"); err != nil {
		t.Fatalf("signer policy.version after down (old trigger): %v", err)
	}

	// Up again restores the role trigger and grants. The row above advanced
	// downorg, so the signer query uses a fresh org.
	if _, err := admin.Exec(ctx, upSQL); err != nil {
		t.Fatalf("re-apply up migration: %v", err)
	}
	if !hasFunction("mc_lock_decision") {
		t.Error("mc_lock_decision missing after re-up")
	}
	checkGrants(true)
	requirePGCode(t, appendEvent(store.RoleSigner, "up2org", "policy.version"), "23514")
	if err := appendEvent(store.RoleWorker, "up2org", "verdict.recorded"); err != nil {
		t.Fatalf("worker verdict.recorded after re-up: %v", err)
	}
	requirePGCode(t, appendEvent(store.RoleApp, "up2org", "signer.settled"), "23514")
}
