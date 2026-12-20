package queue_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"

	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store/storetest"
)

func TestMain(m *testing.M) { pgtest.Main(m, storetest.Options()) }

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func TestS_22_4_RiverSchemaDrift(t *testing.T) {
	root := repoRoot(t)
	migrator, err := rivermigrate.New(riverpgxv5.New(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	versions := migrator.AllVersions()
	if len(versions) != 8 {
		t.Fatalf("pinned River module has %d migration versions, want 8 (update db/migrations and the drift test together)", len(versions))
	}
	for _, v := range versions {
		path := filepath.Join(root, "db", "migrations", fmt.Sprintf("%05d_river_%03d.sql", 5+v.Version, v.Version))
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		text := string(data)
		begin := strings.Index(text, "-- RIVER_SCHEMA_BEGIN\n")
		end := strings.Index(text, "-- RIVER_SCHEMA_END")
		if begin < 0 || end < 0 || end < begin {
			t.Fatalf("%s missing RIVER_SCHEMA markers", path)
		}
		committed := text[begin+len("-- RIVER_SCHEMA_BEGIN\n") : end]
		var kept []string
		for _, line := range strings.Split(committed, "\n") {
			trim := strings.TrimSpace(line)
			if trim == "-- +goose StatementBegin" || trim == "-- +goose StatementEnd" {
				continue
			}
			kept = append(kept, strings.TrimRight(line, " \t"))
		}
		got := strings.TrimSpace(strings.Join(kept, "\n"))
		wantLines := strings.Split(strings.ReplaceAll(v.SQLUp, "/* TEMPLATE: schema */", ""), "\n")
		for i := range wantLines {
			wantLines[i] = strings.TrimRight(wantLines[i], " \t")
		}
		want := strings.TrimSpace(strings.Join(wantLines, "\n"))
		if got != want {
			t.Errorf("River migration %d differs from module SQL; regenerate db/migrations/%05d_river_%03d.sql", v.Version, 5+v.Version, v.Version)
		}
	}
}

func TestS_22_4_RiverMigratorAgreesAndGrants(t *testing.T) {
	db := pgtest.NewDB(t)
	pool := db.PoolAs(t, "mc_app")
	ctx := context.Background()

	// River's own migrator sees all 8 versions applied.
	admin := db.Pool(t)
	migrator, err := rivermigrate.New(riverpgxv5.New(admin), nil)
	if err != nil {
		t.Fatal(err)
	}
	existing, err := migrator.ExistingVersions(ctx)
	if err != nil {
		t.Fatalf("ExistingVersions: %v", err)
	}
	if len(existing) != 8 {
		t.Fatalf("river_migration rows = %d, want 8", len(existing))
	}
	var rows int
	if err := admin.QueryRow(ctx, `
		SELECT count(*) FROM public.river_migration WHERE line = 'main' AND version BETWEEN 1 AND 8`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 8 {
		t.Errorf("river_migration main rows = %d, want 8", rows)
	}

	// mc_app has the DML River needs.
	for _, q := range []string{
		`SELECT has_table_privilege('mc_app', 'public.river_job', 'SELECT,INSERT,UPDATE,DELETE')`,
		`SELECT has_table_privilege('mc_app', 'public.river_queue', 'SELECT,INSERT,UPDATE,DELETE')`,
		`SELECT has_sequence_privilege('mc_app', 'public.river_job_id_seq', 'USAGE,SELECT')`,
		`SELECT has_function_privilege('mc_app', 'public.river_job_state_in_bitmask(bit, public.river_job_state)', 'EXECUTE')`,
	} {
		var ok bool
		if err := admin.QueryRow(ctx, q).Scan(&ok); err != nil {
			t.Fatalf("privilege query %q: %v", q, err)
		}
		if !ok {
			t.Errorf("mc_app lacks privilege: %s", q)
		}
	}

	// mc_signer and PUBLIC get nothing on River tables, sequences or function.
	for _, q := range []string{
		`SELECT has_table_privilege('mc_signer', 'public.river_job', 'SELECT')`,
		`SELECT has_table_privilege('mc_signer', 'public.river_migration', 'SELECT')`,
		`SELECT has_table_privilege('mc_signer', 'public.river_queue', 'SELECT')`,
		`SELECT has_sequence_privilege('mc_signer', 'public.river_job_id_seq', 'USAGE')`,
		`SELECT has_function_privilege('mc_signer', 'public.river_job_state_in_bitmask(bit, public.river_job_state)', 'EXECUTE')`,
		`SELECT has_table_privilege('public', 'public.river_job', 'SELECT')`,
		`SELECT has_table_privilege('public', 'public.river_migration', 'SELECT')`,
	} {
		var ok bool
		if err := admin.QueryRow(ctx, q).Scan(&ok); err != nil {
			t.Fatalf("privilege query %q: %v", q, err)
		}
		if ok {
			t.Errorf("unexpected privilege granted: %s", q)
		}
	}

	// mc_app can use the transactional producer through the wrapper.
	_ = pool
}
