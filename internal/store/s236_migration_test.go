package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/db/migrations"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_236_5_MigrationRosterRepoIDsUpDownRefusesNewEvents(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	raw, err := migrations.FS.ReadFile("00023_roster_repo_ids.sql")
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
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM goose_db_version WHERE version_id = 23 AND is_applied`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Fatalf("goose version 23 applied count = %d, want 1", applied)
	}

	tableExists := func(name string) bool {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `
			SELECT count(*) FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname='public' AND c.relname=$1 AND c.relkind='r'`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	columnExists := func(table, column string) bool {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `
			SELECT count(*) FROM information_schema.columns
			WHERE table_schema='public' AND table_name=$1 AND column_name=$2`, table, column).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	constraintDef := func(table, constraint string) string {
		t.Helper()
		var def string
		if err := admin.QueryRow(ctx, `
			SELECT pg_catalog.pg_get_constraintdef(c.oid)
			FROM pg_catalog.pg_constraint c
			JOIN pg_catalog.pg_class t ON t.oid = c.conrelid
			JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
			WHERE n.nspname='public' AND t.relname=$1 AND c.conname=$2`, table, constraint).Scan(&def); err != nil {
			t.Fatal(err)
		}
		return def
	}
	indexDef := func(name string) string {
		t.Helper()
		var def string
		if err := admin.QueryRow(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname='public' AND indexname=$1`, name).Scan(&def); err != nil {
			t.Fatal(err)
		}
		return def
	}
	priv := func(role, table, want string) bool {
		t.Helper()
		var ok bool
		if err := admin.QueryRow(ctx, `SELECT pg_catalog.has_table_privilege($1, $2, $3)`, role, "public."+table, want).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	checkUp := func() {
		t.Helper()
		for _, name := range []string{"person_access", "repo_identities"} {
			if !tableExists(name) {
				t.Errorf("up: table %s missing", name)
			}
			if !priv(store.RoleApp, name, "SELECT") || !priv(store.RoleApp, name, "INSERT") ||
				priv(store.RoleApp, name, "UPDATE") || priv(store.RoleApp, name, "DELETE") {
				t.Errorf("up: mc_app grants on %s are wrong", name)
			}
			if !priv(store.RoleSigner, name, "SELECT") || priv(store.RoleSigner, name, "INSERT") ||
				priv(store.RoleSigner, name, "UPDATE") || priv(store.RoleSigner, name, "DELETE") {
				t.Errorf("up: mc_signer grants on %s are wrong", name)
			}
			if priv(store.RoleWorker, name, "SELECT") || priv(store.RoleWorker, name, "INSERT") {
				t.Errorf("up: mc_worker has privileges on %s", name)
			}
		}
		if !columnExists("persons", "removed_seq") || !columnExists("persons", "removed_at") {
			t.Error("up: persons removal columns missing")
		}
		if def := constraintDef("persons", "persons_roles_check"); !strings.Contains(def, "cardinality(roles)") || !strings.Contains(def, ">= 0") || !strings.Contains(def, "<= 2") {
			t.Errorf("up: persons roles check = %q", def)
		}
		if def := constraintDef("persons", "persons_removed_together"); !strings.Contains(def, "removed_seq") {
			t.Errorf("up: persons removed check = %q", def)
		}
		if def := indexDef("persons_org_github_id_key"); !strings.Contains(def, "removed_seq IS NULL") {
			t.Errorf("up: github_id unique index = %q", def)
		}
		if def := indexDef("persons_org_github_login_key"); !strings.Contains(def, "removed_seq IS NULL") {
			t.Errorf("up: github_login unique index = %q", def)
		}
		if def := constraintDef("proposals", "proposals_action_type_check"); !strings.Contains(def, "person.set_roles") || !strings.Contains(def, "person.remove") {
			t.Errorf("up: proposals action_type check = %q", def)
		}
		if def := constraintDef("proposals", "proposals_superseded_reason_check"); !strings.Contains(def, "authority_changed") || !strings.Contains(def, "stale_access") {
			t.Errorf("up: proposals superseded reason check = %q", def)
		}
	}
	checkUp()

	// Down restores the old shape.
	if _, err := admin.Exec(ctx, downSQL); err != nil {
		t.Fatalf("apply down migration: %v", err)
	}
	for _, name := range []string{"person_access", "repo_identities"} {
		if tableExists(name) {
			t.Errorf("down: table %s still exists", name)
		}
	}
	if columnExists("persons", "removed_seq") || columnExists("persons", "removed_at") {
		t.Error("down: persons removal columns remain")
	}
	if def := constraintDef("persons", "persons_roles_check"); !strings.Contains(def, "cardinality(roles)") || !strings.Contains(def, ">= 1") || !strings.Contains(def, "<= 2") {
		t.Errorf("down: persons roles check = %q", def)
	}
	if def := indexDef("persons_org_github_id_key"); strings.Contains(def, "removed_seq") {
		t.Errorf("down: github_id unique index = %q", def)
	}
	if def := constraintDef("proposals", "proposals_action_type_check"); strings.Contains(def, "person.set_roles") || strings.Contains(def, "person.removed") {
		t.Errorf("down: proposals action_type check = %q", def)
	}
	if def := constraintDef("proposals", "proposals_superseded_reason_check"); strings.Contains(def, "authority_changed") {
		t.Errorf("down: proposals superseded reason check = %q", def)
	}

	// Up again restores the new shape.
	if _, err := admin.Exec(ctx, upSQL); err != nil {
		t.Fatalf("re-apply up migration: %v", err)
	}
	checkUp()

	// A new repo.identified event blocks Down, because old code could not read
	// the new log layout.
	app := db.PoolAs(t, store.RoleApp)
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := events.NewLog().Append(ctx, tx, "downguard", events.Draft{
		Type: facts.TypeRepoIdentified, Actor: "ingest", Subject: "app",
		Payload: facts.RepoIdentified{ID: 42, Name: "app"},
	}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("append new event: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, downSQL); err == nil {
		t.Fatal("down migration accepted a log with a repo.identified event")
	} else if !strings.Contains(err.Error(), "refusing to downgrade migration 00023") {
		t.Fatalf("down migration error = %v", err)
	}

	// A v2 person.added event also blocks Down even without the new event
	// types.
	db2 := pgtest.NewDB(t)
	admin2 := db2.Pool(t)
	app2 := db2.PoolAs(t, store.RoleApp)
	tx2, err := app2.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := events.NewLog().Append(ctx, tx2, "v2guard", events.Draft{
		Type: facts.TypePersonAdded, Actor: "init", Subject: "per_" + strings.Repeat("a", 32),
		Payload: facts.PersonAdded{PersonID: "per_" + strings.Repeat("a", 32), AccessVersion: 2},
	}); err != nil {
		_ = tx2.Rollback(ctx)
		t.Fatalf("append v2 person.added: %v", err)
	}
	if err := tx2.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := admin2.Exec(ctx, downSQL); err == nil {
		t.Fatal("down migration accepted a log with v2 person.added")
	} else if !strings.Contains(err.Error(), "refusing to downgrade migration 00023") {
		t.Fatalf("down migration v2 error = %v", err)
	}
}
