package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/db/migrations"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS1879_Migration00024BaseRefColumnsAndUniqueKey(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool := db.Pool(t)

	for _, table := range []string{"decisions", "release_requests"} {
		var n int
		if err := pool.QueryRow(ctx, `
			SELECT count(*) FROM information_schema.columns
			WHERE table_schema='public' AND table_name=$1 AND column_name='base_ref'`, table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("%s.base_ref column count = %d, want 1", table, n)
		}
	}
	// The decision uniqueness key now includes base_ref: the same
	// (org, repo, head, base, policy) tuple may exist for two base branches.
	insert := func(id, baseRef string) error {
		_, err := pool.Exec(ctx, `
			INSERT INTO public.decisions (
				org_id, decision_id, repo, pr, head_sha, base_sha, base_ref, policy_hash,
				class, snapshot_seq, input_hash, opened_seq
			) VALUES ('acme', $1, 'app', 1, $2, $3, $4, $5, 'ordinary', 1, $6, 1)`,
			id, strings.Repeat("a", 40), strings.Repeat("b", 40), baseRef,
			strings.Repeat("c", 64), strings.Repeat("d", 64))
		return err
	}
	if err := insert(strings.Repeat("1", 64), "main"); err != nil {
		t.Fatalf("insert main decision: %v", err)
	}
	if err := insert(strings.Repeat("2", 64), "dev"); err != nil {
		t.Fatalf("insert dev decision same tuple: %v", err)
	}
	if err := insert(strings.Repeat("3", 64), "main"); err == nil {
		t.Fatal("duplicate base_ref decision insert succeeded")
	}
	// Default empty base_ref keeps legacy rows valid in the new column.
	if err := insert(strings.Repeat("4", 64), ""); err != nil {
		t.Fatalf("insert legacy decision: %v", err)
	}
	_ = store.RoleApp
}

func TestS1879_Migration00024DownRestoresOldKey(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	admin := db.Pool(t)

	raw, err := migrations.FS.ReadFile("00024_base_ref.sql")
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	text := string(raw)
	const upMarker, downMarker = "-- +goose Up", "-- +goose Down"
	upStart, downStart := strings.Index(text, upMarker), strings.Index(text, downMarker)
	if upStart < 0 || downStart < 0 || downStart <= upStart {
		t.Fatalf("migration markers invalid")
	}
	upSQL := text[upStart+len(upMarker) : downStart]
	downSQL := text[downStart+len(downMarker):]

	hasColumn := func(table, column string) bool {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `
			SELECT count(*) FROM information_schema.columns
			WHERE table_schema='public' AND table_name=$1 AND column_name=$2`, table, column).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	hasConstraint := func(name string) bool {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `
			SELECT count(*) FROM pg_constraint
			WHERE conrelid = 'public.decisions'::regclass AND contype = 'u' AND conname = $1`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	const oldKey = "decisions_org_id_repo_head_sha_base_sha_policy_hash_key"
	const newKey = "decisions_org_id_repo_head_sha_base_sha_base_ref_policy_hash_key"

	if !hasColumn("decisions", "base_ref") || !hasColumn("release_requests", "base_ref") {
		t.Fatal("fresh database missing base_ref columns")
	}
	if !hasConstraint(newKey) || hasConstraint(oldKey) {
		t.Fatalf("fresh database constraints: new=%v old=%v", hasConstraint(newKey), hasConstraint(oldKey))
	}

	// Down on a database with no base_ref-duplicate decisions restores the
	// pre-#187 column set and unique key.
	if _, err := admin.Exec(ctx, downSQL); err != nil {
		t.Fatalf("apply down migration: %v", err)
	}
	if hasColumn("decisions", "base_ref") || hasColumn("release_requests", "base_ref") {
		t.Fatal("down migration left a base_ref column")
	}
	if !hasConstraint(oldKey) || hasConstraint(newKey) {
		t.Fatalf("down constraints: new=%v old=%v", hasConstraint(newKey), hasConstraint(oldKey))
	}
	insertOld := func(id string) error {
		_, err := admin.Exec(ctx, `
			INSERT INTO public.decisions (
				org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash,
				class, snapshot_seq, input_hash, opened_seq
			) VALUES ('acme', $1, 'app', 1, $2, $3, $4, 'ordinary', 1, $5, 1)`,
			id, strings.Repeat("a", 40), strings.Repeat("b", 40),
			strings.Repeat("c", 64), strings.Repeat("d", 64))
		return err
	}
	if err := insertOld(strings.Repeat("1", 64)); err != nil {
		t.Fatalf("insert old-key decision: %v", err)
	}
	if err := insertOld(strings.Repeat("2", 64)); err == nil {
		t.Fatal("old unique key did not reject duplicate decision")
	}

	// Up works again and the key includes base_ref.
	if _, err := admin.Exec(ctx, upSQL); err != nil {
		t.Fatalf("re-apply up migration: %v", err)
	}
	if !hasColumn("decisions", "base_ref") || !hasColumn("release_requests", "base_ref") {
		t.Fatal("re-applied up migration missing base_ref columns")
	}
	if !hasConstraint(newKey) || hasConstraint(oldKey) {
		t.Fatalf("re-applied constraints: new=%v old=%v", hasConstraint(newKey), hasConstraint(oldKey))
	}
	insertNew := func(id, baseRef string) error {
		_, err := admin.Exec(ctx, `
			INSERT INTO public.decisions (
				org_id, decision_id, repo, pr, head_sha, base_sha, base_ref, policy_hash,
				class, snapshot_seq, input_hash, opened_seq
			) VALUES ('acme', $1, 'app', 1, $2, $3, $4, $5, 'ordinary', 1, $6, 1)`,
			id, strings.Repeat("a", 40), strings.Repeat("b", 40), baseRef,
			strings.Repeat("c", 64), strings.Repeat("d", 64))
		return err
	}
	if err := insertNew(strings.Repeat("3", 64), "main"); err != nil {
		t.Fatalf("insert main decision after up: %v", err)
	}
	if err := insertNew(strings.Repeat("4", 64), "dev"); err != nil {
		t.Fatalf("insert dev decision differing only by base_ref after up: %v", err)
	}
}
