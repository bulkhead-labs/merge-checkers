package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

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
