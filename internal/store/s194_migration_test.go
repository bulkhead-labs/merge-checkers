package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/db/migrations"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
)

func TestS_194_Migration00021PolicyVersionsSeqUpDown(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin := db.Pool(t)

	raw, err := migrations.FS.ReadFile("00021_policy_versions_seq.sql")
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	text := string(raw)
	const upMarker, downMarker = "-- +goose Up", "-- +goose Down"
	upStart := strings.Index(text, upMarker)
	downStart := strings.Index(text, downMarker)
	if upStart < 0 || downStart < 0 || downStart <= upStart {
		t.Fatalf("migration markers invalid")
	}
	upSQL := text[upStart+len(upMarker) : downStart]
	downSQL := text[downStart+len(downMarker):]

	pkColumns := func() string {
		t.Helper()
		var cols string
		if err := admin.QueryRow(ctx, `
			SELECT string_agg(kcu.column_name, ',' ORDER BY kcu.ordinal_position)
			FROM information_schema.table_constraints tc
			JOIN information_schema.key_column_usage kcu
			  ON tc.constraint_name = kcu.constraint_name
			 AND tc.table_schema = kcu.table_schema
			 AND tc.table_name = kcu.table_name
			WHERE tc.table_schema = 'public' AND tc.table_name = 'policy_versions'
			  AND tc.constraint_type = 'PRIMARY KEY'`).Scan(&cols); err != nil {
			t.Fatal(err)
		}
		return cols
	}
	checkGrants := func() {
		t.Helper()
		for _, tc := range []struct {
			role, priv string
			want       bool
		}{
			{"mc_app", "SELECT", true},
			{"mc_app", "INSERT", true},
			{"mc_app", "UPDATE", false},
			{"mc_app", "DELETE", false},
			{"mc_signer", "SELECT", true},
			{"mc_signer", "INSERT", false},
			{"public", "SELECT", false},
		} {
			var got bool
			role := tc.role
			if role == "public" {
				if err := admin.QueryRow(ctx, `
					SELECT has_table_privilege('public', 'public.policy_versions', $1)`, tc.priv).Scan(&got); err != nil {
					t.Fatal(err)
				}
			} else if err := admin.QueryRow(ctx, `
				SELECT has_table_privilege($1, 'public.policy_versions', $2)`, role, tc.priv).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("%s %s on policy_versions = %v, want %v", role, tc.priv, got, tc.want)
			}
		}
	}

	if got := pkColumns(); got != "org_id,policy_hash,seq" {
		t.Fatalf("migration 00021 primary key = %q, want org_id,policy_hash,seq", got)
	}
	checkGrants()

	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)
	insert := func(org, hash string, seq int64, body string) error {
		_, err := admin.Exec(ctx, `
			INSERT INTO public.policy_versions (org_id, policy_hash, seq, body)
			VALUES ($1, $2, $3, $4)`, org, hash, seq, []byte(body))
		return err
	}
	if err := insert("acme", hashA, 1, `{"policy":"A"}`); err != nil {
		t.Fatalf("insert first policy A: %v", err)
	}
	if err := insert("acme", hashB, 2, `{"policy":"B"}`); err != nil {
		t.Fatalf("insert policy B: %v", err)
	}
	// Reinstalling policy A appends a new event seq with the same hash.
	if err := insert("acme", hashA, 3, `{"policy":"A"}`); err != nil {
		t.Fatalf("reinstall historical policy A: %v", err)
	}
	if err := insert("acme", hashA, 3, `{"policy":"A"}`); err == nil {
		t.Fatal("duplicate (org, policy_hash, seq) insert succeeded")
	}
	var rows int
	if err := admin.QueryRow(ctx,
		`SELECT count(*) FROM public.policy_versions WHERE org_id='acme' AND policy_hash=$1`, hashA).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 2 {
		t.Fatalf("policy A rows = %d, want 2", rows)
	}

	// Down restores the old key and keeps the latest seq for a reinstalled hash.
	if _, err := admin.Exec(ctx, downSQL); err != nil {
		t.Fatalf("apply down migration: %v", err)
	}
	if got := pkColumns(); got != "org_id,policy_hash" {
		t.Fatalf("down primary key = %q, want org_id,policy_hash", got)
	}
	var keptSeq int64
	if err := admin.QueryRow(ctx,
		`SELECT seq FROM public.policy_versions WHERE org_id='acme' AND policy_hash=$1`, hashA).Scan(&keptSeq); err != nil {
		t.Fatal(err)
	}
	if keptSeq != 3 {
		t.Fatalf("down kept seq %d for reinstalled hash, want latest seq 3", keptSeq)
	}
	if err := admin.QueryRow(ctx,
		`SELECT count(*) FROM public.policy_versions WHERE org_id='acme' AND policy_hash=$1`, hashA).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("down left %d rows for policy A, want 1", rows)
	}
	if err := insert("acme", hashA, 9, `{"policy":"A"}`); err == nil {
		t.Fatal("duplicate hash insert succeeded under down primary key")
	}
	checkGrants()

	// Up works again and allows the historical hash to recur.
	if _, err := admin.Exec(ctx, upSQL); err != nil {
		t.Fatalf("re-apply up migration: %v", err)
	}
	if got := pkColumns(); got != "org_id,policy_hash,seq" {
		t.Fatalf("re-applied primary key = %q, want org_id,policy_hash,seq", got)
	}
	if err := insert("acme", hashA, 9, `{"policy":"A"}`); err != nil {
		t.Fatalf("reinstall policy A after up re-apply: %v", err)
	}
	checkGrants()
}
