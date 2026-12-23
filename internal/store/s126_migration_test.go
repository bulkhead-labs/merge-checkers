package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/db/migrations"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
)

func migrationSection(t *testing.T, sql, marker string) string {
	t.Helper()
	idx := strings.Index(sql, marker)
	if idx < 0 {
		t.Fatalf("migration missing marker %q", marker)
	}
	return sql[idx+len(marker):]
}

func TestS_126_Migration00020UpDownGrants(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin := db.Pool(t)

	raw, err := migrations.FS.ReadFile("00020_enroll_invite_proposal.sql")
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	text := string(raw)
	upMarker := "-- +goose Up"
	downMarker := "-- +goose Down"
	upStart := strings.Index(text, upMarker)
	downStart := strings.Index(text, downMarker)
	if upStart < 0 || downStart < 0 || downStart <= upStart {
		t.Fatalf("migration markers invalid")
	}
	upSQL := text[upStart+len(upMarker) : downStart]
	downSQL := text[downStart+len(downMarker):]

	hasColumn := func() bool {
		var n int
		if err := admin.QueryRow(ctx, `
			SELECT count(*) FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'enroll_invites' AND column_name = 'proposal_id'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	hasIndex := func() bool {
		var n int
		if err := admin.QueryRow(ctx, `
			SELECT count(*) FROM pg_indexes
			WHERE schemaname = 'public' AND tablename = 'enroll_invites' AND indexname = 'enroll_invites_org_proposal_idx'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	checkGrants := func() {
		var canDelete, signerSelect bool
		if err := admin.QueryRow(ctx, `SELECT has_table_privilege('mc_app', 'public.enroll_invites', 'DELETE')`).Scan(&canDelete); err != nil {
			t.Fatal(err)
		}
		if canDelete {
			t.Error("mc_app granted DELETE on enroll_invites")
		}
		if err := admin.QueryRow(ctx, `SELECT has_table_privilege('mc_signer', 'public.enroll_invites', 'SELECT')`).Scan(&signerSelect); err != nil {
			t.Fatal(err)
		}
		if signerSelect {
			t.Error("mc_signer granted SELECT on enroll_invites")
		}
		var selectOK, insertOK, updateOK bool
		for _, tc := range []struct {
			priv string
			dest *bool
		}{
			{"SELECT", &selectOK}, {"INSERT", &insertOK}, {"UPDATE", &updateOK},
		} {
			if err := admin.QueryRow(ctx, `SELECT has_table_privilege('mc_app', 'public.enroll_invites', $1)`, tc.priv).Scan(tc.dest); err != nil {
				t.Fatal(err)
			}
			if !*tc.dest {
				t.Errorf("mc_app missing %s on enroll_invites", tc.priv)
			}
		}
	}

	if !hasColumn() || !hasIndex() {
		t.Fatalf("migration 00020 not applied: column=%v index=%v", hasColumn(), hasIndex())
	}
	checkGrants()

	if _, err := admin.Exec(ctx, downSQL); err != nil {
		t.Fatalf("apply down migration: %v", err)
	}
	if hasColumn() || hasIndex() {
		t.Fatalf("down migration left column=%v index=%v", hasColumn(), hasIndex())
	}
	checkGrants()

	if _, err := admin.Exec(ctx, upSQL); err != nil {
		t.Fatalf("re-apply up migration: %v", err)
	}
	if !hasColumn() || !hasIndex() {
		t.Fatalf("up migration not restored: column=%v index=%v", hasColumn(), hasIndex())
	}
	checkGrants()

	// The unique partial index binds one org+proposal while allowing many
	// NULL proposal bindings and refusing proposal_id on bootstrap invites.
	insert := func(inviteID, kind, proposalID string) error {
		_, err := admin.Exec(ctx, `
			INSERT INTO public.enroll_invites (
				org_id, invite_id, token_hash, kind, person_id, approved_github_login,
				expires_at, created_at, created_by, proposal_id
			) VALUES ('acme', $1, decode(repeat('ab', 32), 'hex'), $2, 'per_00000000000000000000000000000001',
				'alice', now() + interval '15 minutes', now(), 'init', $3)`,
			inviteID, kind, proposalID)
		return err
	}
	prop := "prp_" + strings.Repeat("b", 32)
	if err := insert("inv_00000000000000000000000000000001", "enroll", prop); err != nil {
		t.Fatalf("insert first proposal invite: %v", err)
	}
	// Different token_hash to exercise the proposal unique index, not token hash.
	_, err = admin.Exec(ctx, `
		INSERT INTO public.enroll_invites (
			org_id, invite_id, token_hash, kind, person_id, approved_github_login,
			expires_at, created_at, created_by, proposal_id
		) VALUES ('acme', 'inv_00000000000000000000000000000002', decode(repeat('cd', 32), 'hex'), 'enroll',
			'per_00000000000000000000000000000001', 'alice', now() + interval '15 minutes', now(), 'init', $1)`, prop)
	if err == nil {
		t.Error("duplicate (org, proposal_id) insert succeeded")
	}
	prop2 := "prp_" + strings.Repeat("c", 32)
	_, err = admin.Exec(ctx, `
		INSERT INTO public.enroll_invites (
			org_id, invite_id, token_hash, kind, person_id, approved_github_login,
			expires_at, created_at, created_by, proposal_id
		) VALUES ('acme', 'inv_00000000000000000000000000000003', decode(repeat('ef', 32), 'hex'), 'bootstrap',
			'per_00000000000000000000000000000001', 'alice', now() + interval '15 minutes', now(), 'init', $1)`, prop2)
	if err == nil {
		t.Error("bootstrap invite with proposal_id insert succeeded")
	}
	_, err = admin.Exec(ctx, `
		INSERT INTO public.enroll_invites (
			org_id, invite_id, token_hash, kind, person_id, approved_github_login,
			expires_at, created_at, created_by, proposal_id
		) VALUES ('acme', 'inv_00000000000000000000000000000004', decode(repeat('12', 32), 'hex'), 'bootstrap',
			'per_00000000000000000000000000000001', 'alice', now() + interval '15 minutes', now(), 'init', NULL)`)
	if err != nil {
		t.Errorf("bootstrap invite with NULL proposal_id refused: %v", err)
	}
}
