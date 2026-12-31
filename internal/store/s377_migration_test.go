package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/db/migrations"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS377_Migration00026(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	raw, err := migrations.FS.ReadFile("00026_proposal_rejected.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(raw), "-- +goose Down")
	if !ok {
		t.Fatal("migration has no Down part")
	}
	exec := func(sql string, args ...any) error {
		_, err := admin.Exec(ctx, sql, args...)
		return err
	}
	must := func(sql string, args ...any) {
		t.Helper()
		if err := exec(sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	grants := func() string {
		t.Helper()
		var out string
		if err := admin.QueryRow(ctx, `
			SELECT string_agg(table_name || ' ' || grantee || ' ' || privilege_type, ', ' ORDER BY table_name, grantee, privilege_type)
			FROM information_schema.role_table_grants
			WHERE table_schema='public' AND table_name IN ('proposals', 'nonce_uses') AND grantee LIKE 'mc\_%'`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	n := 0
	insert := func() string {
		t.Helper()
		n++
		id := "prp_" + strings.Repeat("0", 31) + string(rune('0'+n))
		must(`INSERT INTO public.proposals (
				org_id, proposal_id, action_type, action_body, action_hash, digest, base_policy_hash, policy_hash,
				applies_at, expires_at, created_seq, created_at, status, quorum_required, proposer_person_id
			) VALUES ('acme', $1, 'key.enroll', 'x', $2, $3, $2, '', 1, 1, $4, now(), 'pending', 1, '')`,
			id, strings.Repeat("a", 64), strings.Repeat("d", 43), int64(n))
		return id
	}
	nonce := func(purpose string) error {
		n++
		return exec(`INSERT INTO public.nonce_uses (org_id, credential_id, nonce, purpose, action, seq, at)
			VALUES ('acme', 'cred', $1, $2, 'x', $3, now())`, strings.Repeat("n", 42)+string(rune('a'+n)), purpose, int64(n))
	}
	refused := func(label string, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s = %v, want %q", label, err, want)
		}
	}

	// Down on a database without rejects gives the old shape, and Up keeps the
	// rows that were there.
	after := grants()
	must(down)
	before := grants()
	if before != after || !strings.Contains(before, store.RoleApp) {
		t.Errorf("grants before = %q\nafter = %q", before, after)
	}
	pending, superseded := insert(), insert()
	must(`UPDATE public.proposals SET status='superseded', superseded_seq=9, superseded_at=now(), superseded_reason='precondition' WHERE proposal_id=$1`, superseded)
	refused("status rejected on the old shape", exec(`UPDATE public.proposals SET status='rejected' WHERE proposal_id=$1`, pending), "proposals_status_check")
	refused("purpose reject on the old shape", nonce("reject"), "nonce_uses_purpose_check")
	must(up)
	var kept int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.proposals WHERE rejected_seq IS NULL AND rejected_at IS NULL AND rejected_by IS NULL`).Scan(&kept); err != nil || kept != 2 {
		t.Errorf("rows kept by Up = %d err=%v, want 2", kept, err)
	}

	by := "per_" + strings.Repeat("a", 32)
	set := func(set string, args ...any) error {
		return exec(`UPDATE public.proposals SET `+set+` WHERE proposal_id='`+pending+`'`, args...)
	}
	refused("unknown status", set(`status='denied'`), "proposals_status_check")
	refused("rejected without columns", set(`status='rejected'`), "proposals_rejected_together")
	refused("rejected without a person", set(`status='rejected', rejected_seq=5, rejected_at=now()`), "proposals_rejected_together")
	refused("rejected without a time", set(`status='rejected', rejected_seq=5, rejected_by=$1`, by), "proposals_rejected_together")
	refused("rejected without an event", set(`status='rejected', rejected_at=now(), rejected_by=$1`, by), "proposals_rejected_together")
	refused("columns on a pending row", set(`rejected_seq=5, rejected_at=now(), rejected_by=$1`, by), "proposals_rejected_together")
	refused("event zero", set(`status='rejected', rejected_seq=0, rejected_at=now(), rejected_by=$1`, by), "rejected_seq")
	refused("malformed person", set(`status='rejected', rejected_seq=5, rejected_at=now(), rejected_by='alice'`), "rejected_by")
	refused("unknown purpose", nonce("other"), "nonce_uses_purpose_check")

	// Down refuses while anything about a reject is left.
	if err := set(`status='rejected', rejected_seq=5, rejected_at=now(), rejected_by=$1`, by); err != nil {
		t.Fatal(err)
	}
	refused("down with a rejected row", exec(down), "refusing to downgrade")
	must(`UPDATE public.proposals SET status='pending', rejected_seq=NULL, rejected_at=NULL, rejected_by=NULL WHERE proposal_id=$1`, pending)
	if err := nonce("reject"); err != nil {
		t.Fatal(err)
	}
	refused("down with a reject nonce", exec(down), "refusing to downgrade")
	must(`DELETE FROM public.nonce_uses WHERE purpose='reject'`)
	if err := pgx.BeginFunc(ctx, db.PoolAs(t, store.RoleApp), func(tx pgx.Tx) error {
		_, err := events.NewLog().Append(ctx, tx, "acme", events.Draft{
			Type: facts.TypeProposalRejected, Actor: "app", Subject: pending, Payload: map[string]any{},
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	refused("down with a proposal.rejected event", exec(down), "refusing to downgrade")
}
