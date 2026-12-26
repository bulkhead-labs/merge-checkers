package enroll_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_126_MintInviteTxProposalBindingAndRules(t *testing.T) {
	w := newEnrollWorld(t)
	res := w.bootstrap()
	beforeEvents := func() int {
		t.Helper()
		var n int
		if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.events WHERE org_id = $1`, testOrg).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}()

	mint := func(proposalID string) (enroll.IssuedInvite, error) {
		t.Helper()
		tx, err := w.app.Begin(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		var seq int64
		var hash []byte
		var writer string
		if err := tx.QueryRow(w.ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, testOrg).
			Scan(&seq, &hash, &writer); err != nil {
			t.Fatal(err)
		}
		issued, err := enroll.MintInviteTx(w.ctx, tx, enroll.MintInviteRequest{
			Org:                 testOrg,
			PersonID:            res.PersonID,
			ApprovedGitHubLogin: testLogin,
			ProposalID:          proposalID,
			Actor:               res.PersonID,
			Now:                 w.clock.Now(),
		})
		if err != nil {
			return enroll.IssuedInvite{}, err
		}
		if err := tx.Commit(w.ctx); err != nil {
			t.Fatal(err)
		}
		return issued, nil
	}

	proposalID := "prp_" + strings.Repeat("a", 32)
	issued, err := mint(proposalID)
	if err != nil {
		t.Fatalf("MintInviteTx: %v", err)
	}
	if issued.PersonID != res.PersonID {
		t.Errorf("issued person = %q, want %q", issued.PersonID, res.PersonID)
	}
	if want := w.clock.Now().UTC().Truncate(time.Microsecond).Add(enroll.DefaultInviteTTL); !issued.ExpiresAt.Equal(want) {
		t.Errorf("issued expires_at = %s, want %s", issued.ExpiresAt, want)
	}
	prefix := testOrigin + "/enroll#token="
	if !strings.HasPrefix(issued.URL, prefix) {
		t.Fatalf("invite URL %q does not use fragment form", issued.URL)
	}
	token := strings.TrimPrefix(issued.URL, prefix)
	if _, err := facts.DecodeCanonicalBase64URL(token, enroll.InviteTokenBytes, enroll.InviteTokenBytes); err != nil {
		t.Fatalf("invite token is not canonical 32 bytes: %v", err)
	}
	sum := sha256.Sum256([]byte(token))
	var tokenHash []byte
	var storedProposal, kind, login, createdBy string
	var expiresAt time.Time
	if err := w.admin.QueryRow(w.ctx, `
		SELECT token_hash, proposal_id, kind, approved_github_login, created_by, expires_at
		FROM public.enroll_invites WHERE org_id = $1 AND invite_id = $2`, testOrg, issued.InviteID).
		Scan(&tokenHash, &storedProposal, &kind, &login, &createdBy, &expiresAt); err != nil {
		t.Fatalf("load stored invite: %v", err)
	}
	if !bytes.Equal(tokenHash, sum[:]) || len(tokenHash) != 32 {
		t.Error("stored token hash does not equal sha256(token)")
	}
	if bytes.Equal(tokenHash, []byte(token)) {
		t.Error("plaintext token stored")
	}
	if storedProposal != proposalID || kind != "enroll" || login != testLogin || createdBy != res.PersonID ||
		!expiresAt.Equal(issued.ExpiresAt) {
		t.Errorf("stored invite = proposal %q kind %q login %q by %q expires %s",
			storedProposal, kind, login, createdBy, expiresAt)
	}

	// Repeat for the same proposal is invalid_state and creates no second row.
	if _, err := mint(proposalID); !errors.Is(err, enroll.ErrInvalidState) {
		t.Errorf("repeat proposal = %v, want ErrInvalidState", err)
	}
	var rows int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.enroll_invites WHERE org_id = $1 AND proposal_id = $2`, testOrg, proposalID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Errorf("rows for proposal = %d, want 1", rows)
	}

	// An empty proposal id is the bootstrap/assertion path: nullable binding.
	unbound, err := mint("")
	if err != nil {
		t.Fatalf("MintInviteTx unbound: %v", err)
	}
	var stored *string
	if err := w.admin.QueryRow(w.ctx, `SELECT proposal_id FROM public.enroll_invites WHERE org_id = $1 AND invite_id = $2`, testOrg, unbound.InviteID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != nil {
		t.Errorf("unbound proposal_id = %q, want NULL", *stored)
	}

	// No events are appended by minting, and no event carries the token.
	var eventHits int
	if err := w.admin.QueryRow(w.ctx,
		`SELECT count(*) FROM public.events WHERE org_id = $1 AND position($2::bytea in body) > 0`,
		testOrg, []byte(token)).Scan(&eventHits); err != nil {
		t.Fatal(err)
	}
	if eventHits != 0 {
		t.Errorf("token appears in %d event bodies", eventHits)
	}
	var afterEvents int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM public.events WHERE org_id = $1`, testOrg).Scan(&afterEvents); err != nil {
		t.Fatal(err)
	}
	if afterEvents != beforeEvents {
		t.Errorf("mint appended events: %d -> %d", beforeEvents, afterEvents)
	}

	// Validation failures are invalid_parameter and insert nothing.
	badCases := []struct {
		name string
		req  enroll.MintInviteRequest
	}{
		{"bad org", enroll.MintInviteRequest{Org: "", PersonID: res.PersonID, ApprovedGitHubLogin: testLogin, Actor: res.PersonID, Now: w.clock.Now()}},
		{"bad person", enroll.MintInviteRequest{Org: testOrg, PersonID: "nope", ApprovedGitHubLogin: testLogin, Actor: res.PersonID, Now: w.clock.Now()}},
		{"bad login", enroll.MintInviteRequest{Org: testOrg, PersonID: res.PersonID, ApprovedGitHubLogin: "", Actor: res.PersonID, Now: w.clock.Now()}},
		{"bad proposal", enroll.MintInviteRequest{Org: testOrg, PersonID: res.PersonID, ApprovedGitHubLogin: testLogin, ProposalID: "nope", Actor: res.PersonID, Now: w.clock.Now()}},
		{"bad actor", enroll.MintInviteRequest{Org: testOrg, PersonID: res.PersonID, ApprovedGitHubLogin: testLogin, Actor: "", Now: w.clock.Now()}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := w.app.Begin(w.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := enroll.MintInviteTx(w.ctx, tx, tc.req); !errors.Is(err, enroll.ErrInvalidParameter) {
				t.Errorf("MintInviteTx = %v, want ErrInvalidParameter", err)
			}
		})
	}
	if _, err := enroll.MintInviteTx(w.ctx, nil, enroll.MintInviteRequest{}); !errors.Is(err, enroll.ErrInternal) {
		t.Errorf("nil tx = %v, want ErrInternal", err)
	}

	// The unbound token redeems through the existing service path after the
	// person completes GitHub sign-in for it.
	rawToken, err := decodeInviteToken(unbound.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.linkPerson(unbound.URL, testLogin); err != nil {
		t.Fatalf("link via unbound invite: %v", err)
	}
	redeemed, err := w.svc.Redeem(w.ctx, rawToken, w.proofForToken(t, rawToken))
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	if redeemed.Person.PersonId != res.PersonID {
		t.Errorf("redeemed person = %+v", redeemed.Person)
	}
}

func decodeInviteToken(url string) (string, error) {
	const prefix = testOrigin + "/enroll#token="
	if !strings.HasPrefix(url, prefix) {
		return "", errors.New("invite URL has no fragment token")
	}
	return strings.TrimPrefix(url, prefix), nil
}
