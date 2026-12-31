package api_test

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func s377Env(t *testing.T, delay time.Duration) *s359Env {
	t.Helper()
	return newS359Env(t, s58Options{policy: s359Governance(func(g *engine.Governance) {
		g.AdminQuorum, g.ChangeDelaySeconds = intPtrAPI(1), intPtrAPI(int(delay/time.Second))
	}, s359Alice)})
}

func (e *s359Env) suggest(p api.Principal, idem string) (apigen.Proposal, bool) {
	e.t.Helper()
	v, created, err := e.svc.CreateProposal(e.ctx, p, proposals.ActionRequest{Type: "key.enroll", PersonID: e.admin.personID}, idem)
	if err != nil {
		e.t.Fatalf("CreateProposal: %v", err)
	}
	return v, created
}

// rejectInLog records alice's signed reject of v, as the reject calls (#438)
// will.
func (e *s359Env) rejectInLog(v apigen.Proposal) {
	e.t.Helper()
	nonce, err := proposals.NewNonce()
	if err != nil {
		e.t.Fatal(err)
	}
	now := e.clock.Now().UTC()
	action := engine.RejectAction{
		Action: engine.ActionProposalReject, Org: "acme", ProposalID: v.ProposalId, ProposalDigest: v.Digest,
		Nonce: nonce, Expires: now.Unix() + facts.RejectTTLSeconds,
	}
	digest, err := action.Digest()
	if err != nil {
		e.t.Fatal(err)
	}
	wire := s58SignWire(e.t, e.admin, base64.RawURLEncoding.EncodeToString(digest[:]), webauthntest.Mutate{})
	authData, err := base64.RawURLEncoding.DecodeString(wire.AuthenticatorData)
	if err != nil {
		e.t.Fatal(err)
	}
	count, err := webauthn.SignCountFromAuthenticatorData(authData)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := pgx.BeginFunc(e.ctx, e.appPool, func(tx pgx.Tx) error {
		log := proposals.NewFullLog(now)
		if _, err := keys.NewWriter(log).RecordAssertion(e.ctx, tx, "acme", "app", facts.CredentialAsserted{
			CredentialID: wire.CredentialID, PersonID: e.admin.personID, Nonce: nonce,
			SignCount: int64(count), Purpose: facts.PurposeReject, Action: v.ProposalId,
		}); err != nil {
			return err
		}
		_, err := proposals.NewWriter(log).AppendProposalRejected(e.ctx, tx, "acme", "app", facts.ProposalRejected{
			Action: action, PersonID: e.admin.personID, Assertion: wire,
		}, now)
		return err
	}); err != nil {
		e.t.Fatalf("reject: %v", err)
	}
}

// An approved change waits for its time and never expires, so suggesting it
// again can't cancel it. Otherwise a stolen key could keep cancelling its own
// revocation.
func TestS377_ApprovedNotExpired(t *testing.T) {
	const delay = 48 * time.Hour
	e := s377Env(t, delay)
	first, _ := e.suggest(e.proposeP, "")
	if v := e.approve(e.sessionP, e.admin, first.ProposalId); v.Status != apigen.ProposalStatusApproved {
		t.Fatalf("approval = %+v, want approved and waiting", v)
	}
	e.clock.Advance(25 * time.Hour)
	waiting := e.state()
	for name, p := range map[string]api.Principal{"session": e.sessionP, "token": e.proposeP} {
		again, created := e.suggest(p, "")
		if created || again.ProposalId != first.ProposalId || again.Status != apigen.ProposalStatusApproved {
			t.Errorf("suggested again by %s = %s %s created=%v, want the same approved change", name, again.ProposalId, again.Status, created)
		}
		e.wantState("suggested again by "+name, waiting)
	}
	e.clock.Advance(delay - 25*time.Hour)
	e.sweep()
	if v, err := e.svc.GetProposal(e.ctx, e.readP, first.ProposalId); err != nil || v.Status != apigen.ProposalStatusApplied {
		t.Errorf("after the delay = %s err=%v, want applied", v.Status, err)
	}
}

func TestS377_ExpiredPendingIsStillReplaced(t *testing.T) {
	e := s377Env(t, 0)
	first, _ := e.suggest(e.proposeP, "")
	e.clock.Advance(25 * time.Hour)
	second, created := e.suggest(e.proposeP, "")
	if !created || second.ProposalId == first.ProposalId {
		t.Errorf("suggested again after expiry = %s created=%v, want a new change", second.ProposalId, created)
	}
	if v, err := e.svc.GetProposal(e.ctx, e.readP, first.ProposalId); err != nil || v.Status != apigen.ProposalStatusSuperseded {
		t.Errorf("the expired change = %s err=%v, want superseded", v.Status, err)
	}
}

func TestS377_ReadsShowARejectedChange(t *testing.T) {
	e := s377Env(t, 0)
	first, _ := e.suggest(e.proposeP, "idem")
	if first.Rejection != nil {
		t.Errorf("an open change has a rejection: %+v", first.Rejection)
	}
	e.rejectInLog(first)
	at := e.clock.Now().UTC()

	v, err := e.svc.GetProposal(e.ctx, e.readP, first.ProposalId)
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != apigen.ProposalStatusRejected || v.Rejection == nil || v.Rejection.PersonId != e.admin.personID ||
		v.Rejection.CredentialId == "" || !v.Rejection.SignedAt.Equal(at) || v.Rejection.Seq == 0 || len(v.Approvals) != 0 {
		t.Errorf("rejected change = %+v rejection = %+v", v, v.Rejection)
	}
	list := func(status string) []apigen.ProposalSummary {
		t.Helper()
		l, err := e.svc.ListProposals(e.ctx, e.readP, api.ListProposalsParams{Limit: 50, Status: status})
		if err != nil {
			t.Fatal(err)
		}
		return l.Items
	}
	if got := list("rejected"); len(got) != 1 || got[0].Status != apigen.ProposalSummaryStatusRejected || got[0].Rejection == nil || *got[0].Rejection != *v.Rejection {
		t.Errorf("rejected list = %+v", got)
	}
	if got := list("pending"); len(got) != 0 {
		t.Errorf("pending list = %+v, want none", got)
	}

	before := e.state()
	_, err = e.svc.ApproveProposal(e.ctx, e.sessionP, first.ProposalId, s58SignWire(t, e.admin, v.Digest, webauthntest.Mutate{}), "")
	s359Want(t, "approve a rejected change", err, api.ErrInvalidState)
	e.wantState("refused approval", before)

	// The same Idempotency-Key gives the old answer; without it the same
	// suggestion opens a new change.
	if same, created := e.suggest(e.proposeP, "idem"); created || same.ProposalId != first.ProposalId || same.Status != apigen.ProposalStatusRejected {
		t.Errorf("same Idempotency-Key = %s %s created=%v, want the rejected change", same.ProposalId, same.Status, created)
	}
	again, created := e.suggest(e.proposeP, "")
	if !created || again.ProposalId == first.ProposalId || again.Status != apigen.ProposalStatusPending {
		t.Fatalf("suggested again = %s %s created=%v, want a new pending change", again.ProposalId, again.Status, created)
	}
	if v := e.approve(e.sessionP, e.admin, again.ProposalId); v.Status != apigen.ProposalStatusApplied {
		t.Errorf("the new change after approval = %s, want applied", v.Status)
	}
}
