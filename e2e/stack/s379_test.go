//go:build e2e

package stack

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// Three changes are rejected by the button on their page: one that waited for approval
// (S-379-1), one while another admin was about to reject it (S-379-4), and one that was
// approved but not in effect (S-379-2). The spec's steps have the ids of all five scenarios.
func TestS_379_1_RejectFromThePage(t *testing.T) {
	fx := newBrowserM2Fixture(t)
	runM2Playwright(t, fx, "s379_reject.spec.ts", "S-379-1")

	fx.requireAuditOK()
	evs := fx.waitCounts(map[string]int{facts.TypeProposalRejected: 3})
	alice, bob := fx.personIDByLogin(t, "alice"), fx.personIDByLogin(t, "bob")
	signed := map[string]string{}
	rejects := 0
	for _, ev := range eventsOfType(evs, facts.TypeCredentialAsserted) {
		if payloadString(ev, "purpose") == facts.PurposeReject {
			signed[payloadString(ev, "action")] = payloadString(ev, "person_id")
			rejects++
		}
	}
	if rejects != 3 {
		t.Errorf("%d signatures with purpose reject, want one for each rejected change", rejects)
	}
	applied := map[string]bool{}
	for _, ev := range eventsOfType(evs, facts.TypeProposalApplied) {
		applied[payloadString(ev, "proposal_id")] = true
	}
	want := []string{alice, bob, alice}
	for i, ev := range eventsOfType(evs, facts.TypeProposalRejected) {
		rejected := decodeEventPayload[facts.ProposalRejected](t, ev)
		id := rejected.Action.ProposalID
		if rejected.PersonID != want[i] || signed[id] != want[i] {
			t.Errorf("reject %d of %s is by %q and signed by %q, want %q", i, id, rejected.PersonID, signed[id], want[i])
		}
		if applied[id] {
			t.Errorf("the rejected change %s was applied", id)
		}
	}
}
