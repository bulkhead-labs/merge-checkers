//go:build e2e

package stack

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_367_4_ApproveAChange(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s367_approve.spec.ts", "S-367-4")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	// The starter rules and one change of each kind, each signed once.
	evs := fx.waitCounts(map[string]int{
		facts.TypeProposalCreated:    5,
		facts.TypeProposalApplied:    5,
		facts.TypeCredentialEnrolled: 2,
		facts.TypeCredentialRevoked:  1,
	})
	asserted := 0
	for _, ev := range eventsOfType(evs, facts.TypeCredentialAsserted) {
		if payloadString(ev, "purpose") == facts.PurposeProposal {
			asserted++
		}
	}
	if asserted != 5 {
		t.Errorf("credential.asserted for a change = %d, want 5", asserted)
	}
}

func TestS_367_2_ChangeStates(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s367_states.spec.ts", "S-367-2")

	fx.requireAuditOK()
}
