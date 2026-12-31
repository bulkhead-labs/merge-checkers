//go:build e2e

package stack

import (
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_438_RejectThenSuggestAgain(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s438_reject.spec.ts", "S-377-1")

	fx.requireAuditOK()
	// The run ends with this event, and the stream may still be behind it.
	evs := fx.waitEvents("the second change to apply", 15*time.Second, func(evs []apigen.EventRecord) bool {
		return len(eventsOfType(evs, facts.TypeProposalApplied)) > 0
	})
	rejects, applied := eventsOfType(evs, facts.TypeProposalRejected), eventsOfType(evs, facts.TypeProposalApplied)
	if len(rejects) != 1 || len(applied) != 1 {
		t.Fatalf("proposal.rejected = %d, proposal.applied = %d, want 1 and 1; events=%v", len(rejects), len(applied), eventTypes(evs))
	}
	rejected := decodeEventPayload[facts.ProposalRejected](t, rejects[0])
	if alice := fx.personIDByLogin(t, "alice"); rejected.PersonID != alice {
		t.Errorf("rejected by %q, want alice %q", rejected.PersonID, alice)
	}
	if got := payloadString(applied[0], "proposal_id"); got == "" || got == rejected.Action.ProposalID {
		t.Errorf("applied change %q, want another than the rejected %q", got, rejected.Action.ProposalID)
	}
}
