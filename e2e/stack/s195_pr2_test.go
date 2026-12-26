//go:build e2e

package stack

import (
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_195_15_PolicyDiffLooseningBrowser(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s195_pr2_policy_diff.spec.ts", "S-195-15")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	evs := fx.waitEvents("loosening policy applied at once", 10*time.Second, func(evs []apigen.EventRecord) bool {
		return len(eventsOfType(evs, facts.TypeProposalApplied)) == 1 &&
			len(eventsOfType(evs, facts.TypePolicyVersion)) == 2 &&
			len(eventsOfType(evs, facts.TypeProposalCreated)) == 2
	})
	createdEvs := eventsOfType(evs, facts.TypeProposalCreated)
	if len(createdEvs) != 2 {
		t.Fatalf("proposal.created events = %d, want 2 (one applied, one padded pending)", len(createdEvs))
	}
	var created facts.ProposalCreated
	var createdEv apigen.EventRecord
	for _, ev := range createdEvs {
		c := decodeEventPayload[facts.ProposalCreated](t, ev)
		if c.Action.Action != "policy.change" {
			t.Fatalf("proposal action = %q, want policy.change", c.Action.Action)
		}
		if c.Policy != nil && c.Policy.Release.AllowSyncedPasskeys {
			created = c
			createdEv = ev
		}
	}
	if created.Policy == nil || !created.Policy.Release.AllowSyncedPasskeys {
		t.Errorf("no loosening proposal with allow_synced_passkeys found; created=%+v", created)
	}
	// No default waiting period: applies_at equals created_at and the
	// approval applied it in the same transaction without a delay sweep.
	createdAt := eventAtUnix(t, createdEv)
	if created.Action.AppliesAt != createdAt {
		t.Errorf("loosening applies_at = %d, created_at = %d; want no wait", created.Action.AppliesAt, createdAt)
	}
	approvedEvs := eventsOfType(evs, facts.TypeProposalApproved)
	appliedEvs := eventsOfType(evs, facts.TypeProposalApplied)
	if len(approvedEvs) != 1 || len(appliedEvs) != 1 {
		t.Fatalf("proposal events approved=%d applied=%d, want 1 each", len(approvedEvs), len(appliedEvs))
	}
	if appliedEvs[0].At < approvedEvs[0].At {
		t.Errorf("proposal applied before approval: approved=%s applied=%s", approvedEvs[0].At, appliedEvs[0].At)
	}
	if appliedEvs[0].Seq <= approvedEvs[0].Seq {
		t.Errorf("apply seq %d is not after approval seq %d", appliedEvs[0].Seq, approvedEvs[0].Seq)
	}
}
