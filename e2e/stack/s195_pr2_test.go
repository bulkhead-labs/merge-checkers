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
		return len(eventsOfType(evs, facts.TypeProposalApplied)) == 2 &&
			len(eventsOfType(evs, facts.TypePolicyVersion)) == 3 &&
			len(eventsOfType(evs, facts.TypeProposalCreated)) == 3
	})
	// In order: the hardware-only tightening, the loosening back to synced
	// passkeys, and the padded proposal that stays pending.
	createdEvs := eventsOfType(evs, facts.TypeProposalCreated)
	if len(createdEvs) != 3 {
		t.Fatalf("proposal.created events = %d, want 3 (two applied, one padded pending)", len(createdEvs))
	}
	var proposals []facts.ProposalCreated
	for i, ev := range createdEvs {
		c := decodeEventPayload[facts.ProposalCreated](t, ev)
		if c.Action.Action != "policy.change" || c.Policy == nil {
			t.Fatalf("proposal %d action = %q, policy set = %v, want policy.change with a policy", i+1, c.Action.Action, c.Policy != nil)
		}
		proposals = append(proposals, c)
	}
	policies := eventsOfType(evs, facts.TypePolicyVersion)
	if len(policies) != 3 {
		t.Fatalf("policy.version events = %d, want 3", len(policies))
	}
	for i, want := range []bool{true, false, true} {
		p := decodeEventPayload[facts.PolicyVersion](t, policies[i])
		if got := p.Policy.Release.AllowSyncedPasskeys; got != want {
			t.Errorf("policy version %d allow_synced_passkeys = %v, want %v", i+1, got, want)
		}
	}
	created, createdEv := proposals[1], createdEvs[1]
	if !created.Policy.Release.AllowSyncedPasskeys {
		t.Errorf("loosening proposal does not allow synced passkeys; created=%+v", created)
	}
	// No default waiting period: applies_at equals created_at and the
	// approval applied it in the same transaction without a delay sweep.
	createdAt := eventAtUnix(t, createdEv)
	if created.Action.AppliesAt != createdAt {
		t.Errorf("loosening applies_at = %d, created_at = %d; want no wait", created.Action.AppliesAt, createdAt)
	}
	approvedEvs := eventsOfType(evs, facts.TypeProposalApproved)
	appliedEvs := eventsOfType(evs, facts.TypeProposalApplied)
	if len(approvedEvs) != 2 || len(appliedEvs) != 2 {
		t.Fatalf("proposal events approved=%d applied=%d, want 2 each", len(approvedEvs), len(appliedEvs))
	}
	// The loosening is the second approved and applied proposal.
	approved, applied := approvedEvs[1], appliedEvs[1]
	if approved.Subject != createdEv.Subject || applied.Subject != createdEv.Subject {
		t.Errorf("last approved/applied proposal = %s/%s, want the loosening %s", approved.Subject, applied.Subject, createdEv.Subject)
	}
	if applied.At < approved.At {
		t.Errorf("proposal applied before approval: approved=%s applied=%s", approved.At, applied.At)
	}
	if applied.Seq <= approved.Seq {
		t.Errorf("apply seq %d is not after approval seq %d", applied.Seq, approved.Seq)
	}
}
