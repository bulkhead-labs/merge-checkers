//go:build e2e

package stack

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_258_PRReleaseAndApprovalScreens(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s258_pr_screens.spec.ts", "S-258")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	evs := fx.events()

	requests := eventsOfType(evs, facts.TypeReleaseRequested)
	if len(requests) != 2 {
		t.Fatalf("release.requested events = %d, want 2; events=%v", len(requests), eventTypes(evs))
	}
	recorded := eventsOfType(evs, facts.TypeReleaseRecorded)
	if len(recorded) != 2 {
		t.Fatalf("release.recorded events = %d, want 2; events=%v", len(recorded), eventTypes(evs))
	}
	requestDecisions := map[string]bool{}
	for _, ev := range requests {
		req := decodeEventPayload[facts.ReleaseRequested](t, ev)
		requestDecisions[req.Action.Decision] = true
	}
	releasedDecisions := map[string]bool{}
	for i, ev := range recorded {
		rec := decodeEventPayload[facts.ReleaseRecorded](t, ev)
		if len(rec.Assertions) != 1 {
			t.Errorf("release.recorded[%d] assertions = %d, want 1", i, len(rec.Assertions))
		}
		if !requestDecisions[rec.Action.Decision] {
			t.Errorf("release.recorded[%d] decision %q has no release.requested", i, rec.Action.Decision)
		}
		if releasedDecisions[rec.Action.Decision] {
			t.Errorf("release.recorded[%d] duplicates decision %q", i, rec.Action.Decision)
		}
		releasedDecisions[rec.Action.Decision] = true
	}
	if len(releasedDecisions) != len(requestDecisions) {
		t.Errorf("released decisions = %d, requested decisions = %d, want one release.recorded per release",
			len(releasedDecisions), len(requestDecisions))
	}
}
