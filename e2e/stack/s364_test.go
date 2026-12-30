//go:build e2e

package stack

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_364_KeyConfirmation(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s364_confirm.spec.ts", "S-364-1")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()

	// Three requests were made and two signed: a push outdated the third.
	evs := fx.events()
	if got := len(eventsOfType(evs, facts.TypeReleaseRequested)); got != 3 {
		t.Errorf("release.requested events = %d, want 3; events=%v", got, eventTypes(evs))
	}
	recorded := eventsOfType(evs, facts.TypeReleaseRecorded)
	if len(recorded) != 2 {
		t.Fatalf("release.recorded events = %d, want 2; events=%v", len(recorded), eventTypes(evs))
	}
	decisions := map[string]bool{}
	for i, ev := range recorded {
		rec := decodeEventPayload[facts.ReleaseRecorded](t, ev)
		if len(rec.Assertions) != 1 {
			t.Errorf("release.recorded[%d] assertions = %d, want 1", i, len(rec.Assertions))
		}
		decisions[rec.Action.Decision] = true
	}
	if len(decisions) != 2 {
		t.Errorf("released decisions = %v, want one release each", decisions)
	}
	asserted := 0
	for _, ev := range eventsOfType(evs, facts.TypeCredentialAsserted) {
		if payloadString(ev, "purpose") == facts.PurposeRelease {
			asserted++
		}
	}
	if asserted != 2 {
		t.Errorf("credential.asserted for a release = %d, want 2", asserted)
	}
}

func TestS_364_KeyConfirmationDialog(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s364_dialog.spec.ts", "S-364-6")

	fx.requireAuditOK()
}
