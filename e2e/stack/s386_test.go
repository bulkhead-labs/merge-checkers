//go:build e2e

package stack

import (
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_386_9_DeniedScreens(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s386_denied.spec.ts", "S-386-9")

	fx.requireAuditOK()
}

func TestS_386_11_DenyThenOverrule(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s386_deny.spec.ts", "S-386-11")

	fx.requireAuditOK()
	evs := fx.events()
	aliceID := fx.personIDByLogin(t, "alice")
	denies, releases := eventsOfType(evs, facts.TypeDenyRecorded), eventsOfType(evs, facts.TypeReleaseRecorded)
	if len(denies) != 1 || len(releases) != 1 {
		t.Fatalf("deny.recorded = %d, release.recorded = %d, want 1 and 1; events=%v", len(denies), len(releases), eventTypes(evs))
	}
	denied := decodeEventPayload[facts.DenyRecorded](t, denies[0])
	released := decodeEventPayload[facts.ReleaseRecorded](t, releases[0])
	if denied.Action.PR != 1 || released.Action.PR != 1 || denied.Action.Head == released.Action.Head {
		t.Errorf("deny %+v and release %+v, want two commits of PR 1", denied.Action, released.Action)
	}
	denyID, err := denied.Action.ID()
	if err != nil {
		t.Fatal(err)
	}
	if released.Action.Overrules != denyID {
		t.Errorf("release overrules %q, want deny %q", released.Action.Overrules, denyID)
	}
	// Both were signed with alice's key.
	asserted := map[string]string{}
	for _, ev := range eventsOfType(evs, facts.TypeCredentialAsserted) {
		asserted[payloadString(ev, "purpose")+" "+payloadString(ev, "action")] = payloadString(ev, "person_id")
	}
	for _, signed := range []string{
		facts.PurposeDeny + " " + denyID,
		facts.PurposeRelease + " " + released.Action.Decision,
	} {
		if asserted[signed] != aliceID {
			t.Errorf("credential.asserted for %q is by %q, want alice %q", signed, asserted[signed], aliceID)
		}
	}
	// The denied commit had a success, and the deny took it away. The next commit
	// failed until its release.
	for decision, want := range map[string]string{
		denied.Action.Decision:   "success failure",
		released.Action.Decision: "failure success",
	} {
		var got []string
		for _, ev := range signerSettledForID(evs, decision) {
			got = append(got, payloadString(ev, "conclusion"))
		}
		// Whether a result is settled once or again for a newer record is up to timing.
		if strings.Join(slices.Compact(got), " ") != want {
			t.Errorf("decision %s settled %v, want %s", decision, got, want)
		}
	}

	attempts := fx.ctrl.mergeAttempts()
	if len(attempts) != 3 {
		t.Fatalf("merge attempts = %+v, want refused, refused, merged", attempts)
	}
	for i, a := range attempts {
		if merged := i == 2; a.Merged != merged || (a.MainAfter == a.MainBefore) == merged {
			t.Errorf("merge attempt %d = %+v, want merged %v", i, a, merged)
		}
	}
}
