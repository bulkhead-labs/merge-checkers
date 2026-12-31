//go:build e2e

package stack

import (
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/e2eweb"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func portOfURL(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Port() == "" {
		t.Fatalf("URL %q has no port: %v", raw, err)
	}
	return parsed.Port()
}

// waitCounts waits until the log holds exactly these numbers of events.
func (fx *m2Fixture) waitCounts(want map[string]int) []apigen.EventRecord {
	fx.t.Helper()
	evs := fx.waitEvents("expected event counts", 15*time.Second, func(evs []apigen.EventRecord) bool {
		for typ, n := range want {
			if len(eventsOfType(evs, typ)) < n {
				return false
			}
		}
		return true
	})
	for typ, n := range want {
		if got := len(eventsOfType(evs, typ)); got != n {
			fx.t.Errorf("%s events = %d, want %d", typ, got, n)
		}
	}
	return evs
}

func TestS_201_9_AddTeammateWhoReleases(t *testing.T) {
	fx := newBrowserM2Fixture(t)
	runM2Playwright(t, fx, "s201_9_people.spec.ts", "S-201-9")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	// Setup, bob, allow to release, two people needed, dana-ops.
	evs := fx.waitCounts(map[string]int{
		facts.TypeProposalApplied:    5,
		facts.TypePolicyVersion:      4,
		facts.TypeCredentialEnrolled: 2,
		// One per signer: bob alone, then alice and bob.
		facts.TypeReleaseRecorded: 3,
	})
	aliceID := fx.personIDByLogin(t, "alice")
	bobID := fx.personIDByLogin(t, "bob")

	var policies []facts.PolicyVersion
	for _, ev := range eventsOfType(evs, facts.TypePolicyVersion) {
		policies = append(policies, decodeEventPayload[facts.PolicyVersion](t, ev))
	}
	if len(policies) != 4 {
		t.Fatalf("policy versions = %d, want 4", len(policies))
	}
	both := []string{aliceID, bobID}
	starter, allowed, pair := policies[1].Policy, policies[2].Policy, policies[3].Policy
	if !slices.Equal(starter.Release.Approvers, []string{aliceID}) || starter.Release.Required != 1 {
		t.Errorf("starter release rule = %+v, want alice alone", starter.Release)
	}
	if !slices.Equal(allowed.Release.Approvers, both) || allowed.Release.Required != 1 {
		t.Errorf("release rule after Allow to release = %+v, want %v with 1 required", allowed.Release, both)
	}
	if !slices.Equal(pair.Release.Approvers, both) || pair.Release.Required != 2 {
		t.Errorf("release rule after the pickers = %+v, want %v with 2 required", pair.Release, both)
	}
	// S-361-2: the verified log holds the gate's origin and each key's
	// AAGUID. WebKit runs the HTTPS gate and Playwright's test passkeys (all
	// zero AAGUID); Chromium holds today's http://localhost origin and the
	// CDP virtual authenticator's fixed AAGUID.
	wantOrigin := "http://localhost:" + portOfURL(t, fx.appURL)
	wantAAGUID := m2FakeAAGUID
	if activeBrowser == e2eweb.BrowserWebKit {
		wantOrigin = fx.browserOrigin
		wantAAGUID = "00000000000000000000000000000000"
	}
	rps := eventsOfType(evs, facts.TypeGateRPConfigured)
	if len(rps) != 1 {
		t.Fatalf("gate.rp_configured events = %d, want 1", len(rps))
	}
	rp := decodeEventPayload[facts.GateRPConfigured](t, rps[0])
	if rp.RPID != "localhost" || rp.Origin != wantOrigin {
		t.Errorf("gate.rp_configured = %+v, want rp_id localhost origin %s", rp, wantOrigin)
	}
	owners := map[string]int{}
	for id, cred := range credentialEnrolledByID(t, evs) {
		owners[cred.PersonID]++
		if cred.AAGUID != wantAAGUID {
			t.Errorf("key %s AAGUID = %q, want %q", id, cred.AAGUID, wantAAGUID)
		}
		if cred.BackupEligible {
			t.Errorf("key %s is backup eligible, want a hardware or device key that is not synced", id)
		}
	}
	if owners[aliceID] != 1 || owners[bobID] != 1 {
		t.Errorf("keys by person = %v, want one each for alice and bob", owners)
	}
	attempts := fx.ctrl.mergeAttempts()
	if len(attempts) != 2 || !attempts[0].Merged || !attempts[1].Merged {
		t.Errorf("merge attempts = %+v, want two merges", attempts)
	}
}

func TestS_201_10_InviteRefusals(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s201_10_invite_refusals.spec.ts", "S-201-10")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	// Setup, bob, carol and carol's new link. The refused account and the used
	// and expired links leave no event.
	evs := fx.waitCounts(map[string]int{
		facts.TypeProposalApplied:    4,
		facts.TypePolicyVersion:      2,
		facts.TypePersonGitHubLinked: 3,
		facts.TypeCredentialEnrolled: 3,
	})
	owners := map[string]int{}
	for _, cred := range credentialEnrolledByID(t, evs) {
		owners[cred.PersonID]++
	}
	for _, login := range []string{"alice", "bob", "carol"} {
		if id := fx.personIDByLogin(t, login); owners[id] != 1 {
			t.Errorf("%s has %d keys, want 1", login, owners[id])
		}
	}
}

func TestS_276_2_SecondKeyFromMyKeys(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s276_2_second_key.spec.ts", "S-276-2")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	evs := fx.waitCounts(map[string]int{
		facts.TypeProposalApplied:    2,
		facts.TypeCredentialEnrolled: 2,
		facts.TypeCredentialRevoked:  0,
	})
	aliceID := fx.personIDByLogin(t, "alice")
	for id, cred := range credentialEnrolledByID(t, evs) {
		if cred.PersonID != aliceID {
			t.Errorf("key %s belongs to %s, want alice", id, cred.PersonID)
		}
	}
}
