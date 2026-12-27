//go:build e2e

package stack

import (
	"context"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func opensBaseForPR(pr int, bases []string) string {
	if pr >= 1 && pr <= len(bases) {
		return bases[pr-1]
	}
	return ""
}

func TestS_60_2_BackupFlagPoliciesAndAAGUIDAllowlist(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s60_2_backup_flags_allowlist.spec.ts", "S-60-2")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	fx.waitEvents("three release requests", 10*time.Second, func(evs []apigen.EventRecord) bool {
		return len(eventsOfType(evs, facts.TypeReleaseRequested)) == 3
	})
	evs := fx.events()
	aliceID := fx.personIDByLogin(t, "alice")

	// Five policy versions: bootstrap seed, setup (synced passkeys allowed,
	// enrollment delay 0), hardware-only, the passkeys-allowed + virtual
	// authenticator AAGUID allowlist policy, and the wrong-AAGUID policy.
	policies := eventsOfType(evs, facts.TypePolicyVersion)
	if len(policies) != 5 {
		t.Fatalf("policy.version events = %d, want 5; events=%v", len(policies), eventTypes(evs))
	}
	var policyPayloads []facts.PolicyVersion
	for _, ev := range policies {
		p := decodeEventPayload[facts.PolicyVersion](t, ev)
		if ev.Subject != engine.HashPolicy(p.Policy) {
			t.Errorf("policy.version subject %s != HashPolicy(policy)", ev.Subject)
		}
		policyPayloads = append(policyPayloads, p)
	}
	if got := policyPayloads[0].Policy.Release.Approvers; len(got) != 1 || got[0] != aliceID {
		t.Errorf("bootstrap policy approvers = %v, want [%s]", got, aliceID)
	}
	if got := policyPayloads[1].Policy.EnrollmentDelay(); got != 0 {
		t.Errorf("setup policy enrollment delay = %d, want 0", got)
	}
	if !policyPayloads[1].Policy.Release.AllowSyncedPasskeys || len(policyPayloads[1].Policy.Release.AAGUIDs) != 0 {
		t.Errorf("setup policy release = %+v, want synced passkeys allowed with empty allowlist", policyPayloads[1].Policy.Release)
	}
	if policyPayloads[2].Policy.Release.AllowSyncedPasskeys || len(policyPayloads[2].Policy.Release.AAGUIDs) != 0 {
		t.Errorf("policy 1 release = %+v, want hardware-only with empty allowlist", policyPayloads[2].Policy.Release)
	}
	if !policyPayloads[3].Policy.Release.AllowSyncedPasskeys ||
		len(policyPayloads[3].Policy.Release.AAGUIDs) != 1 ||
		policyPayloads[3].Policy.Release.AAGUIDs[0] != m2FakeAAGUID {
		t.Errorf("policy 2 release = %+v, want synced passkeys allowed with fixed AAGUID", policyPayloads[3].Policy.Release)
	}
	if !policyPayloads[4].Policy.Release.AllowSyncedPasskeys ||
		len(policyPayloads[4].Policy.Release.AAGUIDs) != 1 ||
		policyPayloads[4].Policy.Release.AAGUIDs[0] != m2WrongAAGUID {
		t.Errorf("policy 3 release = %+v, want synced passkeys allowed with wrong AAGUID", policyPayloads[4].Policy.Release)
	}
	seenHashes := map[string]bool{}
	for i, ev := range policies {
		if seenHashes[ev.Subject] {
			t.Errorf("policy version %d reused hash %s", i, ev.Subject)
		}
		seenHashes[ev.Subject] = true
	}
	policy1Hash := policies[2].Subject
	policy2Hash := policies[3].Subject
	policy3Hash := policies[4].Subject

	// Two credentials for alice: the hardware key (backup-eligible false) and
	// the synced passkey (backup-eligible true), both with the virtual
	// authenticator's fixed nonzero AAGUID. Both were enrolled after explicit
	// enrollment_delay_seconds=0, so usable_after equals enrollment time.
	enrolledEvents := eventsOfType(evs, facts.TypeCredentialEnrolled)
	if len(enrolledEvents) != 2 {
		t.Fatalf("credential.enrolled events = %d, want 2; events=%v", len(enrolledEvents), eventTypes(evs))
	}
	credByID := credentialEnrolledByID(t, evs)
	if len(credByID) != 2 {
		t.Fatalf("distinct credentials = %d, want 2", len(credByID))
	}
	var hardwareCred, passkeyCred facts.CredentialEnrolled
	for _, ev := range enrolledEvents {
		cred := decodeEventPayload[facts.CredentialEnrolled](t, ev)
		if cred.PersonID != aliceID || cred.AAGUID != m2FakeAAGUID {
			t.Errorf("enrolled credential = %+v, want alice with fixed AAGUID %s", cred, m2FakeAAGUID)
		}
		if cred.UsableAfter != eventAtUnix(t, ev) {
			t.Errorf("credential %s usable_after=%d enrolled_at=%d, want equal under delay 0", cred.CredentialID, cred.UsableAfter, eventAtUnix(t, ev))
		}
		if cred.BackupEligible {
			passkeyCred = cred
		} else {
			hardwareCred = cred
		}
	}
	if hardwareCred.CredentialID == "" || passkeyCred.CredentialID == "" {
		t.Fatalf("did not see both hardware and passkey credentials: hardware=%+v passkey=%+v", hardwareCred, passkeyCred)
	}

	// Three held workflow decisions, one per PR, each on the policy in force.
	var opens []apigen.EventRecord
	for _, ev := range eventsOfType(evs, "decision.opened") {
		repo, _, _, _ := openedKey(ev)
		if repo == m2Repo {
			opens = append(opens, ev)
		}
	}
	if len(opens) != 3 {
		t.Fatalf("decision.opened for %s = %d, want 3; events=%v", m2Repo, len(opens), eventTypes(evs))
	}
	wantHashes := []string{policy1Hash, policy2Hash, policy3Hash}
	heads := make([]string, 3)
	bases := make([]string, 3)
	ids := make([]string, 3)
	for i, open := range opens {
		_, head, base, policyHash := openedKey(open)
		ids[i], heads[i], bases[i] = open.Subject, head, base
		if policyHash != wantHashes[i] {
			t.Errorf("decision %d policy hash = %q, want %q", i+1, policyHash, wantHashes[i])
		}
		if base == "" {
			t.Errorf("decision %d missing base", i+1)
		}
		if head == "" || ids[i] == "" {
			t.Fatalf("decision %d missing head/id", i+1)
		}
	}
	if bases[0] != fx.baseSHA {
		t.Errorf("decision 1 base = %q, want initial main %q", bases[0], fx.baseSHA)
	}
	if heads[0] == heads[1] || heads[1] == heads[2] || heads[0] == heads[2] {
		t.Errorf("decision heads are not distinct: %v", heads)
	}
	if ids[0] == ids[1] || ids[1] == ids[2] || ids[0] == ids[2] {
		t.Errorf("decision ids are not distinct: %v", ids)
	}

	// Three release requests: PR1 and PR2 were released (and later superseded
	// by newer policy versions), PR3 remains open after the refused
	// hardware-key attempt (no events recorded).
	requests := eventsOfType(evs, facts.TypeReleaseRequested)
	if len(requests) != 3 {
		t.Fatalf("release.requested events = %d, want 3; events=%v", len(requests), eventTypes(evs))
	}
	var reqs []facts.ReleaseRequested
	for i, ev := range requests {
		req := decodeEventPayload[facts.ReleaseRequested](t, ev)
		reqs = append(reqs, req)
		if req.Action.Decision != ids[i] || req.Action.Head != heads[i] || req.Action.PR != int64(i+1) {
			t.Errorf("release request %d action = %+v, want decision %s head %s pr %d", i+1, req.Action, ids[i], heads[i], i+1)
		}
	}
	if reqs[0].Action.Nonce == reqs[1].Action.Nonce || reqs[1].Action.Nonce == reqs[2].Action.Nonce || reqs[0].Action.Nonce == reqs[2].Action.Nonce {
		t.Errorf("release request nonces are not distinct")
	}
	// Once later policy versions land, the earlier requests derive status
	// superseded; the refused third request is still open with no release.
	for i, want := range []string{"superseded", "superseded", "open"} {
		status, err := fx.getReleaseRequestStatus(reqs[i].ReleaseRequestID)
		if err != nil {
			t.Fatalf("get release request %d: %v", i+1, err)
		}
		if status != want {
			t.Errorf("release request %d status = %q, want %q", i+1, status, want)
		}
	}

	// Release events: only PR1 (hardware key) and PR2 (passkey after policy 2)
	// were released. The passkey refusal under policy 1 and the hardware-key
	// refusal under policy 3 left the log untouched.
	recorded := eventsOfType(evs, facts.TypeReleaseRecorded)
	if len(recorded) != 2 {
		t.Fatalf("release.recorded events = %d, want 2; events=%v", len(recorded), eventTypes(evs))
	}
	rec1 := decodeEventPayload[facts.ReleaseRecorded](t, recorded[0])
	rec2 := decodeEventPayload[facts.ReleaseRecorded](t, recorded[1])
	if rec1.Action.Decision != ids[0] || rec1.Action.Nonce != reqs[0].Action.Nonce || len(rec1.Assertions) != 1 {
		t.Errorf("first release.recorded = %+v, want decision %s nonce %s with 1 assertion", rec1, ids[0], reqs[0].Action.Nonce)
	}
	if rec2.Action.Decision != ids[1] || rec2.Action.Nonce != reqs[1].Action.Nonce || len(rec2.Assertions) != 1 {
		t.Errorf("second release.recorded = %+v, want decision %s nonce %s with 1 assertion", rec2, ids[1], reqs[1].Action.Nonce)
	}
	for _, ev := range recorded {
		rec := decodeEventPayload[facts.ReleaseRecorded](t, ev)
		if rec.Action.Decision == ids[2] {
			t.Errorf("release.recorded exists for refused decision %s", ids[2])
		}
	}

	var asserted []apigen.EventRecord
	for _, ev := range eventsOfType(evs, facts.TypeCredentialAsserted) {
		if payloadString(ev, "purpose") == facts.PurposeRelease {
			asserted = append(asserted, ev)
		}
	}
	if len(asserted) != 2 {
		t.Fatalf("credential.asserted purpose=release = %d, want 2 (refusals roll back)", len(asserted))
	}
	releaseSigners := map[string]string{}
	for _, ev := range asserted {
		p := decodeEventPayload[facts.CredentialAsserted](t, ev)
		if p.Action == ids[2] || p.Nonce == reqs[2].Action.Nonce {
			t.Errorf("refused decision %s recorded credential.asserted: %+v", ids[2], p)
		}
		if p.Action == ids[0] && p.Nonce != reqs[0].Action.Nonce {
			t.Errorf("PR1 credential.asserted nonce = %q, want %q", p.Nonce, reqs[0].Action.Nonce)
		}
		if p.Action == ids[1] && p.Nonce != reqs[1].Action.Nonce {
			t.Errorf("PR2 credential.asserted nonce = %q, want %q", p.Nonce, reqs[1].Action.Nonce)
		}
		releaseSigners[p.Action] = p.CredentialID
	}
	if got := releaseSigners[ids[0]]; got != hardwareCred.CredentialID {
		t.Errorf("PR1 released by credential %q, want hardware key %q", got, hardwareCred.CredentialID)
	}
	if got := releaseSigners[ids[1]]; got != passkeyCred.CredentialID {
		t.Errorf("PR2 released by credential %q, want synced passkey %q", got, passkeyCred.CredentialID)
	}

	// Decision and check-run agreement for all three decisions.
	for i := range ids {
		wantPasses := i < 2
		wantConclusion := "failure"
		wantRecorded := 1
		if wantPasses {
			wantConclusion = "success"
			wantRecorded = 2
		}
		recs := decisionsRecordedForID(evs, ids[i])
		if len(recs) != wantRecorded {
			t.Errorf("decision %s decision.recorded count = %d, want %d", ids[i], len(recs), wantRecorded)
		}
		if len(recs) > 0 {
			if got := payloadString(recs[0], "outcome"); got != "held" {
				t.Errorf("decision %s initial outcome = %q, want held", ids[i], got)
			}
			if got, _ := recs[0].Payload["passes"].(bool); got {
				t.Errorf("decision %s initial passes = true, want false", ids[i])
			}
		}
		fx.assertDecisionSettlement(evs, heads[i], ids[i], "held", wantPasses, wantConclusion)
	}

	// Merge attempts: PR1 refused with passkey, allowed with hardware key; PR2
	// allowed with passkey; PR3 refused with wrong allowlist.
	attempts := fx.ctrl.mergeAttempts()
	if len(attempts) != 4 {
		t.Fatalf("merge attempts = %d, want 4: %+v", len(attempts), attempts)
	}
	wantAttempts := []struct {
		pr     int
		status int
		merged bool
	}{
		{1, 405, false},
		{1, 200, true},
		{2, 200, true},
		{3, 405, false},
	}
	mainSoFar := fx.baseSHA
	for i, want := range wantAttempts {
		got := attempts[i]
		if got.PR != want.pr || got.Status != want.status || got.Merged != want.merged {
			t.Errorf("merge attempt %d = %+v, want pr %d status %d merged %v", i, got, want.pr, want.status, want.merged)
		}
		if got.MainBefore != mainSoFar {
			t.Errorf("merge attempt %d main_before = %s, want %s", i, got.MainBefore, mainSoFar)
		}
		if got.PR != 1 {
			if wantBase := mainSoFar; opensBaseForPR(want.pr, bases) != wantBase {
				t.Errorf("decision for PR %d base = %q, want %q", want.pr, opensBaseForPR(want.pr, bases), wantBase)
			}
		}
		if want.merged {
			if got.SHA == "" || got.MainAfter != got.SHA || got.MainAfter == got.MainBefore {
				t.Errorf("merge attempt %d = %+v, want main moved to merge sha", i, got)
			}
			mainSoFar = got.MainAfter
		} else if got.MainAfter != got.MainBefore {
			t.Errorf("merge attempt %d refused but moved main %s -> %s", i, got.MainBefore, got.MainAfter)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	mainNow, err := fx.mainSHACtx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if mainNow != mainSoFar {
		t.Errorf("main = %s, want %s", mainNow, mainSoFar)
	}
}
