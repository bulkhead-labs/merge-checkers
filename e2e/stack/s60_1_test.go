//go:build e2e

package stack

import (
	"context"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_60_1_BrowserReleaseAndNewPushHolds(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s60_1_release_new_push.spec.ts", "S-60-1")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	evs := fx.events()

	aliceID := fx.personIDByLogin(t, "alice")

	// First policy seeded by bootstrap has the first person id as approver and
	// governance admin (the #60 approver fix).
	policies := eventsOfType(evs, facts.TypePolicyVersion)
	if len(policies) != 2 {
		t.Fatalf("policy.version events = %d, want 2 (bootstrap seed + policy.change)", len(policies))
	}
	firstPolicy := decodeEventPayload[facts.PolicyVersion](t, policies[0])
	if len(firstPolicy.Policy.Release.Approvers) != 1 || firstPolicy.Policy.Release.Approvers[0] != aliceID {
		t.Errorf("first policy approvers = %v, want [%s]", firstPolicy.Policy.Release.Approvers, aliceID)
	}
	if firstPolicy.Policy.Governance == nil || len(firstPolicy.Policy.Governance.Admins) != 1 ||
		firstPolicy.Policy.Governance.Admins[0] != aliceID {
		t.Errorf("first policy governance = %+v, want admin %s", firstPolicy.Policy.Governance, aliceID)
	}
	secondPolicy := decodeEventPayload[facts.PolicyVersion](t, policies[1])
	if len(secondPolicy.Policy.Repos) != 1 || secondPolicy.Policy.Repos[0] != "local/app" {
		t.Errorf("second policy repos = %v, want [local/app]", secondPolicy.Policy.Repos)
	}
	if got := secondPolicy.Policy.EnrollmentDelay(); got != 0 {
		t.Errorf("second policy enrollment delay = %d, want 0", got)
	}

	// One hardware key was enrolled through the browser flow.
	enrolled := credentialEnrolledByID(t, evs)
	if len(enrolled) != 1 {
		t.Fatalf("credential.enrolled events = %d, want 1", len(enrolled))
	}
	for id, cred := range enrolled {
		if cred.PersonID != aliceID || cred.BackupEligible || cred.AAGUID != m2FakeAAGUID {
			t.Errorf("credential %s = %+v, want alice hardware key with fixed AAGUID", id, cred)
		}
	}

	// Two decisions for the one PR (head 1 released, then head 2 held and
	// released with a fresh request).
	var opens []apigen.EventRecord
	for _, ev := range eventsOfType(evs, "decision.opened") {
		repo, _, _, _ := openedKey(ev)
		if repo == m2Repo {
			opens = append(opens, ev)
		}
	}
	if len(opens) != 2 {
		t.Fatalf("decision.opened for %s = %d, want 2; events=%v", m2Repo, len(opens), eventTypes(evs))
	}
	open1, open2 := opens[0], opens[1]
	id1, id2 := open1.Subject, open2.Subject
	if id1 == "" || id2 == "" || id1 == id2 {
		t.Fatalf("decision ids = %q, %q, want two distinct ids", id1, id2)
	}
	_, head1, base1, hash1 := openedKey(open1)
	_, head2, base2, hash2 := openedKey(open2)
	if head1 == "" || head2 == "" || head1 == head2 {
		t.Fatalf("decision heads = %q, %q, want distinct heads", head1, head2)
	}
	if base1 != fx.baseSHA || base2 != fx.baseSHA {
		t.Errorf("decision bases = %q, %q, want %q", base1, base2, fx.baseSHA)
	}
	if hash1 != hash2 || hash1 == "" {
		t.Errorf("decision policy hashes = %q, %q, want same new policy hash", hash1, hash2)
	}

	requests := eventsOfType(evs, facts.TypeReleaseRequested)
	if len(requests) != 2 {
		t.Fatalf("release.requested events = %d, want 2; events=%v", len(requests), eventTypes(evs))
	}
	req1 := decodeEventPayload[facts.ReleaseRequested](t, requests[0])
	req2 := decodeEventPayload[facts.ReleaseRequested](t, requests[1])
	if req1.ReleaseRequestID == req2.ReleaseRequestID || req1.Action.Nonce == req2.Action.Nonce {
		t.Errorf("release requests share id/nonce: %+v %+v", req1, req2)
	}
	if req1.Action.Decision != id1 || req1.Action.Head != head1 || req1.Action.PR != 1 ||
		req2.Action.Decision != id2 || req2.Action.Head != head2 || req2.Action.PR != 1 {
		t.Errorf("release request actions = %+v / %+v, want decisions %s/%s heads %s/%s PR 1",
			req1.Action, req2.Action, id1, id2, head1, head2)
	}
	if req1.Action.PolicyHash != hash1 || req2.Action.PolicyHash != hash2 {
		t.Errorf("release request policy hashes = %q/%q, want %q", req1.Action.PolicyHash, req2.Action.PolicyHash, hash1)
	}
	status1, err := fx.getReleaseRequestStatus(req1.ReleaseRequestID)
	if err != nil {
		t.Fatalf("get first release request: %v", err)
	}
	if status1 != "superseded" {
		t.Errorf("first release request status = %q, want superseded", status1)
	}
	status2, err := fx.getReleaseRequestStatus(req2.ReleaseRequestID)
	if err != nil {
		t.Fatalf("get second release request: %v", err)
	}
	if status2 != "released" {
		t.Errorf("second release request status = %q, want released", status2)
	}

	recorded := eventsOfType(evs, facts.TypeReleaseRecorded)
	if len(recorded) != 2 {
		t.Fatalf("release.recorded events = %d, want 2; events=%v", len(recorded), eventTypes(evs))
	}
	for i, ev := range recorded {
		rec := decodeEventPayload[facts.ReleaseRecorded](t, ev)
		if len(rec.Assertions) != 1 {
			t.Errorf("release.recorded[%d] assertions = %d, want 1", i, len(rec.Assertions))
		}
		wantReq := req1
		if i == 1 {
			wantReq = req2
		}
		if rec.Action != wantReq.Action {
			t.Errorf("release.recorded[%d] action = %+v, want %+v", i, rec.Action, wantReq.Action)
		}
	}
	rec1 := decodeEventPayload[facts.ReleaseRecorded](t, recorded[0])
	rec2 := decodeEventPayload[facts.ReleaseRecorded](t, recorded[1])
	if rec1.Action.Decision != id1 || rec2.Action.Decision != id2 {
		t.Errorf("release.recorded decisions = %s/%s, want %s/%s", rec1.Action.Decision, rec2.Action.Decision, id1, id2)
	}
	if rec1.Action.Nonce == rec2.Action.Nonce {
		t.Errorf("release.recorded nonces should differ, both %q", rec1.Action.Nonce)
	}

	// Event ordering for the first release.
	assertOrder := func(name string, idxs ...int) {
		t.Helper()
		prev := -1
		for i, idx := range idxs {
			if idx < 0 {
				t.Errorf("%s step %d missing", name, i)
				return
			}
			if idx <= prev {
				t.Errorf("%s order broken at step %d: index %d after %d", name, i, idx, prev)
			}
			prev = idx
		}
	}
	firstRecorded := func(id string, passes bool) int {
		return eventIndexOf(evs, "decision.recorded", func(ev apigen.EventRecord) bool {
			if ev.Subject != id && payloadString(ev, "decision_id") != id {
				return false
			}
			got, _ := ev.Payload["passes"].(bool)
			return got == passes
		})
	}
	settledIdx := func(id, conclusion string) int {
		return eventIndexOf(evs, "signer.settled", func(ev apigen.EventRecord) bool {
			if ev.Subject != id && payloadString(ev, "decision_id") != id {
				return false
			}
			return payloadString(ev, "conclusion") == conclusion
		})
	}
	releaseRequestIdx := func(reqID string) int {
		return eventIndexOf(evs, facts.TypeReleaseRequested, func(ev apigen.EventRecord) bool {
			return payloadString(ev, "release_request_id") == reqID
		})
	}
	releaseRecordedIdx := func(id string) int {
		return eventIndexOf(evs, facts.TypeReleaseRecorded, func(ev apigen.EventRecord) bool {
			return ev.Subject == id
		})
	}
	assertedIdx := func(decisionID, nonce string) int {
		return eventIndexOf(evs, facts.TypeCredentialAsserted, func(ev apigen.EventRecord) bool {
			return payloadString(ev, "purpose") == facts.PurposeRelease &&
				payloadString(ev, "action") == decisionID &&
				payloadString(ev, "nonce") == nonce
		})
	}
	openedIdx := func(id string) int {
		return eventIndexOf(evs, "decision.opened", func(ev apigen.EventRecord) bool {
			return ev.Subject == id
		})
	}

	assertOrder("decision 1 hold+release",
		openedIdx(id1),
		firstRecorded(id1, false),
		settledIdx(id1, "failure"),
		releaseRequestIdx(req1.ReleaseRequestID),
		assertedIdx(id1, req1.Action.Nonce),
		releaseRecordedIdx(id1),
		firstRecorded(id1, true),
		settledIdx(id1, "success"),
	)
	assertOrder("decision 2 hold+release",
		openedIdx(id2),
		firstRecorded(id2, false),
		settledIdx(id2, "failure"),
		releaseRequestIdx(req2.ReleaseRequestID),
		assertedIdx(id2, req2.Action.Nonce),
		releaseRecordedIdx(id2),
		firstRecorded(id2, true),
		settledIdx(id2, "success"),
	)

	assertedReleases := 0
	for _, ev := range eventsOfType(evs, facts.TypeCredentialAsserted) {
		if payloadString(ev, "purpose") == facts.PurposeRelease {
			assertedReleases++
		}
	}
	if assertedReleases != 2 {
		t.Errorf("credential.asserted purpose=release events = %d, want 2", assertedReleases)
	}

	// Initial held record and final released state for both decisions; the
	// ghfake check runs agree with the latest signer.settled conclusion.
	for _, d := range []struct {
		head, id string
	}{
		{head1, id1},
		{head2, id2},
	} {
		rec0 := decisionsRecordedForID(evs, d.id)
		if len(rec0) != 2 {
			t.Errorf("decision.recorded for %s = %d, want 2 (held, released)", d.id, len(rec0))
		} else {
			if got := payloadString(rec0[0], "outcome"); got != "held" {
				t.Errorf("initial decision %s outcome = %q, want held", d.id, got)
			}
			if got, _ := rec0[0].Payload["passes"].(bool); got {
				t.Errorf("initial decision %s passes = true, want false", d.id)
			}
		}
		fx.assertDecisionSettlement(evs, d.head, d.id, "held", true, "success")
	}

	// ghfake merge was refused for the new head before release and allowed
	// after the fresh release.
	attempts := fx.ctrl.mergeAttempts()
	if len(attempts) != 2 {
		t.Fatalf("merge attempts = %d, want 2: %+v", len(attempts), attempts)
	}
	if attempts[0].Status != 405 || attempts[0].Merged || attempts[0].MainBefore != fx.baseSHA || attempts[0].MainAfter != fx.baseSHA {
		t.Errorf("first merge attempt = %+v, want 405 with main unchanged at %s", attempts[0], fx.baseSHA)
	}
	if attempts[1].Status != 200 || !attempts[1].Merged || attempts[1].SHA == "" ||
		attempts[1].MainBefore != fx.baseSHA || attempts[1].MainAfter != attempts[1].SHA {
		t.Errorf("second merge attempt = %+v, want 200 moving main from %s to merge sha", attempts[1], fx.baseSHA)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	mainNow, err := fx.mainSHACtx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if mainNow != attempts[1].MainAfter {
		t.Errorf("main = %s, want %s after allowed merge", mainNow, attempts[1].MainAfter)
	}
}
