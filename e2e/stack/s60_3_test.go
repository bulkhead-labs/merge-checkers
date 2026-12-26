//go:build e2e

package stack

import (
	"context"
	"sort"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_60_3_TwoPersonQuorumAndInitiatorRule(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s60_3_quorum_initiator.spec.ts", "S-60-3")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	fx.waitEvents("two release requests", 10*time.Second, func(evs []apigen.EventRecord) bool {
		return len(eventsOfType(evs, facts.TypeReleaseRequested)) == 2
	})
	evs := fx.events()

	aliceID := fx.personIDByLogin(t, "alice")
	bobID := fx.personIDByLogin(t, "bob")
	if aliceID == "" || bobID == "" || aliceID == bobID {
		t.Fatalf("person ids alice=%q bob=%q, want two distinct people", aliceID, bobID)
	}

	// person.add bob proposal was approved once, applied with bob's id and
	// carries the one-round first_key right.
	created := eventsOfType(evs, facts.TypeProposalCreated)
	if len(created) != 5 {
		t.Fatalf("proposal.created events = %d, want 5 (setup policy + person.add + key.enroll + policyTwo + policyOne)", len(created))
	}
	var personAddProposal facts.ProposalCreated
	foundPersonAdd := false
	foundKeyEnroll := false
	for _, ev := range created {
		p := decodeEventPayload[facts.ProposalCreated](t, ev)
		switch p.Action.Action {
		case "person.add":
			foundPersonAdd = true
			personAddProposal = p
		case "key.enroll":
			foundKeyEnroll = true
		}
	}
	if !foundPersonAdd {
		t.Fatalf("no person.add proposal.created event")
	}
	if !foundKeyEnroll {
		t.Fatalf("no key.enroll proposal.created event for alice's second key")
	}
	if personAddProposal.Action.GitHubLogin != "bob" || len(personAddProposal.Action.Roles) != 1 || personAddProposal.Action.Roles[0] != "member" {
		t.Errorf("person.add action = %+v, want bob member", personAddProposal.Action)
	}
	if !personAddProposal.Action.FirstKey {
		t.Errorf("person.add action = %+v, want first_key true under the default one-round policy", personAddProposal.Action)
	}
	if personAddProposal.ProposerPersonID != "" {
		t.Errorf("propose-bearer person.add proposer_person_id = %q, want empty", personAddProposal.ProposerPersonID)
	}
	applied := eventsOfType(evs, facts.TypeProposalApplied)
	bobApplied := false
	for _, ev := range applied {
		p := decodeEventPayload[facts.ProposalApplied](t, ev)
		if ev.Subject == personAddProposal.ProposalID {
			bobApplied = true
			if p.PersonID != bobID {
				t.Errorf("person.add applied person_id = %q, want %q", p.PersonID, bobID)
			}
		}
	}
	if !bobApplied {
		t.Errorf("person.add proposal was not applied")
	}
	approved := eventsOfType(evs, facts.TypeProposalApproved)
	if len(approved) < 1 {
		t.Fatalf("no proposal.approved events")
	}

	// Policy versions: bootstrap seed, setup (alice-only, delay 0), required 2
	// with [alice,bob], required 1 with [alice,bob].
	policies := eventsOfType(evs, facts.TypePolicyVersion)
	if len(policies) != 4 {
		t.Fatalf("policy.version events = %d, want 4; events=%v", len(policies), eventTypes(evs))
	}
	var policyPayloads []facts.PolicyVersion
	for _, ev := range policies {
		p := decodeEventPayload[facts.PolicyVersion](t, ev)
		if ev.Subject != engine.HashPolicy(p.Policy) {
			t.Errorf("policy.version subject %s != HashPolicy(policy)", ev.Subject)
		}
		policyPayloads = append(policyPayloads, p)
	}
	if got := policyPayloads[1].Policy.Release.Approvers; len(got) != 1 || got[0] != aliceID {
		t.Errorf("setup policy approvers = %v, want [%s]", got, aliceID)
	}
	if got := policyPayloads[1].Policy.EnrollmentDelay(); got != 0 {
		t.Errorf("setup policy enrollment delay = %d, want 0", got)
	}
	wantApprovers := []string{aliceID, bobID}
	sort.Strings(wantApprovers)
	for _, idx := range []int{2, 3} {
		approvers := append([]string(nil), policyPayloads[idx].Policy.Release.Approvers...)
		sort.Strings(approvers)
		if len(approvers) != 2 || approvers[0] != wantApprovers[0] || approvers[1] != wantApprovers[1] {
			t.Errorf("policy %d approvers = %v, want %v", idx, approvers, wantApprovers)
		}
	}
	if policyPayloads[2].Policy.Release.Required != 2 {
		t.Errorf("policyTwo required = %d, want 2", policyPayloads[2].Policy.Release.Required)
	}
	if policyPayloads[3].Policy.Release.Required != 1 {
		t.Errorf("policyOne required = %d, want 1", policyPayloads[3].Policy.Release.Required)
	}
	policyTwoHash := policies[2].Subject
	policyOneHash := policies[3].Subject

	// Three hardware credentials: alice (first key), bob, alice (second key).
	enrolled := eventsOfType(evs, facts.TypeCredentialEnrolled)
	if len(enrolled) != 3 {
		t.Fatalf("credential.enrolled events = %d, want 3; events=%v", len(enrolled), eventTypes(evs))
	}
	aliceCreds := map[string]bool{}
	bobCreds := map[string]bool{}
	for _, ev := range enrolled {
		cred := decodeEventPayload[facts.CredentialEnrolled](t, ev)
		if cred.BackupEligible || cred.AAGUID != m2FakeAAGUID {
			t.Errorf("enrolled credential = %+v, want hardware key with fixed AAGUID", cred)
		}
		switch cred.PersonID {
		case aliceID:
			aliceCreds[cred.CredentialID] = true
		case bobID:
			bobCreds[cred.CredentialID] = true
		default:
			t.Errorf("enrolled credential person = %q, want alice or bob", cred.PersonID)
		}
	}
	if len(aliceCreds) != 2 || len(bobCreds) != 1 {
		t.Fatalf("credentials by person: alice=%d bob=%d, want 2 and 1", len(aliceCreds), len(bobCreds))
	}

	// Two decisions: PR1 authored by carol (two-person quorum), PR2 authored
	// by alice (initiator rule).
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
	_, head1, base1, hash1 := openedKey(opens[0])
	_, head2, base2, hash2 := openedKey(opens[1])
	id1, id2 := opens[0].Subject, opens[1].Subject
	if base1 != fx.baseSHA {
		t.Errorf("PR1 decision base = %q, want initial main %q", base1, fx.baseSHA)
	}
	if hash1 != policyTwoHash || hash2 != policyOneHash {
		t.Errorf("decision policy hashes = %q/%q, want %q/%q", hash1, hash2, policyTwoHash, policyOneHash)
	}
	if id1 == id2 || head1 == head2 || head1 == "" || head2 == "" {
		t.Fatalf("decision ids/heads = %q/%q %q/%q, want distinct", id1, id2, head1, head2)
	}

	requests := eventsOfType(evs, facts.TypeReleaseRequested)
	if len(requests) != 2 {
		t.Fatalf("release.requested events = %d, want 2", len(requests))
	}
	req1 := decodeEventPayload[facts.ReleaseRequested](t, requests[0])
	req2 := decodeEventPayload[facts.ReleaseRequested](t, requests[1])
	if req1.Action.Decision != id1 || req1.Action.Head != head1 || req1.Action.PR != 1 ||
		req2.Action.Decision != id2 || req2.Action.Head != head2 || req2.Action.PR != 2 {
		t.Errorf("release requests = %+v / %+v, want PR1/%s and PR2/%s", req1.Action, req2.Action, id1, id2)
	}
	if req1.ReleaseRequestID == req2.ReleaseRequestID || req1.Action.Nonce == req2.Action.Nonce {
		t.Errorf("release requests share id or nonce")
	}

	// Release records: three for decision 1 (alice key 1, alice key 2, bob),
	// one for decision 2 (bob; alice's initiator refusal rolled back).
	recorded := eventsOfType(evs, facts.TypeReleaseRecorded)
	if len(recorded) != 4 {
		t.Fatalf("release.recorded events = %d, want 4; events=%v", len(recorded), eventTypes(evs))
	}
	countByDecision := map[string]int{}
	for _, ev := range recorded {
		rec := decodeEventPayload[facts.ReleaseRecorded](t, ev)
		countByDecision[rec.Action.Decision]++
		if len(rec.Assertions) != 1 {
			t.Errorf("release.recorded %s assertions = %d, want 1", rec.Action.Decision, len(rec.Assertions))
		}
		switch rec.Action.Decision {
		case id1:
			if rec.Action != req1.Action {
				t.Errorf("decision 1 release action = %+v, want %+v", rec.Action, req1.Action)
			}
		case id2:
			if rec.Action != req2.Action {
				t.Errorf("decision 2 release action = %+v, want %+v", rec.Action, req2.Action)
			}
		default:
			t.Errorf("unexpected release.recorded decision %s", rec.Action.Decision)
		}
	}
	if countByDecision[id1] != 3 || countByDecision[id2] != 1 {
		t.Errorf("release.recorded counts = %v, want decision1=3 decision2=1", countByDecision)
	}

	// Accepted release assertions: decision 1 has alice key 1, alice key 2 and
	// bob (four signatures total, three people? no: two distinct people); the
	// initiator refusal for decision 2 recorded no assertion.
	releaseAsserted := map[string][]facts.CredentialAsserted{}
	assertedCredIDs := map[string]map[string]bool{}
	for _, ev := range eventsOfType(evs, facts.TypeCredentialAsserted) {
		if payloadString(ev, "purpose") != facts.PurposeRelease {
			continue
		}
		p := decodeEventPayload[facts.CredentialAsserted](t, ev)
		releaseAsserted[p.Action] = append(releaseAsserted[p.Action], p)
		if assertedCredIDs[p.Action] == nil {
			assertedCredIDs[p.Action] = map[string]bool{}
		}
		assertedCredIDs[p.Action][p.CredentialID] = true
	}
	if len(releaseAsserted[id1]) != 3 {
		t.Errorf("decision 1 credential.asserted purpose=release = %d, want 3", len(releaseAsserted[id1]))
	}
	if len(releaseAsserted[id2]) != 1 {
		t.Errorf("decision 2 credential.asserted purpose=release = %d, want 1 (initiator refusal rolled back)", len(releaseAsserted[id2]))
	}
	// Decision 1: both alice credentials + bob's credential, two distinct
	// people. Decision 2: only bob's credential.
	people1 := map[string]bool{}
	for _, p := range releaseAsserted[id1] {
		if p.Nonce != req1.Action.Nonce {
			t.Errorf("decision 1 assertion nonce = %q, want %q", p.Nonce, req1.Action.Nonce)
		}
		people1[p.PersonID] = true
		if p.PersonID == aliceID {
			if !aliceCreds[p.CredentialID] {
				t.Errorf("decision 1 alice assertion credential %q is not one of alice's enrolled keys", p.CredentialID)
			}
		} else if p.PersonID == bobID {
			if !bobCreds[p.CredentialID] {
				t.Errorf("decision 1 bob assertion credential %q is not bob's key", p.CredentialID)
			}
		} else {
			t.Errorf("decision 1 assertion person = %q, want alice or bob", p.PersonID)
		}
	}
	if len(people1) != 2 || !people1[aliceID] || !people1[bobID] {
		t.Errorf("decision 1 distinct releasers = %v, want alice and bob", people1)
	}
	if len(assertedCredIDs[id1]) != 3 {
		t.Errorf("decision 1 distinct assertion credentials = %d, want 3 (alice x2 + bob)", len(assertedCredIDs[id1]))
	}
	if len(releaseAsserted[id2]) == 1 {
		p := releaseAsserted[id2][0]
		if p.PersonID != bobID || !bobCreds[p.CredentialID] {
			t.Errorf("decision 2 releaser = %+v, want bob's credential", p)
		}
		if p.Nonce != req2.Action.Nonce {
			t.Errorf("decision 2 assertion nonce = %q, want %q", p.Nonce, req2.Action.Nonce)
		}
	}

	// Ordering: decision 1's release flips only after the third signature;
	// decision 2 only after bob's signature.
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
	recordedIdxs := func(id string) []int {
		var out []int
		for i, ev := range evs {
			if ev.Type == facts.TypeReleaseRecorded && ev.Subject == id {
				out = append(out, i)
			}
		}
		return out
	}
	recIdxs1 := recordedIdxs(id1)
	recIdxs2 := recordedIdxs(id2)
	if len(recIdxs1) != 3 || len(recIdxs2) != 1 {
		t.Fatalf("release record indices: decision1=%v decision2=%v", recIdxs1, recIdxs2)
	}
	if finalIdx := firstRecorded(id1, true); finalIdx <= recIdxs1[2] {
		t.Errorf("decision 1 passes flip at index %d, want after third release.recorded at %d", finalIdx, recIdxs1[2])
	}
	if finalIdx := firstRecorded(id2, true); finalIdx <= recIdxs2[0] {
		t.Errorf("decision 2 passes flip at index %d, want after release.recorded at %d", finalIdx, recIdxs2[0])
	}
	if firstRecorded(id2, true) <= settledIdx(id2, "failure") {
		t.Errorf("decision 2 final release recorded before initial held settlement")
	}

	for _, d := range []struct {
		head, id string
	}{
		{head1, id1},
		{head2, id2},
	} {
		recs := decisionsRecordedForID(evs, d.id)
		if len(recs) != 2 {
			t.Errorf("decision %s decision.recorded count = %d, want 2", d.id, len(recs))
		}
		if len(recs) > 0 {
			if got := payloadString(recs[0], "outcome"); got != "held" {
				t.Errorf("decision %s initial outcome = %q, want held", d.id, got)
			}
			if got, _ := recs[0].Payload["passes"].(bool); got {
				t.Errorf("decision %s initial passes = true, want false", d.id)
			}
		}
		fx.assertDecisionSettlement(evs, d.head, d.id, "held", true, "success")
	}

	// Merge attempts: PR1 refused after alice and after alice's second key,
	// allowed after bob; PR2 refused for initiator alice, allowed after bob.
	attempts := fx.ctrl.mergeAttempts()
	if len(attempts) != 5 {
		t.Fatalf("merge attempts = %d, want 5: %+v", len(attempts), attempts)
	}
	type wantAttempt struct {
		pr     int
		status int
		merged bool
	}
	wantAttempts := []wantAttempt{
		{1, 405, false},
		{1, 405, false},
		{1, 200, true},
		{2, 405, false},
		{2, 200, true},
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
		if want.merged {
			if got.SHA == "" || got.MainAfter != got.SHA || got.MainAfter == got.MainBefore {
				t.Errorf("merge attempt %d = %+v, want main moved to merge sha", i, got)
			}
			mainSoFar = got.MainAfter
		} else if got.MainAfter != got.MainBefore {
			t.Errorf("merge attempt %d refused but moved main %s -> %s", i, got.MainBefore, got.MainAfter)
		}
	}
	if got := attempts[2].MainAfter; base2 != got {
		t.Errorf("PR2 decision base = %q, want main after PR1 merge %q", base2, got)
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
