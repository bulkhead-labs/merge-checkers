//go:build e2e

package stack

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_60_4_PolicyProposalApprovalBrowser(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s60_4_proposal_approval.spec.ts", "S-60-4")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	fx.waitEvents("proposal applied and decision settled", 10*time.Second, func(evs []apigen.EventRecord) bool {
		return len(eventsOfType(evs, facts.TypeProposalApplied)) == 1 &&
			len(eventsOfType(evs, facts.TypePolicyVersion)) == 2 &&
			len(eventsOfType(evs, "decision.opened")) == 1
	})
	evs := fx.events()
	aliceID := fx.personIDByLogin(t, "alice")

	// One hardware key enrolled with the bootstrap invite.
	enrolled := credentialEnrolledByID(t, evs)
	if len(enrolled) != 1 {
		t.Fatalf("credential.enrolled events = %d, want 1", len(enrolled))
	}
	var aliceCredID string
	for id, cred := range enrolled {
		aliceCredID = id
		if cred.PersonID != aliceID || cred.BackupEligible || cred.AAGUID != m2FakeAAGUID {
			t.Errorf("credential %s = %+v, want alice hardware key", id, cred)
		}
	}

	createdEvs := eventsOfType(evs, facts.TypeProposalCreated)
	approvedEvs := eventsOfType(evs, facts.TypeProposalApproved)
	appliedEvs := eventsOfType(evs, facts.TypeProposalApplied)
	if len(createdEvs) != 1 || len(approvedEvs) != 1 || len(appliedEvs) != 1 {
		t.Fatalf("proposal events created=%d approved=%d applied=%d, want 1 each",
			len(createdEvs), len(approvedEvs), len(appliedEvs))
	}
	created := decodeEventPayload[facts.ProposalCreated](t, createdEvs[0])
	approved := decodeEventPayload[facts.ProposalApproved](t, approvedEvs[0])
	applied := decodeEventPayload[facts.ProposalApplied](t, appliedEvs[0])
	proposalID := createdEvs[0].Subject
	if proposalID == "" || proposalID != approved.ProposalID || proposalID != applied.ProposalID {
		t.Errorf("proposal ids created=%q approved=%q applied=%q, want equal", proposalID, approved.ProposalID, applied.ProposalID)
	}
	if created.Action.Action != "policy.change" {
		t.Errorf("proposal action = %q, want policy.change", created.Action.Action)
	}
	if created.ProposerPersonID != "" {
		t.Errorf("propose-bearer proposer_person_id = %q, want empty", created.ProposerPersonID)
	}
	if created.Policy == nil {
		t.Fatalf("policy.change proposal.created carries no policy")
	}
	if err := engine.ValidatePolicy(*created.Policy); err != nil {
		t.Errorf("proposal policy invalid: %v", err)
	}
	newPolicyHash := engine.HashPolicy(*created.Policy)
	if created.Action.PolicyHash != newPolicyHash || applied.PolicyHash != newPolicyHash {
		t.Errorf("proposal policy hashes action=%q applied=%q want %q", created.Action.PolicyHash, applied.PolicyHash, newPolicyHash)
	}
	if created.Action.Org != m2Org {
		t.Errorf("proposal action org = %q, want %s", created.Action.Org, m2Org)
	}
	if len(created.Policy.Repos) != 1 || created.Policy.Repos[0] != "local/app" {
		t.Errorf("proposal repos = %v, want [local/app]", created.Policy.Repos)
	}
	if created.Policy.EnrollmentDelay() != 0 {
		t.Errorf("proposal enrollment delay = %d, want 0", created.Policy.EnrollmentDelay())
	}
	if got := created.Policy.Release.Approvers; len(got) != 1 || got[0] != aliceID {
		t.Errorf("proposal approvers = %v, want [%s]", got, aliceID)
	}

	digestBytes, err := created.Action.Digest()
	if err != nil {
		t.Fatalf("proposal action digest: %v", err)
	}
	wantDigest := base64.RawURLEncoding.EncodeToString(digestBytes[:])
	if approved.Digest != wantDigest {
		t.Errorf("proposal.approved digest = %q, want %q", approved.Digest, wantDigest)
	}
	if applied.Digest != wantDigest {
		t.Errorf("proposal.applied digest = %q, want %q", applied.Digest, wantDigest)
	}
	if approved.PersonID != aliceID || approved.CredentialID != aliceCredID {
		t.Errorf("proposal.approved signer = %s/%s, want %s/%s", approved.PersonID, approved.CredentialID, aliceID, aliceCredID)
	}
	if approved.Assertion.CredentialID != aliceCredID {
		t.Errorf("proposal.approved assertion credential = %q, want %q", approved.Assertion.CredentialID, aliceCredID)
	}
	if applied.PersonID != "" {
		t.Errorf("policy.change proposal.applied person_id = %q, want empty", applied.PersonID)
	}

	// proposal.created -> credential.asserted (purpose proposal, action id,
	// nonce) -> proposal.approved -> policy.version -> proposal.applied.
	assertedIdx := eventIndexOf(evs, facts.TypeCredentialAsserted, func(ev apigen.EventRecord) bool {
		return payloadString(ev, "purpose") == facts.PurposeProposal &&
			payloadString(ev, "action") == proposalID &&
			payloadString(ev, "nonce") == created.Action.Nonce
	})
	if assertedIdx < 0 {
		t.Fatalf("no credential.asserted purpose=proposal action=%s nonce=%s; events=%v",
			proposalID, created.Action.Nonce, eventTypes(evs))
	}
	asserted := decodeEventPayload[facts.CredentialAsserted](t, evs[assertedIdx])
	if asserted.PersonID != aliceID || asserted.CredentialID != aliceCredID {
		t.Errorf("proposal credential.asserted = %+v, want alice key %s", asserted, aliceCredID)
	}
	policies := eventsOfType(evs, facts.TypePolicyVersion)
	if len(policies) != 2 {
		t.Fatalf("policy.version events = %d, want 2", len(policies))
	}
	firstPolicy := decodeEventPayload[facts.PolicyVersion](t, policies[0])
	if got := firstPolicy.Policy.Release.Approvers; len(got) != 1 || got[0] != aliceID {
		t.Errorf("bootstrap policy approvers = %v, want [%s]", got, aliceID)
	}
	secondPolicy := decodeEventPayload[facts.PolicyVersion](t, policies[1])
	if policies[1].Subject != newPolicyHash {
		t.Errorf("policy.version subject = %q, want %q", policies[1].Subject, newPolicyHash)
	}
	if engine.HashPolicy(secondPolicy.Policy) != newPolicyHash {
		t.Errorf("policy.version payload hash != proposal policy hash")
	}

	order := []struct {
		name string
		idx  int
	}{
		{"proposal.created", eventIndexOf(evs, facts.TypeProposalCreated, func(ev apigen.EventRecord) bool { return ev.Subject == proposalID })},
		{"credential.asserted", assertedIdx},
		{"proposal.approved", eventIndexOf(evs, facts.TypeProposalApproved, func(ev apigen.EventRecord) bool { return ev.Subject == proposalID })},
		{"policy.version", eventIndexOf(evs, facts.TypePolicyVersion, func(ev apigen.EventRecord) bool { return ev.Subject == newPolicyHash })},
		{"proposal.applied", eventIndexOf(evs, facts.TypeProposalApplied, func(ev apigen.EventRecord) bool { return ev.Subject == proposalID })},
	}
	prev := -1
	for _, step := range order {
		if step.idx < 0 {
			t.Errorf("missing event %s", step.name)
			continue
		}
		if step.idx <= prev {
			t.Errorf("event %s at index %d is not after previous at %d", step.name, step.idx, prev)
		}
		prev = step.idx
	}

	// The fresh held PR decision uses the newly applied policy hash.
	opens := eventsOfType(evs, "decision.opened")
	if len(opens) != 1 {
		t.Fatalf("decision.opened events = %d, want 1", len(opens))
	}
	_, head, base, policyHash := openedKey(opens[0])
	id := opens[0].Subject
	if policyHash != newPolicyHash {
		t.Errorf("decision policy_hash = %q, want new policy %q", policyHash, newPolicyHash)
	}
	if base != fx.baseSHA {
		t.Errorf("decision base = %q, want %q", base, fx.baseSHA)
	}
	if id == "" || head == "" {
		t.Fatalf("decision missing id/head")
	}
	recs := decisionsRecordedForID(evs, id)
	if len(recs) != 1 {
		t.Errorf("decision.recorded count = %d, want 1 held record", len(recs))
	}
	fx.assertDecisionSettlement(evs, head, id, "held", false, "failure")
}
