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

func TestS_125_4_PolicyEditorBrowser(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s125_policy_editor.spec.ts", "S-125-4")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	evs := fx.waitEvents("policy editor proposal applied", 10*time.Second, func(evs []apigen.EventRecord) bool {
		return len(eventsOfType(evs, facts.TypeProposalApplied)) == 2 &&
			len(eventsOfType(evs, facts.TypePolicyVersion)) == 3
	})
	aliceID := fx.personIDByLogin(t, "alice")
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
	if len(createdEvs) != 2 {
		t.Fatalf("proposal.created events = %d, want 2", len(createdEvs))
	}
	var baseCreated facts.ProposalCreated
	var uiCreated facts.ProposalCreated
	var uiCreatedID string
	for _, ev := range createdEvs {
		created := decodeEventPayload[facts.ProposalCreated](t, ev)
		if created.ProposerPersonID == aliceID {
			uiCreated = created
			uiCreatedID = ev.Subject
			continue
		}
		if created.ProposerPersonID != "" {
			t.Errorf("proposal.created %s proposer = %q, want empty or alice", ev.Subject, created.ProposerPersonID)
		}
		baseCreated = created
	}
	if uiCreatedID == "" {
		t.Fatalf("no session-proposed proposal.created for alice; events=%v", eventTypes(evs))
	}
	if baseCreated.Action.PolicyHash == "" {
		t.Fatalf("base proposal missing action policy_hash")
	}
	if uiCreated.Action.Action != "policy.change" {
		t.Errorf("UI proposal action = %q, want policy.change", uiCreated.Action.Action)
	}
	if uiCreated.Action.Org != m2Org {
		t.Errorf("UI proposal action org = %q, want %s", uiCreated.Action.Org, m2Org)
	}
	if uiCreated.Action.BasePolicyHash != baseCreated.Action.PolicyHash {
		t.Errorf("UI proposal base_policy_hash = %q, want base policy %q",
			uiCreated.Action.BasePolicyHash, baseCreated.Action.PolicyHash)
	}
	if uiCreated.Policy == nil {
		t.Fatalf("UI policy.change proposal.created carries no policy")
	}
	if err := engine.ValidatePolicy(*uiCreated.Policy); err != nil {
		t.Errorf("UI proposal policy invalid: %v", err)
	}
	newHash := engine.HashPolicy(*uiCreated.Policy)
	if newHash == "" || uiCreated.Action.PolicyHash != newHash {
		t.Errorf("UI proposal policy_hash = %q, want %q", uiCreated.Action.PolicyHash, newHash)
	}
	if newHash == baseCreated.Action.PolicyHash {
		t.Errorf("UI proposal policy hash equals base policy hash")
	}
	if got := uiCreated.Policy.Repos; len(got) != 2 || got[0] != "local/app" || got[1] != "local/staging" {
		t.Errorf("UI proposal repos = %v, want [local/app local/staging]", got)
	}
	if !uiCreated.Policy.Release.AllowInitiators {
		t.Errorf("UI proposal release.allow_initiators = false, want true preserved from base")
	}

	digestBytes, err := uiCreated.Action.Digest()
	if err != nil {
		t.Fatalf("UI proposal action digest: %v", err)
	}
	wantDigest := base64.RawURLEncoding.EncodeToString(digestBytes[:])

	approvedEvs := eventsOfType(evs, facts.TypeProposalApproved)
	if len(approvedEvs) != 2 {
		t.Fatalf("proposal.approved events = %d, want 2", len(approvedEvs))
	}
	var uiApproved facts.ProposalApproved
	var uiApprovedEv apigen.EventRecord
	for _, ev := range approvedEvs {
		if ev.Subject == uiCreatedID {
			uiApproved = decodeEventPayload[facts.ProposalApproved](t, ev)
			uiApprovedEv = ev
		}
	}
	if uiApproved.ProposalID != uiCreatedID {
		t.Fatalf("no proposal.approved for UI proposal %s", uiCreatedID)
	}
	if uiApproved.PersonID != aliceID || uiApproved.CredentialID != aliceCredID {
		t.Errorf("UI proposal.approved signer = %s/%s, want %s/%s",
			uiApproved.PersonID, uiApproved.CredentialID, aliceID, aliceCredID)
	}
	if uiApproved.Digest != wantDigest {
		t.Errorf("UI proposal.approved digest = %q, want %q", uiApproved.Digest, wantDigest)
	}
	if uiApproved.Assertion.CredentialID != aliceCredID {
		t.Errorf("UI proposal.approved assertion credential = %q, want %q",
			uiApproved.Assertion.CredentialID, aliceCredID)
	}

	appliedEvs := eventsOfType(evs, facts.TypeProposalApplied)
	if len(appliedEvs) != 2 {
		t.Fatalf("proposal.applied events = %d, want 2", len(appliedEvs))
	}
	var uiApplied facts.ProposalApplied
	for _, ev := range appliedEvs {
		if ev.Subject == uiCreatedID {
			uiApplied = decodeEventPayload[facts.ProposalApplied](t, ev)
		}
	}
	if uiApplied.ProposalID != uiCreatedID {
		t.Fatalf("no proposal.applied for UI proposal %s", uiCreatedID)
	}
	if uiApplied.PolicyHash != newHash || uiApplied.Digest != wantDigest || uiApplied.PersonID != "" {
		t.Errorf("UI proposal.applied = %+v, want policy_hash %q digest %q empty person_id",
			uiApplied, newHash, wantDigest)
	}

	assertedIdx := eventIndexOf(evs, facts.TypeCredentialAsserted, func(ev apigen.EventRecord) bool {
		return payloadString(ev, "purpose") == facts.PurposeProposal &&
			payloadString(ev, "action") == uiCreatedID &&
			payloadString(ev, "nonce") == uiCreated.Action.Nonce
	})
	if assertedIdx < 0 {
		t.Fatalf("no credential.asserted purpose=proposal action=%s nonce=%s",
			uiCreatedID, uiCreated.Action.Nonce)
	}
	asserted := decodeEventPayload[facts.CredentialAsserted](t, evs[assertedIdx])
	if asserted.PersonID != aliceID || asserted.CredentialID != aliceCredID {
		t.Errorf("UI proposal credential.asserted = %+v, want alice key %s", asserted, aliceCredID)
	}

	policies := eventsOfType(evs, facts.TypePolicyVersion)
	if len(policies) != 3 {
		t.Fatalf("policy.version events = %d, want 3", len(policies))
	}
	var appliedPolicy facts.PolicyVersion
	found := false
	for _, ev := range policies {
		if ev.Subject == newHash {
			appliedPolicy = decodeEventPayload[facts.PolicyVersion](t, ev)
			found = true
		}
	}
	if !found {
		t.Fatalf("no policy.version for hash %s", newHash)
	}
	if engine.HashPolicy(appliedPolicy.Policy) != newHash {
		t.Errorf("policy.version payload hash != UI proposal policy hash %q", newHash)
	}
	if got := appliedPolicy.Policy.Repos; len(got) != 2 || got[0] != "local/app" || got[1] != "local/staging" {
		t.Errorf("policy.version repos = %v, want [local/app local/staging]", got)
	}

	order := []struct {
		name string
		idx  int
	}{
		{"proposal.created", eventIndexOf(evs, facts.TypeProposalCreated, func(ev apigen.EventRecord) bool { return ev.Subject == uiCreatedID })},
		{"credential.asserted", assertedIdx},
		{"proposal.approved", eventIndexOf(evs, facts.TypeProposalApproved, func(ev apigen.EventRecord) bool {
			return ev.Subject == uiApprovedEv.Subject && ev.Seq == uiApprovedEv.Seq
		})},
		{"policy.version", eventIndexOf(evs, facts.TypePolicyVersion, func(ev apigen.EventRecord) bool { return ev.Subject == newHash })},
		{"proposal.applied", eventIndexOf(evs, facts.TypeProposalApplied, func(ev apigen.EventRecord) bool { return ev.Subject == uiCreatedID })},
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
}
