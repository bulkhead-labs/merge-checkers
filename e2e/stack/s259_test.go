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

func TestS_259_9_FreshSetupToReleasedPR(t *testing.T) {
	fx := newM2FixtureWithOptions(t, startM2Stack(t), m2FixtureOptions{skipRuleset: true})
	runM2Playwright(t, fx, "s259_9_setup.spec.ts", "S-259-9")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	fx.waitEvents("setup policy applied and PR released", 15*time.Second, func(evs []apigen.EventRecord) bool {
		if len(eventsOfType(evs, facts.TypePolicyVersion)) != 2 ||
			len(eventsOfType(evs, facts.TypeProposalApplied)) != 1 {
			return false
		}
		if len(eventsOfType(evs, facts.TypeReleaseRecorded)) != 1 {
			return false
		}
		for _, ev := range eventsOfType(evs, facts.TypeSignerSettled) {
			if payloadString(ev, "conclusion") == "success" {
				return true
			}
		}
		return false
	})
	evs := fx.events()
	aliceID := fx.personIDByLogin(t, "alice")

	policies := eventsOfType(evs, facts.TypePolicyVersion)
	if len(policies) != 2 {
		t.Fatalf("policy.version events = %d, want 2 (bootstrap seed + starter rules)", len(policies))
	}
	firstPolicy := decodeEventPayload[facts.PolicyVersion](t, policies[0])
	if got := firstPolicy.Policy.Release.Approvers; len(got) != 1 || got[0] != aliceID {
		t.Errorf("bootstrap policy approvers = %v, want [%s]", got, aliceID)
	}
	if !firstPolicy.Policy.Release.AllowSyncedPasskeys {
		t.Errorf("bootstrap policy allow_synced_passkeys = false, want true")
	}
	secondPolicy := decodeEventPayload[facts.PolicyVersion](t, policies[1])
	if got := secondPolicy.Policy.Repos; len(got) != 1 || got[0] != "local/app" {
		t.Errorf("starter policy repos = %v, want [local/app]", got)
	}
	if got := secondPolicy.Policy.EnrollmentDelay(); got != 0 {
		t.Errorf("starter policy enrollment delay = %d, want 0 (No wait)", got)
	}
	if secondPolicy.Policy.Release.AllowInitiators {
		t.Errorf("starter policy allow_initiators = true, want false")
	}
	if !secondPolicy.Policy.Release.AllowSyncedPasskeys {
		t.Errorf("starter policy allow_synced_passkeys = false, want true (kept from base)")
	}
	if got := secondPolicy.Policy.Release.Approvers; len(got) != 1 || got[0] != aliceID {
		t.Errorf("starter policy approvers = %v, want [%s]", got, aliceID)
	}
	if secondPolicy.Policy.Governance == nil || len(secondPolicy.Policy.Governance.Admins) != 1 ||
		secondPolicy.Policy.Governance.Admins[0] != aliceID {
		t.Errorf("starter policy governance = %+v, want admin %s", secondPolicy.Policy.Governance, aliceID)
	}
	if policies[1].Subject != engine.HashPolicy(secondPolicy.Policy) {
		t.Errorf("starter policy hash mismatch")
	}

	enrolled := credentialEnrolledByID(t, evs)
	if len(enrolled) != 1 {
		t.Fatalf("credential.enrolled events = %d, want 1", len(enrolled))
	}
	for id, cred := range enrolled {
		if cred.PersonID != aliceID || !cred.BackupEligible || cred.AAGUID != m2FakeAAGUID {
			t.Errorf("credential %s = %+v, want alice synced passkey with fixed AAGUID", id, cred)
		}
	}

	policyHash := engine.HashPolicy(secondPolicy.Policy)
	opens := eventsOfType(evs, "decision.opened")
	if len(opens) != 1 {
		t.Fatalf("decision.opened events = %d, want 1; events=%v", len(opens), eventTypes(evs))
	}
	_, head, base, gotHash := openedKey(opens[0])
	id := opens[0].Subject
	if id == "" || head == "" || base != fx.baseSHA {
		t.Errorf("decision id=%q head=%q base=%q, want base %q", id, head, base, fx.baseSHA)
	}
	if gotHash != policyHash {
		t.Errorf("decision policy_hash = %q, want starter policy %q", gotHash, policyHash)
	}
	fx.assertDecisionSettlement(evs, head, id, "held", true, "success")

	attempts := fx.ctrl.mergeAttempts()
	if len(attempts) != 1 {
		t.Fatalf("merge attempts = %d, want 1: %+v", len(attempts), attempts)
	}
	if attempts[0].Status != 200 || !attempts[0].Merged || attempts[0].SHA == "" ||
		attempts[0].MainBefore != fx.baseSHA || attempts[0].MainAfter != attempts[0].SHA {
		t.Errorf("merge attempt = %+v, want 200 moving main from %s to merge sha", attempts[0], fx.baseSHA)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	mainNow, err := fx.mainSHACtx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if mainNow != attempts[0].MainAfter {
		t.Errorf("main = %s, want %s after allowed merge", mainNow, attempts[0].MainAfter)
	}
}

func TestS_259_10_SetupErrorsReloadsAnd24Hours(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s259_10_setup_errors.spec.ts", "S-259-10")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	fx.waitEvents("starter rules applied with 24 hours", 15*time.Second, func(evs []apigen.EventRecord) bool {
		return len(eventsOfType(evs, facts.TypePolicyVersion)) == 2 &&
			len(eventsOfType(evs, facts.TypeProposalApplied)) == 1
	})
	evs := fx.events()
	aliceID := fx.personIDByLogin(t, "alice")
	policies := eventsOfType(evs, facts.TypePolicyVersion)
	if len(policies) != 2 {
		t.Fatalf("policy.version events = %d, want 2", len(policies))
	}
	secondPolicy := decodeEventPayload[facts.PolicyVersion](t, policies[1])
	if got := secondPolicy.Policy.Repos; len(got) != 1 || got[0] != "local/app" {
		t.Errorf("starter policy repos = %v, want [local/app]", got)
	}
	if got := secondPolicy.Policy.EnrollmentDelay(); got != 86400 {
		t.Errorf("starter policy enrollment delay = %d, want 86400", got)
	}
	if secondPolicy.Policy.Release.AllowInitiators {
		t.Errorf("starter policy allow_initiators = true, want false")
	}
	if got := secondPolicy.Policy.Release.Approvers; len(got) != 1 || got[0] != aliceID {
		t.Errorf("starter policy approvers = %v, want [%s]", got, aliceID)
	}
	enrolled := credentialEnrolledByID(t, evs)
	if len(enrolled) != 1 {
		t.Fatalf("credential.enrolled events = %d, want 1", len(enrolled))
	}
	for id, cred := range enrolled {
		if cred.PersonID != aliceID || cred.BackupEligible || cred.AAGUID != m2FakeAAGUID {
			t.Errorf("credential %s = %+v, want alice hardware key with fixed AAGUID", id, cred)
		}
	}
	created := eventsOfType(evs, facts.TypeProposalCreated)
	if len(created) != 1 {
		t.Fatalf("proposal.created events = %d, want 1", len(created))
	}
	cp := decodeEventPayload[facts.ProposalCreated](t, created[0])
	if cp.Policy == nil {
		t.Fatal("starter proposal.created has no policy")
	}
	if got := cp.Policy.EnrollmentDelay(); got != 86400 {
		t.Errorf("starter proposal delay = %d, want 86400", got)
	}
	if cp.Policy.Release.AllowInitiators {
		t.Errorf("starter proposal allow_initiators = true, want false")
	}
	if created[0].Subject == "" {
		t.Error("starter proposal has no id")
	}
}

func TestS_259_11_UnknownSetupStatusAndStoredInvites(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s259_11_setup_status_unknown.spec.ts", "S-259-11")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	if got := len(eventsOfType(fx.events(), facts.TypeCredentialEnrolled)); got != 0 {
		t.Errorf("credential.enrolled events = %d, want 0", got)
	}
}

func TestS_259_T1_KeyTypeRefusedThenHardwareAccepted(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s259_t1_key_type_refused.spec.ts", "S-259-T1")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	fx.waitEvents("two hardware keys enrolled", 15*time.Second, func(evs []apigen.EventRecord) bool {
		return len(eventsOfType(evs, facts.TypeCredentialEnrolled)) == 2 &&
			len(eventsOfType(evs, facts.TypePolicyVersion)) == 2
	})
	evs := fx.events()
	aliceID := fx.personIDByLogin(t, "alice")

	policies := eventsOfType(evs, facts.TypePolicyVersion)
	if len(policies) != 2 {
		t.Fatalf("policy.version events = %d, want 2", len(policies))
	}
	hardwareOnly := decodeEventPayload[facts.PolicyVersion](t, policies[1])
	if hardwareOnly.Policy.Release.AllowSyncedPasskeys {
		t.Errorf("hardware-only policy allows synced passkeys")
	}

	enrolledEvents := eventsOfType(evs, facts.TypeCredentialEnrolled)
	if len(enrolledEvents) != 2 {
		t.Fatalf("credential.enrolled events = %d, want 2 (first key + hardware retry)", len(enrolledEvents))
	}
	creds := credentialEnrolledByID(t, evs)
	if len(creds) != 2 {
		t.Fatalf("distinct credentials = %d, want 2", len(creds))
	}
	for id, cred := range creds {
		if cred.PersonID != aliceID || cred.BackupEligible || cred.AAGUID != m2FakeAAGUID {
			t.Errorf("credential %s = %+v, want alice hardware key (no synced key enrolled)", id, cred)
		}
	}
	applied := eventsOfType(evs, facts.TypeProposalApplied)
	if len(applied) != 2 {
		t.Errorf("proposal.applied events = %d, want 2 (policy + key.enroll)", len(applied))
	}
}
