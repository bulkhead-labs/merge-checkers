//go:build e2e

package stack

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// requireKeysOf checks how many keys each of these people has, and that nobody
// else has one.
func (fx *m2Fixture) requireKeysOf(want map[string]int) {
	fx.t.Helper()
	owners := map[string]int{}
	for _, cred := range credentialEnrolledByID(fx.t, fx.events()) {
		owners[cred.PersonID]++
	}
	for login, n := range want {
		id := fx.personIDByLogin(fx.t, login)
		if owners[id] != n {
			fx.t.Errorf("%s has %d keys, want %d", login, owners[id], n)
		}
		delete(owners, id)
	}
	if len(owners) != 0 {
		fx.t.Errorf("keys of other people = %v, want none", owners)
	}
}

func TestS_369_1_AddAnotherKey(t *testing.T) {
	fx := newBrowserM2Fixture(t)
	runM2Playwright(t, fx, "s369_add_key.spec.ts", "S-369-1")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	// The starter rules and one request, signed once.
	fx.waitCounts(map[string]int{
		facts.TypeProposalCreated:    2,
		facts.TypeProposalApplied:    2,
		facts.TypeCredentialEnrolled: 2,
	})
	fx.requireKeysOf(map[string]int{"alice": 2})
}

func TestS_369_2_AddKeyStates(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s369_states.spec.ts", "S-369-2")

	fx.requireAuditOK()
}

func TestS_369_3_AddKeyAfterApproval(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s369_approval.spec.ts", "S-369-3")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	// Setup, bob, the waiting time and one request, although bob asked twice.
	evs := fx.waitCounts(map[string]int{
		facts.TypeProposalCreated:    4,
		facts.TypeProposalApplied:    4,
		facts.TypeCredentialEnrolled: 3,
	})
	fx.requireKeysOf(map[string]int{"alice": 1, "bob": 2})
	confirmed := 0
	for _, ev := range eventsOfType(evs, facts.TypeCredentialAsserted) {
		if payloadString(ev, "purpose") == facts.PurposeEnroll {
			confirmed++
		}
	}
	if confirmed != 1 {
		t.Errorf("confirmations of a new key = %d, want 1", confirmed)
	}
}
