//go:build e2e

package stack

import (
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_357_1_2_3_LostSetupCodeStaysUsable(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s357_lost_code.spec.ts", "S-357-1")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	requireEnrolledPeople(t, fx, "alice")
}

func TestS_357_4_5_7_ExpiredLostAndReplacedInvites(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s357_lost_invite.spec.ts", "S-357-4")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	requireEnrolledPeople(t, fx, "alice", "bob")
}

// requireEnrolledPeople checks that exactly these people enrolled one key each.
func requireEnrolledPeople(t *testing.T, fx *m2Fixture, logins ...string) {
	t.Helper()
	evs := fx.waitEvents("keys enrolled", 15*time.Second, func(evs []apigen.EventRecord) bool {
		return len(eventsOfType(evs, facts.TypeCredentialEnrolled)) >= len(logins)
	})
	people := map[string]int{}
	for _, cred := range credentialEnrolledByID(t, evs) {
		people[cred.PersonID]++
	}
	if len(people) != len(logins) {
		t.Errorf("people with a key = %d, want %d (%v)", len(people), len(logins), logins)
	}
	for _, login := range logins {
		if got := people[fx.personIDByLogin(t, login)]; got != 1 {
			t.Errorf("%s enrolled %d keys, want 1", login, got)
		}
	}
}
