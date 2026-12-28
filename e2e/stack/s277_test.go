//go:build e2e

package stack

import (
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_259_11_Overview(t *testing.T) {
	fx := newM2FixtureWithOptions(t, startM2Stack(t), m2FixtureOptions{skipRuleset: true})
	runM2Playwright(t, fx, "s277_overview.spec.ts", "S-259-11")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
	fx.waitEvents("one release.recorded", 15*time.Second, func(evs []apigen.EventRecord) bool {
		return len(eventsOfType(evs, facts.TypeReleaseRecorded)) >= 1
	})
	if got := len(eventsOfType(fx.events(), facts.TypeReleaseRecorded)); got != 1 {
		t.Errorf("release.recorded events = %d, want 1", got)
	}
}
