//go:build e2e

package stack

import "testing"

func TestS_304_ScreenTestIDs(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s304_screen_ids.spec.ts", "S-304")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
}
