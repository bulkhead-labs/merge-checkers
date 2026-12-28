//go:build e2e

package stack

import "testing"

func TestS_305_ScreenOverflowCheck(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s305_screen_overflow.spec.ts", "S-305")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
}
