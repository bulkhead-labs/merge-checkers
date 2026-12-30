//go:build e2e

package stack

import "testing"

func TestS_363_SharedLayout(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s363_layout.spec.ts", "S-363")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
}
