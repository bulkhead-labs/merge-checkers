//go:build e2e

package stack

import "testing"

func TestS_386_9_DeniedScreens(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s386_denied.spec.ts", "S-386-9")

	fx.requireAuditOK()
}
