//go:build e2e

package stack

import "testing"

func TestS_307_AuditInWords(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s307_audit.spec.ts", "S-307")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
}
