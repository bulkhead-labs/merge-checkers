//go:build e2e

package stack

import "testing"

func TestS_366_1_OnePullRequestList(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s366_list.spec.ts", "S-366-1")

	fx.requireAuditOK()
	fx.requireNoInviteMaterialInLogs()
}
