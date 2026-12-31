//go:build e2e

package stack

import "testing"

// TestS_365_PullRequestPage plays every answer in the browser, so the stack only
// serves the UI and nothing is signed.
func TestS_365_PullRequestPage(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	runM2Playwright(t, fx, "s365_page.spec.ts", "S-365-5")
}
