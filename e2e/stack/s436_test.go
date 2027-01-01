//go:build e2e

package stack

import (
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// Both pull requests are denied by the button on their page: one that was held and
// one that had passed.
func TestS_436_1_DenyFromThePage(t *testing.T) {
	fx := newBrowserM2Fixture(t)
	runM2Playwright(t, fx, "s436_deny.spec.ts", "S-436-1")

	fx.requireAuditOK()
	evs := fx.waitCounts(map[string]int{
		facts.TypeDenyRecorded:    2,
		facts.TypeReleaseRecorded: 0,
	})
	aliceID := fx.personIDByLogin(t, "alice")
	asserted := map[string]string{}
	for _, ev := range eventsOfType(evs, facts.TypeCredentialAsserted) {
		if payloadString(ev, "purpose") == facts.PurposeDeny {
			asserted[payloadString(ev, "action")] = payloadString(ev, "person_id")
		}
	}
	reasons := []string{
		"It sends the deploy key to a server we don't run.",
		"It tells people to paste their token into a chat.",
	}
	for i, ev := range eventsOfType(evs, facts.TypeDenyRecorded) {
		action := decodeEventPayload[facts.DenyRecorded](t, ev).Action
		if action.PR != int64(i+1) || action.Reason != reasons[i] {
			t.Errorf("deny %d is of PR %d with reason %q, want PR %d and %q", i, action.PR, action.Reason, i+1, reasons[i])
		}
		id, err := action.ID()
		if err != nil {
			t.Fatal(err)
		}
		if asserted[id] != aliceID {
			t.Errorf("deny %s is signed by %q, want alice %q", id, asserted[id], aliceID)
		}
		fx.waitDeniedCheck(action.Head)
	}
	for _, attempt := range fx.ctrl.mergeAttempts() {
		if attempt.Merged {
			t.Errorf("merge attempt %+v, want it refused", attempt)
		}
	}
}

// waitDeniedCheck waits until the newest check on a commit is a failure called Denied.
func (fx *m2Fixture) waitDeniedCheck(head string) {
	fx.t.Helper()
	last := "no check run"
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		runs, _, err := fx.checkClient.Checks.ListCheckRunsForRef(fx.t.Context(), m2Org, m2Repo, head, &github.ListCheckRunsOptions{
			CheckName: github.String(checkname.ContextFor("main")),
			Filter:    github.String("latest"),
		})
		if err != nil {
			last = err.Error()
			continue
		}
		for _, run := range runs.CheckRuns {
			last = run.GetConclusion() + ": " + run.GetOutput().GetTitle()
			if run.GetConclusion() == "failure" && strings.HasPrefix(run.GetOutput().GetTitle(), "Denied") {
				return
			}
		}
	}
	fx.t.Errorf("the check on %s is %q, want a failure that starts with Denied", head, last)
}
