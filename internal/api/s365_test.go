package api_test

import (
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// S-365-5: a deny names the commit it was made on, so the page can tell a deny of an
// earlier version from one of the commit it shows.
func TestS365_DenyNamesItsCommit(t *testing.T) {
	e := newS386Env(t, 0, nil)
	first := e.passed(1)
	denied := e.head(first)
	pushed := strings.Repeat("0", 38) + "a1"

	names := func(when, head string) {
		t.Helper()
		d := e.detail(1)
		hold := e.explain(e.readP, 1)
		if d.Decision == nil || d.Decision.HeadSha != head {
			t.Fatalf("%s: the page isn't about commit %s: %+v", when, head, d.Decision)
		}
		for read, view := range map[string]apigen.DenyView{
			"getPR": d.Denies, "getPR's decision": d.Decision.Denies, "explainHold": hold.Denies,
		} {
			if len(view.Items) != 1 || view.Items[0].HeadSha != denied {
				t.Errorf("%s: %s denies = %+v, want one that names %s", when, read, view.Items, denied)
			}
		}
	}
	e.deny(e.alice, first, s386Deny{})
	names("on the denied commit", denied)
	// What it records about the deny is another test; here the checks still run.
	e.seed(1, decisionSeed{InitiatorsComplete: true, Head: pushed, SkipVerdict: true, SkipRecorded: true})
	names("after a push", pushed)
}
