package flow_test

import (
	"context"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
)

// TestS_366_1_ForcePushBackToAHeldCommit drives real pushes through ingest,
// decision.open and the checks. Going back to a commit that has a decision starts
// nothing, so the list must show that decision and not wait for another.
func TestS_366_1_ForcePushBackToAHeldCommit(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
	pr, held, branch := createWorkflowPR(t, e.flowEnv, "workflow")
	e.waitCheck(held, "main", "failure", "Held")
	e.idle()
	first := e.decisionFor(held, "main")

	docs := e.fake.Push(t, "alice", "acme", "app", "docs-only", map[string]any{"docs/a.md": "a\n"}, "docs")
	push := func(sha string) {
		t.Helper()
		if out := e.fake.PushExisting(t, "alice", "acme", "app", sha, branch, true); out.Rejected || out.Err != nil {
			t.Fatalf("force push: %+v", out)
		}
		e.waitUntil("snapshot of "+sha, func() bool {
			evs := e.events()
			for i := len(evs) - 1; i >= 0; i-- {
				if evs[i].Type == facts.TypePRSnapshot {
					return evs[i].Payload["head"] == sha
				}
			}
			return false
		})
		e.idle()
	}

	ctx := context.Background()
	admin, err := tokenadmin.New(e.appPool, tokenadmin.ActorTest)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := admin.Issue(ctx, e.org, api.ScopeRead, "s366", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := api.NewAuthenticator(e.appPool).Authenticate(ctx, issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithOptions(e.appPool, api.Options{Now: time.Now, Blobs: e.blobs})
	list := func(status string) []apigen.PRSummary {
		t.Helper()
		page, err := svc.ListPRs(ctx, reader, api.ListPRsParams{Limit: 10, Status: status})
		if err != nil {
			t.Fatalf("ListPRs %q: %v", status, err)
		}
		return page.Items
	}

	push(docs)
	second := e.passed(docs)
	if items := list(""); len(items) != 1 || items[0].Decision.DecisionId != second.ID || items[0].OutdatedBy != nil {
		t.Fatalf("on the docs commit: %+v, want decision %s", items, second.ID)
	}
	if items := list("needs_release"); len(items) != 0 {
		t.Fatalf("on the docs commit needs_release = %+v, want none", items)
	}

	decided := e.count(`SELECT count(*) FROM public.events WHERE org_id=$1 AND type IN ('decision.opened','decision.recorded')`, e.org)
	push(held)
	e.sweep()
	e.idle()
	if got := e.count(`SELECT count(*) FROM public.events WHERE org_id=$1 AND type IN ('decision.opened','decision.recorded')`, e.org); got != decided {
		t.Fatalf("decision events went from %d to %d; going back was expected to start nothing", decided, got)
	}
	for _, status := range []string{"", "needs_release"} {
		items := list(status)
		if len(items) != 1 || items[0].Number != int64(pr) || items[0].Decision.DecisionId != first.ID ||
			items[0].OutdatedBy != nil || items[0].Passes == nil || *items[0].Passes {
			t.Errorf("back on the held commit, listPRs %q = %+v, want decision %s held", status, items, first.ID)
		}
	}
}
