package flow_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
)

// GitHub creates a success, its answer is lost, and then GitHub refuses every
// check while the PR is denied and pushed to. When it works again the success
// goes, and a second PR on the commit is denied too.
func TestS356_17_LostSuccessBeforeADenyAndAPush(t *testing.T) {
	var lose, refuse atomic.Bool
	e := newS356Env(t, flowOptions{startQueues: true, retryDelay: 50 * time.Millisecond, wrapGitHub: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/check-runs") {
				if lose.CompareAndSwap(true, false) {
					refuse.Store(true)
					next.ServeHTTP(httptest.NewRecorder(), r)
					http.Error(w, `{"message":"lost"}`, http.StatusBadGateway)
					return
				}
				if refuse.Load() {
					http.Error(w, `{"message":"down"}`, http.StatusBadGateway)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}}, 1, nil)
	lose.Store(true)
	_, head, branch := e.docsPR("lost")
	e.waitCheck(head, "main", "success", "Approved")
	d := e.decisionFor(head, "main")
	if n := e.count(`SELECT count(*) FROM public.events WHERE type='signer.settled'`); n != 0 {
		t.Fatalf("signer.settled = %d, want the answer lost", n)
	}
	e.deny(0, d)
	e.waitUntil("the deny to be recorded", func() bool {
		recs := e.recorded(d.ID)
		return recs[len(recs)-1].Deny == facts.DecisionDenyStops
	})
	next := e.fake.Push(t, "alice", "acme", "app", branch, map[string]any{"docs/next.md": "next\n"}, "next")
	e.decisionFor(next, "main")
	// Every job that was asked for before the push is gone, so only the sweep is
	// left to notice.
	e.s187StopQueues()
	e.dropJobs()
	refuse.Store(false)
	e.startQueues(time.Now)
	e.sweep()
	e.waitCheck(head, "main", "failure", "Denied")
	e.waitCheck(next, "main", "failure", "Denied")
	e.idle()

	if out := e.fake.PushExisting(t, "alice", "acme", "app", head, "copy", false); out.Rejected || out.Err != nil {
		t.Fatalf("push copy: %+v", out)
	}
	twin := e.fake.CreatePR(t, "alice", "acme", "app", "twin", "", "copy", "main")
	if err := e.ingestSvc.IngestPR(context.Background(), "acme/app", int64(twin)); err != nil {
		t.Fatal(err)
	}
	e.idle()
	e.waitCheck(head, "main", "failure", "Denied")
	e.s187StopQueues()
	if n := e.newSettles(); n != 0 {
		t.Errorf("sweeps keep adding settles: %d", n)
	}
}

// The PR moves onto a denied commit after decision.open looked for its denies and
// before it opened anything, so it must look again.
func TestS356_5_OpenLooksAgainWhenThePRMoved(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
	_, denied, _ := e.docsPR("denied")
	e.deny(0, e.passed(denied))
	e.waitCheck(denied, "main", "failure", "Denied")
	pr, clean, _ := e.docsPR("clean")
	e.passed(clean)
	e.s187StopQueues()
	e.dropJobs()

	done := make(chan error, 1)
	e.inTx(func(ctx context.Context, tx pgx.Tx, log *events.Log) error {
		snap, err := facts.LatestSnapshot(ctx, tx, e.org, e.repo, int64(pr))
		if err != nil {
			return err
		}
		snap.Head = denied
		// Appending holds the org's log until this commits.
		if _, err := log.Append(ctx, tx, e.org, events.Draft{
			Type: facts.TypePRSnapshot, Actor: "ingest", Subject: facts.DenySubject(e.repo, int64(pr)), Payload: snap,
		}); err != nil {
			return err
		}
		go func() {
			done <- e.flowSvc.Open(context.Background(), flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)})
		}()
		e.waitUntil("open to wait for the log", func() bool {
			return e.count(`SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`) > 0
		})
		return nil
	})
	// The input still names the old commit, so nothing can be opened yet.
	if err := <-done; err == nil {
		t.Error("decision.open opened with an input for another commit")
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND (args->>'pr')::bigint=$2`, flow.KindDenyApply, int64(pr)); n != 1 {
		t.Errorf("deny.apply jobs for the moved PR = %d, want 1", n)
	}
}

// One damaged decision.recorded doesn't keep the sweep from the other decisions
// whose checks were lost.
func TestS356_17_DamagedRecordDoesNotStopTheUnrecordedPhase(t *testing.T) {
	e := newS356Env(t, flowOptions{}, 1, nil)
	ctx := context.Background()
	var decisions []flowDecisionRow
	for i, name := range []string{"broken", "fine"} {
		pr, head, _ := e.docsPR(name)
		e.waitUntil("pr.input", func() bool {
			return e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypePRInput) > i
		})
		if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
			t.Fatal(err)
		}
		d := e.decisionFor(head, "main")
		e.deny(0, d)
		e.combine(d.ID)
		decisions = append(decisions, d)
	}
	e.damageLatest(facts.TypeDecisionRecorded, decisions[0].ID)
	e.dropJobs()
	if err := e.flowSvc.RunSweep(ctx); err == nil {
		t.Error("the sweep did not report the damaged row")
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindCheckRun, decisions[1].ID); n != 1 {
		t.Errorf("check.run jobs of the other decision = %d, want 1", n)
	}
}

// Only the sweep is left to find a success that GitHub got and the signer never
// recorded, on a commit whose last recorded result is a failure.
func TestS356_17_SweepFindsASuccessBehindAFailure(t *testing.T) {
	for _, deniedFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("denied before the success %v", deniedFirst), func(t *testing.T) {
			var lose atomic.Bool
			e := newS356Env(t, flowOptions{startQueues: true, retryDelay: time.Minute, wrapGitHub: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if lose.Load() && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/check-runs") {
						next.ServeHTTP(httptest.NewRecorder(), r)
						http.Error(w, `{"message":"lost"}`, http.StatusBadGateway)
						return
					}
					next.ServeHTTP(w, r)
				})
			}}, 2, nil)
			_, head, branch := createWorkflowPR(t, e.flowEnv, "behind")
			e.waitCheck(head, "main", "failure", "Held")
			e.idle()
			d := e.decisionFor(head, "main")
			id, title := "", "Released"
			if deniedFirst {
				id, title = e.deny(0, d), "Released, overrules a deny"
				e.waitCheck(head, "main", "failure", "Denied")
				e.idle()
			}
			lose.Store(true)
			e.overrule(1, d, id, time.Hour)
			e.waitCheck(head, "main", "success", title)
			e.s187StopQueues()
			e.dropJobs()
			lose.Store(false)
			next := e.fake.Push(t, "alice", "acme", "app", branch, map[string]any{"docs/next.md": "next\n"}, "next")
			if err := e.ingestSvc.IngestPR(context.Background(), "acme/app", d.PR); err != nil {
				t.Fatal(err)
			}
			// A second deny isn't on the release, so it stops the commit again.
			d.Head = next
			d.ID = engine.DecisionID(engine.Key{Org: d.Org, Repo: d.Repo, Head: next, Base: d.Base, BaseRef: d.BaseRef, PolicyHash: d.PolicyHash})
			e.deny(0, d)
			e.dropJobs()
			e.sweep()
			e.startQueues(time.Now)
			e.waitCheck(head, "main", "failure", "Denied")
			e.idle()
			e.s187StopQueues()
			if n := e.newSettles(); n != 0 {
				t.Errorf("sweeps keep adding settles: %d", n)
			}
		})
	}
}
