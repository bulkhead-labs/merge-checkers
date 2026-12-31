package flow_test

import (
	"context"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func (r *s370Reader) detail(pr int) apigen.PRDetail {
	r.t.Helper()
	got, err := r.svc.GetPR(context.Background(), r.p, api.GetPRParams{Owner: r.e.org, Repo: r.e.repo, Number: int64(pr)})
	if err != nil {
		r.t.Fatalf("GetPR %d: %v", pr, err)
	}
	return got
}

// s457Held opens a pull request that a rule holds while a second check still runs.
// finish lets that check answer and waits until no job is left.
func s457Held(t *testing.T) (e *s356Env, pr int, d flowDecisionRow, finish func()) {
	t.Helper()
	answer := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(answer) })
	t.Cleanup(unblock)
	registry := checks.NewRegistry(map[string]checks.Runner{
		pathrule.CheckName: funcRunner(func(context.Context, facts.PRSnapshot) (checks.RunResult, error) {
			return checks.RunResult{Outcome: pathrule.Deny, Output: []byte(`{"outcome":"deny"}`)}, nil
		}),
		"slow": funcRunner(func(ctx context.Context, _ facts.PRSnapshot) (checks.RunResult, error) {
			select {
			case <-answer:
				return checks.RunResult{Outcome: pathrule.Pass, Output: []byte(`{"outcome":"pass"}`)}, nil
			case <-ctx.Done():
				return checks.RunResult{}, ctx.Err()
			}
		}),
	})
	e = newS356Env(t, flowOptions{registry: registry}, 1, func(p *engine.Policy) {
		p.Checks = append(p.Checks, engine.Check{ID: "slow", Mode: engine.ModeAdvisory, Weight: 1})
	})
	e.startQueues(time.Now)
	pr, head, _ := createWorkflowPR(t, e.flowEnv, "workflow")
	e.waitCheck(head, "main", "failure", "Held")
	d = e.decisionFor(head, "main")
	return e, pr, d, func() {
		t.Helper()
		unblock()
		e.idle()
	}
}

func TestS_457_1_SlowCheckThenRelease(t *testing.T) {
	e, pr, d, finish := s457Held(t)
	r := newS370Reader(t, e.flowEnv)
	if got := r.detail(pr).Decision; got.Complete || got.Status != apigen.DecisionStatusHeld {
		t.Fatalf("while the slow check runs: status %s, complete %v", got.Status, got.Complete)
	}
	finish()
	if got := r.detail(pr).Decision; !got.Complete || len(got.Verdicts) != 2 {
		t.Errorf("all finished: complete %v with %d verdicts, want true with 2", got.Complete, len(got.Verdicts))
	}
	if rec := e.recorded(d.ID); len(rec) != 1 || rec[0].Complete {
		t.Errorf("recorded = %+v, want only the early hold", rec)
	}
	e.overrule(0, d, "", time.Hour)
	e.waitCheck(d.Head, "main", "success", "Released")
	if got := r.detail(pr).Decision; !got.Complete || got.Passes == nil || !*got.Passes {
		t.Errorf("released: complete %v, passes %v", got.Complete, got.Passes)
	}
}

func TestS_457_5_RestartReadsTheSame(t *testing.T) {
	e, pr, _, finish := s457Held(t)
	for _, complete := range []bool{false, true} {
		if complete {
			finish()
		}
		before := newS370Reader(t, e.flowEnv).detail(pr)
		if complete {
			e.s187StopQueues()
		}
		after := newS370Reader(t, e.flowEnv).detail(pr)
		if before.Decision.Complete != complete || !reflect.DeepEqual(before, after) {
			t.Errorf("before a restart %+v, after %+v, want the same with complete %v", before.Decision, after.Decision, complete)
		}
	}
}
