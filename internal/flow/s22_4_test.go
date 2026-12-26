package flow_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

type funcRunner func(context.Context, facts.PRSnapshot) (checks.RunResult, error)

func (f funcRunner) Run(ctx context.Context, snap facts.PRSnapshot) (checks.RunResult, error) {
	return f(ctx, snap)
}

func TestS_22_4_RunsThroughRiver(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true})
	_, head, _ := e.createPR(map[string]any{"docs/readme.md": "doc\n"}, "river run")
	evs := e.waitEvents("run recorded", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeRunRecorded) && hasEvent(evs, facts.TypeSignerSettled)
	})
	for _, kind := range []string{flow.KindDecisionOpen, flow.KindCheckRun, flow.KindDecisionCombine, flow.KindSettle} {
		if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind = $1`, kind); n < 1 {
			t.Errorf("river_job has %d jobs of kind %s, want >= 1", n, kind)
		}
	}
	inputEvent := findEvent(evs, facts.TypePRInput)
	runEvent := findEvent(evs, facts.TypeRunRecorded)
	inputHash, _ := inputEvent.Payload["input_hash"].(string)
	if runEvent.Payload["input_hash"] != inputHash {
		t.Errorf("run input_hash = %v, want %s", runEvent.Payload["input_hash"], inputHash)
	}
	if runEvent.Payload["attempts"].(float64) != 1 {
		t.Errorf("attempts = %v, want 1", runEvent.Payload["attempts"])
	}
	if runEvent.Payload["outcome"] != "pass" || runEvent.Payload["error"] != "" {
		t.Errorf("run outcome/error = %v/%v, want pass/empty", runEvent.Payload["outcome"], runEvent.Payload["error"])
	}
	for _, field := range []string{"provider", "model"} {
		if runEvent.Payload[field] != "" {
			t.Errorf("run %s = %v, want empty", field, runEvent.Payload[field])
		}
	}
	if runEvent.Payload["cost_micros"].(float64) != 0 || runEvent.Payload["tokens_in"].(float64) != 0 ||
		runEvent.Payload["tokens_out"].(float64) != 0 {
		t.Errorf("run cost/token fields = %v/%v/%v, want zero",
			runEvent.Payload["cost_micros"], runEvent.Payload["tokens_in"], runEvent.Payload["tokens_out"])
	}
	if runEvent.Payload["latency_ms"].(float64) < 0 {
		t.Errorf("latency_ms = %v, want >= 0", runEvent.Payload["latency_ms"])
	}
	outputHex, _ := runEvent.Payload["output"].(string)
	digest, err := blob.ParseDigest(outputHex)
	if err != nil {
		t.Fatalf("output digest %q: %v", outputHex, err)
	}
	gotRaw, err := e.blobs.Get(context.Background(), e.org, digest)
	if err != nil {
		t.Fatalf("get output blob: %v", err)
	}
	expected := pathrule.Workflows().Evaluate(pathrule.Input{
		Entries:  []pathrule.Entry{{Status: "added", Path: "docs/readme.md"}},
		Links:    []pathrule.Link{},
		Complete: true,
	})
	wantRaw, err := jcs.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotRaw, wantRaw) {
		t.Errorf("output blob = %s, want pathrule result %s", gotRaw, wantRaw)
	}
	var tableOutcome, tableErr, tableDigest, tableInput string
	if err := e.adminPool.QueryRow(context.Background(), `
		SELECT outcome, error, output_digest, input_hash FROM public.runs WHERE org_id = 'acme' LIMIT 1`).
		Scan(&tableOutcome, &tableErr, &tableDigest, &tableInput); err != nil {
		t.Fatalf("read runs row: %v", err)
	}
	if tableOutcome != "pass" || tableErr != "" || tableDigest != outputHex || tableInput != inputHash {
		t.Errorf("runs row = %s/%s/%s/%s", tableOutcome, tableErr, tableDigest, tableInput)
	}
	_ = head
}

func TestS_22_4_InfraFaultOneRetry(t *testing.T) {
	t.Run("fault then success", func(t *testing.T) {
		var calls atomic.Int32
		registry := checks.NewRegistry(map[string]checks.Runner{
			pathrule.CheckName: funcRunner(func(context.Context, facts.PRSnapshot) (checks.RunResult, error) {
				if calls.Add(1) == 1 {
					return checks.RunResult{}, errors.New("temporary backend fault")
				}
				return checks.RunResult{Outcome: pathrule.Pass, Output: []byte(`{"outcome":"pass"}`)}, nil
			}),
		})
		e := newEnv(t, flowOptions{startQueues: true, registry: registry})
		e.createPR(map[string]any{"docs/a.md": "a\n"}, "retry pass")
		evs := e.waitEvents("retry pass settled", func(evs []eventRow) bool {
			return hasEvent(evs, facts.TypeRunRecorded) && hasEvent(evs, facts.TypeSignerSettled)
		})
		run := findEvent(evs, facts.TypeRunRecorded)
		if run.Payload["attempts"].(float64) != 2 || run.Payload["outcome"] != "pass" {
			t.Errorf("run attempts/outcome = %v/%v, want 2/pass", run.Payload["attempts"], run.Payload["outcome"])
		}
		if calls.Load() != 2 {
			t.Errorf("runner calls = %d, want 2", calls.Load())
		}
		recorded := findEvent(evs, facts.TypeDecisionRecorded)
		if recorded.Payload["outcome"] != "approved" {
			t.Errorf("decision outcome = %v, want approved", recorded.Payload["outcome"])
		}
	})

	t.Run("fault twice is error never pass", func(t *testing.T) {
		var calls atomic.Int32
		registry := checks.NewRegistry(map[string]checks.Runner{
			pathrule.CheckName: funcRunner(func(context.Context, facts.PRSnapshot) (checks.RunResult, error) {
				calls.Add(1)
				return checks.RunResult{}, errors.New("persistent backend fault")
			}),
		})
		e := newEnv(t, flowOptions{startQueues: true, registry: registry})
		_, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "fault twice")
		evs := e.waitEvents("fault twice settled", func(evs []eventRow) bool {
			return hasEvent(evs, facts.TypeRunRecorded) && hasEvent(evs, facts.TypeSignerSettled)
		})
		run := findEvent(evs, facts.TypeRunRecorded)
		if run.Payload["attempts"].(float64) != 2 || run.Payload["outcome"] != "error" ||
			run.Payload["error"] != "infra_fault" {
			t.Errorf("run = %v/%v/%v, want 2/error/infra_fault",
				run.Payload["attempts"], run.Payload["outcome"], run.Payload["error"])
		}
		verdict := findEvent(evs, facts.TypeVerdictRecorded)
		if verdict.Payload["kind"] != "error" {
			t.Errorf("verdict kind = %v, want error", verdict.Payload["kind"])
		}
		recorded := findEvent(evs, facts.TypeDecisionRecorded)
		if recorded.Payload["outcome"] != "held" || recorded.Payload["passes"] != false {
			t.Errorf("decision = %v, want held/false", recorded.Payload)
		}
		settled := findEvent(evs, facts.TypeSignerSettled)
		if settled.Payload["conclusion"] != "failure" {
			t.Errorf("settle conclusion = %v, want failure", settled.Payload["conclusion"])
		}
		if calls.Load() != 2 {
			t.Errorf("runner calls = %d, want 2", calls.Load())
		}
		runs := e.waitRun("failure run", head, func(runs []*gogithub.CheckRun) bool {
			return len(runs) > 0 && runs[0].GetStatus() == "completed"
		})
		if runs[len(runs)-1].GetConclusion() != "failure" {
			t.Errorf("check run conclusion = %q, want failure", runs[len(runs)-1].GetConclusion())
		}
	})
}

func TestS_22_4_ErrorNeverPasses(t *testing.T) {
	t.Run("rule error is not retried", func(t *testing.T) {
		e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
		ctx := context.Background()
		head := e.fake.Push(t, "alice", "acme", "app", "incomplete-snap", map[string]any{"docs/a.md": "a\n"}, "head")
		snap := facts.PRSnapshot{
			Repo: "app", PR: 1,
			Head: head, Base: e.baseSHA, BaseRef: "main",
			Entries:            []facts.SnapshotEntry{{Status: "added", Path: "docs/a.md"}},
			Links:              []facts.SnapshotLink{},
			Complete:           false,
			Initiators:         []int64{1},
			InitiatorsComplete: true,
		}
		in := facts.PRInput{
			Repo: "app", PR: 1, Head: snap.Head, Base: snap.Base, BaseRef: "main",
			InputHash: strings.Repeat("a", 64), Complete: false, Readable: false,
			Reasons: []string{facts.ReasonFilesTruncated},
		}
		log := flow.LiveLog(e.producer)
		tx, err := e.appPool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := log.Append(ctx, tx, e.org,
			events.Draft{Type: facts.TypePRSnapshot, Actor: "ingest", Subject: "app#1", Payload: snap},
			events.Draft{Type: facts.TypePRInput, Actor: "ingest", Subject: "app#1", Payload: in},
		); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		e.startQueues(time.Now)
		evs := e.waitEvents("rule error settled", func(evs []eventRow) bool {
			return hasEvent(evs, facts.TypeRunRecorded) && hasEvent(evs, facts.TypeSignerSettled)
		})
		// Run events include the policy/decision; find the check run event.
		var run *eventRow
		for i := range evs {
			if evs[i].Type == facts.TypeRunRecorded && evs[i].Payload["check"] == pathrule.CheckName {
				run = &evs[i]
			}
		}
		if run == nil {
			t.Fatal("missing run.recorded for rule error")
		}
		if run.Payload["attempts"].(float64) != 1 || run.Payload["outcome"] != "error" {
			t.Errorf("run attempts/outcome = %v/%v, want 1/error", run.Payload["attempts"], run.Payload["outcome"])
		}
		if findEvent(evs, facts.TypeDecisionRecorded).Payload["outcome"] != "held" {
			t.Error("rule error decision not held")
		}
	})

	for _, tc := range []struct {
		name     string
		outcome  pathrule.Outcome
		wantCode string
	}{
		{"panic", "__panic__", "check_panic"},
		{"unknown outcome", pathrule.Outcome("weird"), "invalid_outcome"},
		{"empty outcome", pathrule.Outcome(""), "invalid_outcome"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			registry := checks.NewRegistry(map[string]checks.Runner{
				pathrule.CheckName: funcRunner(func(context.Context, facts.PRSnapshot) (checks.RunResult, error) {
					calls.Add(1)
					if tc.outcome == "__panic__" {
						panic("boom")
					}
					return checks.RunResult{Outcome: tc.outcome, Output: []byte(`{"x":1}`)}, nil
				}),
			})
			e := newEnv(t, flowOptions{startQueues: true, registry: registry})
			e.createPR(map[string]any{"docs/a.md": "a\n"}, tc.name)
			evs := e.waitEvents(tc.name+" settled", func(evs []eventRow) bool {
				return hasEvent(evs, facts.TypeRunRecorded) && hasEvent(evs, facts.TypeSignerSettled)
			})
			run := findEvent(evs, facts.TypeRunRecorded)
			if run.Payload["attempts"].(float64) != 1 || run.Payload["outcome"] != "error" ||
				run.Payload["error"] != tc.wantCode {
				t.Errorf("run = %v/%v/%v, want 1/error/%s",
					run.Payload["attempts"], run.Payload["outcome"], run.Payload["error"], tc.wantCode)
			}
			if calls.Load() != 1 {
				t.Errorf("runner calls = %d, want 1", calls.Load())
			}
			if findEvent(evs, facts.TypeVerdictRecorded).Payload["kind"] != "error" {
				t.Error("verdict is not error")
			}
			if findEvent(evs, facts.TypeSignerSettled).Payload["conclusion"] != "failure" {
				t.Error("settle conclusion is not failure")
			}
		})
	}

	t.Run("unregistered check", func(t *testing.T) {
		e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
		p := policyWithChecks([]engine.Check{{ID: "future-model-check", Mode: engine.ModeRequired}})
		e.appendPolicy(p)
		e.startQueues(time.Now)
		e.createPR(map[string]any{"docs/a.md": "a\n"}, "unregistered")
		evs := e.waitEvents("unregistered settled", func(evs []eventRow) bool {
			return hasEvent(evs, facts.TypeRunRecorded) && hasEvent(evs, facts.TypeSignerSettled)
		})
		run := findEvent(evs, facts.TypeRunRecorded)
		if run.Payload["attempts"].(float64) != 1 || run.Payload["outcome"] != "error" ||
			run.Payload["error"] != "no_implementation" {
			t.Errorf("run = %v/%v/%v, want 1/error/no_implementation",
				run.Payload["attempts"], run.Payload["outcome"], run.Payload["error"])
		}
		if findEvent(evs, facts.TypeDecisionRecorded).Payload["outcome"] != "held" {
			t.Error("unregistered check decision not held")
		}
	})
}

func TestS_22_4_MissingVerdictNeverPasses(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true, runDeadline: time.Millisecond})
	pr, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "lost run")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	ctx := context.Background()
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: "acme", Repo: "app", PR: int64(pr)}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	evs := e.events()
	opened := findEvent(evs, facts.TypeDecisionOpened)
	if opened == nil {
		t.Fatal("missing decision.opened")
	}
	decisionID := opened.Subject
	if _, err := e.adminPool.Exec(ctx, `DELETE FROM public.river_job WHERE kind = $1`, flow.KindCheckRun); err != nil {
		t.Fatalf("drop lost check.run job: %v", err)
	}
	if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("Combine pending: %v", err)
	}
	evs = e.events()
	if hasEvent(evs, facts.TypeDecisionRecorded) {
		t.Fatal("decision recorded without a verdict")
	}
	if hasEvent(evs, facts.TypeSignerSettled) {
		t.Fatal("signer settled without a verdict")
	}
	if runs := e.runs(head, true); len(runs) != 0 {
		t.Fatalf("check runs posted before sweep: %d", len(runs))
	}

	deadline := time.Now().Add(10 * time.Second)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	var lostRun *eventRow
	for {
		if err := e.flowSvc.RunSweep(ctx); err != nil {
			t.Fatalf("RunSweep: %v", err)
		}
		evs = e.events()
		for i := range evs {
			if evs[i].Type == facts.TypeRunRecorded && evs[i].Payload["error"] == "run_lost" {
				lostRun = &evs[i]
				break
			}
		}
		if lostRun != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("sweep never recorded run_lost")
		}
		<-ticker.C
	}
	if lostRun.Payload["attempts"].(float64) != 1 || lostRun.Payload["outcome"] != "error" {
		t.Errorf("run_lost = %v/%v, want 1/error", lostRun.Payload["attempts"], lostRun.Payload["outcome"])
	}
	var errorVerdict bool
	for _, ev := range evs {
		if ev.Type == facts.TypeVerdictRecorded && ev.Subject == decisionID && ev.Payload["kind"] == "error" {
			errorVerdict = true
		}
	}
	if !errorVerdict {
		t.Fatal("sweep did not record an error verdict")
	}

	e.startQueues(time.Now)
	evs = e.waitEvents("run_lost settled", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeDecisionRecorded) && hasEvent(evs, facts.TypeSignerSettled)
	})
	recorded := findEvent(evs, facts.TypeDecisionRecorded)
	if recorded.Payload["outcome"] != "held" || recorded.Payload["passes"] != false {
		t.Errorf("decision after run_lost = %v, want held/false", recorded.Payload)
	}
	settled := findEvent(evs, facts.TypeSignerSettled)
	if settled.Payload["conclusion"] != "failure" {
		t.Errorf("settle conclusion after run_lost = %v, want failure", settled.Payload["conclusion"])
	}
	runs := e.waitRun("failure run after run_lost", head, func(runs []*gogithub.CheckRun) bool {
		return len(runs) > 0 && runs[0].GetStatus() == "completed"
	})
	if runs[len(runs)-1].GetConclusion() != "failure" {
		t.Errorf("check run conclusion = %q, want failure", runs[len(runs)-1].GetConclusion())
	}
}

func TestS_22_4_HoldBeatsPass(t *testing.T) {
	t.Run("deny and pass", func(t *testing.T) {
		holdBeatsPass(t, funcRunner(func(context.Context, facts.PRSnapshot) (checks.RunResult, error) {
			return checks.RunResult{Outcome: pathrule.Deny, Output: []byte(`{"outcome":"deny"}`)}, nil
		}), "held")
	})
	t.Run("error and pass", func(t *testing.T) {
		holdBeatsPass(t, funcRunner(func(context.Context, facts.PRSnapshot) (checks.RunResult, error) {
			return checks.RunResult{Outcome: pathrule.Error, Error: checks.ReasonRuleError, Output: []byte(`{"outcome":"error"}`)}, nil
		}), "held")
	})
}

func policyWithChecks(list []engine.Check) engine.Policy {
	p := engine.DefaultPolicy(list)
	p.Release.Approvers = []string{"alice"}
	p.ClassPaths = map[engine.ChangeClass][]string{engine.ClassPrivileged: {".github/workflows"}}
	p.Repos = []string{"acme/app"}
	return p
}

func holdBeatsPass(t *testing.T, first checks.Runner, wantOutcome string) {
	t.Helper()
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	registry := checks.NewRegistry(map[string]checks.Runner{
		"a-first": first,
		"b-slow": funcRunner(func(ctx context.Context, _ facts.PRSnapshot) (checks.RunResult, error) {
			select {
			case <-release:
				return checks.RunResult{Outcome: pathrule.Pass, Output: []byte(`{"outcome":"pass"}`)}, nil
			case <-ctx.Done():
				return checks.RunResult{}, ctx.Err()
			}
		}),
	})
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true, registry: registry})
	p := policyWithChecks([]engine.Check{
		{ID: "a-first", Mode: engine.ModeRequired},
		{ID: "b-slow", Mode: engine.ModeRequired},
	})
	e.appendPolicy(p)
	e.startQueues(time.Now)
	_, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "hold beats pass")
	evs := e.waitEvents("hold settled early", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeDecisionRecorded) && hasEvent(evs, facts.TypeSignerSettled)
	})
	opened := findEvent(evs, facts.TypeDecisionOpened)
	decisionID := opened.Subject
	recorded := findEvent(evs, facts.TypeDecisionRecorded)
	if recorded.Payload["outcome"] != wantOutcome || recorded.Payload["passes"] != false {
		t.Fatalf("decision = %v/%v, want %s/false", recorded.Payload["outcome"], recorded.Payload["passes"], wantOutcome)
	}
	settled := findEvent(evs, facts.TypeSignerSettled)
	if settled.Payload["conclusion"] != "failure" {
		t.Errorf("settle conclusion = %v, want failure", settled.Payload["conclusion"])
	}
	// The slow check has not recorded a verdict yet.
	for _, ev := range evs {
		if ev.Type == facts.TypeRunRecorded && ev.Payload["check"] == "b-slow" {
			t.Fatalf("b-slow recorded before decision settled: %v", ev.Payload)
		}
	}
	runs := e.waitRun("early hold failure", head, func(runs []*gogithub.CheckRun) bool {
		return len(runs) > 0 && runs[0].GetStatus() == "completed"
	})
	if runs[len(runs)-1].GetConclusion() != "failure" {
		t.Errorf("early check conclusion = %q, want failure", runs[len(runs)-1].GetConclusion())
	}

	unblock()
	e.waitEvents("outstanding verdict arrives", func(evs []eventRow) bool {
		for _, ev := range evs {
			if ev.Type == facts.TypeRunRecorded && ev.Payload["check"] == "b-slow" && ev.Payload["outcome"] == "pass" {
				return true
			}
		}
		return false
	})
	evs = e.events()
	recordedCount := 0
	settledCount := 0
	for _, ev := range evs {
		if ev.Subject == decisionID && ev.Type == facts.TypeDecisionRecorded {
			recordedCount++
			if ev.Payload["outcome"] != wantOutcome {
				t.Errorf("decision changed to %v after outstanding pass", ev.Payload["outcome"])
			}
		}
		if ev.Subject == decisionID && ev.Type == facts.TypeSignerSettled {
			settledCount++
		}
	}
	if recordedCount != 1 || settledCount != 1 {
		t.Errorf("decision.recorded=%d signer.settled=%d, want 1 each", recordedCount, settledCount)
	}
}
