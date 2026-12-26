package flow_test

import (
	"context"
	"strings"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
)

// TestS_199_10_WorkerEventsWrittenByMcWorker runs the full flow with the
// worker service and worker River client on the mc_worker role and checks the
// event writers: run/verdict by mc_worker, flow facts by mc_app, settlement by
// mc_signer.
func TestS_199_10_WorkerEventsWrittenByMcWorker(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true})
	_, head, _ := e.createPR(map[string]any{"docs/readme.md": "doc\n"}, "worker role flow")
	evs := e.waitEvents("worker role settled", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeRunRecorded) &&
			hasEvent(evs, facts.TypeVerdictRecorded) &&
			hasEvent(evs, facts.TypeDecisionRecorded) &&
			hasEvent(evs, facts.TypeSignerSettled)
	})
	opened := decisionOpenedForHead(evs, head)
	if opened == nil {
		t.Fatalf("no decision.opened for head %s", head)
	}
	for _, ev := range evs {
		switch ev.Type {
		case facts.TypeRunRecorded, facts.TypeVerdictRecorded:
			if ev.Writer != facts.WriterWorker {
				t.Errorf("%s seq %d writer = %q, want %q", ev.Type, ev.Seq, ev.Writer, facts.WriterWorker)
			}
		case facts.TypeSignerSettled:
			if ev.Writer != facts.WriterSigner {
				t.Errorf("%s seq %d writer = %q, want %q", ev.Type, ev.Seq, ev.Writer, facts.WriterSigner)
			}
		case facts.TypePolicyVersion, facts.TypePRSnapshot, facts.TypePRInput, facts.TypeDecisionOpened, facts.TypeDecisionRecorded:
			if ev.Writer != facts.WriterApp {
				t.Errorf("%s seq %d writer = %q, want %q", ev.Type, ev.Seq, ev.Writer, facts.WriterApp)
			}
		}
	}
	if got := opened.Writer; got != facts.WriterApp {
		t.Errorf("decision.opened writer = %q, want %q", got, facts.WriterApp)
	}
}

// TestS_199_10_RunLostFromServeWrittenByMcApp proves the serve-side recovery
// sweep still records run_lost verdicts as mc_app and they settle.
func TestS_199_10_RunLostFromServeWrittenByMcApp(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true, runDeadline: time.Millisecond})
	pr, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "lost run worker role")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	ctx := context.Background()
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: "acme", Repo: "app", PR: int64(pr)}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	opened := findEvent(e.events(), facts.TypeDecisionOpened)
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
	deadline := time.Now().Add(10 * time.Second)
	for {
		if err := e.flowSvc.RunSweep(ctx); err != nil {
			t.Fatalf("RunSweep: %v", err)
		}
		evs := e.events()
		found := false
		for _, ev := range evs {
			if ev.Type == facts.TypeRunRecorded && ev.Payload["error"] == "run_lost" {
				found = true
				if ev.Writer != facts.WriterApp {
					t.Errorf("run_lost run.recorded writer = %q, want %q", ev.Writer, facts.WriterApp)
				}
			}
			if ev.Type == facts.TypeVerdictRecorded && ev.Subject == decisionID && ev.Payload["kind"] == "error" {
				if ev.Writer != facts.WriterApp {
					t.Errorf("run_lost verdict.recorded writer = %q, want %q", ev.Writer, facts.WriterApp)
				}
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("sweep never recorded run_lost")
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.startQueues(time.Now)
	evs := e.waitEvents("run_lost settled", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeDecisionRecorded) && hasEvent(evs, facts.TypeSignerSettled)
	})
	recorded := findEvent(evs, facts.TypeDecisionRecorded)
	if recorded.Payload["outcome"] != "held" || recorded.Payload["passes"] != false {
		t.Errorf("decision after run_lost = %v, want held/false", recorded.Payload)
	}
	if settled := findEvent(evs, facts.TypeSignerSettled); settled.Payload["conclusion"] != "failure" {
		t.Errorf("settle conclusion after run_lost = %v, want failure", settled.Payload["conclusion"])
	}
	if runs := e.waitRun("failure run after run_lost", head, func(runs []*gogithub.CheckRun) bool { return len(runs) > 0 }); len(runs) == 0 {
		t.Error("no check runs after run_lost")
	}
}

// TestS_199_10_MixedMcAppAndMcWorkerVerdictsSettle seeds an old-style mc_app
// run/verdict for one check, lets the mc_worker role record the other check's
// run/verdict, then combines and settles the decision with both writers.
func TestS_199_10_MixedMcAppAndMcWorkerVerdictsSettle(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	p := engine.DefaultPolicy([]engine.Check{
		{ID: "ci-workflow-edits", Mode: engine.ModeRequired},
		{ID: "workflows-too", Mode: engine.ModeRequired, Rule: &engine.RuleCheck{
			Type: engine.RuleTypeProtectedPaths, Classes: []engine.ChangeClass{engine.ClassPrivileged},
		}},
	})
	p.Release.Approvers = []string{"alice"}
	p.Repos = []string{"acme/app"}
	p.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {".github/workflows"},
	}
	e.appendPolicy(p)
	pr, _, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "mixed verdict writers")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	ctx := context.Background()
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: "acme", Repo: "app", PR: int64(pr)}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	opened := findEvent(e.events(), facts.TypeDecisionOpened)
	if opened == nil {
		t.Fatal("missing decision.opened")
	}
	decisionID := opened.Subject
	inputHash, _ := opened.Payload["input_hash"].(string)
	if len(inputHash) != 64 {
		t.Fatalf("opened input_hash = %q", inputHash)
	}
	const oldCheck = "ci-workflow-edits"
	const newCheck = "workflows-too"
	runID := facts.RunID(decisionID, oldCheck, inputHash)
	if runID == "" {
		t.Fatal("RunID empty")
	}
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := events.NewLog(flow.Projectors()...).Append(ctx, tx, e.org,
		events.Draft{
			Type:    facts.TypeRunRecorded,
			Actor:   flow.ActorWorker,
			Subject: decisionID,
			Payload: facts.RunRecorded{
				Run: runID, Decision: decisionID, Check: oldCheck, InputHash: inputHash,
				Attempts: 1, Outcome: engine.VerdictPass, Output: strings.Repeat("a", 64),
			},
		},
		events.Draft{
			Type:    facts.TypeVerdictRecorded,
			Actor:   flow.ActorWorker,
			Subject: decisionID,
			Payload: engine.Verdict{Check: oldCheck, Decision: decisionID, Kind: engine.VerdictPass, At: 100, Run: runID},
		},
	); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("append old mc_app run/verdict: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	stop := startChecksOnly(t, e, 20*time.Millisecond)
	e.waitUntil("worker verdict for "+newCheck, func() bool {
		return e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2 AND writer=$3 AND convert_from(body, 'UTF8')::jsonb -> 'payload' ->> 'check' = $4`,
			facts.TypeVerdictRecorded, decisionID, facts.WriterWorker, newCheck) == 1
	})
	stop()

	if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("Combine: %v", err)
	}
	evs := e.events()
	byCheck := map[string]string{}
	for _, ev := range evs {
		if ev.Type == facts.TypeVerdictRecorded && ev.Subject == decisionID {
			check, _ := ev.Payload["check"].(string)
			byCheck[check] = ev.Writer
		}
	}
	if byCheck[oldCheck] != facts.WriterApp || byCheck[newCheck] != facts.WriterWorker {
		t.Fatalf("verdict writers = %v, want %s=mc_app %s=mc_worker", byCheck, oldCheck, newCheck)
	}
	recorded := findEvent(evs, facts.TypeDecisionRecorded)
	if recorded == nil || recorded.Payload["outcome"] != "approved" || recorded.Payload["passes"] != true {
		t.Fatalf("decision.recorded = %v, want approved/passes true", recorded)
	}
	resp := settleDecision(t, e, decisionID)
	if resp.Conclusion != "success" {
		t.Fatalf("mixed-writer settle conclusion = %q, want success", resp.Conclusion)
	}
}

// TestS_199_12_ReplayAcceptsMcWorkerEvents proves events.Replay rebuilds the
// flow projections from a log whose run/verdict rows were written by
// mc_worker.
func TestS_199_12_ReplayAcceptsMcWorkerEvents(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true})
	e.createPR(map[string]any{"docs/replay.md": "x\n"}, "replay worker events")
	e.waitEvents("decision settled", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeRunRecorded) &&
			hasEvent(evs, facts.TypeVerdictRecorded) &&
			hasEvent(evs, facts.TypeDecisionRecorded) &&
			hasEvent(evs, facts.TypeSignerSettled)
	})
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND writer=$2`, facts.TypeRunRecorded, facts.WriterWorker); n == 0 {
		t.Fatal("no mc_worker run.recorded events")
	}
	beforeRuns := e.count(`SELECT count(*) FROM public.runs`)
	beforeVerdicts := e.count(`SELECT count(*) FROM public.verdicts`)
	beforeDecisions := e.count(`SELECT count(*) FROM public.decisions`)
	if beforeRuns == 0 || beforeVerdicts == 0 || beforeDecisions == 0 {
		t.Fatalf("empty projections before replay: runs=%d verdicts=%d decisions=%d", beforeRuns, beforeVerdicts, beforeDecisions)
	}
	ctx := context.Background()
	for _, tbl := range []string{"policy_versions", "decisions", "runs", "verdicts"} {
		if _, err := e.adminPool.Exec(ctx, `TRUNCATE public.`+tbl); err != nil {
			t.Fatalf("truncate %s: %v", tbl, err)
		}
	}
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := events.Replay(ctx, tx, e.org, flow.Projectors()...); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("Replay: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.count(`SELECT count(*) FROM public.runs`); got != beforeRuns {
		t.Errorf("replayed runs = %d, want %d", got, beforeRuns)
	}
	if got := e.count(`SELECT count(*) FROM public.verdicts`); got != beforeVerdicts {
		t.Errorf("replayed verdicts = %d, want %d", got, beforeVerdicts)
	}
	if got := e.count(`SELECT count(*) FROM public.decisions`); got != beforeDecisions {
		t.Errorf("replayed decisions = %d, want %d", got, beforeDecisions)
	}
}
