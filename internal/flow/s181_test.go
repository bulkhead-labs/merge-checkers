package flow_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"
	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/flow/checkrun"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
)

func pendingStateStrings() []string {
	out := make([]string, 0, len(queue.PendingStates()))
	for _, s := range queue.PendingStates() {
		out = append(out, string(s))
	}
	sort.Strings(out)
	return out
}

func sortedStates[T ~string](in []T) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, string(s))
	}
	sort.Strings(out)
	return out
}

func discardRiverJob(t *testing.T, e *flowEnv, id int64) {
	t.Helper()
	res, err := e.adminPool.Exec(context.Background(),
		`UPDATE public.river_job SET state='discarded', finalized_at=COALESCE(finalized_at, now()) WHERE id=$1`, id)
	if err != nil {
		t.Fatalf("discard river job %d: %v", id, err)
	}
	if res.RowsAffected() != 1 {
		t.Fatalf("discard river job %d affected %d rows, want 1", id, res.RowsAffected())
	}
}

func activeJobs(t *testing.T, e *flowEnv, kind string, argsWhere string, args ...any) int {
	t.Helper()
	query := `SELECT count(*) FROM public.river_job WHERE true`
	params := []any{}
	if argsWhere != "" {
		query += " AND " + argsWhere
		params = append(params, args...)
	}
	kindPos := len(params) + 1
	statePos := len(params) + 2
	query += fmt.Sprintf(" AND kind = $%d AND state::text = ANY($%d::text[])", kindPos, statePos)
	params = append(params, kind, pendingStateStrings())
	return e.count(query, params...)
}

func runSweepConcurrent(t *testing.T, e *flowEnv, n int) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- e.flowSvc.RunSweep(context.Background())
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("RunSweep: %v", err)
		}
	}
}

func startChecksOnly(t *testing.T, e *flowEnv, retryDelay time.Duration) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	workers := river.NewWorkers()
	river.AddWorker(workers, &checkrun.Worker{Svc: e.checkSvc})
	client, err := queue.NewClient(e.workerPool, queue.Config{
		Queues:                 map[string]river.QueueConfig{queue.QueueChecks: {MaxWorkers: 1}},
		Workers:                workers,
		RetryDelay:             retryDelay,
		MaxRetryDelay:          2 * time.Second,
		FetchPollInterval:      10 * time.Millisecond,
		JobTimeout:             checkrun.MaxModelJobTimeout,
		RescueAfter:            checkrun.WorkerRescueAfter,
		LeaderElectionDisabled: true,
	})
	if err != nil {
		cancel()
		t.Fatalf("checks-only queue: %v", err)
	}
	if err := client.Start(ctx); err != nil {
		cancel()
		t.Fatalf("start checks-only queue: %v", err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer stopCancel()
			_ = client.Stop(stopCtx)
		})
	}
	t.Cleanup(stop)
	return stop
}

func TestS_181_RetryOptionsAndPendingOnlyUniqueness(t *testing.T) {
	for name, opts := range map[string]river.InsertOpts{
		"decision.open":    (flow.DecisionOpenArgs{}).InsertOpts(),
		"decision.combine": (flow.DecisionCombineArgs{}).InsertOpts(),
		"settle":           (flow.SettleArgs{}).InsertOpts(),
		"runs.sweep":       (flow.SweepArgs{}).InsertOpts(),
	} {
		if name != "runs.sweep" && (opts.MaxAttempts != flow.DefaultFlowMaxAttempts || opts.MaxAttempts <= 5) {
			t.Errorf("%s MaxAttempts = %d, want %d (>5)", name, opts.MaxAttempts, flow.DefaultFlowMaxAttempts)
		}
		if !opts.UniqueOpts.ByArgs {
			t.Errorf("%s UniqueOpts.ByArgs = false, want true", name)
		}
		if fmt.Sprint(sortedStates(opts.UniqueOpts.ByState)) != fmt.Sprint(pendingStateStrings()) {
			t.Errorf("%s UniqueOpts.ByState = %v, want pending states %v", name, sortedStates(opts.UniqueOpts.ByState), pendingStateStrings())
		}
	}
	checkOpts := (flow.CheckRunArgs{}).InsertOpts()
	if checkOpts.MaxAttempts != 2 {
		t.Errorf("check.run MaxAttempts = %d, want 2 (one infrastructure retry)", checkOpts.MaxAttempts)
	}
	if fmt.Sprint(sortedStates(checkOpts.UniqueOpts.ByState)) != fmt.Sprint(pendingStateStrings()) {
		t.Errorf("check.run UniqueOpts.ByState = %v, want pending states", sortedStates(checkOpts.UniqueOpts.ByState))
	}

	// A discarded job occupies no unique slot, so the same args can be
	// re-enqueued; while pending, duplicates coalesce.
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	ctx := context.Background()
	args := flow.DecisionOpenArgs{Org: "acme", Repo: "app", PR: 777}
	if _, err := e.producer.Insert(ctx, args, nil); err != nil {
		t.Fatalf("insert first: %v", err)
	}
	if _, err := e.producer.Insert(ctx, args, nil); err != nil {
		t.Fatalf("insert duplicate pending: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'org'=$2 AND args->>'repo'=$3 AND (args->>'pr')::bigint=$4`,
		flow.KindDecisionOpen, "acme", "app", 777); n != 1 {
		t.Fatalf("pending unique jobs = %d, want 1", n)
	}
	var id int64
	var maxAttempts int
	if err := e.adminPool.QueryRow(ctx, `SELECT id, max_attempts FROM public.river_job WHERE kind=$1 AND (args->>'pr')::bigint=$2`,
		flow.KindDecisionOpen, 777).Scan(&id, &maxAttempts); err != nil {
		t.Fatal(err)
	}
	if maxAttempts != flow.DefaultFlowMaxAttempts {
		t.Errorf("stored max_attempts = %d, want %d", maxAttempts, flow.DefaultFlowMaxAttempts)
	}
	discardRiverJob(t, e, id)
	if _, err := e.producer.Insert(ctx, args, nil); err != nil {
		t.Fatalf("reinsert after discard: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND (args->>'pr')::bigint=$2`,
		flow.KindDecisionOpen, 777); n != 2 {
		t.Fatalf("jobs after discard reinsert = %d, want 2", n)
	}
	if n := activeJobs(t, e, flow.KindDecisionOpen, `(args->>'pr')::bigint=$1`, 777); n != 1 {
		t.Fatalf("pending jobs after discard reinsert = %d, want 1", n)
	}
}

func TestS_181_LostDecisionOpenRecovery(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: false})
	pr, _, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "lost open")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	e.waitUntil("decision.open job", func() bool {
		return e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1`, flow.KindDecisionOpen) == 1
	})
	var jobID int64
	if err := e.adminPool.QueryRow(context.Background(),
		`SELECT id FROM public.river_job WHERE kind=$1`, flow.KindDecisionOpen).Scan(&jobID); err != nil {
		t.Fatal(err)
	}
	discardRiverJob(t, e, jobID)
	if n := e.count(`SELECT count(*) FROM public.decisions`); n != 0 {
		t.Fatalf("decisions before recovery = %d, want 0", n)
	}
	runSweepConcurrent(t, e, 8)
	if n := activeJobs(t, e, flow.KindDecisionOpen, `args->>'repo'=$1 AND (args->>'pr')::bigint=$2`, "app", pr); n != 1 {
		t.Fatalf("active decision.open jobs after sweep = %d, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM public.decisions`); n != 0 {
		t.Fatalf("sweep created a decision without running decision.open: %d", n)
	}
	if err := e.flowSvc.RunSweep(context.Background()); err != nil {
		t.Fatalf("second RunSweep: %v", err)
	}
	if n := activeJobs(t, e, flow.KindDecisionOpen, `args->>'repo'=$1 AND (args->>'pr')::bigint=$2`, "app", pr); n != 1 {
		t.Fatalf("active decision.open jobs after repeated sweep = %d, want 1", n)
	}

	e.startQueues(time.Now)
	evs := e.waitEvents("recovered open settled", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeDecisionOpened) && hasEvent(evs, facts.TypeDecisionRecorded) && hasEvent(evs, facts.TypeSignerSettled)
	})
	decisionID := findEvent(evs, facts.TypeDecisionOpened).Subject
	if findEvent(evs, facts.TypeSignerSettled).Payload["conclusion"] != "success" {
		t.Errorf("recovered decision conclusion = %v, want success", findEvent(evs, facts.TypeSignerSettled).Payload["conclusion"])
	}
	if runs := e.runs(evsHead(evs, decisionID), true); len(runs) != 1 || runs[0].GetConclusion() != "success" {
		t.Errorf("check runs = %d (first %v), want 1 success", len(runs), firstConclusion(runs))
	}
	beforeCounts := e.decisionEventCounts(decisionID)
	beforeRuns := len(e.runs(evsHead(evs, decisionID), true))
	beforeJobs := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1`, flow.KindDecisionOpen)
	for i := 0; i < 2; i++ {
		if err := e.flowSvc.RunSweep(context.Background()); err != nil {
			t.Fatalf("post-settle RunSweep: %v", err)
		}
	}
	if got := e.decisionEventCounts(decisionID); fmt.Sprint(got) != fmt.Sprint(beforeCounts) {
		t.Errorf("event counts after repeated sweep = %v, want %v", got, beforeCounts)
	}
	if got := len(e.runs(evsHead(evs, decisionID), true)); got != beforeRuns {
		t.Errorf("check runs after repeated sweep = %d, want %d", got, beforeRuns)
	}
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1`, flow.KindDecisionOpen); got != beforeJobs {
		t.Errorf("decision.open jobs after repeated sweep = %d, want %d", got, beforeJobs)
	}
	_ = pr
}

func evsHead(evs []eventRow, decisionID string) string {
	for _, ev := range evs {
		if ev.Type == facts.TypeDecisionOpened && ev.Subject == decisionID {
			if key, ok := ev.Payload["key"].(map[string]any); ok {
				if head, ok := key["head"].(string); ok {
					return head
				}
			}
		}
	}
	return ""
}

func firstConclusion(runs []*gogithub.CheckRun) any {
	if len(runs) == 0 {
		return nil
	}
	return runs[0].GetConclusion()
}

func (e *flowEnv) decisionEventCounts(decisionID string) map[string]int {
	e.t.Helper()
	out := map[string]int{}
	for _, ev := range e.events() {
		if ev.Subject == decisionID {
			out[ev.Type]++
		}
	}
	return out
}

func TestS_181_MissingVerdictRecoveredBySweep(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	pr, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "lost check")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	if err := e.flowSvc.Open(context.Background(), flow.DecisionOpenArgs{Org: "acme", Repo: "app", PR: int64(pr)}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	evs := e.events()
	opened := findEvent(evs, facts.TypeDecisionOpened)
	if opened == nil {
		t.Fatal("missing decision.opened")
	}
	decisionID := opened.Subject
	var jobID int64
	if err := e.adminPool.QueryRow(context.Background(),
		`SELECT id FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2 LIMIT 1`,
		flow.KindCheckRun, decisionID).Scan(&jobID); err != nil {
		t.Fatal(err)
	}
	discardRiverJob(t, e, jobID)
	runSweepConcurrent(t, e, 4)
	if n := activeJobs(t, e, flow.KindCheckRun, `args->>'decision_id'=$1`, decisionID); n != 1 {
		t.Fatalf("active check.run jobs after sweep = %d, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypeRunRecorded); n != 0 {
		t.Fatalf("run.recorded before deadline = %d, want 0 (no run_lost re-enqueue)", n)
	}
	if err := e.flowSvc.RunSweep(context.Background()); err != nil {
		t.Fatalf("second RunSweep: %v", err)
	}
	if n := activeJobs(t, e, flow.KindCheckRun, `args->>'decision_id'=$1`, decisionID); n != 1 {
		t.Fatalf("active check.run jobs after repeated sweep = %d, want 1", n)
	}

	e.startQueues(time.Now)
	evs = e.waitEvents("recovered check settled", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeRunRecorded) && hasEvent(evs, facts.TypeDecisionRecorded) && hasEvent(evs, facts.TypeSignerSettled)
	})
	run := findEvent(evs, facts.TypeRunRecorded)
	if run.Payload["outcome"] != "pass" || run.Payload["error"] != "" {
		t.Errorf("run = %v/%v, want pass/empty", run.Payload["outcome"], run.Payload["error"])
	}
	beforeEvents := e.decisionEventCounts(decisionID)
	beforeRuns := len(e.runs(head, true))
	for i := 0; i < 2; i++ {
		if err := e.flowSvc.RunSweep(context.Background()); err != nil {
			t.Fatalf("post-settle RunSweep: %v", err)
		}
	}
	if got := e.decisionEventCounts(decisionID); fmt.Sprint(got) != fmt.Sprint(beforeEvents) {
		t.Errorf("event counts after repeated sweep = %v, want %v", got, beforeEvents)
	}
	if got := len(e.runs(head, true)); got != beforeRuns || got != 1 {
		t.Errorf("check runs after repeated sweep = %d, want 1", got)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindCheckRun, decisionID); n != 2 {
		t.Errorf("check.run job rows = %d, want 2 (old discarded + completed)", n)
	}
}

func TestS_181_OpenReplayDoesNotReenqueueRecordedCheckRun(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	pr, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "open replay after verdict")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	args := flow.DecisionOpenArgs{Org: "acme", Repo: "app", PR: int64(pr)}
	if err := e.flowSvc.Open(context.Background(), args); err != nil {
		t.Fatalf("Open: %v", err)
	}
	opened := findEvent(e.events(), facts.TypeDecisionOpened)
	if opened == nil {
		t.Fatal("missing decision.opened")
	}
	decisionID := opened.Subject
	stop := startChecksOnly(t, e, 20*time.Millisecond)
	e.waitEvents("verdict recorded", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeRunRecorded) && hasEvent(evs, facts.TypeVerdictRecorded)
	})
	stop()
	// The decision is still unrecorded because combine has not run; a replayed
	// decision.open must not enqueue a redundant check.run for the recorded
	// check whose job row is already completed.
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeDecisionRecorded, decisionID); n != 0 {
		t.Fatalf("decision.recorded before replay = %d, want 0", n)
	}
	beforeJobs := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindCheckRun, decisionID)
	beforeRuns := len(e.runs(head, true))
	for i := 0; i < 2; i++ {
		if err := e.flowSvc.Open(context.Background(), args); err != nil {
			t.Fatalf("replay Open %d: %v", i+1, err)
		}
	}
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindCheckRun, decisionID); got != beforeJobs {
		t.Errorf("check.run job rows after replay Open = %d, want %d (no job for recorded check)", got, beforeJobs)
	}
	if got := len(e.runs(head, true)); got != beforeRuns {
		t.Errorf("check runs after replay Open = %d, want %d", got, beforeRuns)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeRunRecorded, decisionID); n != 1 {
		t.Errorf("run.recorded events after replay Open = %d, want 1", n)
	}
}

func TestS_181_LostCombineAndSettleRecovery(t *testing.T) {
	t.Run("lost combine after verdicts", func(t *testing.T) {
		e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
		pr, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "lost combine")
		e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
		if err := e.flowSvc.Open(context.Background(), flow.DecisionOpenArgs{Org: "acme", Repo: "app", PR: int64(pr)}); err != nil {
			t.Fatalf("Open: %v", err)
		}
		opened := findEvent(e.events(), facts.TypeDecisionOpened)
		if opened == nil {
			t.Fatal("missing decision.opened")
		}
		decisionID := opened.Subject
		stop := startChecksOnly(t, e, 20*time.Millisecond)
		e.waitEvents("verdict recorded", func(evs []eventRow) bool { return hasEvent(evs, facts.TypeVerdictRecorded) })
		e.waitUntil("combine job", func() bool {
			return e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindDecisionCombine, decisionID) == 1
		})
		stop()
		var combineID int64
		if err := e.adminPool.QueryRow(context.Background(),
			`SELECT id FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindDecisionCombine, decisionID).Scan(&combineID); err != nil {
			t.Fatal(err)
		}
		discardRiverJob(t, e, combineID)
		if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeDecisionRecorded, decisionID); n != 0 {
			t.Fatalf("decision.recorded before sweep = %d, want 0", n)
		}
		runSweepConcurrent(t, e, 4)
		if n := activeJobs(t, e, flow.KindDecisionCombine, `args->>'decision_id'=$1`, decisionID); n != 1 {
			t.Fatalf("active combine jobs after sweep = %d, want 1", n)
		}
		if err := e.flowSvc.RunSweep(context.Background()); err != nil {
			t.Fatalf("second RunSweep: %v", err)
		}
		if n := activeJobs(t, e, flow.KindDecisionCombine, `args->>'decision_id'=$1`, decisionID); n != 1 {
			t.Fatalf("active combine jobs after repeated sweep = %d, want 1", n)
		}
		e.startQueues(time.Now)
		e.waitEvents("recovered combine settled", func(evs []eventRow) bool {
			return hasEvent(evs, facts.TypeDecisionRecorded) && hasEvent(evs, facts.TypeSignerSettled)
		})
		if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeDecisionRecorded, decisionID); n != 1 {
			t.Errorf("decision.recorded = %d, want 1", n)
		}
		if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeSignerSettled, decisionID); n != 1 {
			t.Errorf("signer.settled = %d, want 1", n)
		}
		runs := e.runs(head, true)
		if len(runs) != 1 || runs[0].GetConclusion() != "success" {
			t.Errorf("check runs = %d (%v), want 1 success", len(runs), firstConclusion(runs))
		}
		for i := 0; i < 2; i++ {
			if err := e.flowSvc.RunSweep(context.Background()); err != nil {
				t.Fatalf("post-settle RunSweep: %v", err)
			}
		}
		if got := len(e.runs(head, true)); got != 1 {
			t.Errorf("check runs after repeated sweep = %d, want 1", got)
		}
		if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindDecisionCombine, decisionID); n != 2 {
			t.Errorf("combine job rows = %d, want 2 (discarded + completed)", n)
		}
	})

	t.Run("lost settle after decision.recorded", func(t *testing.T) {
		e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
		pr, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "lost settle")
		e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
		if err := e.flowSvc.Open(context.Background(), flow.DecisionOpenArgs{Org: "acme", Repo: "app", PR: int64(pr)}); err != nil {
			t.Fatalf("Open: %v", err)
		}
		opened := findEvent(e.events(), facts.TypeDecisionOpened)
		if opened == nil {
			t.Fatal("missing decision.opened")
		}
		decisionID := opened.Subject
		stop := startChecksOnly(t, e, 20*time.Millisecond)
		e.waitEvents("verdict recorded", func(evs []eventRow) bool { return hasEvent(evs, facts.TypeVerdictRecorded) })
		stop()
		if err := e.flowSvc.Combine(context.Background(), flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
			t.Fatalf("Combine: %v", err)
		}
		var settleID int64
		if err := e.adminPool.QueryRow(context.Background(),
			`SELECT id FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindSettle, decisionID).Scan(&settleID); err != nil {
			t.Fatal(err)
		}
		discardRiverJob(t, e, settleID)
		if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeSignerSettled, decisionID); n != 0 {
			t.Fatalf("signer.settled before sweep = %d, want 0", n)
		}
		runSweepConcurrent(t, e, 4)
		if n := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1 AND args->>'passes'='true'`, decisionID); n != 1 {
			t.Fatalf("active settle jobs after sweep = %d, want 1", n)
		}
		// The fixture's decision is approved (passes=true); recover the same
		// passes discriminator.
		if n := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1`, decisionID); n != 1 {
			t.Fatalf("active settle jobs (any passes) after sweep = %d, want 1", n)
		}
		if err := e.flowSvc.RunSweep(context.Background()); err != nil {
			t.Fatalf("second RunSweep: %v", err)
		}
		if n := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1`, decisionID); n != 1 {
			t.Fatalf("active settle jobs after repeated sweep = %d, want 1", n)
		}
		e.startQueues(time.Now)
		e.waitEvents("recovered settle", func(evs []eventRow) bool {
			return hasEvent(evs, facts.TypeSignerSettled) && hasEvent(evs, facts.TypeDecisionRecorded)
		})
		if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeSignerSettled, decisionID); n != 1 {
			t.Errorf("signer.settled = %d, want 1", n)
		}
		runs := e.runs(head, true)
		if len(runs) != 1 || runs[0].GetConclusion() != "success" {
			t.Errorf("check runs = %d (%v), want 1 success", len(runs), firstConclusion(runs))
		}
		for i := 0; i < 2; i++ {
			if err := e.flowSvc.RunSweep(context.Background()); err != nil {
				t.Fatalf("post-settle RunSweep: %v", err)
			}
		}
		if got := len(e.runs(head, true)); got != 1 {
			t.Errorf("check runs after repeated sweep = %d, want 1", got)
		}
		if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindSettle, decisionID); n != 2 {
			t.Errorf("settle job rows = %d, want 2 (discarded + completed)", n)
		}
	})
}

func TestS_181_LostReleaseCombineRecovery(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true})
	people := seedFlowKeyPeople(t, e, 1)
	flowSeedPersonPolicy(t, e, people, nil)
	pr, head, _ := createWorkflowPR(t, e, "lost release combine")
	seen := map[string]bool{}
	decisionID, _ := waitHeldSettle(t, e, 1, seen)
	d := loadFlowDecision(t, e, decisionID)
	now := time.Now().UTC()
	signedAt := time.Unix(now.Unix(), 0).UTC()
	nonce, err := release.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	_, action := seedFlowReleaseRequest(t, e, d, nonce, signedAt.Unix()+3600, now)
	seedFlowReleaseApproval(t, e, people[0], action, signedAt)
	evs := e.events()
	var releaseSeq int64
	for _, ev := range evs {
		if ev.Type == facts.TypeReleaseRecorded && ev.Subject == decisionID && ev.Seq > releaseSeq {
			releaseSeq = ev.Seq
		}
	}
	if releaseSeq == 0 {
		t.Fatal("missing release.recorded event")
	}
	// Reproduce the approval's combine job having exhausted its attempts and
	// been discarded, with no decision.recorded passes=true yet.
	argsRaw, err := json.Marshal(flow.DecisionCombineArgs{
		Org: e.org, DecisionID: decisionID, Trigger: fmt.Sprintf("release:%d", releaseSeq),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.adminPool.Exec(context.Background(), `
		INSERT INTO public.river_job (state, attempt, max_attempts, finalized_at, args, kind, queue)
		VALUES ('discarded', $1, $2, now(), $3::jsonb, $4, $5)`,
		20, flow.DefaultFlowMaxAttempts, string(argsRaw), flow.KindDecisionCombine, queue.QueueDecide); err != nil {
		t.Fatalf("insert discarded release combine: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2 AND (convert_from(body, 'UTF8') LIKE '%"passes":true%')`, facts.TypeDecisionRecorded, decisionID); n != 0 {
		t.Fatalf("released decision.recorded before sweep = %d, want 0", n)
	}
	runSweepConcurrent(t, e, 4)
	e.waitEvents("release combine recovered", func(evs []eventRow) bool {
		var recordedPass, settledSuccess int
		for _, ev := range evs {
			if ev.Subject != decisionID {
				continue
			}
			if ev.Type == facts.TypeDecisionRecorded && ev.Payload["passes"] == true {
				recordedPass++
			}
			if ev.Type == facts.TypeSignerSettled && ev.Payload["conclusion"] == "success" {
				settledSuccess++
			}
		}
		return recordedPass == 1 && settledSuccess == 1
	})
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeDecisionRecorded, decisionID); n != 2 {
		t.Errorf("decision.recorded = %d, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeSignerSettled, decisionID); n != 2 {
		t.Errorf("signer.settled = %d, want 2 (failure + success)", n)
	}
	runs := e.runs(head, true)
	var failures, successes int
	for _, r := range runs {
		switch r.GetConclusion() {
		case "failure":
			failures++
		case "success":
			successes++
		}
	}
	if failures != 1 || successes != 1 || len(runs) != 2 {
		t.Errorf("check runs failure/success/total = %d/%d/%d, want 1/1/2", failures, successes, len(runs))
	}
	if _, _, err := e.merge("alice", pr); err != nil {
		t.Fatalf("merge after recovered release refused: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := e.flowSvc.RunSweep(context.Background()); err != nil {
			t.Fatalf("post-release RunSweep: %v", err)
		}
	}
	if got := len(e.runs(head, true)); got != 2 {
		t.Errorf("check runs after repeated sweep = %d, want 2", got)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeSignerSettled, decisionID); n != 2 {
		t.Errorf("signer.settled after repeated sweep = %d, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2 AND args->>'trigger'=$3`,
		flow.KindDecisionCombine, decisionID, fmt.Sprintf("recover:release:%d", releaseSeq)); n != 1 {
		t.Errorf("recovery combine rows = %d, want 1", n)
	}
}

func TestS_181_ReleaseFlipAcross30sSignerOutage(t *testing.T) {
	e := newEnv(t, flowOptions{
		startQueues:   false,
		retryDelay:    250 * time.Millisecond,
		maxRetryDelay: 2 * time.Second,
	})
	people := seedFlowKeyPeople(t, e, 1)
	flowSeedPersonPolicy(t, e, people, nil)
	pr, head, _ := createWorkflowPR(t, e, "30s outage release")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	e.startQueues(time.Now)
	seen := map[string]bool{}
	decisionID, _ := waitHeldSettle(t, e, 1, seen)
	d := loadFlowDecision(t, e, decisionID)

	e.signerDown.Store(true)
	now := time.Now().UTC()
	signedAt := time.Unix(now.Unix(), 0).UTC()
	nonce, err := release.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	_, action := seedFlowReleaseRequest(t, e, d, nonce, signedAt.Unix()+3600, now)
	seedFlowReleaseApproval(t, e, people[0], action, signedAt)
	if err := e.flowSvc.Combine(context.Background(), flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("Combine: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2 AND (convert_from(body, 'UTF8') LIKE '%"passes":true%')`,
		facts.TypeDecisionRecorded, decisionID); n != 1 {
		t.Fatalf("released decision.recorded = %d, want 1", n)
	}

	start := time.Now()
	time.Sleep(5 * time.Second)
	// The recovery sweep also runs during the outage and must not duplicate the
	// still-pending settle job or disturb its retry schedule.
	if err := e.flowSvc.RunSweep(context.Background()); err != nil {
		t.Fatalf("RunSweep during outage: %v", err)
	}
	if n := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1 AND args->>'passes'='true'`, decisionID); n != 1 {
		t.Errorf("active settle jobs after mid-outage sweep = %d, want 1", n)
	}
	if remaining := 11*time.Second - time.Since(start); remaining > 0 {
		time.Sleep(remaining)
	}
	var attempt int
	var state string
	if err := e.adminPool.QueryRow(context.Background(), `
		SELECT attempt, state::text FROM public.river_job
		WHERE kind=$1 AND args->>'decision_id'=$2 AND args->>'passes'='true'
		ORDER BY id DESC LIMIT 1`, flow.KindSettle, decisionID).Scan(&attempt, &state); err != nil {
		t.Fatalf("read settle job during outage: %v", err)
	}
	if attempt < 6 {
		t.Errorf("settle attempt after 11s outage = %d, want >=6 (exponential retries, not 5 fixed attempts)", attempt)
	}
	if state == "discarded" || state == "completed" || state == "cancelled" {
		t.Errorf("settle job state after 11s outage = %q, want pending/retryable/scheduled/running", state)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2 AND (convert_from(body, 'UTF8') LIKE '%"conclusion":"success"%')`,
		facts.TypeSignerSettled, decisionID); n != 0 {
		t.Fatalf("signer.settled success during outage = %d, want 0", n)
	}
	if remaining := 30*time.Second - time.Since(start); remaining > 0 {
		time.Sleep(remaining)
	}

	e.signerDown.Store(false)
	evs := e.waitEvents("release settled after 30s outage", func(evs []eventRow) bool {
		for _, ev := range evs {
			if ev.Subject == decisionID && ev.Type == facts.TypeSignerSettled && ev.Payload["conclusion"] == "success" {
				return true
			}
		}
		return false
	})
	var successSettled int
	for _, ev := range evs {
		if ev.Subject == decisionID && ev.Type == facts.TypeSignerSettled && ev.Payload["conclusion"] == "success" {
			successSettled++
		}
	}
	if successSettled != 1 {
		t.Errorf("success signer.settled = %d, want 1", successSettled)
	}
	runs := e.waitRun("released success check", head, func(runs []*gogithub.CheckRun) bool {
		for _, r := range runs {
			if r.GetName() == checkname.ContextFor("main") && r.GetConclusion() == "success" && titleMatches(r.GetOutput().GetTitle(), "Released") {
				return true
			}
		}
		return false
	})
	var failures, successes int
	for _, r := range runs {
		if r.GetName() != checkname.ContextFor("main") {
			continue
		}
		switch r.GetConclusion() {
		case "failure":
			failures++
		case "success":
			successes++
		}
	}
	if failures != 1 || successes != 1 || len(runs) != 2 {
		t.Errorf("check runs failure/success/total = %d/%d/%d, want 1/1/2", failures, successes, len(runs))
	}
	time.Sleep(1 * time.Second)
	if got := len(e.runs(head, true)); got != 2 {
		t.Errorf("check runs after settle stabilization = %d, want 2 (no duplicate success)", got)
	}
	for i := 0; i < 2; i++ {
		if err := e.flowSvc.RunSweep(context.Background()); err != nil {
			t.Fatalf("post-outage RunSweep: %v", err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if got := len(e.runs(head, true)); got != 2 {
		t.Errorf("check runs after post-outage sweeps = %d, want 2", got)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeSignerSettled, decisionID); n != 2 {
		t.Errorf("signer.settled total = %d, want 2 (failure + success)", n)
	}
	if _, _, err := e.merge("alice", pr); err != nil {
		t.Fatalf("merge after recovered release refused: %v", err)
	}
}

func decisionIDForPR(t *testing.T, e *flowEnv, pr int) string {
	t.Helper()
	var id string
	if err := e.adminPool.QueryRow(context.Background(), `
		SELECT decision_id FROM public.decisions
		WHERE org_id = $1 AND repo = $2 AND pr = $3
		ORDER BY opened_seq DESC LIMIT 1`, e.org, e.repo, pr).Scan(&id); err != nil {
		t.Fatalf("decision for PR %d: %v", pr, err)
	}
	return id
}

// TestS_181_SupersededDecisionsAreNotReenqueued proves that repeated sweeps do
// not grow jobs for decisions whose policy, head or base is no longer current.
func TestS_181_SupersededDecisionsAreNotReenqueued(t *testing.T) {
	ctx := context.Background()

	t.Run("superseded unrecorded decision with all verdicts", func(t *testing.T) {
		e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
		pr, _, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "superseded unrecorded")
		e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
		if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
			t.Fatalf("Open: %v", err)
		}
		decisionID := decisionIDForPR(t, e, pr)
		stop := startChecksOnly(t, e, 20*time.Millisecond)
		e.waitUntil("combine job after verdict", func() bool {
			return e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`,
				flow.KindDecisionCombine, decisionID) == 1
		})
		stop()
		var combineID int64
		if err := e.adminPool.QueryRow(ctx, `SELECT id FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`,
			flow.KindDecisionCombine, decisionID).Scan(&combineID); err != nil {
			t.Fatal(err)
		}
		// Supersede the decision by appending a new policy, then let combine
		// observe stale facts (it records nothing and completes).
		e.appendPolicy(policyWithApprovers("alice", "bob"))
		if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
			t.Fatalf("Combine stale: %v", err)
		}
		if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeDecisionRecorded, decisionID); n != 0 {
			t.Fatalf("stale decision.recorded = %d, want 0", n)
		}
		discardRiverJob(t, e, combineID)
		before := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindDecisionCombine, decisionID)
		for i := 0; i < 5; i++ {
			if err := e.flowSvc.RunSweep(ctx); err != nil {
				t.Fatalf("sweep %d: %v", i+1, err)
			}
		}
		if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindDecisionCombine, decisionID); got != before {
			t.Errorf("combine job rows after 5 sweeps = %d, want %d (no jobs for superseded decision)", got, before)
		}
		if got := activeJobs(t, e, flow.KindDecisionCombine, `args->>'decision_id'=$1`, decisionID); got != 0 {
			t.Errorf("active combine jobs for superseded decision = %d, want 0", got)
		}
	})

	t.Run("superseded unrecorded decision missing check", func(t *testing.T) {
		e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
		pr, _, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "superseded missing check")
		e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
		if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
			t.Fatalf("Open: %v", err)
		}
		decisionID := decisionIDForPR(t, e, pr)
		var checkID int64
		if err := e.adminPool.QueryRow(ctx, `SELECT id FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2 LIMIT 1`,
			flow.KindCheckRun, decisionID).Scan(&checkID); err != nil {
			t.Fatal(err)
		}
		discardRiverJob(t, e, checkID)
		e.appendPolicy(policyWithApprovers("alice", "bob"))
		before := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindCheckRun, decisionID)
		for i := 0; i < 5; i++ {
			if err := e.flowSvc.RunSweep(ctx); err != nil {
				t.Fatalf("sweep %d: %v", i+1, err)
			}
		}
		if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindCheckRun, decisionID); got != before {
			t.Errorf("check.run job rows after 5 sweeps = %d, want %d (no jobs for superseded decision)", got, before)
		}
	})

	t.Run("superseded recorded unsettled decision", func(t *testing.T) {
		e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
		pr, _, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "superseded recorded")
		e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
		if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
			t.Fatalf("Open: %v", err)
		}
		decisionID := decisionIDForPR(t, e, pr)
		stop := startChecksOnly(t, e, 20*time.Millisecond)
		e.waitUntil("verdict recorded", func() bool {
			return e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeVerdictRecorded, decisionID) > 0
		})
		stop()
		if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
			t.Fatalf("Combine: %v", err)
		}
		if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeDecisionRecorded, decisionID); n != 1 {
			t.Fatalf("decision.recorded = %d, want 1", n)
		}
		var settleID int64
		if err := e.adminPool.QueryRow(ctx, `SELECT id FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`,
			flow.KindSettle, decisionID).Scan(&settleID); err != nil {
			t.Fatal(err)
		}
		discardRiverJob(t, e, settleID)
		// Supersede the recorded decision with a new policy. The signer would
		// answer 409 for it and never append signer.settled; sweeps must leave
		// it alone rather than enqueue settle every minute forever.
		e.appendPolicy(policyWithApprovers("alice", "bob"))
		before := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindSettle, decisionID)
		for i := 0; i < 5; i++ {
			if err := e.flowSvc.RunSweep(ctx); err != nil {
				t.Fatalf("sweep %d: %v", i+1, err)
			}
		}
		if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindSettle, decisionID); got != before {
			t.Errorf("settle job rows after 5 sweeps = %d, want %d (no jobs for superseded decision)", got, before)
		}
		if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1`, decisionID); got != 0 {
			t.Errorf("active settle jobs for superseded decision = %d, want 0", got)
		}
	})
}

// TestS_181_SupersededDecisionsDoNotStarveLiveRecovery mixes a superseded
// recorded decision with a current one whose settle job was lost. Sweeps must
// recover the live settle while adding nothing for the superseded decision.
func TestS_181_SupersededDecisionsDoNotStarveLiveRecovery(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})

	recordDecision := func(pr int, title string) string {
		t.Helper()
		e.waitEvents("pr input for "+title, func(evs []eventRow) bool {
			for _, ev := range evs {
				if ev.Type == facts.TypePRInput {
					if payload, ok := ev.Payload["pr"].(float64); ok && int(payload) == pr {
						return true
					}
				}
			}
			return false
		})
		if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
			t.Fatalf("Open %s: %v", title, err)
		}
		decisionID := decisionIDForPR(t, e, pr)
		stop := startChecksOnly(t, e, 20*time.Millisecond)
		e.waitUntil("verdict for "+title, func() bool {
			return e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeVerdictRecorded, decisionID) > 0
		})
		stop()
		if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
			t.Fatalf("Combine %s: %v", title, err)
		}
		var settleID int64
		if err := e.adminPool.QueryRow(ctx, `SELECT id FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`,
			flow.KindSettle, decisionID).Scan(&settleID); err != nil {
			t.Fatalf("settle job for %s: %v", title, err)
		}
		discardRiverJob(t, e, settleID)
		return decisionID
	}

	pr1, _, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "superseded starve")
	staleID := recordDecision(pr1, "stale")
	e.appendPolicy(policyWithApprovers("alice", "bob"))

	pr2, _, _ := e.createPR(map[string]any{"docs/b.md": "b\n"}, "live starve")
	liveID := recordDecision(pr2, "live")

	staleBefore := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindSettle, staleID)
	liveBefore := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindSettle, liveID)
	for i := 0; i < 5; i++ {
		if err := e.flowSvc.RunSweep(ctx); err != nil {
			t.Fatalf("sweep %d: %v", i+1, err)
		}
	}
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindSettle, staleID); got != staleBefore {
		t.Errorf("stale settle job rows after sweeps = %d, want %d", got, staleBefore)
	}
	if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1`, liveID); got != 1 {
		t.Errorf("live active settle jobs after sweeps = %d, want 1 (recovered once)", got)
	}
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindSettle, liveID); got != liveBefore+1 {
		t.Errorf("live settle job rows after 5 sweeps = %d, want %d (one recovery enqueue)", got, liveBefore+1)
	}
}

// TestS_181_SweepDoesNotOpenMergedPRAfterPolicyChange covers B2: after a PR is
// merged and a new policy is appended, sweeps must not reopen the PR or post
// new checks/events.
func TestS_181_SweepDoesNotOpenMergedPRAfterPolicyChange(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, flowOptions{startQueues: true})
	pr, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "merged policy change")
	e.waitEvents("settled", func(evs []eventRow) bool { return hasEvent(evs, facts.TypeSignerSettled) })
	e.waitRun("success check", head, func(runs []*gogithub.CheckRun) bool {
		for _, r := range runs {
			if r.GetName() == checkname.ContextFor("main") && r.GetConclusion() == "success" {
				return true
			}
		}
		return false
	})
	if _, _, err := e.merge("alice", pr); err != nil {
		t.Fatalf("merge: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM public.decisions WHERE repo=$1 AND pr=$2`, e.repo, pr); n != 1 {
		t.Fatalf("decisions after merge = %d, want 1", n)
	}
	decisionsBefore := e.count(`SELECT count(*) FROM public.decisions`)
	openedBefore := e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypeDecisionOpened)
	runsRecordedBefore := e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypeRunRecorded)
	settledBefore := e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypeSignerSettled)
	checkRunsBefore := len(e.runs(head, true))
	openJobsBefore := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1`, flow.KindDecisionOpen)
	checkJobsBefore := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1`, flow.KindCheckRun)

	e.appendPolicy(policyWithApprovers("alice", "bob"))
	for i := 0; i < 3; i++ {
		if err := e.flowSvc.RunSweep(ctx); err != nil {
			t.Fatalf("sweep %d: %v", i+1, err)
		}
	}
	// Give any wrongly enqueued recovery job time to run before asserting.
	time.Sleep(500 * time.Millisecond)
	if got := e.count(`SELECT count(*) FROM public.decisions`); got != decisionsBefore {
		t.Errorf("decisions after policy change + sweeps = %d, want %d", got, decisionsBefore)
	}
	if got := e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypeDecisionOpened); got != openedBefore {
		t.Errorf("decision.opened events after sweeps = %d, want %d", got, openedBefore)
	}
	if got := e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypeRunRecorded); got != runsRecordedBefore {
		t.Errorf("run.recorded events after sweeps = %d, want %d", got, runsRecordedBefore)
	}
	if got := e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypeSignerSettled); got != settledBefore {
		t.Errorf("signer.settled events after sweeps = %d, want %d", got, settledBefore)
	}
	if got := len(e.runs(head, true)); got != checkRunsBefore || got != 1 {
		t.Errorf("check runs after sweeps = %d, want 1", got)
	}
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1`, flow.KindDecisionOpen); got != openJobsBefore {
		t.Errorf("decision.open job rows after sweeps = %d, want %d (sweep must not enqueue)", got, openJobsBefore)
	}
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1`, flow.KindCheckRun); got != checkJobsBefore {
		t.Errorf("check.run job rows after sweeps = %d, want %d", got, checkJobsBefore)
	}
}

// TestS_181_SweepSkipsStalePolicyInputUntilReconciler covers B2 on an open PR:
// sweeps and decision.open must not act on a pr.input built for an old policy;
// after the reconciler re-ingests for the new policy the decision opens with
// the new input hash, policy hash and one check run.
func TestS_181_SweepSkipsStalePolicyInputUntilReconciler(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	pr, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "open stale policy input")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	var openID int64
	if err := e.adminPool.QueryRow(ctx, `SELECT id FROM public.river_job WHERE kind=$1 AND (args->>'pr')::bigint=$2`,
		flow.KindDecisionOpen, pr).Scan(&openID); err != nil {
		t.Fatalf("decision.open job: %v", err)
	}
	discardRiverJob(t, e, openID)
	openJobsBefore := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1`, flow.KindDecisionOpen)

	newHash := e.appendPolicy(policyWithApprovers("alice", "bob"))
	for i := 0; i < 3; i++ {
		if err := e.flowSvc.RunSweep(ctx); err != nil {
			t.Fatalf("sweep %d: %v", i+1, err)
		}
	}
	// A direct decision.open on the stale-policy input must also record nothing.
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open on stale input: %v", err)
	}
	if got := e.count(`SELECT count(*) FROM public.decisions`); got != 0 {
		t.Errorf("decisions after stale-policy sweeps/open = %d, want 0", got)
	}
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1`, flow.KindDecisionOpen); got != openJobsBefore {
		t.Errorf("decision.open job rows after stale-policy sweeps = %d, want %d", got, openJobsBefore)
	}
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1`, flow.KindCheckRun); got != 0 {
		t.Errorf("check.run job rows after stale-policy sweeps = %d, want 0", got)
	}
	if got := len(e.runs(head, true)); got != 0 {
		t.Errorf("check runs after stale-policy sweeps = %d, want 0", got)
	}

	// Reconciler re-ingests the open PR for the new policy, which appends a new
	// pr.input and enqueues decision.open; the sweep recovers it if discarded.
	if err := e.ingestSvc.IngestPR(ctx, "acme/app", int64(pr)); err != nil {
		t.Fatalf("re-ingest after policy change: %v", err)
	}
	var inputHash string
	if err := e.adminPool.QueryRow(ctx, `
		SELECT (convert_from(body, 'UTF8')::jsonb -> 'payload' ->> 'input_hash')
		FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3 ORDER BY seq DESC LIMIT 1`,
		e.org, facts.TypePRInput, fmt.Sprintf("%s#%d", e.repo, pr)).Scan(&inputHash); err != nil {
		t.Fatalf("latest input hash: %v", err)
	}
	if inputHash == "" {
		t.Fatal("latest input hash is empty")
	}
	var openJobAfterIngest int64
	if err := e.adminPool.QueryRow(ctx, `
		SELECT id FROM public.river_job WHERE kind=$1 AND (args->>'pr')::bigint=$2 ORDER BY id DESC LIMIT 1`,
		flow.KindDecisionOpen, pr).Scan(&openJobAfterIngest); err != nil {
		t.Fatalf("decision.open after ingest: %v", err)
	}
	discardRiverJob(t, e, openJobAfterIngest)
	if err := e.flowSvc.RunSweep(ctx); err != nil {
		t.Fatalf("recovery sweep after reconcile: %v", err)
	}
	if got := activeJobs(t, e, flow.KindDecisionOpen, `(args->>'pr')::bigint=$1`, pr); got != 1 {
		t.Fatalf("active decision.open jobs after reconcile sweep = %d, want 1", got)
	}
	e.startQueues(time.Now)
	evs := e.waitEvents("decision opened and settled after reconcile", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeDecisionOpened) && hasEvent(evs, facts.TypeDecisionRecorded) && hasEvent(evs, facts.TypeSignerSettled)
	})
	opened := findEvent(evs, facts.TypeDecisionOpened)
	if opened == nil {
		t.Fatal("missing decision.opened")
	}
	key := opened.Payload["key"].(map[string]any)
	if key["policy_hash"] != newHash {
		t.Errorf("decision policy_hash = %v, want %s", key["policy_hash"], newHash)
	}
	if opened.Payload["input_hash"] != inputHash {
		t.Errorf("decision input_hash = %v, want %s (input built for new policy)", opened.Payload["input_hash"], inputHash)
	}
	// The manifest for the new input hash carries the new policy hash.
	d, err := blob.ParseDigest(inputHash)
	if err != nil {
		t.Fatalf("parse input hash: %v", err)
	}
	raw, err := e.blobs.Get(ctx, e.org, d)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	manifest, err := prinput.DecodeManifest(raw)
	if err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.PolicyHash != newHash {
		t.Errorf("manifest policy_hash = %s, want %s", manifest.PolicyHash, newHash)
	}
	if n := e.count(`SELECT count(*) FROM public.decisions WHERE repo=$1 AND pr=$2`, e.repo, pr); n != 1 {
		t.Errorf("decisions after reconcile = %d, want 1", n)
	}
	if runs := e.runs(head, true); len(runs) != 1 || runs[0].GetConclusion() != "success" {
		t.Errorf("check runs = %d (%v), want 1 success", len(runs), firstConclusion(runs))
	}
}

// TestS_181_SettleRecoveryUsesLatestSettlement covers N1: an earlier matching
// settlement must not hide a later settlement with the other passes value.
func TestS_181_SettleRecoveryUsesLatestSettlement(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	pr, _, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "latest settlement")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	decisionID := decisionIDForPR(t, e, pr)
	stop := startChecksOnly(t, e, 20*time.Millisecond)
	e.waitUntil("verdict recorded", func() bool {
		return e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeVerdictRecorded, decisionID) > 0
	})
	stop()
	if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("Combine: %v", err)
	}
	var settleID int64
	if err := e.adminPool.QueryRow(ctx, `SELECT id FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`,
		flow.KindSettle, decisionID).Scan(&settleID); err != nil {
		t.Fatal(err)
	}
	discardRiverJob(t, e, settleID)

	// Append an earlier matching (passes=true) settlement and a later
	// fail-closed (passes=false) settlement written by the signer role.
	tx, err := e.signerPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := events.NewLog().Append(ctx, tx, e.org,
		events.Draft{Type: facts.TypeSignerSettled, Actor: "signer", Subject: decisionID,
			Payload: map[string]any{"decision_id": decisionID, "passes": true, "conclusion": "success"}},
		events.Draft{Type: facts.TypeSignerSettled, Actor: "signer", Subject: decisionID,
			Payload: map[string]any{"decision_id": decisionID, "passes": false, "conclusion": "failure"}},
	); err != nil {
		t.Fatalf("append settlements: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.flowSvc.RunSweep(ctx); err != nil {
		t.Fatalf("RunSweep: %v", err)
	}
	if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1 AND args->>'passes'='true'`, decisionID); got != 1 {
		t.Errorf("active settle jobs after sweep with latest settlement mismatch = %d, want 1", got)
	}
	if err := e.flowSvc.RunSweep(ctx); err != nil {
		t.Fatalf("second RunSweep: %v", err)
	}
	if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1 AND args->>'passes'='true'`, decisionID); got != 1 {
		t.Errorf("active settle jobs after repeated sweep = %d, want 1", got)
	}
}

// TestS_181_OpenBurstOnFourConnectionPool covers B5: a burst of decision.open
// jobs on a 4-connection pool must not deadlock by taking a second connection
// for the manifest blob while holding the org head lock. Real River workers
// process 12 opens on a MaxConns=4 app pool and all decisions must open
// quickly (the old second-connection read stalled until the 1-minute job
// timeout).
func TestS_181_OpenBurstOnFourConnectionPool(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true, appMaxConns: 4})
	const prs = 12
	for i := 0; i < prs; i++ {
		e.createPR(map[string]any{fmt.Sprintf("docs/burst-%d.md", i): "a\n"}, fmt.Sprintf("burst %d", i))
	}
	e.waitEvents("all pr inputs", func(evs []eventRow) bool {
		n := 0
		for _, ev := range evs {
			if ev.Type == facts.TypePRInput {
				n++
			}
		}
		return n == prs
	})
	e.waitUntil("queued decision.open jobs", func() bool {
		return e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND state::text = ANY($2::text[])`,
			flow.KindDecisionOpen, pendingStateStrings()) == prs
	})

	queueCtx, cancel := context.WithCancel(ctx)
	workers := river.NewWorkers()
	river.AddWorker(workers, &flow.OpenWorker{Svc: e.flowSvc})
	client, err := queue.NewClient(e.appPool, queue.Config{
		Queues:            map[string]river.QueueConfig{queue.QueueDecide: {MaxWorkers: 4}},
		Workers:           workers,
		RetryDelay:        20 * time.Millisecond,
		MaxRetryDelay:     100 * time.Millisecond,
		FetchPollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		cancel()
		t.Fatalf("decide queue: %v", err)
	}
	if err := client.Start(queueCtx); err != nil {
		cancel()
		t.Fatalf("start decide queue: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = client.Stop(stopCtx)
	})

	start := time.Now()
	deadline := start.Add(15 * time.Second)
	for {
		opened := e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypeDecisionOpened)
		if opened == prs {
			break
		}
		if time.Now().After(deadline) {
			active := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND state::text = ANY($2::text[])`,
				flow.KindDecisionOpen, pendingStateStrings())
			t.Fatalf("opened decisions = %d/%d after %s (active decision.open jobs %d): decision.open stalled on the 4-connection pool", opened, prs, time.Since(start), active)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("opening %d decisions on a 4-connection pool took %s, want well under 10s", prs, elapsed)
	}
	if n := e.count(`SELECT count(*) FROM public.decisions`); n != prs {
		t.Errorf("decisions = %d, want %d", n, prs)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND state='completed'`, flow.KindDecisionOpen); n != prs {
		t.Errorf("completed decision.open jobs = %d, want %d", n, prs)
	}
}

// TestS_181_ExpiredReleaseDoesNotReenqueueSettle covers N1: a release that
// expires before its settle runs makes the signer record a held settlement for
// a decision.recorded that still has passes=true. The sweep must not enqueue
// settle for it every minute because recomputing from current facts can no
// longer produce passes=true.
func TestS_181_ExpiredReleaseDoesNotReenqueueSettle(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, flowOptions{startQueues: false})
	people := seedFlowKeyPeople(t, e, 1)
	flowSeedPersonPolicy(t, e, people, nil)
	pr, head, _ := createWorkflowPR(t, e, "expired release before settle")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	decisionID := decisionIDForPR(t, e, pr)
	stop := startChecksOnly(t, e, 20*time.Millisecond)
	e.waitUntil("verdict recorded", func() bool {
		return e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeVerdictRecorded, decisionID) > 0
	})
	stop()
	if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("held Combine: %v", err)
	}
	d := loadFlowDecision(t, e, decisionID)
	settleReq := signer.SettleRequest{
		Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef,
		PolicyHash: d.PolicyHash, DecisionID: d.ID,
	}
	if _, err := e.signerClient.Settle(ctx, settleReq); err != nil {
		t.Fatalf("held settle: %v", err)
	}

	now := time.Now().UTC()
	signedAt := time.Unix(now.Unix(), 0).UTC()
	nonce, err := release.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	expires := signedAt.Unix() + 3
	_, action := seedFlowReleaseRequest(t, e, d, nonce, expires, now)
	seedFlowReleaseApproval(t, e, people[0], action, signedAt)
	if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("release Combine: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2 AND (convert_from(body, 'UTF8') LIKE '%"passes":true%')`,
		facts.TypeDecisionRecorded, decisionID); n != 1 {
		t.Fatalf("released decision.recorded = %d, want 1", n)
	}
	var settleID int64
	if err := e.adminPool.QueryRow(ctx, `SELECT id FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2 AND args->>'passes'='true'`,
		flow.KindSettle, decisionID).Scan(&settleID); err != nil {
		t.Fatalf("released settle job: %v", err)
	}
	// The release expires before that settle job runs.
	discardRiverJob(t, e, settleID)
	if wait := time.Until(time.Unix(expires+1, 0)); wait > 0 {
		time.Sleep(wait)
	}
	// A late settle now records the held (failure) settlement for the still
	// passes=true decision.recorded.
	if _, err := e.signerClient.Settle(ctx, settleReq); err != nil {
		t.Fatalf("late settle: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeSignerSettled, decisionID); n != 2 {
		t.Fatalf("signer.settled = %d, want 2 (held + late held)", n)
	}
	if n := len(e.runs(head, true)); n != 2 {
		t.Fatalf("check runs = %d, want 2 (no success)", n)
	}

	settleJobsBefore := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindSettle, decisionID)
	eventsBefore := e.decisionEventCounts(decisionID)
	runsBefore := len(e.runs(head, true))
	for i := 0; i < 5; i++ {
		if err := e.flowSvc.RunSweep(ctx); err != nil {
			t.Fatalf("sweep %d: %v", i+1, err)
		}
	}
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindSettle, decisionID); got != settleJobsBefore {
		t.Errorf("settle job rows after 5 sweeps with expired release = %d, want %d (no repeated re-enqueue)", got, settleJobsBefore)
	}
	if got := e.decisionEventCounts(decisionID); fmt.Sprint(got) != fmt.Sprint(eventsBefore) {
		t.Errorf("event counts after 5 sweeps = %v, want %v", got, eventsBefore)
	}
	if got := len(e.runs(head, true)); got != runsBefore {
		t.Errorf("check runs after 5 sweeps = %d, want %d", got, runsBefore)
	}
}

// TestS_181_SweepPhaseBudgetReportsErrors covers N3: a phase that exhausts
// its time budget must report an error (including row errors already
// collected) instead of returning silently.
func TestS_181_SweepPhaseBudgetReportsErrors(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true, sweepPhaseTimeout: time.Second})
	pr, _, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "sweep phase budget")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	decisionID := decisionIDForPR(t, e, pr)
	stop := startChecksOnly(t, e, 20*time.Millisecond)
	e.waitUntil("verdict recorded", func() bool {
		return e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeVerdictRecorded, decisionID) > 0
	})
	stop()
	if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionID}); err != nil {
		t.Fatalf("Combine: %v", err)
	}
	var settleID int64
	if err := e.adminPool.QueryRow(ctx, `SELECT id FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`,
		flow.KindSettle, decisionID).Scan(&settleID); err != nil {
		t.Fatal(err)
	}
	discardRiverJob(t, e, settleID)

	lockTx, err := e.adminPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lockTx.Rollback(context.Background())
	var locked string
	if err := lockTx.QueryRow(ctx, `SELECT decision_id FROM public.decisions WHERE org_id=$1 AND decision_id=$2 FOR UPDATE`,
		e.org, decisionID).Scan(&locked); err != nil {
		t.Fatalf("lock decision row: %v", err)
	}
	err = e.flowSvc.RunSweep(ctx)
	if err == nil {
		t.Fatal("RunSweep with blocked settle phase returned nil, want a budget-exhausted error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("RunSweep error = %v, want context.DeadlineExceeded", err)
	}
	for _, want := range []string{"settle budget exhausted", "lock decision"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("RunSweep error = %v, missing %q", err, want)
		}
	}
	if got := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2 AND state::text = ANY($3::text[])`,
		flow.KindSettle, decisionID, pendingStateStrings()); got != 0 {
		t.Errorf("active settle jobs after timed-out phase = %d, want 0", got)
	}
}
