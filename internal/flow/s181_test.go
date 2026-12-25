package flow_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"
	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/flow/checkrun"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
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
	client, err := queue.NewClient(e.appPool, queue.Config{
		Queues:            map[string]river.QueueConfig{queue.QueueChecks: {MaxWorkers: 1}},
		Workers:           workers,
		RetryDelay:        retryDelay,
		MaxRetryDelay:     2 * time.Second,
		FetchPollInterval: 10 * time.Millisecond,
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
	time.Sleep(11 * time.Second)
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
			if r.GetName() == "merge-checkers" && r.GetConclusion() == "success" && r.GetOutput().GetTitle() == "Released" {
				return true
			}
		}
		return false
	})
	var failures, successes int
	for _, r := range runs {
		if r.GetName() != "merge-checkers" {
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
