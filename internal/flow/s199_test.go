package flow_test

import (
	"context"
	"testing"
	"time"

	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/flow/checkrun"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
)

// TestS_199_1_WorkerFirstStartupRunsPeriodicRecoverySweep starts the worker
// queue before serve, with the worker's production leader-election-disabled
// config. While only the worker runs there is no River leader; when serve
// starts it leads, its periodic runs.sweep runs, and the sweep recovers a
// discarded decision.open job all the way to a settled success.
func TestS_199_1_WorkerFirstStartupRunsPeriodicRecoverySweep(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	pr, _, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "worker first recovery")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	e.waitUntil("queued decision.open job", func() bool {
		return e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1`, flow.KindDecisionOpen) == 1
	})
	var jobID int64
	if err := e.adminPool.QueryRow(context.Background(),
		`SELECT id FROM public.river_job WHERE kind=$1`, flow.KindDecisionOpen).Scan(&jobID); err != nil {
		t.Fatal(err)
	}
	discardRiverJob(t, e, jobID)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	workerWorkers := river.NewWorkers()
	river.AddWorker(workerWorkers, &checkrun.Worker{Svc: e.checkSvc})
	workerQueue, err := queue.NewClient(e.appPool, queue.Config{
		Queues:                 map[string]river.QueueConfig{queue.QueueChecks: {MaxWorkers: 2}},
		Workers:                workerWorkers,
		RetryDelay:             20 * time.Millisecond,
		MaxRetryDelay:          time.Second,
		FetchPollInterval:      10 * time.Millisecond,
		JobTimeout:             checkrun.MaxModelJobTimeout,
		RescueAfter:            checkrun.WorkerRescueAfter,
		LeaderElectionDisabled: true,
	})
	if err != nil {
		t.Fatalf("worker queue: %v", err)
	}
	if err := workerQueue.Start(ctx); err != nil {
		t.Fatalf("start worker queue: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = workerQueue.Stop(stopCtx)
	})

	// The worker never leads: with only the worker running, river_leader stays
	// empty (the elector attempts immediately on start, so give it time).
	deadline := time.Now().Add(750 * time.Millisecond)
	for {
		if n := e.count(`SELECT count(*) FROM public.river_leader`); n != 0 {
			var leader string
			_ = e.adminPool.QueryRow(ctx, `SELECT leader_id FROM public.river_leader LIMIT 1`).Scan(&leader)
			t.Fatalf("river_leader rows = %d while only the worker runs (leader_id=%q)", n, leader)
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	serveWorkers := river.NewWorkers()
	river.AddWorker(serveWorkers, &flow.OpenWorker{Svc: e.flowSvc})
	river.AddWorker(serveWorkers, &flow.CombineWorker{Svc: e.flowSvc})
	river.AddWorker(serveWorkers, &flow.SettleWorker{Svc: e.flowSvc})
	river.AddWorker(serveWorkers, &flow.SweepWorker{Svc: e.flowSvc})
	river.AddWorker(serveWorkers, &checkrun.RescueOnlyWorker{})
	periodic := []*river.PeriodicJob{
		river.NewPeriodicJob(
			river.PeriodicInterval(time.Second),
			func() (river.JobArgs, *river.InsertOpts) { return flow.SweepArgs{}, nil },
			&river.PeriodicJobOpts{ID: "runs-sweep", RunOnStart: true},
		),
	}
	serveQueue, err := queue.NewClient(e.appPool, queue.Config{
		Queues: map[string]river.QueueConfig{
			queue.QueueDecide: {MaxWorkers: 2},
			queue.QueueSettle: {MaxWorkers: 2},
		},
		Workers:           serveWorkers,
		PeriodicJobs:      periodic,
		RetryDelay:        20 * time.Millisecond,
		MaxRetryDelay:     time.Second,
		FetchPollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("serve queue: %v", err)
	}
	if err := serveQueue.Start(ctx); err != nil {
		t.Fatalf("start serve queue: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = serveQueue.Stop(stopCtx)
	})
	if serveQueue.ID() == workerQueue.ID() {
		t.Fatal("worker and serve client IDs collide")
	}

	e.waitUntil("serve leads River", func() bool {
		var leaderID string
		if err := e.adminPool.QueryRow(ctx, `SELECT leader_id FROM public.river_leader`).Scan(&leaderID); err != nil {
			return false
		}
		return leaderID == serveQueue.ID()
	})
	e.waitUntil("periodic runs.sweep completed", func() bool {
		return e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND state='completed'`, flow.KindRunsSweep) >= 1
	})
	evs := e.waitEvents("recovered decision settled", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeDecisionOpened) &&
			hasEvent(evs, facts.TypeDecisionRecorded) &&
			hasEvent(evs, facts.TypeSignerSettled)
	})
	if got := findEvent(evs, facts.TypeSignerSettled).Payload["conclusion"]; got != "success" {
		t.Errorf("recovered settle conclusion = %v, want success", got)
	}

	var leaderID string
	if err := e.adminPool.QueryRow(ctx, `SELECT leader_id FROM public.river_leader`).Scan(&leaderID); err != nil {
		t.Fatalf("read river_leader: %v", err)
	}
	if leaderID != serveQueue.ID() || leaderID == workerQueue.ID() {
		t.Errorf("river leader = %q, want serve client %q (worker client %q)", leaderID, serveQueue.ID(), workerQueue.ID())
	}
	_ = pr
}
