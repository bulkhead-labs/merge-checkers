package main

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/flow/checkrun"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// TestS_199_1_RoleQueueConfigsPinLeaderAndWorkerRoles guards the role wiring:
// the worker never participates in River leader election and owns no periodic
// jobs, while serve remains leader-eligible and owns the periodic jobs.
func TestS_199_1_RoleQueueConfigsPinLeaderAndWorkerRoles(t *testing.T) {
	workerWorkers := river.NewWorkers()
	river.AddWorker(workerWorkers, &checkrun.RescueOnlyWorker{})
	wcfg := workerQueueConfig(workerWorkers)
	if !wcfg.LeaderElectionDisabled {
		t.Error("workerQueueConfig.LeaderElectionDisabled = false, want true (serve alone leads River)")
	}
	if len(wcfg.PeriodicJobs) != 0 {
		t.Errorf("workerQueueConfig.PeriodicJobs = %d, want 0 (River rejects periodic jobs when leader election is disabled; serve owns them)", len(wcfg.PeriodicJobs))
	}
	if len(wcfg.Queues) != 1 || wcfg.Queues[queue.QueueChecks].MaxWorkers != 4 {
		t.Errorf("workerQueueConfig.Queues = %+v, want only checks with MaxWorkers 4", wcfg.Queues)
	}
	if _, ok := wcfg.Queues[queue.QueueDecide]; ok {
		t.Error("workerQueueConfig polls the decide queue; the worker must not run serve jobs")
	}
	if wcfg.JobTimeout != checkrun.MaxModelJobTimeout || wcfg.RescueAfter != checkrun.WorkerRescueAfter {
		t.Errorf("workerQueueConfig timeouts = %s/%s, want %s/%s", wcfg.JobTimeout, wcfg.RescueAfter, checkrun.MaxModelJobTimeout, checkrun.WorkerRescueAfter)
	}

	periodic := []*river.PeriodicJob{proposalsSweepPeriodic()}
	scfg := serveQueueConfig(river.NewWorkers(), periodic)
	if scfg.LeaderElectionDisabled {
		t.Error("serveQueueConfig.LeaderElectionDisabled = true, want false (serve is River leader)")
	}
	if len(scfg.PeriodicJobs) != len(periodic) {
		t.Errorf("serveQueueConfig.PeriodicJobs = %d, want %d", len(scfg.PeriodicJobs), len(periodic))
	}
	if len(scfg.Queues) != 2 {
		t.Errorf("serveQueueConfig.Queues = %+v, want decide and settle", scfg.Queues)
	}
	for _, q := range []string{queue.QueueDecide, queue.QueueSettle} {
		if _, ok := scfg.Queues[q]; !ok {
			t.Errorf("serveQueueConfig.Queues missing %q", q)
		}
	}
	if _, ok := scfg.Queues[queue.QueueChecks]; ok {
		t.Error("serveQueueConfig polls the checks queue; serve must not work check.run jobs")
	}
}

// TestS_199_2_ServeRescuerHonorsCheckRunSevenMinuteTimeout drives the real
// serve queue config and worker registry through River's leader rescuer. A
// check.run job running 3m or 6m50s is ignored (not discarded as an unknown
// kind); jobs stuck past the 7-minute WorkerRescueAfter horizon are retried.
func TestS_199_2_ServeRescuerHonorsCheckRunSevenMinuteTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// The rescue-only worker must never execute a check.
	rescue := &checkrun.RescueOnlyWorker{}
	if got := rescue.Timeout(&river.Job[flow.CheckRunArgs]{}); got != checkrun.WorkerRescueAfter {
		t.Errorf("RescueOnlyWorker.Timeout = %s, want %s", got, checkrun.WorkerRescueAfter)
	}
	if err := rescue.Work(ctx, &river.Job[flow.CheckRunArgs]{}); err == nil {
		t.Error("RescueOnlyWorker.Work succeeded, want refusal to run on serve")
	}

	db := pgtest.NewDB(t)
	app := db.PoolAs(t, store.RoleApp)
	admin := db.Pool(t)
	producer, err := queue.NewProducer(app)
	if err != nil {
		t.Fatalf("queue producer: %v", err)
	}
	flowSvc, err := flow.NewService(flow.Options{
		Pool:     app,
		Producer: producer,
		Log:      events.NewLog(),
	})
	if err != nil {
		t.Fatalf("flow.NewService: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	workers := serveWorkers(flowSvc, proposals.NewSweeper(app), nil, logger)
	client, err := queue.NewClient(app, serveQueueConfig(workers, nil))
	if err != nil {
		t.Fatalf("serve queue client: %v", err)
	}

	type stuckJob struct {
		check       string
		age         time.Duration
		wantRescued bool
	}
	jobs := []stuckJob{
		{check: "ignored-3m", age: 3 * time.Minute},
		{check: "ignored-6m50s", age: 6*time.Minute + 50*time.Second},
		{check: "rescued-7m5s", age: 7*time.Minute + 5*time.Second, wantRescued: true},
		{check: "rescued-8m", age: 8 * time.Minute, wantRescued: true},
	}
	now := time.Now().UTC()
	ids := make(map[int64]string, len(jobs))
	for _, tc := range jobs {
		res, err := producer.Insert(ctx, flow.CheckRunArgs{
			Org: "acme", DecisionID: "s199", Check: tc.check,
		}, nil)
		if err != nil {
			t.Fatalf("insert %s: %v", tc.check, err)
		}
		id := res.Job.ID
		ids[id] = tc.check
		at := now.Add(-tc.age)
		if _, err := admin.Exec(ctx, `
			UPDATE public.river_job
			SET state = 'running', attempt = 1, max_attempts = 2,
			    attempted_at = $2, scheduled_at = $2,
			    metadata = '{}'::jsonb, errors = NULL, finalized_at = NULL
			WHERE id = $1`, id, at); err != nil {
			t.Fatalf("mark %s running: %v", tc.check, err)
		}
	}

	if err := client.Start(ctx); err != nil {
		t.Fatalf("start serve queue client: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = client.Stop(stopCtx)
	})

	type row struct {
		state       string
		rescueCount int
		errCount    int
		firstError  string
	}
	readRows := func() map[string]row {
		t.Helper()
		out := map[string]row{}
		rows, err := admin.Query(ctx, `
			SELECT id, state::text,
			       coalesce((metadata->>'river:rescue_count')::int, 0),
			       coalesce(array_length(errors, 1), 0),
			       coalesce(errors[1]->>'error', '')
			FROM public.river_job
			WHERE kind = $1`, flow.KindCheckRun)
		if err != nil {
			t.Fatalf("read check.run rows: %v", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var r row
			if err := rows.Scan(&id, &r.state, &r.rescueCount, &r.errCount, &r.firstError); err != nil {
				t.Fatalf("scan check.run row: %v", err)
			}
			name, ok := ids[id]
			if !ok {
				t.Fatalf("unexpected check.run job id %d", id)
			}
			out[name] = r
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("iterate check.run rows: %v", err)
		}
		return out
	}

	// River's rescuer runs its first pass immediately (after its start
	// stagger) once serve is leader. Wait until both past-7-minute jobs are
	// rescued.
	deadline := time.Now().Add(10 * time.Second)
	for {
		rows := readRows()
		if len(rows) == len(jobs) && rows["rescued-7m5s"].rescueCount > 0 && rows["rescued-8m"].rescueCount > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve rescuer did not rescue stuck check.run jobs within 10s: %+v", rows)
		}
		time.Sleep(25 * time.Millisecond)
	}
	got := readRows()
	for _, tc := range jobs {
		r, ok := got[tc.check]
		if !ok {
			t.Fatalf("missing row for %s", tc.check)
		}
		if tc.wantRescued {
			if r.state != "retryable" && r.state != "available" {
				t.Errorf("%s state = %q, want retryable or available", tc.check, r.state)
			}
			if r.rescueCount != 1 {
				t.Errorf("%s rescue_count = %d, want 1", tc.check, r.rescueCount)
			}
			if r.errCount != 1 || !strings.Contains(r.firstError, "Stuck job rescued by JobRescuer") {
				t.Errorf("%s errors = %d (%q), want one rescue error", tc.check, r.errCount, r.firstError)
			}
		} else {
			if r.state != "running" {
				t.Errorf("%s state = %q, want running (ignored until past %s, not discarded as unknown kind)", tc.check, r.state, checkrun.WorkerRescueAfter)
			}
			if r.rescueCount != 0 || r.errCount != 0 {
				t.Errorf("%s rescue_count/errors = %d/%d, want 0/0 before %s", tc.check, r.rescueCount, r.errCount, checkrun.WorkerRescueAfter)
			}
		}
	}
}
