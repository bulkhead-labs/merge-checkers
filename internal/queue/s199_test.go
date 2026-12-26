package queue_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
)

type s199Args struct{}

func (s199Args) Kind() string { return "queue_test.s199_periodic" }

func (s199Args) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queue.QueueDecide, MaxAttempts: 1}
}

type s199Worker struct {
	river.WorkerDefaults[s199Args]
	ran chan struct{}
}

func (w *s199Worker) Work(context.Context, *river.Job[s199Args]) error {
	select {
	case w.ran <- struct{}{}:
	default:
	}
	return nil
}

// TestS_199_1_WorkerStartsFirstNeverLeadsAndServePeriodicJobsRun covers the
// River leader bug from #199: a checks-only worker client that starts before
// serve must never take River leadership, so serve's periodic jobs (the
// recovery sweep among them) still run after serve starts. Before the fix the
// worker became leader when it started first and serve's periodic jobs never
// ran.
func TestS_199_1_WorkerStartsFirstNeverLeadsAndServePeriodicJobsRun(t *testing.T) {
	db := pgtest.NewDB(t)
	pool := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// River rejects PeriodicJobs on a client with leader election disabled:
	// only serve may own periodic jobs, and the worker config must never try.
	badWorkers := river.NewWorkers()
	river.AddWorker(badWorkers, &s199Worker{ran: make(chan struct{}, 1)})
	_, err := queue.NewClient(pool, queue.Config{
		Queues:  map[string]river.QueueConfig{queue.QueueDecide: {MaxWorkers: 1}},
		Workers: badWorkers,
		PeriodicJobs: []*river.PeriodicJob{
			river.NewPeriodicJob(
				river.PeriodicInterval(time.Second),
				func() (river.JobArgs, *river.InsertOpts) { return s199Args{}, nil },
				&river.PeriodicJobOpts{ID: "s199-bad"},
			),
		},
		LeaderElectionDisabled: true,
	})
	if err == nil || !strings.Contains(err.Error(), "PeriodicJobs must be empty when LeaderElectionDisabled is true") {
		t.Fatalf("NewClient(LeaderElectionDisabled with PeriodicJobs) = %v, want PeriodicJobs validation error", err)
	}

	workerWorkers := river.NewWorkers()
	river.AddWorker(workerWorkers, &s199Worker{ran: make(chan struct{}, 1)})
	workerClient, err := queue.NewClient(pool, queue.Config{
		Queues:                 map[string]river.QueueConfig{queue.QueueChecks: {MaxWorkers: 1}},
		Workers:                workerWorkers,
		FetchPollInterval:      50 * time.Millisecond,
		LeaderElectionDisabled: true,
	})
	if err != nil {
		t.Fatalf("worker queue client: %v", err)
	}
	if err := workerClient.Start(ctx); err != nil {
		t.Fatalf("start worker queue client: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = workerClient.Stop(stopCtx)
	})
	if workerClient.ID() == "" {
		t.Fatal("worker client ID is empty")
	}

	// Give an election-enabled client enough time to elect itself. The
	// disabled worker must never write a river_leader row while running alone.
	deadline := time.Now().Add(750 * time.Millisecond)
	for {
		var leaderID string
		err := pool.QueryRow(ctx, `SELECT leader_id FROM public.river_leader`).Scan(&leaderID)
		if err == nil {
			t.Fatalf("worker client became River leader while serving alone: leader_id=%q worker_id=%q", leaderID, workerClient.ID())
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("read river_leader: %v", err)
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Serve starts second with a periodic job on the decide queue. Serve is
	// the only eligible leader, so it takes leadership and its periodic job
	// runs even though the worker started first.
	serveRan := make(chan struct{}, 4)
	serveWorker := &s199Worker{ran: serveRan}
	serveWorkers := river.NewWorkers()
	river.AddWorker(serveWorkers, serveWorker)
	serveClient, err := queue.NewClient(pool, queue.Config{
		Queues:  map[string]river.QueueConfig{queue.QueueDecide: {MaxWorkers: 1}},
		Workers: serveWorkers,
		PeriodicJobs: []*river.PeriodicJob{
			river.NewPeriodicJob(
				river.PeriodicInterval(time.Second),
				func() (river.JobArgs, *river.InsertOpts) { return s199Args{}, nil },
				&river.PeriodicJobOpts{ID: "s199-periodic", RunOnStart: true},
			),
		},
		FetchPollInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("serve queue client: %v", err)
	}
	if err := serveClient.Start(ctx); err != nil {
		t.Fatalf("start serve queue client: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = serveClient.Stop(stopCtx)
	})
	if serveClient.ID() == workerClient.ID() {
		t.Fatal("worker and serve client IDs collide")
	}

	select {
	case <-serveRan:
	case <-time.After(10 * time.Second):
		t.Fatal("serve periodic job did not run after worker-first startup; worker likely stole River leadership")
	}

	var leaderID string
	if err := pool.QueryRow(ctx, `SELECT leader_id FROM public.river_leader`).Scan(&leaderID); err != nil {
		t.Fatalf("read river_leader after serve start: %v", err)
	}
	if leaderID == workerClient.ID() {
		t.Fatalf("river leader is worker client %q, want serve client %q", leaderID, serveClient.ID())
	}
	if leaderID != serveClient.ID() {
		t.Fatalf("river leader = %q, want serve client %q", leaderID, serveClient.ID())
	}
}
