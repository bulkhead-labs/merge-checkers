package main

import (
	"context"
	"testing"
	"time"

	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_58_2_ServeProposalsSweepPeriodicWiring(t *testing.T) {
	db := pgtest.NewDB(t)
	app := db.PoolAs(t, store.RoleApp)
	admin := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	workers := river.NewWorkers()
	river.AddWorker(workers, &proposals.SweepWorker{Svc: proposals.NewSweeper(app)})
	client, err := queue.NewClient(app, queue.Config{
		Queues:            map[string]river.QueueConfig{queue.QueueDecide: {MaxWorkers: 1}},
		Workers:           workers,
		PeriodicJobs:      []*river.PeriodicJob{proposalsSweepPeriodic()},
		FetchPollInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = client.Stop(stopCtx)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var n int
		if err := admin.QueryRow(ctx, `
			SELECT count(*) FROM public.river_job
			WHERE kind = 'proposals.sweep' AND queue = 'decide' AND args = '{}'::jsonb`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("proposals.sweep periodic job was not enqueued on queue decide")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
