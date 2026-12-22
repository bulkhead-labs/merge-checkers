package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/alerts"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/watch"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

type cmdWatchSender struct {
	mu    sync.Mutex
	calls []alerts.Payload
}

func (s *cmdWatchSender) Send(_ context.Context, p alerts.Payload) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, p)
	return nil
}

func (s *cmdWatchSender) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

// S-114-5: serve's River queues poll the mirror watcher periodic job queue,
// and the periodic job is actually worked by a River client (not just
// RunOnce). This catches the mirror.watch job landing on River's unpolled
// default queue.
func TestS_114_5_ServeMirrorWatchPeriodicQueueWiringAndWorked(t *testing.T) {
	queues := serveQueues()
	if len(queues) != 2 || queues[queue.QueueDecide].MaxWorkers != 4 || queues[queue.QueueSettle].MaxWorkers != 4 {
		t.Fatalf("serveQueues = %+v, want decide and settle each with 4 workers", queues)
	}
	for name, args := range map[string]river.JobArgs{
		"mirror.watch":    watch.Args{},
		"proposals.sweep": proposals.SweepArgs{},
		"flow.runs.sweep": flow.SweepArgs{},
	} {
		opts, ok := args.(river.JobArgsWithInsertOpts)
		if !ok {
			t.Fatalf("%s args do not implement InsertOpts", name)
		}
		if q := opts.InsertOpts().Queue; q == "" {
			t.Fatalf("%s inserts on empty queue", name)
		} else if _, polled := queues[q]; !polled {
			t.Fatalf("%s inserts on queue %q which serve does not poll (queues: %v)", name, q, queues)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db := pgtest.NewDB(t)
	app := db.PoolAs(t, store.RoleApp)
	admin := db.Pool(t)

	base := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	log := events.NewLog()
	log.Clock = func() time.Time { return base }
	evs, err := log.Append(ctx, tx, "acme", events.Draft{
		Type: "fixture.added", Actor: "tester", Subject: "s-1",
		Payload: map[string]any{"i": 1}, At: base,
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `
		INSERT INTO public.mirror_state (org_id, last_seq, last_hash, consecutive_failures)
		VALUES ($1, 1, $2, 3)`, "acme", evs[0].Hash[:]); err != nil {
		t.Fatalf("insert mirror_state: %v", err)
	}

	sender := &cmdWatchSender{}
	watcher, err := watch.New(watch.Options{
		Pool: app, Sender: sender, AlertFailures: 3, AlertLag: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, &watch.Worker{Watcher: watcher})
	client, err := queue.NewClient(app, queue.Config{
		Queues:            queues,
		Workers:           workers,
		PeriodicJobs:      []*river.PeriodicJob{watch.NewPeriodicJob()},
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

	wantQueue := (watch.Args{}).InsertOpts().Queue
	deadline := time.Now().Add(15 * time.Second)
	for {
		var completed int
		if err := admin.QueryRow(ctx, `
			SELECT count(*) FROM public.river_job
			WHERE kind = 'mirror.watch' AND queue = $1 AND state::text = 'completed'`, wantQueue).Scan(&completed); err != nil {
			t.Fatal(err)
		}
		if sender.count() >= 1 && completed >= 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("mirror.watch periodic job was not worked on queue %q: alerts=%d completed=%d", wantQueue, sender.count(), completed)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
