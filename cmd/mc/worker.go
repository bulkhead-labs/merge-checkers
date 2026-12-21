package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/flow/checkrun"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

func runWorker(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: mc worker")
		return 2
	}
	s := settings.Load(nil)
	if s.DatabaseURL == "" {
		fmt.Fprintf(stderr, "mc worker: %s is required\n", settings.EnvDatabaseURL)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runWorkerRole(ctx, s, stdout); err != nil {
		fmt.Fprintf(stderr, "mc worker: %v\n", err)
		return 1
	}
	return 0
}

func runWorkerRole(ctx context.Context, s settings.Settings, stdout io.Writer) error {
	pool, err := openAppPool(ctx, s.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	producer, err := queue.NewProducer(pool)
	if err != nil {
		return fmt.Errorf("queue producer: %w", err)
	}
	blobs, err := pgblob.New(pool)
	if err != nil {
		return fmt.Errorf("blob store: %w", err)
	}
	log := events.NewLog(append(append(append(flow.Projectors(), keys.Projectors()...), release.Projectors()...), proposals.Projectors()...)...)
	svc, err := checkrun.NewService(checkrun.Options{
		Pool:     pool,
		Producer: producer,
		Log:      log,
		Blobs:    blobs,
		Registry: checks.DefaultRegistry(),
	})
	if err != nil {
		return err
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, &checkrun.Worker{Svc: svc})
	client, err := queue.NewClient(pool, queue.Config{
		Queues:  map[string]river.QueueConfig{queue.QueueChecks: {MaxWorkers: 4}},
		Workers: workers,
	})
	if err != nil {
		return err
	}
	if err := client.Start(ctx); err != nil {
		return fmt.Errorf("start queue: %w", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = client.Stop(stopCtx)
	}()

	line, err := json.Marshal(struct {
		Event string `json:"event"`
	}{Event: "ready"})
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(stdout, string(line)); err != nil {
		return fmt.Errorf("write ready line: %w", err)
	}
	<-ctx.Done()
	return nil
}
