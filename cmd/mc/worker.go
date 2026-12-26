package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/modelcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/flow/checkrun"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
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
	if (s.SecretsDir == "") != (s.AgeIdentityFile == "") {
		fmt.Fprintf(stderr, "mc worker: %s and %s must be set together\n", settings.EnvSecretsDir, settings.EnvAgeIdentityFile)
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

// workerKeySource returns the worker model key source. With both secrets
// settings, cmd/mc loads the sealed worker SOPS bundle through the existing
// age key-file path and keeps it in memory for the worker's lifetime; keys
// are copied into Secret and cleared per call, never logged or put in
// policy/events/blobs/errors. With neither setting, the worker still starts
// for rule-only policies with a fail-closed source that yields
// model_key_unavailable for every LLM check.
func workerKeySource(s settings.Settings) (models.KeySource, func(), error) {
	if s.SecretsDir == "" && s.AgeIdentityFile == "" {
		return models.KeySourceFunc(func(string) (models.Secret, error) {
			return models.Secret{}, errors.New("worker model key source is not configured")
		}), func() {}, nil
	}
	ids, err := secrets.LoadIdentityFile(s.AgeIdentityFile)
	if err != nil {
		return nil, nil, errors.New("load worker age identity failed")
	}
	bundle, err := sopsage.Load(s.SecretsDir, secrets.Worker, ids)
	if err != nil {
		return nil, nil, errors.New("load worker secrets failed")
	}
	source := bundleKeySource{bundle: bundle}
	return source, bundle.Destroy, nil
}

type bundleKeySource struct {
	bundle *secrets.Bundle
}

func (k bundleKeySource) Key(name string) (models.Secret, error) {
	if k.bundle == nil {
		return models.Secret{}, errors.New("worker secrets are unavailable")
	}
	raw, err := k.bundle.Bytes(name)
	if err != nil {
		return models.Secret{}, errors.New("worker secret is unavailable")
	}
	if len(raw) == 0 {
		clear(raw)
		return models.Secret{}, errors.New("worker secret is empty")
	}
	secret := models.NewSecret(raw)
	clear(raw)
	return secret, nil
}

// workerQueueConfig returns the worker role's River client config. The worker
// works only the checks queue and must never become River's leader: serve
// owns periodic jobs, scheduled retries, stuck job rescue and cleanup, and
// the worker has no workers for the other job kinds. Disabling leader
// election also keeps the worker off the river_leader table and River's
// maintenance deletes.
func workerQueueConfig(workers *river.Workers) queue.Config {
	return queue.Config{
		Queues:                 map[string]river.QueueConfig{queue.QueueChecks: {MaxWorkers: 4}},
		Workers:                workers,
		JobTimeout:             checkrun.MaxModelJobTimeout,
		RescueAfter:            checkrun.WorkerRescueAfter,
		LeaderElectionDisabled: true,
	}
}

func runWorkerRole(ctx context.Context, s settings.Settings, stdout io.Writer) error {
	keySource, destroyKeys, err := workerKeySource(s)
	if err != nil {
		return err
	}
	defer destroyKeys()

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
		Pool:        pool,
		Producer:    producer,
		Log:         log,
		Blobs:       blobs,
		Registry:    checks.DefaultRegistry(),
		ModelRunner: modelcheck.NewRunner(modelcheck.Options{KeySource: keySource}),
	})
	if err != nil {
		return err
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, &checkrun.Worker{Svc: svc})
	client, err := queue.NewClient(pool, workerQueueConfig(workers))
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
