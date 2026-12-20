// Package queue wraps River on Postgres: the gate's only queue. River's
// schema ships as a goose migration (db/migrations/00006_river.sql) with a
// drift test; its tables are the second named org_id exception after
// goose_db_version and every job's args carry the org.
package queue

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
)

// Queue names. serve works decide and settle; worker works checks.
const (
	QueueDecide = "decide"
	QueueChecks = "checks"
	QueueSettle = "settle"
)

// DefaultRetryDelay is the fixed delay between retries on a failed job.
const DefaultRetryDelay = 2 * time.Second

// Config configures a River client. RetryDelay, FetchPollInterval and
// JobTimeout are tunable in tests only; roles never read them from the
// environment.
type Config struct {
	Queues            map[string]river.QueueConfig
	Workers           *river.Workers
	PeriodicJobs      []*river.PeriodicJob
	RetryDelay        time.Duration
	FetchPollInterval time.Duration
	JobTimeout        time.Duration
}

// Client is a thin wrapper around a River client on pgx.Tx.
type Client struct {
	rc *river.Client[pgx.Tx]
}

// NewClient builds a River client on pool. A config without Queues and
// Workers is an insert-only client for producers inside transactions.
func NewClient(pool *pgxpool.Pool, cfg Config) (*Client, error) {
	if pool == nil {
		return nil, errors.New("queue: database pool is required")
	}
	delay := cfg.RetryDelay
	if delay <= 0 {
		delay = DefaultRetryDelay
	}
	rcfg := &river.Config{
		Queues:       cfg.Queues,
		Workers:      cfg.Workers,
		PeriodicJobs: cfg.PeriodicJobs,
		RetryPolicy:  FixedRetryPolicy{Delay: delay},
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if cfg.FetchPollInterval > 0 {
		interval := cfg.FetchPollInterval
		if interval < river.FetchPollIntervalMin {
			interval = river.FetchPollIntervalMin
		}
		rcfg.FetchPollInterval = interval
		if interval < rcfg.FetchCooldown {
			rcfg.FetchCooldown = interval
		}
		if rcfg.FetchCooldown < river.FetchCooldownMin {
			rcfg.FetchCooldown = river.FetchCooldownMin
		}
		if rcfg.FetchPollInterval < rcfg.FetchCooldown {
			rcfg.FetchPollInterval = rcfg.FetchCooldown
		}
	}
	if cfg.JobTimeout != 0 {
		rcfg.JobTimeout = cfg.JobTimeout
	}
	rc, err := river.NewClient(riverpgxv5.New(pool), rcfg)
	if err != nil {
		return nil, err
	}
	return &Client{rc: rc}, nil
}

// NewProducer returns an insert-only client for transactional enqueues.
func NewProducer(pool *pgxpool.Pool) (*Client, error) {
	return NewClient(pool, Config{})
}

// Start starts working jobs.
func (c *Client) Start(ctx context.Context) error {
	if c == nil || c.rc == nil {
		return errors.New("queue: nil client")
	}
	return c.rc.Start(ctx)
}

// Stop gracefully stops the client.
func (c *Client) Stop(ctx context.Context) error {
	if c == nil || c.rc == nil {
		return nil
	}
	return c.rc.Stop(ctx)
}

// Insert inserts a job outside a transaction.
func (c *Client) Insert(ctx context.Context, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error) {
	if c == nil || c.rc == nil {
		return nil, errors.New("queue: nil client")
	}
	return c.rc.Insert(ctx, args, opts)
}

// InsertTx inserts a job inside the caller's transaction, so the job commits
// or rolls back with the transaction's events and projections.
func (c *Client) InsertTx(ctx context.Context, tx pgx.Tx, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error) {
	if c == nil || c.rc == nil {
		return nil, errors.New("queue: nil client")
	}
	if tx == nil {
		return nil, errors.New("queue: transaction is required")
	}
	return c.rc.InsertTx(ctx, tx, args, opts)
}

// PendingStates is the River unique-state set for jobs that are still in
// flight (available, pending, running, scheduled or retryable), excluding
// finalized jobs.
func PendingStates() []rivertype.JobState {
	return []rivertype.JobState{
		rivertype.JobStateAvailable,
		rivertype.JobStatePending,
		rivertype.JobStateRunning,
		rivertype.JobStateScheduled,
		rivertype.JobStateRetryable,
	}
}

// AllStates is the River unique-state set over every job state.
func AllStates() []rivertype.JobState {
	return []rivertype.JobState{
		rivertype.JobStateAvailable,
		rivertype.JobStateCancelled,
		rivertype.JobStateCompleted,
		rivertype.JobStateDiscarded,
		rivertype.JobStatePending,
		rivertype.JobStateRetryable,
		rivertype.JobStateRunning,
		rivertype.JobStateScheduled,
	}
}
