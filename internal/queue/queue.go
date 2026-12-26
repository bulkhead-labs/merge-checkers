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

// DefaultRetryDelay is the base delay of the bounded exponential retry
// schedule for a failed job (1s, 2s, 4s, ... up to DefaultMaxRetryDelay).
// Delays are measured from the failed attempt's completion, not its start.
const DefaultRetryDelay = time.Second

// DefaultMaxRetryDelay bounds the exponential retry delay at five minutes.
const DefaultMaxRetryDelay = 5 * time.Minute

// DefaultJobTimeout is the maximum time a job may run before River cancels
// its context. It is River's default made explicit: the M1 path rule takes
// milliseconds, and M3 model checks will use per-worker timeouts.
const DefaultJobTimeout = time.Minute

// DefaultRescueAfter is how long a job may stay running before River's
// rescuer treats it as stuck and retries it. It must exceed JobTimeout so a
// live job is never rescued; keeping it at two minutes bounds recovery after
// a mid-job SIGKILL, well below flow.DefaultRunDeadline's ten minutes.
const DefaultRescueAfter = 2 * time.Minute

// Config configures a River client. RetryDelay, MaxRetryDelay,
// FetchPollInterval, JobTimeout and RescueAfter are tunable in tests only;
// roles never read them from the environment.
type Config struct {
	Queues            map[string]river.QueueConfig
	Workers           *river.Workers
	PeriodicJobs      []*river.PeriodicJob
	RetryDelay        time.Duration
	MaxRetryDelay     time.Duration
	FetchPollInterval time.Duration
	JobTimeout        time.Duration
	RescueAfter       time.Duration
	// LeaderElectionDisabled stops this client from standing for River leader
	// election and running maintenance services (periodic jobs, retries,
	// stuck job rescue and cleanup). Roles that know only some job kinds, such
	// as the worker role, set it so the intended leader (serve) always runs
	// them regardless of startup order. River requires PeriodicJobs to be
	// empty when this is true.
	LeaderElectionDisabled bool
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
	maxDelay := cfg.MaxRetryDelay
	if maxDelay <= 0 {
		maxDelay = DefaultMaxRetryDelay
	}
	jobTimeout := cfg.JobTimeout
	if jobTimeout == 0 {
		jobTimeout = DefaultJobTimeout
	}
	rescueAfter := cfg.RescueAfter
	if rescueAfter == 0 {
		rescueAfter = DefaultRescueAfter
	}
	rcfg := &river.Config{
		Queues:                 cfg.Queues,
		Workers:                cfg.Workers,
		PeriodicJobs:           cfg.PeriodicJobs,
		RetryPolicy:            ExponentialRetryPolicy{BaseDelay: delay, MaxDelay: maxDelay},
		Logger:                 slog.New(slog.NewTextHandler(io.Discard, nil)),
		JobTimeout:             jobTimeout,
		RescueStuckJobsAfter:   rescueAfter,
		LeaderElectionDisabled: cfg.LeaderElectionDisabled,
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

// ID returns the client's River identifier, used for leader election and job
// attempts.
func (c *Client) ID() string {
	if c == nil || c.rc == nil {
		return ""
	}
	return c.rc.ID()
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
