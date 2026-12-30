package flow

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
)

// DefaultRunDeadline is how long a decision may wait for a check's verdict
// before the sweep records a run_lost error verdict.
const DefaultRunDeadline = 10 * time.Minute

// Settler is the app's seam to the signer's settle endpoint. It receives only
// the eight signer identifiers; the app-only passes discriminator never
// crosses this boundary. Implementations return nil for terminal responses
// (200, 400 invalid_request, 404, 409) and an error to retry.
type Settler interface {
	Settle(ctx context.Context, req SettleTarget) error
}

// Options configures a flow Service.
type Options struct {
	Pool              *pgxpool.Pool
	Producer          *queue.Client
	Log               *events.Log
	Blobs             blob.Store
	Settler           Settler
	Clock             func() time.Time
	RunDeadline       time.Duration
	SweepPhaseTimeout time.Duration
}

// Service runs the flow steps on the serve side.
type Service struct {
	pool              *pgxpool.Pool
	producer          *queue.Client
	log               *events.Log
	blobs             blob.Store
	settler           Settler
	clock             func() time.Time
	runDeadline       time.Duration
	sweepPhaseTimeout time.Duration

	// denySweep is the denied PR the denies phase looked at last. It is only a
	// place to go on from: after a restart the phase starts from the first PR.
	denySweepMu sync.Mutex
	denySweep   deniedPR
}

// NewService validates options and builds a Service.
func NewService(opts Options) (*Service, error) {
	if opts.Pool == nil {
		return nil, errors.New("flow: database pool is required")
	}
	if opts.Producer == nil {
		return nil, errors.New("flow: job producer is required")
	}
	if opts.Log == nil {
		return nil, errors.New("flow: event log is required")
	}
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	deadline := opts.RunDeadline
	if deadline <= 0 {
		deadline = DefaultRunDeadline
	}
	phaseTimeout := opts.SweepPhaseTimeout
	if phaseTimeout <= 0 {
		phaseTimeout = defaultSweepPhaseTimeout
	}
	return &Service{
		pool:              opts.Pool,
		producer:          opts.Producer,
		log:               opts.Log,
		blobs:             opts.Blobs,
		settler:           opts.Settler,
		clock:             clock,
		runDeadline:       deadline,
		sweepPhaseTimeout: phaseTimeout,
	}, nil
}

type completeFunc func(ctx context.Context, tx pgx.Tx) error

func callComplete(ctx context.Context, tx pgx.Tx, complete completeFunc) error {
	if complete == nil {
		return nil
	}
	return complete(ctx, tx)
}

func noComplete(context.Context, pgx.Tx) error { return nil }
