// Package checkrun is the worker side of the flow: it runs one check for one
// decision and records run.recorded, verdict.recorded and decision.combine in
// one transaction. It links no GitHub, signer or ingest code.
package checkrun

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Reason codes recorded for error verdicts that are not a rule's own error.
const (
	ReasonInfraFault       = "infra_fault"
	ReasonCheckPanic       = "check_panic"
	ReasonNoImplementation = "no_implementation"
)

// Options configures the check.run service.
type Options struct {
	Pool     *pgxpool.Pool
	Producer *queue.Client
	Log      *events.Log
	Blobs    blob.Store
	Registry *checks.Registry
	Clock    func() time.Time
}

// Service runs checks for the worker role.
type Service struct {
	pool     *pgxpool.Pool
	producer *queue.Client
	log      *events.Log
	blobs    blob.Store
	registry *checks.Registry
	clock    func() time.Time
}

// NewService validates options and builds a Service.
func NewService(opts Options) (*Service, error) {
	if opts.Pool == nil {
		return nil, errors.New("checkrun: database pool is required")
	}
	if opts.Producer == nil {
		return nil, errors.New("checkrun: job producer is required")
	}
	if opts.Log == nil {
		return nil, errors.New("checkrun: event log is required")
	}
	if opts.Blobs == nil {
		return nil, errors.New("checkrun: blob store is required")
	}
	if opts.Registry == nil {
		return nil, errors.New("checkrun: registry is required")
	}
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	return &Service{
		pool:     opts.Pool,
		producer: opts.Producer,
		log:      opts.Log,
		blobs:    opts.Blobs,
		registry: opts.Registry,
		clock:    clock,
	}, nil
}

// Worker is the River worker for check.run.
type Worker struct {
	river.WorkerDefaults[flow.CheckRunArgs]
	Svc *Service
}

// Work runs one check and completes the job in the same transaction as the
// run, verdict and combine job.
func (w *Worker) Work(ctx context.Context, job *river.Job[flow.CheckRunArgs]) error {
	if w == nil || w.Svc == nil {
		return errors.New("checkrun: worker service is required")
	}
	return w.Svc.run(ctx, job.Args, job.Attempt, func(ctx context.Context, tx pgx.Tx) error {
		_, err := river.JobCompleteTx[*riverpgxv5.Driver](ctx, tx, job)
		return err
	})
}

type completeFunc func(ctx context.Context, tx pgx.Tx) error

func callComplete(ctx context.Context, tx pgx.Tx, complete completeFunc) error {
	if complete == nil {
		return nil
	}
	return complete(ctx, tx)
}

func diagnosticRaw(code string) []byte {
	raw, err := jcs.Marshal(struct {
		Error   string `json:"error"`
		Outcome string `json:"outcome"`
	}{Error: code, Outcome: "error"})
	if err != nil {
		return []byte(fmt.Sprintf(`{"error":%q,"outcome":"error"}`, code))
	}
	return raw
}

func (s *Service) load(ctx context.Context, args flow.CheckRunArgs) (*queries.Decision, facts.PRSnapshot, bool, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, facts.PRSnapshot{}, false, fmt.Errorf("checkrun: begin load: %w", err)
	}
	defer tx.Rollback(context.Background())
	q := queries.New(tx)
	row, err := q.GetDecisionByID(ctx, queries.GetDecisionByIDParams{OrgID: args.Org, DecisionID: args.DecisionID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, facts.PRSnapshot{}, false, nil
		}
		return nil, facts.PRSnapshot{}, false, fmt.Errorf("checkrun: load decision: %w", err)
	}
	if _, err := q.GetVerdict(ctx, queries.GetVerdictParams{
		OrgID: args.Org, DecisionID: args.DecisionID, CheckID: args.Check,
	}); err == nil {
		return &row, facts.PRSnapshot{}, true, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, facts.PRSnapshot{}, false, fmt.Errorf("checkrun: load verdict: %w", err)
	}
	opened, err := facts.DecisionOpenedAt(ctx, tx, args.Org, row.OpenedSeq, row.DecisionID)
	if err != nil {
		return nil, facts.PRSnapshot{}, false, err
	}
	if opened.InputHash != row.InputHash || opened.SnapshotSeq != row.SnapshotSeq {
		return nil, facts.PRSnapshot{}, false, errors.New("checkrun: decision.opened does not match decision row")
	}
	known := false
	for _, c := range opened.Checks {
		if c == args.Check {
			known = true
			break
		}
	}
	if !known {
		return nil, facts.PRSnapshot{}, false, fmt.Errorf("checkrun: check %q is not in the decision", args.Check)
	}
	snap, err := facts.SnapshotAtSeq(ctx, tx, row.OrgID, row.Repo, row.Pr, row.SnapshotSeq)
	if err != nil {
		return nil, facts.PRSnapshot{}, false, err
	}
	if snap.Repo != row.Repo || snap.PR != row.Pr || snap.Head != row.HeadSha || snap.Base != row.BaseSha {
		return nil, facts.PRSnapshot{}, false, errors.New("checkrun: snapshot does not match decision key")
	}
	return &row, snap, false, nil
}

func callRunner(ctx context.Context, runner checks.Runner, snap facts.PRSnapshot) (res checks.RunResult, infra error, panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
			res = checks.RunResult{}
			infra = nil
		}
	}()
	res, infra = runner.Run(ctx, snap)
	return res, infra, false
}

func (s *Service) run(ctx context.Context, args flow.CheckRunArgs, attempt int, complete completeFunc) error {
	if args.Org == "" || args.DecisionID == "" || args.Check == "" {
		return errors.New("checkrun: args are incomplete")
	}
	if attempt <= 0 {
		attempt = 1
	}
	dec, snap, exists, err := s.load(ctx, args)
	if err != nil {
		return s.fault(ctx, args, attempt, complete, err, 0)
	}
	if dec == nil || exists {
		return nil
	}

	start := s.clock()
	var kind engine.VerdictKind
	var code string
	var raw []byte
	runner, ok := s.registry.Lookup(args.Check)
	switch {
	case !ok:
		kind = engine.VerdictError
		code = ReasonNoImplementation
		raw = diagnosticRaw(code)
	default:
		res, infra, panicked := callRunner(ctx, runner, snap)
		switch {
		case panicked:
			kind = engine.VerdictError
			code = ReasonCheckPanic
			raw = diagnosticRaw(code)
		case infra != nil:
			latency := s.latency(start)
			return s.fault(ctx, args, attempt, complete, infra, latency)
		default:
			var mapCode string
			kind, mapCode = checks.MapOutcome(res.Outcome)
			code = mapCode
			if code == "" && res.Error != "" && kind == engine.VerdictError {
				code = res.Error
			}
			raw = res.Output
			if len(raw) == 0 {
				raw = diagnosticRaw(code)
			}
		}
	}
	latency := s.latency(start)
	if err := s.record(ctx, args, attempt, kind, code, raw, latency, complete); err != nil {
		return s.fault(ctx, args, attempt, complete, err, latency)
	}
	return nil
}

func (s *Service) latency(start time.Time) int64 {
	d := s.clock().Sub(start).Milliseconds()
	if d < 0 {
		return 0
	}
	return d
}

// fault retries an infrastructure fault once (attempt 1 returns the error to
// River). On attempt 2 it records an error verdict (infra_fault) and returns
// nil. A rule's own error is never routed here.
func (s *Service) fault(ctx context.Context, args flow.CheckRunArgs, attempt int, complete completeFunc, cause error, latency int64) error {
	if attempt < 2 {
		return cause
	}
	code := ReasonInfraFault
	raw := diagnosticRaw(code)
	if err := s.record(ctx, args, attempt, engine.VerdictError, code, raw, latency, complete); err != nil {
		return errors.Join(cause, err)
	}
	return nil
}

func (s *Service) record(ctx context.Context, args flow.CheckRunArgs, attempt int, kind engine.VerdictKind, code string, raw []byte, latencyMS int64, complete completeFunc) error {
	if len(raw) == 0 {
		raw = diagnosticRaw(code)
	}
	digest, err := s.blobs.Put(ctx, args.Org, raw)
	if err != nil {
		return fmt.Errorf("checkrun: store raw output: %w", err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("checkrun: begin record: %w", err)
	}
	defer tx.Rollback(context.Background())
	q := queries.New(tx)
	row, err := q.GetDecisionByIDForUpdate(ctx, queries.GetDecisionByIDForUpdateParams{
		OrgID: args.Org, DecisionID: args.DecisionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if err := callComplete(ctx, tx, complete); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		return fmt.Errorf("checkrun: lock decision: %w", err)
	}
	if _, err := q.GetVerdict(ctx, queries.GetVerdictParams{
		OrgID: args.Org, DecisionID: args.DecisionID, CheckID: args.Check,
	}); err == nil {
		if err := callComplete(ctx, tx, complete); err != nil {
			return err
		}
		return tx.Commit(ctx)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("checkrun: lookup verdict: %w", err)
	}
	runID := facts.RunID(row.DecisionID, args.Check, row.InputHash)
	if runID == "" {
		return errors.New("checkrun: run id cannot be hashed")
	}
	at := s.clock().Unix()
	if at < 0 {
		at = 0
	}
	if _, err := s.log.Append(ctx, tx, args.Org,
		events.Draft{
			Type:    facts.TypeRunRecorded,
			Actor:   flow.ActorWorker,
			Subject: row.DecisionID,
			Payload: facts.RunRecorded{
				Run:        runID,
				Decision:   row.DecisionID,
				Check:      args.Check,
				InputHash:  row.InputHash,
				Attempts:   int64(attempt),
				Outcome:    kind,
				Error:      code,
				Provider:   "",
				Model:      "",
				Output:     digest.Hex(),
				CostMicros: 0,
				TokensIn:   0,
				TokensOut:  0,
				LatencyMS:  latencyMS,
			},
		},
		events.Draft{
			Type:    facts.TypeVerdictRecorded,
			Actor:   flow.ActorWorker,
			Subject: row.DecisionID,
			Payload: engine.Verdict{
				Check:    args.Check,
				Decision: row.DecisionID,
				Kind:     kind,
				At:       at,
				Run:      runID,
			},
		},
	); err != nil {
		return fmt.Errorf("checkrun: append run and verdict: %w", err)
	}
	if _, err := s.producer.InsertTx(ctx, tx, flow.DecisionCombineArgs{
		Org: row.OrgID, DecisionID: row.DecisionID,
	}, nil); err != nil {
		return fmt.Errorf("checkrun: enqueue combine: %w", err)
	}
	if err := callComplete(ctx, tx, complete); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("checkrun: commit: %w", err)
	}
	return nil
}
