package flow

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// liveCheckStates are the River job states that count as a check.run still
// being able to produce a verdict.
var liveCheckStates = []string{"available", "pending", "retryable", "running", "scheduled"}

// SweepWorker is the periodic runs.sweep worker.
type SweepWorker struct {
	river.WorkerDefaults[SweepArgs]
	Svc *Service
}

// Work runs the sweep.
func (w *SweepWorker) Work(ctx context.Context, _ *river.Job[SweepArgs]) error {
	if w == nil || w.Svc == nil {
		return errors.New("flow: sweep worker service is required")
	}
	return w.Svc.RunSweep(ctx)
}

// RunSweep marks checks of decisions open past RunDeadline with no verdict
// and no live check.run job as error verdicts (run_lost), then queues a
// combine. A missing verdict never passes: until the sweep the decision is
// pending and nothing is posted; afterwards it is held.
func (s *Service) RunSweep(ctx context.Context) error {
	now := s.clock().UTC()
	cutoff := now.Add(-s.runDeadline)
	candidates, err := queries.New(s.pool).ListSweepCandidates(ctx, cutoff)
	if err != nil {
		return fmt.Errorf("flow: list sweep candidates: %w", err)
	}
	for _, cand := range candidates {
		if err := s.sweepDecision(ctx, cand, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) sweepDecision(ctx context.Context, cand queries.ListSweepCandidatesRow, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("flow: sweep begin: %w", err)
	}
	defer tx.Rollback(context.Background())

	q := queries.New(tx)
	row, err := q.GetDecisionByIDForUpdate(ctx, queries.GetDecisionByIDForUpdateParams{
		OrgID:      cand.OrgID,
		DecisionID: cand.DecisionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tx.Commit(ctx)
		}
		return fmt.Errorf("flow: sweep lock decision: %w", err)
	}
	if row.RecordedSeq.Valid {
		return tx.Commit(ctx)
	}
	opened, err := facts.DecisionOpenedAt(ctx, tx, row.OrgID, row.OpenedSeq, row.DecisionID)
	if err != nil {
		return err
	}
	if opened.InputHash != row.InputHash || opened.SnapshotSeq != row.SnapshotSeq {
		return errors.New("flow: sweep decision.opened does not match decision row")
	}
	existingRows, err := q.ListVerdictChecks(ctx, queries.ListVerdictChecksParams{
		OrgID:      row.OrgID,
		DecisionID: row.DecisionID,
	})
	if err != nil {
		return fmt.Errorf("flow: sweep list verdicts: %w", err)
	}
	existing := make(map[string]bool, len(existingRows))
	for _, check := range existingRows {
		existing[check] = true
	}
	checks := append([]string(nil), opened.Checks...)
	sort.Strings(checks)
	var drafts []events.Draft
	for _, check := range checks {
		if existing[check] {
			continue
		}
		var live int
		if err := tx.QueryRow(ctx, `
			SELECT count(*)
			FROM public.river_job
			WHERE kind = $1
			  AND state::text = ANY($2::text[])
			  AND args->>'org' = $3
			  AND args->>'decision_id' = $4
			  AND args->>'check' = $5`,
			KindCheckRun, liveCheckStates, row.OrgID, row.DecisionID, check).Scan(&live); err != nil {
			return fmt.Errorf("flow: sweep live check query: %w", err)
		}
		if live > 0 {
			continue
		}
		runID := facts.RunID(row.DecisionID, check, row.InputHash)
		if runID == "" {
			return errors.New("flow: sweep run id cannot be hashed")
		}
		if s.blobs != nil {
			raw, err := jcs.Marshal(struct {
				Error   string `json:"error"`
				Outcome string `json:"outcome"`
			}{Error: "run_lost", Outcome: "error"})
			if err != nil {
				return err
			}
			digest, err := s.blobs.Put(ctx, row.OrgID, raw)
			if err != nil {
				return fmt.Errorf("flow: sweep store raw output: %w", err)
			}
			drafts = append(drafts, events.Draft{
				Type:    facts.TypeRunRecorded,
				Actor:   ActorWorker,
				Subject: row.DecisionID,
				Payload: facts.RunRecorded{
					Run:       runID,
					Decision:  row.DecisionID,
					Check:     check,
					InputHash: row.InputHash,
					Attempts:  1,
					Outcome:   engine.VerdictError,
					Error:     "run_lost",
					Output:    digest.Hex(),
					LatencyMS: 0,
				},
			})
		}
		drafts = append(drafts, events.Draft{
			Type:    facts.TypeVerdictRecorded,
			Actor:   ActorWorker,
			Subject: row.DecisionID,
			Payload: engine.Verdict{
				Check:    check,
				Decision: row.DecisionID,
				Kind:     engine.VerdictError,
				At:       now.Unix(),
				Run:      runID,
			},
		})
	}
	if len(drafts) == 0 {
		return tx.Commit(ctx)
	}
	if _, err := s.log.Append(ctx, tx, row.OrgID, drafts...); err != nil {
		return fmt.Errorf("flow: sweep append verdicts: %w", err)
	}
	if _, err := s.producer.InsertTx(ctx, tx, DecisionCombineArgs{
		Org:        row.OrgID,
		DecisionID: row.DecisionID,
	}, nil); err != nil {
		return fmt.Errorf("flow: sweep enqueue combine: %w", err)
	}
	return tx.Commit(ctx)
}
