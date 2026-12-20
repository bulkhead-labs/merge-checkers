package flow

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// CombineWorker is the River worker for decision.combine.
type CombineWorker struct {
	river.WorkerDefaults[DecisionCombineArgs]
	Svc *Service
}

// Work combines verdicts and completes the job in the same transaction.
func (w *CombineWorker) Work(ctx context.Context, job *river.Job[DecisionCombineArgs]) error {
	if w == nil || w.Svc == nil {
		return errors.New("flow: combine worker service is required")
	}
	return w.Svc.combine(ctx, job.Args, func(ctx context.Context, tx pgx.Tx) error {
		_, err := river.JobCompleteTx[*riverpgxv5.Driver](ctx, tx, job)
		return err
	})
}

// Combine runs decision.combine outside a River worker.
func (s *Service) Combine(ctx context.Context, args DecisionCombineArgs) error {
	return s.combine(ctx, args, noComplete)
}

func (s *Service) combine(ctx context.Context, args DecisionCombineArgs, complete completeFunc) error {
	if args.Org == "" || args.DecisionID == "" {
		return errors.New("flow: decision.combine args are incomplete")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("flow: combine begin: %w", err)
	}
	defer tx.Rollback(context.Background())

	q := queries.New(tx)
	row, err := q.GetDecisionByIDForUpdate(ctx, queries.GetDecisionByIDForUpdateParams{
		OrgID:      args.Org,
		DecisionID: args.DecisionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if err := callComplete(ctx, tx, complete); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		return fmt.Errorf("flow: lock decision: %w", err)
	}
	if row.RecordedSeq.Valid {
		if err := callComplete(ctx, tx, complete); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}

	key := engine.Key{
		Org:        row.OrgID,
		Repo:       row.Repo,
		Head:       row.HeadSha,
		Base:       row.BaseSha,
		PolicyHash: row.PolicyHash,
	}
	if engine.DecisionID(key) != row.DecisionID {
		return errors.New("flow: decision row id does not match its key")
	}
	req := facts.Request{
		Org:        row.OrgID,
		Repo:       row.Repo,
		PR:         row.Pr,
		Head:       row.HeadSha,
		Base:       row.BaseSha,
		PolicyHash: row.PolicyHash,
		DecisionID: row.DecisionID,
	}
	in, err := facts.LoadInput(ctx, tx, row.OrgID, req)
	if err != nil {
		if errors.Is(err, facts.ErrStale) || errors.Is(err, facts.ErrNotFound) {
			// A newer decision exists or will; this one settles nothing.
			if err := callComplete(ctx, tx, complete); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		return fmt.Errorf("flow: load decision facts: %w", err)
	}

	class := changeclass.Classify(in.Policy, in.Snapshot)
	subject := engine.Subject{
		Key:        key,
		PR:         row.Pr,
		Class:      class,
		Initiators: append([]int64(nil), in.Snapshot.Initiators...),
	}
	// M1 has no release verifier: combine ignores release.recorded facts and
	// recomputes from verdicts alone.
	d := engine.Decide(in.Policy, in.Verdicts, nil, subject)
	settleable := d.Complete || d.Outcome == engine.OutcomeHeld
	if !settleable {
		if err := callComplete(ctx, tx, complete); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}

	if _, err := s.log.Append(ctx, tx, row.OrgID, events.Draft{
		Type:    facts.TypeDecisionRecorded,
		Actor:   ActorApp,
		Subject: row.DecisionID,
		Payload: facts.DecisionRecorded{
			DecisionID: row.DecisionID,
			Class:      d.Class,
			Outcome:    d.Outcome,
			Valid:      d.Valid,
			Complete:   d.Complete,
			Passes:     d.Passes(),
			Reasons:    append([]engine.Reason(nil), d.Reasons...),
		},
	}); err != nil {
		return fmt.Errorf("flow: append decision.recorded: %w", err)
	}
	if _, err := s.producer.InsertTx(ctx, tx, SettleArgs{
		Org:        row.OrgID,
		Repo:       row.Repo,
		PR:         row.Pr,
		Head:       row.HeadSha,
		Base:       row.BaseSha,
		PolicyHash: row.PolicyHash,
		DecisionID: row.DecisionID,
	}, nil); err != nil {
		return fmt.Errorf("flow: enqueue settle: %w", err)
	}
	if err := callComplete(ctx, tx, complete); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("flow: commit decision.combine: %w", err)
	}
	return nil
}
