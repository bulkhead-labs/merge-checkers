package flow

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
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

	key := engine.Key{
		Org:        row.OrgID,
		Repo:       row.Repo,
		Head:       row.HeadSha,
		Base:       row.BaseSha,
		BaseRef:    row.BaseRef,
		PolicyHash: row.PolicyHash,
	}
	if engine.DecisionID(key) != row.DecisionID {
		return errors.New("flow: decision row id does not match its key")
	}
	// Appends to the org's log are serialized by its head lock. Taking it before
	// reading means the recorded result covers every deny and release up to it.
	if err := lockHead(ctx, tx, row.OrgID); err != nil {
		return err
	}
	var prev facts.DecisionRecorded
	var passSeq int64
	if row.RecordedSeq.Valid {
		prev, err = facts.LoadDecisionRecorded(ctx, tx, row.OrgID, row.DecisionID, row.RecordedSeq.Int64)
		if err != nil {
			return fmt.Errorf("flow: load previous decision.recorded: %w", err)
		}
		if prev.Passes {
			passSeq = row.RecordedSeq.Int64
		}
	}
	d, _, err := release.DecideLatest(ctx, tx, key, row.Pr, s.clock(), passSeq)
	if err != nil {
		if !errors.Is(err, release.ErrUnverified) && (errors.Is(err, facts.ErrStale) || errors.Is(err, facts.ErrNotFound)) {
			// A newer decision exists or will; this one settles nothing.
			if err := callComplete(ctx, tx, complete); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		return fmt.Errorf("flow: decide from latest facts: %w", err)
	}
	passes := d.Passes()
	deny := facts.RecordedDeny(d.Deny)

	if row.RecordedSeq.Valid {
		// On a stopped commit the checks may still be running, so their result
		// is recorded again when it changes.
		if passes == prev.Passes && deny == prev.Deny &&
			(deny == "" || (d.Outcome == prev.Outcome && d.Complete == prev.Complete)) {
			if err := callComplete(ctx, tx, complete); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		if prev.Passes && !passes && d.Deny != engine.DenyStops {
			return errors.New("flow: decision previously passed but recomputation no longer passes")
		}
		// A release or a deny changed the result: append another
		// decision.recorded and enqueue a settle for the new state.
	} else {
		settleable := d.Complete || d.Outcome == engine.OutcomeHeld || d.Deny == engine.DenyStops
		if !settleable {
			if err := callComplete(ctx, tx, complete); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
	}

	recorded, err := s.log.Append(ctx, tx, row.OrgID, events.Draft{
		Type:    facts.TypeDecisionRecorded,
		Actor:   ActorApp,
		Subject: row.DecisionID,
		Payload: facts.DecisionRecorded{
			DecisionID: row.DecisionID,
			Class:      d.Class,
			Outcome:    d.Outcome,
			Valid:      d.Valid,
			Complete:   d.Complete,
			Passes:     passes,
			Reasons:    append([]engine.Reason(nil), d.Reasons...),
			Deny:       deny,
		},
	})
	if err != nil {
		return fmt.Errorf("flow: append decision.recorded: %w", err)
	}
	// A base_ref is valid for the log but may be too long to encode as a
	// per-base GitHub check name. The decision stays held with reason
	// base_ref_unencodable from engine.Decide and the PR stays blocked because
	// the required check is never posted; enqueueing settle would only loop on
	// the signer's terminal 400 invalid_request.
	if checkname.ContextFor(row.BaseRef) != "" {
		if _, err := s.producer.InsertTx(ctx, tx, SettleArgs{
			Org:        row.OrgID,
			Repo:       row.Repo,
			PR:         row.Pr,
			Head:       row.HeadSha,
			Base:       row.BaseSha,
			BaseRef:    row.BaseRef,
			PolicyHash: row.PolicyHash,
			DecisionID: row.DecisionID,
			Passes:     passes,
			Trigger:    "recorded:" + strconv.FormatInt(recorded[len(recorded)-1].Seq, 10),
		}, nil); err != nil {
			return fmt.Errorf("flow: enqueue settle: %w", err)
		}
	}
	if err := callComplete(ctx, tx, complete); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("flow: commit decision.combine: %w", err)
	}
	return nil
}
