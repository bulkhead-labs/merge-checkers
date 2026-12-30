package flow

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// OpenWorker is the River worker for decision.open.
type OpenWorker struct {
	river.WorkerDefaults[DecisionOpenArgs]
	Svc *Service
}

// Work runs decision.open and completes the job in the same transaction as
// its events and next jobs.
func (w *OpenWorker) Work(ctx context.Context, job *river.Job[DecisionOpenArgs]) error {
	if w == nil || w.Svc == nil {
		return errors.New("flow: open worker service is required")
	}
	return w.Svc.open(ctx, job.Args, func(ctx context.Context, tx pgx.Tx) error {
		_, err := river.JobCompleteTx[*riverpgxv5.Driver](ctx, tx, job)
		return err
	})
}

// Open runs decision.open outside a River worker (tests and direct calls).
func (s *Service) Open(ctx context.Context, args DecisionOpenArgs) error {
	return s.open(ctx, args, noComplete)
}

func (s *Service) open(ctx context.Context, args DecisionOpenArgs, complete completeFunc) error {
	if args.Org == "" || args.Repo == "" || args.PR <= 0 {
		return errors.New("flow: decision.open args are incomplete")
	}
	// The PR may have moved onto a commit that already passed, or a denied one,
	// whether or not a decision can be opened now. This commits on its own, so
	// nothing that stops the decision from opening can lose it.
	deniesSeq, err := s.enqueueDenyApply(ctx, args)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("flow: open begin: %w", err)
	}
	defer tx.Rollback(context.Background())

	if err := lockHead(ctx, tx, args.Org); err != nil {
		return err
	}

	q := queries.New(tx)
	policy, policyHash, err := facts.LatestPolicy(ctx, tx, args.Org)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			if err := callComplete(ctx, tx, complete); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		return err
	}
	snap, snapSeq, err := facts.LatestSnapshotWithSeq(ctx, tx, args.Org, args.Repo, args.PR)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			if err := callComplete(ctx, tx, complete); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		return err
	}
	if snapSeq != deniesSeq {
		// The PR moved since its denies were looked at, and the job for that push
		// may have been dropped as a copy of this one.
		if err := tx.Rollback(ctx); err != nil {
			return fmt.Errorf("flow: open rollback: %w", err)
		}
		return s.open(ctx, args, complete)
	}
	in, err := facts.LatestInput(ctx, tx, args.Org, args.Repo, args.PR)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			if err := callComplete(ctx, tx, complete); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		return err
	}
	if snap.Repo != args.Repo || in.Repo != args.Repo || snap.PR != args.PR || in.PR != args.PR {
		return errors.New("flow: snapshot or input repo/pr does not match decision.open args")
	}
	if snap.Head != in.Head || snap.Base != in.Base || snap.BaseRef != in.BaseRef {
		return errors.New("flow: snapshot and input head/base/base_ref disagree")
	}

	key := engine.Key{
		Org:        args.Org,
		Repo:       args.Repo,
		Head:       snap.Head,
		Base:       snap.Base,
		BaseRef:    snap.BaseRef,
		PolicyHash: policyHash,
	}
	decisionID := engine.DecisionID(key)
	if decisionID == "" {
		return errors.New("flow: decision key cannot be hashed")
	}

	existing, err := q.GetDecisionByID(ctx, queries.GetDecisionByIDParams{OrgID: args.Org, DecisionID: decisionID})
	switch {
	case err == nil:
		// The decision is fixed for its key. Re-insert only missing run jobs;
		// the decision id itself never changes. Skip checks that already have
		// a verdict or an existing check.run job (pending or completed), so a
		// replayed decision.open racing a completing check.run cannot enqueue
		// a redundant third job after the pending-only unique slot frees up.
		if !existing.RecordedSeq.Valid {
			for _, checkID := range policyCheckIDs(policy) {
				if _, err := q.GetVerdict(ctx, queries.GetVerdictParams{
					OrgID: args.Org, DecisionID: decisionID, CheckID: checkID,
				}); err == nil {
					continue
				} else if !errors.Is(err, pgx.ErrNoRows) {
					return fmt.Errorf("flow: lookup verdict: %w", err)
				}
				var present bool
				if err := tx.QueryRow(ctx, `
					SELECT EXISTS (
						SELECT 1 FROM public.river_job
						WHERE kind = $1
						  AND args->>'org' = $2
						  AND args->>'decision_id' = $3
						  AND args->>'check' = $4
						  AND state::text = ANY($5::text[])
					)`, KindCheckRun, args.Org, decisionID, checkID,
					[]string{"available", "pending", "retryable", "running", "scheduled", "completed"},
				).Scan(&present); err != nil {
					return fmt.Errorf("flow: lookup check.run job: %w", err)
				}
				if present {
					continue
				}
				if _, err := s.producer.InsertTx(ctx, tx, CheckRunArgs{
					Org:        args.Org,
					DecisionID: decisionID,
					Check:      checkID,
				}, nil); err != nil {
					return fmt.Errorf("flow: enqueue check.run: %w", err)
				}
			}
		}
		if err := callComplete(ctx, tx, complete); err != nil {
			return err
		}
		return tx.Commit(ctx)
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return fmt.Errorf("flow: lookup decision: %w", err)
	}

	class := changeclass.Classify(policy, snap)
	checks := policyCheckIDs(policy)
	built, err := s.inputBuiltForPolicy(ctx, tx, args.Org, in.InputHash, policyHash)
	if err != nil {
		return err
	}
	if !built {
		// The latest pr.input predates the current policy; opening now would
		// pin an input built for an older policy (old class_paths/links). The
		// reconciler re-ingests open PRs for the new policy and triggers a
		// fresh decision.open.
		if err := callComplete(ctx, tx, complete); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	payload := facts.DecisionOpened{
		DecisionID:  decisionID,
		Key:         key,
		PR:          args.PR,
		Class:       class,
		SnapshotSeq: snapSeq,
		InputHash:   in.InputHash,
		Checks:      checks,
	}
	if _, err := s.log.Append(ctx, tx, args.Org, events.Draft{
		Type:    facts.TypeDecisionOpened,
		Actor:   ActorApp,
		Subject: decisionID,
		Payload: payload,
	}); err != nil {
		return fmt.Errorf("flow: append decision.opened: %w", err)
	}
	for _, checkID := range checks {
		if _, err := s.producer.InsertTx(ctx, tx, CheckRunArgs{
			Org:        args.Org,
			DecisionID: decisionID,
			Check:      checkID,
		}, nil); err != nil {
			return fmt.Errorf("flow: enqueue check.run: %w", err)
		}
	}
	if err := callComplete(ctx, tx, complete); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("flow: commit decision.open: %w", err)
	}
	return nil
}

// enqueueDenyApply queues deny.apply when the PR's latest commit has a deny, or
// when that can't be told because a row does not verify. It returns the seq of
// the snapshot it looked at, or 0 when there is none it can read. An org without
// denies costs one lookup.
func (s *Service) enqueueDenyApply(ctx context.Context, args DecisionOpenArgs) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("flow: open denies begin: %w", err)
	}
	defer tx.Rollback(context.Background())
	snap, seq, err := facts.LatestSnapshotWithSeq(ctx, tx, args.Org, args.Repo, args.PR)
	if errors.Is(err, facts.ErrNotFound) {
		return 0, nil
	}
	if err != nil && release.DatabaseUnavailable(err) {
		return 0, err
	}
	readable := err == nil
	anyDeny, err := queries.New(tx).OrgHasDeny(ctx, args.Org)
	if err != nil {
		return 0, fmt.Errorf("flow: look for denies: %w", err)
	}
	if !anyDeny {
		return seq, nil
	}
	if readable {
		denies, err := release.LoadDenies(ctx, tx, args.Org, args.Repo, snap.Head, math.MaxInt64)
		if err != nil && !errors.Is(err, release.ErrUnverified) {
			return 0, err
		}
		if err == nil && len(denies) == 0 {
			return seq, nil
		}
	}
	if _, err := s.producer.InsertTx(ctx, tx, DenyApplyArgs{
		Org: args.Org, Repo: args.Repo, PR: args.PR, Trigger: "open:" + strconv.FormatInt(seq, 10),
	}, nil); err != nil {
		return 0, fmt.Errorf("flow: enqueue deny.apply: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("flow: commit deny.apply: %w", err)
	}
	return seq, nil
}
