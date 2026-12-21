package proposals

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Sweeper applies approved proposals whose applies_at has passed and
// supersedes proposals whose base policy is stale.
type Sweeper struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// NewSweeper returns a Sweeper using the system clock.
func NewSweeper(pool *pgxpool.Pool) *Sweeper {
	return NewSweeperWithClock(pool, nil)
}

// NewSweeperWithClock returns a Sweeper using now (test-injectable).
func NewSweeperWithClock(pool *pgxpool.Pool, now func() time.Time) *Sweeper {
	if now == nil {
		now = time.Now
	}
	return &Sweeper{pool: pool, now: now}
}

// SweepWorker is the periodic proposals.sweep worker.
type SweepWorker struct {
	river.WorkerDefaults[SweepArgs]
	Svc *Sweeper
}

// Work runs the sweep.
func (w *SweepWorker) Work(ctx context.Context, _ *river.Job[SweepArgs]) error {
	if w == nil || w.Svc == nil {
		return errors.New("proposals: sweep worker service is required")
	}
	return w.Svc.RunSweep(ctx)
}

// RunSweep scans every org that has proposals and, per org under the org head
// lock, supersedes stale-base open proposals and applies approved proposals
// whose applies_at is due. A second run appends nothing.
func (s *Sweeper) RunSweep(ctx context.Context) error {
	if s == nil || s.pool == nil {
		return errors.New("proposals: sweep database pool is required")
	}
	orgs, err := queries.New(s.pool).ListProposalOrgs(ctx)
	if err != nil {
		return fmt.Errorf("proposals: list proposal orgs: %w", err)
	}
	for _, org := range orgs {
		if err := s.sweepOrg(ctx, org); err != nil {
			return err
		}
	}
	return nil
}

func (s *Sweeper) sweepOrg(ctx context.Context, org string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("proposals: sweep begin: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var headSeq int64
	var headHash []byte
	var headWriter string
	if err := tx.QueryRow(ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, org).
		Scan(&headSeq, &headHash, &headWriter); err != nil {
		return fmt.Errorf("proposals: sweep lock head: %w", err)
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	openRows, err := queries.New(tx).ListOpenProposalsForOrg(ctx, org)
	if err != nil {
		return fmt.Errorf("proposals: sweep list open: %w", err)
	}
	if len(openRows) == 0 {
		return tx.Commit(ctx)
	}
	log := NewFullLog(now)
	writer := NewWriter(log)
	for _, open := range openRows {
		v, err := LoadVerified(ctx, tx, org, open.ProposalID)
		if err != nil {
			return err
		}
		if v.Applied != nil || v.Superseded != nil {
			continue
		}
		if v.BaseStale {
			if _, err := writer.AppendProposalSuperseded(ctx, tx, org, "worker", facts.ProposalSuperseded{
				ProposalID: v.Row.ProposalID,
				Reason:     facts.SupersededStaleBase,
			}, now); err != nil {
				return err
			}
			continue
		}
		if v.Row.Status == "approved" && now.Unix() >= v.Action.AppliesAt {
			_, err := Apply(ctx, tx, log, org, "worker", now, v)
			switch {
			case err == nil:
			case errors.Is(err, ErrStaleBase):
				if _, serr := writer.AppendProposalSuperseded(ctx, tx, org, "worker", facts.ProposalSuperseded{
					ProposalID: v.Row.ProposalID,
					Reason:     facts.SupersededStaleBase,
				}, now); serr != nil {
					return serr
				}
			case errors.Is(err, ErrPrecondition):
				if _, serr := writer.AppendProposalSuperseded(ctx, tx, org, "worker", facts.ProposalSuperseded{
					ProposalID: v.Row.ProposalID,
					Reason:     facts.SupersededPrecondition,
				}, now); serr != nil {
					return serr
				}
			default:
				return err
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("proposals: sweep commit: %w", err)
	}
	return nil
}
