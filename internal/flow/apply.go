package flow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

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

// DenyApplyWorker is the River worker for deny.apply.
type DenyApplyWorker struct {
	river.WorkerDefaults[DenyApplyArgs]
	Svc *Service
}

// Work queues the next jobs and completes this one in the same transaction.
func (w *DenyApplyWorker) Work(ctx context.Context, job *river.Job[DenyApplyArgs]) error {
	if w == nil || w.Svc == nil {
		return errors.New("flow: deny.apply worker service is required")
	}
	return w.Svc.applyDenies(ctx, job.Args, false, func(ctx context.Context, tx pgx.Tx) error {
		_, err := river.JobCompleteTx[*riverpgxv5.Driver](ctx, tx, job)
		return err
	})
}

// ApplyDenies runs deny.apply outside a River worker.
func (s *Service) ApplyDenies(ctx context.Context, args DenyApplyArgs) error {
	return s.applyDenies(ctx, args, false, noComplete)
}

// RecordDeny appends a signed deny and queues deny.apply in the caller's
// transaction, which must already hold the matching credential.asserted. An
// error means the deny does not verify or was not written: roll tx back.
func (s *Service) RecordDeny(ctx context.Context, tx pgx.Tx, org, actor string, action engine.DenyAction, assertion facts.ReleaseAssertion, at time.Time) (events.Event, error) {
	ev, err := release.NewWriter(s.log).AppendDenyRecorded(ctx, tx, org, actor, action, assertion, at)
	if err != nil {
		return events.Event{}, err
	}
	if _, err := s.producer.InsertTx(ctx, tx, DenyApplyArgs{
		Org: org, Repo: action.Repo, PR: action.PR, Trigger: "deny:" + strconv.FormatInt(ev.Seq, 10),
	}, nil); err != nil {
		return events.Event{}, fmt.Errorf("flow: enqueue deny.apply: %w", err)
	}
	return ev, nil
}

// applyDenies brings every commit the PR has pointed at in line with the denies
// on it. Current decisions are combined again. Where the GitHub check may still
// show a success that the denies take away, or that can't be verified, the
// decision behind it is settled, so the signer posts a failure. It decides
// nothing itself: combine and the signer each judge the denies again.
//
// recovery limits it to work that is still missing, so the periodic sweep adds
// no jobs once everything is settled.
func (s *Service) applyDenies(ctx context.Context, args DenyApplyArgs, recovery bool, complete completeFunc) error {
	if args.Org == "" || args.Repo == "" || args.PR <= 0 {
		return errors.New("flow: deny.apply args are incomplete")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("flow: deny.apply begin: %w", err)
	}
	defer tx.Rollback(context.Background())

	heads, err := coveredHeads(ctx, tx, args.Org, args.Repo, args.PR)
	if err != nil {
		return err
	}
	q := queries.New(tx)
	for _, head := range heads {
		rows, err := q.ListDecisionsOnCommit(ctx, queries.ListDecisionsOnCommitParams{OrgID: args.Org, Column2: args.Repo, HeadSha: head})
		if err != nil {
			return fmt.Errorf("flow: list decisions on commit: %w", err)
		}
		if len(rows) == 0 {
			continue
		}
		byID := make(map[string]queries.Decision, len(rows))
		current := map[string]bool{}
		settled := map[string]bool{}
		for _, row := range rows {
			byID[row.DecisionID] = row
			if current[row.DecisionID], err = decisionKeyCurrentTx(ctx, tx, row); err != nil {
				return err
			}
			if !current[row.DecisionID] {
				continue
			}
			if recovery {
				if missing, err := s.denyUnrecorded(ctx, tx, row); err != nil {
					return err
				} else if !missing {
					continue
				}
			}
			if _, err := s.producer.InsertTx(ctx, tx, DecisionCombineArgs{
				Org: row.OrgID, DecisionID: row.DecisionID, Trigger: args.Trigger,
			}, nil); err != nil {
				return fmt.Errorf("flow: enqueue combine: %w", err)
			}
		}
		for _, row := range rows {
			if settled[row.BaseRef] || checkname.ContextFor(row.BaseRef) == "" {
				continue
			}
			settled[row.BaseRef] = true
			check, err := release.JudgeCommitCheck(ctx, tx, args.Org, args.Repo, head, row.BaseRef, "", false)
			if err != nil {
				return err
			}
			if check == nil || (check.Err == nil && current[check.DecisionID]) {
				// Combine records and settles a current decision.
				continue
			}
			target, ok := byID[check.DecisionID]
			if !ok {
				return errors.New("flow: settled decision has no row")
			}
			if _, err := s.producer.InsertTx(ctx, tx, SettleArgs{
				Org:        target.OrgID,
				Repo:       target.Repo,
				PR:         target.Pr,
				Head:       target.HeadSha,
				Base:       target.BaseSha,
				BaseRef:    target.BaseRef,
				PolicyHash: target.PolicyHash,
				DecisionID: target.DecisionID,
			}, nil); err != nil {
				return fmt.Errorf("flow: enqueue settle: %w", err)
			}
		}
	}
	if err := callComplete(ctx, tx, complete); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("flow: commit deny.apply: %w", err)
	}
	return nil
}

// denyUnrecorded reports whether combine would record another deny state for a
// current decision than its latest decision.recorded has. While the denies don't
// verify combine can record nothing, so it reports false.
func (s *Service) denyUnrecorded(ctx context.Context, tx pgx.Tx, row queries.Decision) (bool, error) {
	var recorded facts.DecisionRecorded
	if row.RecordedSeq.Valid {
		var err error
		recorded, err = facts.LoadDecisionRecorded(ctx, tx, row.OrgID, row.DecisionID, row.RecordedSeq.Int64)
		if err != nil {
			return false, fmt.Errorf("flow: load decision.recorded: %w", err)
		}
	}
	key := engine.Key{Org: row.OrgID, Repo: row.Repo, Head: row.HeadSha, Base: row.BaseSha, BaseRef: row.BaseRef, PolicyHash: row.PolicyHash}
	d, _, err := release.DecideLatest(ctx, tx, key, row.Pr, s.clock(), recorded.Passes)
	if errors.Is(err, facts.ErrStale) || errors.Is(err, release.ErrUnverified) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return facts.RecordedDeny(d.Deny) != recorded.Deny, nil
}

// coveredHeads lists every commit the PR may have pointed at. It only picks the
// commits to look at, so a row that does not verify still counts here: judging
// that commit then fails closed.
func coveredHeads(ctx context.Context, tx pgx.Tx, org, repo string, pr int64) ([]string, error) {
	q := queries.New(tx)
	var heads []string
	seen := map[string]bool{}
	add := func(head string) {
		if head != "" && !seen[head] {
			seen[head] = true
			heads = append(heads, head)
		}
	}
	for _, typ := range []string{facts.TypePRSnapshot, facts.TypeDenyRecorded} {
		rows, err := q.EventsByTypeSubjectFoldBefore(ctx, queries.EventsByTypeSubjectFoldBeforeParams{
			OrgID: org, Type: typ, Lower: facts.DenySubject(repo, pr), Seq: math.MaxInt64,
		})
		if err != nil {
			return nil, fmt.Errorf("flow: load %s: %w", typ, err)
		}
		for _, row := range rows {
			var body struct {
				Payload struct {
					Head   string `json:"head"`
					Action struct {
						Head string `json:"head"`
					} `json:"action"`
				} `json:"payload"`
			}
			if json.Unmarshal(row.Body, &body) == nil {
				add(body.Payload.Head)
				add(body.Payload.Action.Head)
			}
		}
	}
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT head_sha FROM public.decisions
		WHERE org_id = $1 AND lower(repo) = lower($2::text) AND pr = $3
		ORDER BY head_sha`, org, repo, pr)
	if err != nil {
		return nil, fmt.Errorf("flow: list the PR's decided commits: %w", err)
	}
	decided, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("flow: list the PR's decided commits: %w", err)
	}
	for _, head := range decided {
		add(head)
	}
	return heads, nil
}

// sweepDenies looks again at every denied PR and queues what is still missing,
// so a lost deny.apply, combine or settle job never leaves a denied commit
// showing success.
func (s *Service) sweepDenies(ctx context.Context) error {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT org_id, subject FROM public.events
		WHERE type = $1 ORDER BY org_id, subject`, facts.TypeDenyRecorded)
	if err != nil {
		return fmt.Errorf("list denied pull requests: %w", err)
	}
	type denied struct{ Org, Subject string }
	prs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[denied])
	if err != nil {
		return fmt.Errorf("list denied pull requests: %w", err)
	}
	var errs []error
	for _, d := range prs {
		if ctx.Err() != nil {
			break
		}
		cut := strings.LastIndexByte(d.Subject, '#')
		pr, err := strconv.ParseInt(d.Subject[cut+1:], 10, 64)
		if cut < 1 || err != nil {
			errs = append(errs, fmt.Errorf("flow: deny.recorded subject %q in %s is malformed", d.Subject, d.Org))
			continue
		}
		args := DenyApplyArgs{Org: d.Org, Repo: d.Subject[:cut], PR: pr, Trigger: "sweep"}
		if err := s.applyDenies(ctx, args, true, noComplete); err != nil {
			errs = append(errs, fmt.Errorf("flow: recovery sweep denies %s %s: %w", d.Org, d.Subject, err))
		}
	}
	return errors.Join(errs...)
}
