package flow

import (
	"context"
	"errors"
	"fmt"
	"strconv"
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
// on it. It decides nothing itself: combine and the signer each judge the denies
// again. Each commit has its own transaction, so one that fails never holds back
// the others, and complete runs only when every commit is done.
//
// When a snapshot of the PR does not verify, the denies on every commit of the
// repository are unknown, so every commit there that may show a success is
// looked at.
//
// recovery limits it to work that is still missing, so the periodic sweep adds
// no jobs once everything is settled. It then also reports the rows that can't
// be verified.
func (s *Service) applyDenies(ctx context.Context, args DenyApplyArgs, recovery bool, complete completeFunc) error {
	if args.Org == "" || args.Repo == "" || args.PR <= 0 {
		return errors.New("flow: deny.apply args are incomplete")
	}
	var commits []commitRef
	known := true
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		heads, ok, err := facts.PRCommits(ctx, tx, args.Org, args.Repo, args.PR)
		if err != nil {
			return err
		}
		known = ok
		for _, head := range heads {
			commits = append(commits, commitRef{Repo: args.Repo, Head: head})
		}
		if !known {
			more, err := commitsShowingSuccess(ctx, tx, args.Org, args.Repo)
			if err != nil {
				return err
			}
			commits = append(commits, more...)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("flow: deny.apply list commits: %w", err)
	}
	var errs []error
	if !known && recovery {
		errs = append(errs, fmt.Errorf("flow: a pr.snapshot of %s does not verify", facts.DenySubject(args.Repo, args.PR)))
	}
	errs = append(errs, s.applyCommits(ctx, args.Org, commits, args.Trigger, recovery))
	if recovery {
		return errors.Join(errs...)
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return callComplete(ctx, tx, complete) })
}

// commitRef is a commit of one repository.
type commitRef struct{ Repo, Head string }

func (s *Service) applyCommits(ctx context.Context, org string, commits []commitRef, trigger string, recovery bool) error {
	var errs []error
	for _, c := range commits {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if err := s.applyCommit(ctx, org, c, trigger, recovery); err != nil {
			errs = append(errs, fmt.Errorf("flow: apply denies to %s@%s: %w", c.Repo, c.Head, err))
		}
	}
	return errors.Join(errs...)
}

// applyCommit queues what the denies on one commit still need. Every GitHub
// check on it that may show a success which the denies take away, or which can't
// be verified, gets a settle, and the signer turns it into a failure. That never
// waits for the app to record anything, because it may not be able to. Current
// decisions are also combined again, so the record says what the check says.
//
// A row that can't be read or verified never stops this: it is a reason to ask
// the signer, which judges everything again and can't pass because it was asked
// once too often. Only a database that does not answer is an error to retry.
func (s *Service) applyCommit(ctx context.Context, org string, c commitRef, trigger string, recovery bool) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback(context.Background())
	rows, err := queries.New(tx).ListDecisionsOnCommit(ctx, queries.ListDecisionsOnCommitParams{OrgID: org, Column2: c.Repo, HeadSha: c.Head})
	if err != nil {
		return fmt.Errorf("list decisions: %w", err)
	}
	var unreadable []error
	byID := make(map[string]queries.Decision, len(rows))
	current := make(map[string]bool, len(rows))
	for _, row := range rows {
		byID[row.DecisionID] = row
		combine, err := decisionKeyCurrentTx(ctx, tx, row)
		if err == nil {
			current[row.DecisionID] = combine
			if combine && recovery {
				combine, err = s.denyUnrecorded(ctx, tx, row)
			}
		}
		if err != nil {
			if release.DatabaseUnavailable(err) {
				return err
			}
			unreadable = append(unreadable, fmt.Errorf("decision %s: %w", row.DecisionID, err))
			// The combine job retries for a while and says what is wrong. The
			// sweep reports it instead of queueing one every minute.
			combine = !recovery
		}
		if !combine {
			continue
		}
		if _, err := s.producer.InsertTx(ctx, tx, DecisionCombineArgs{
			Org: row.OrgID, DecisionID: row.DecisionID, Trigger: trigger,
		}, nil); err != nil {
			return fmt.Errorf("enqueue combine: %w", err)
		}
	}
	done := map[string]bool{}
	for _, row := range rows {
		if done[row.BaseRef] || checkname.ContextFor(row.BaseRef) == "" {
			continue
		}
		done[row.BaseRef] = true
		check, err := release.JudgeCommitCheck(ctx, tx, org, c.Repo, c.Head, row.BaseRef, "", s.clock(), false)
		if err != nil {
			return err
		}
		if check == nil {
			continue
		}
		target, ok := byID[check.DecisionID]
		if !ok {
			return errors.New("the decision behind the check has no row")
		}
		if check.Err != nil {
			unreadable = append(unreadable, fmt.Errorf("success of decision %s: %w", check.DecisionID, check.Err))
			if current[check.DecisionID] {
				// The signer judges a current decision from its latest facts
				// alone. When those verify and pass, asking would change nothing.
				d, _, err := release.DecideLatest(ctx, tx, decisionKey(target), target.Pr, s.clock(), 0)
				if err != nil && release.DatabaseUnavailable(err) {
					return err
				}
				if err == nil && d.Passes() {
					continue
				}
			}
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
			Trigger:    trigger,
		}, nil); err != nil {
			return fmt.Errorf("enqueue settle: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	if recovery {
		return errors.Join(unreadable...)
	}
	return nil
}

func decisionKey(row queries.Decision) engine.Key {
	return engine.Key{Org: row.OrgID, Repo: row.Repo, Head: row.HeadSha, Base: row.BaseSha, BaseRef: row.BaseRef, PolicyHash: row.PolicyHash}
}

// denyUnrecorded reports whether combine would record another deny state for a
// current decision than its latest decision.recorded has. An error that isn't
// the database's means combine can record nothing.
func (s *Service) denyUnrecorded(ctx context.Context, tx pgx.Tx, row queries.Decision) (bool, error) {
	var recorded facts.DecisionRecorded
	var passSeq int64
	if row.RecordedSeq.Valid {
		var err error
		recorded, err = facts.LoadDecisionRecorded(ctx, tx, row.OrgID, row.DecisionID, row.RecordedSeq.Int64)
		if err != nil {
			return false, err
		}
		if recorded.Passes {
			passSeq = row.RecordedSeq.Int64
		}
	}
	d, _, err := release.DecideLatest(ctx, tx, decisionKey(row), row.Pr, s.clock(), passSeq)
	if errors.Is(err, facts.ErrStale) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return facts.RecordedDeny(d.Deny) != recorded.Deny, nil
}

// showsSuccessSQL says whether a GitHub check on the commit of decision d may
// show a success: the latest settlement for its commit and base branch is not a
// failure, or the app recorded something else than a failure after it. It covers
// at least what facts.SuccessOnCommit finds. It only searches bytes and checks
// the row's hash, so a damaged body counts as a possible success and can't make
// the query fail.
const showsSuccessSQL = `(
    EXISTS (
        SELECT 1 FROM (
            SELECT ss.body, ss.prev_hash, ss.hash
            FROM public.decisions o
            JOIN public.events ss ON ss.org_id = o.org_id AND ss.type = 'signer.settled'
                AND ss.subject = o.decision_id AND ss.writer = 'mc_signer'
            WHERE o.org_id = d.org_id AND lower(o.repo) = lower(d.repo)
              AND o.head_sha = d.head_sha AND o.base_ref = d.base_ref
            ORDER BY ss.seq DESC LIMIT 1
        ) last
        WHERE position('"passes":false'::bytea IN last.body) = 0
           OR position('"conclusion":"failure"'::bytea IN last.body) = 0
           OR sha256(last.prev_hash || last.body) <> last.hash
    )
    OR (
        d.recorded_seq >= COALESCE((
            SELECT max(ss.seq)
            FROM public.decisions o
            JOIN public.events ss ON ss.org_id = o.org_id AND ss.type = 'signer.settled'
                AND ss.subject = o.decision_id AND ss.writer = 'mc_signer'
            WHERE o.org_id = d.org_id AND lower(o.repo) = lower(d.repo)
              AND o.head_sha = d.head_sha AND o.base_ref = d.base_ref
        ), 0)
        AND NOT EXISTS (
            SELECT 1 FROM public.events r
            WHERE r.org_id = d.org_id AND r.seq = d.recorded_seq
              AND position('"passes":false'::bytea IN r.body) > 0
              AND sha256(r.prev_hash || r.body) = r.hash
        )
    )
)`

// commitsShowingSuccess lists the commits of repo, or of the whole org when repo
// is empty, whose GitHub check may show a success.
func commitsShowingSuccess(ctx context.Context, tx pgx.Tx, org, repo string) ([]commitRef, error) {
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT d.repo, d.head_sha FROM public.decisions d
		WHERE d.org_id = $1 AND ($2::text = '' OR lower(d.repo) = lower($2::text)) AND `+showsSuccessSQL+`
		ORDER BY d.repo, d.head_sha`, org, repo)
	if err != nil {
		return nil, fmt.Errorf("list commits showing success: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[commitRef])
}

// deniedPR is a denied pull request as deny.recorded names it.
type deniedPR struct{ Org, Subject string }

type denySweepRow struct {
	deniedPR
	Work bool
}

// listDeniedPRsSQL pages through the denied PRs and says which need a look: one
// with a commit that may show a success, with a current decision that is not
// recorded as stopped, or with a row that does not verify. A PR that is denied
// everywhere needs none, so the sweep's cost follows the work that is left, not
// the number of denies.
const listDeniedPRsSQL = `
WITH page AS (
    SELECT DISTINCT org_id, subject
    FROM public.events
    WHERE type = 'deny.recorded' AND (org_id, subject) > ($1::text, $2::text)
    ORDER BY org_id, subject
    LIMIT $3::int
),
history AS MATERIALIZED (
    SELECT p.org_id, p.subject,
           e.type <> 'pr.input' AND sha256(e.prev_hash || e.body) <> e.hash AS damaged,
           CASE WHEN position('"head":"'::bytea IN e.body) > 0 THEN
               substring(encode(substring(e.body FROM position('"head":"'::bytea IN e.body) + 8 FOR 64), 'escape') FROM '^[0-9a-f]+')
           END AS head
    FROM page p
    JOIN public.events e ON e.org_id = p.org_id
        AND e.type IN ('pr.snapshot', 'pr.input', 'deny.recorded')
        AND lower(e.subject) = lower(p.subject)
),
heads AS (
    SELECT DISTINCT org_id, subject, head FROM history WHERE head IS NOT NULL
)
SELECT p.org_id, p.subject,
    EXISTS (SELECT 1 FROM history h WHERE h.org_id = p.org_id AND h.subject = p.subject AND h.damaged)
    OR EXISTS (
        SELECT 1
        FROM heads h
        JOIN public.decisions d ON d.org_id = h.org_id AND d.head_sha = h.head
            AND lower(d.repo) = lower(regexp_replace(p.subject, '#[0-9]+$', ''))
        WHERE h.org_id = p.org_id AND h.subject = p.subject AND d.base_ref <> ''
          AND (` + showsSuccessSQL + `
              OR (
                  NOT EXISTS (
                      SELECT 1 FROM public.events r
                      WHERE r.org_id = d.org_id AND r.seq = d.recorded_seq
                        AND position('"deny":"stops"'::bytea IN r.body) > 0
                  )
                  AND d.policy_hash = (
                      SELECT pe.subject FROM public.events pe
                      WHERE pe.org_id = d.org_id AND pe.type = 'policy.version'
                      ORDER BY pe.seq DESC LIMIT 1
                  )
                  AND (
                      SELECT position(convert_to('"head":"' || d.head_sha || '"', 'UTF8') IN se.body) > 0
                         AND position(convert_to('"base":"' || d.base_sha || '"', 'UTF8') IN se.body) > 0
                      FROM public.events se
                      WHERE se.org_id = d.org_id AND se.type = 'pr.snapshot'
                        AND se.subject = d.repo || '#' || d.pr::text
                      ORDER BY se.seq DESC LIMIT 1
                  )
              )
          )
    ) AS work
FROM page p
ORDER BY p.org_id, p.subject`

// sweepDenies queues what is still missing for denied PRs, so a lost deny.apply,
// combine or settle job never leaves a denied commit showing success. It goes on
// after the PR the last sweep looked at, and moves on before it handles one, so
// neither a long list nor one slow PR keeps the others from being reached.
func (s *Service) sweepDenies(ctx context.Context) error {
	s.denySweepMu.Lock()
	start := s.denySweep
	s.denySweepMu.Unlock()
	var errs []error
	cursor, wrapped := start, start == deniedPR{}
	for {
		if ctx.Err() != nil {
			return errors.Join(errs...)
		}
		rows, err := s.pool.Query(ctx, listDeniedPRsSQL, cursor.Org, cursor.Subject, sweepBatchSize)
		if err != nil {
			return errors.Join(append(errs, fmt.Errorf("list denied pull requests: %w", err))...)
		}
		page, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r denySweepRow, err error) {
			return r, row.Scan(&r.Org, &r.Subject, &r.Work)
		})
		if err != nil {
			return errors.Join(append(errs, fmt.Errorf("list denied pull requests: %w", err))...)
		}
		for _, r := range page {
			if ctx.Err() != nil {
				return errors.Join(errs...)
			}
			cursor = r.deniedPR
			s.denySweepMu.Lock()
			s.denySweep = cursor
			s.denySweepMu.Unlock()
			if r.Work {
				if err := s.recoverDenies(ctx, cursor); err != nil {
					errs = append(errs, fmt.Errorf("flow: recovery sweep denies %s %s: %w", cursor.Org, cursor.Subject, err))
				}
			}
			if wrapped && cursor == start {
				return errors.Join(errs...)
			}
		}
		if len(page) < sweepBatchSize {
			if wrapped {
				return errors.Join(errs...)
			}
			cursor, wrapped = deniedPR{}, true
		}
	}
}

func (s *Service) recoverDenies(ctx context.Context, d deniedPR) error {
	repo, pr, ok := facts.ParseDenySubject(d.Subject)
	if ok {
		return s.applyDenies(ctx, DenyApplyArgs{Org: d.Org, Repo: repo, PR: pr, Trigger: "sweep"}, true, noComplete)
	}
	// Nobody can tell which PR this deny is on, so no commit of the org may keep
	// a success.
	var commits []commitRef
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) (err error) {
		commits, err = commitsShowingSuccess(ctx, tx, d.Org, "")
		return err
	}); err != nil {
		return err
	}
	return errors.Join(errors.New("flow: the subject of a deny.recorded is malformed"), s.applyCommits(ctx, d.Org, commits, "sweep", true))
}
