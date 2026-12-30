package flow

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// liveCheckStates are the River job states that count as a check.run still
// being able to produce a verdict. The same pending-state set is used for
// recovery uniqueness so discarded jobs can be re-enqueued.
var liveCheckStates = []string{"available", "pending", "retryable", "running", "scheduled"}

// sweepBatchSize bounds each candidate query. The sweep walks candidates with
// a keyset cursor and isolates each row in its own transaction, so one bad
// decision does not stop or starve later rows or orgs.
const sweepBatchSize = 100

// defaultSweepPhaseTimeout bounds each recovery phase independently. The
// sweep job has a one-minute River timeout; without a per-phase budget a slow
// or large early phase could consume the whole call and the settle and release
// phases would never run. A phase that exhausts its budget returns an error
// (so the sweep job logs it) and keeps any row errors it already collected;
// later phases still run. The next sweep starts that phase from the beginning
// and re-scans (already-recovered work is skipped by idempotency), so a
// persistently slow phase reports on every sweep instead of failing silently.
const defaultSweepPhaseTimeout = 10 * time.Second

// SweepWorker is the periodic runs.sweep worker. Despite the historical kind
// name it is the flow recovery sweep: it records run_lost verdicts after the
// run deadline and re-enqueues missing decision.open, check.run,
// decision.combine and settle work idempotently.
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

// RunSweep is the periodic flow recovery sweep. It:
//   - re-enqueues decision.open for the latest pr.input/snapshot pair only
//     when that input was built for the current policy, no decision exists for
//     the current policy and no open job is pending;
//   - for current unrecorded decisions, re-enqueues missing check.run jobs
//     before RunDeadline, records run_lost error verdicts past the deadline as
//     before, and re-enqueues a missing decision.combine; decisions a deny
//     stopped before their checks finished are handled the same way;
//   - for current recorded decisions, re-enqueues settle when the latest
//     decision.recorded has no latest signer.settled at or after it with the
//     same passes, or when a later signer.settled on the same head under a
//     different policy hash exists (rollback); and
//   - for current recorded decisions, re-enqueues decision.combine when a
//     release.recorded event after the latest decision.recorded has no
//     completed or pending combine; and
//   - for denied PRs with a covered commit not known to be failing on GitHub, or
//     whose current decision doesn't record the deny yet, re-enqueues settle or
//     decision.combine. This phase goes on where the last sweep stopped.
//
// Superseded decisions (whose policy, head or base is no longer current for
// the PR) and stale-policy inputs are never selected or acted on, so repeated
// sweeps do not grow jobs for old decisions. Every enqueue is idempotent
// through pending-state River uniqueness, each decision row is locked and
// re-checked inside its transaction, and each phase has its own time budget.
// Errors are joined so one failing row never starves the rest.
func (s *Service) RunSweep(ctx context.Context) error {
	now := s.clock().UTC()
	cutoff := now.Add(-s.runDeadline)
	var errs []error
	phase := func(name string, fn func(context.Context) error) {
		pctx, cancel := context.WithTimeout(ctx, s.sweepPhaseTimeout)
		defer cancel()
		err := fn(pctx)
		if pctx.Err() != nil && ctx.Err() == nil {
			// This phase spent its budget. Report it (and any row errors it
			// collected) instead of dropping it silently; later phases still
			// run, and the next sweep rescans from the start of the phase.
			if err == nil {
				err = pctx.Err()
			} else {
				err = errors.Join(err, pctx.Err())
			}
			errs = append(errs, fmt.Errorf("flow: recovery sweep %s budget exhausted after %s: %w", name, s.sweepPhaseTimeout, err))
			return
		}
		if err == nil {
			return
		}
		errs = append(errs, fmt.Errorf("flow: recovery sweep %s: %w", name, err))
	}
	phase("decision.open", s.sweepMissingDecisionOpens)
	phase("unrecorded", func(ctx context.Context) error {
		return s.sweepUnrecordedDecisions(ctx, cutoff, now)
	})
	phase("settle", s.sweepUnsettledDecisions)
	phase("combine", s.sweepReleaseCombines)
	phase("denies", s.sweepDenies)
	return errors.Join(errs...)
}

const listOpenRecoverySQL = `
WITH latest_policy AS (
    SELECT DISTINCT ON (e.org_id) e.org_id, e.subject AS policy_hash, e.seq AS policy_seq
    FROM public.events e
    WHERE e.type = 'policy.version'
    ORDER BY e.org_id, e.seq DESC
),
latest_input AS (
    SELECT DISTINCT ON (e.org_id, e.subject)
           e.org_id, e.subject, e.seq, e.body,
           (e.seq > lp.policy_seq OR EXISTS (
               SELECT 1 FROM public.blobs b
               WHERE b.org_id = e.org_id
                 AND b.digest = decode(convert_from(e.body, 'UTF8')::jsonb -> 'payload' ->> 'input_hash', 'hex')
                 AND position(convert_to('"policy_hash":"' || lp.policy_hash || '"', 'UTF8') IN b.data) > 0
           )) AS input_for_current_policy
    FROM public.events e
    JOIN latest_policy lp ON lp.org_id = e.org_id
    WHERE e.type = 'pr.input'
      AND (e.org_id, e.subject) > ($1::text, $2::text)
    ORDER BY e.org_id, e.subject, e.seq DESC
),
latest_snapshot AS (
    SELECT DISTINCT ON (e.org_id, e.subject) e.org_id, e.subject, e.seq, e.body
    FROM public.events e
    WHERE e.type = 'pr.snapshot'
      AND (e.org_id, e.subject) > ($1::text, $2::text)
    ORDER BY e.org_id, e.subject, e.seq DESC
)
SELECT li.org_id,
       li.subject,
       (convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'repo') AS repo,
       ((convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'pr')::bigint) AS pr
FROM latest_input li
JOIN latest_policy lp ON lp.org_id = li.org_id
JOIN latest_snapshot ls ON ls.org_id = li.org_id AND ls.subject = li.subject
WHERE li.input_for_current_policy
  AND (convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'repo') =
      (convert_from(ls.body, 'UTF8')::jsonb -> 'payload' ->> 'repo')
  AND (convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'pr') =
      (convert_from(ls.body, 'UTF8')::jsonb -> 'payload' ->> 'pr')
  AND (convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'head') =
      (convert_from(ls.body, 'UTF8')::jsonb -> 'payload' ->> 'head')
  AND (convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'base') =
      (convert_from(ls.body, 'UTF8')::jsonb -> 'payload' ->> 'base')
  AND COALESCE(convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'base_ref', '') <> ''
  AND (convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'base_ref') =
      (convert_from(ls.body, 'UTF8')::jsonb -> 'payload' ->> 'base_ref')
  AND NOT EXISTS (
      SELECT 1 FROM public.decisions d
      WHERE d.org_id = li.org_id
        AND d.repo = (convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'repo')
        AND d.pr = ((convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'pr')::bigint)
        AND d.head_sha = (convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'head')
        AND d.base_sha = (convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'base')
        AND d.base_ref = (convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'base_ref')
        AND d.policy_hash = lp.policy_hash
  )
  AND NOT EXISTS (
      SELECT 1 FROM public.river_job j
      WHERE j.kind = $5::text
        AND j.state::text = ANY($4::text[])
        AND j.args->>'org' = li.org_id
        AND j.args->>'repo' = (convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'repo')
        AND (j.args->>'pr')::bigint = ((convert_from(li.body, 'UTF8')::jsonb -> 'payload' ->> 'pr')::bigint)
  )
ORDER BY li.org_id, li.subject
LIMIT $3::int`

type openRecoveryCandidate struct {
	Org, Subject, Repo string
	PR                 int64
}

func (s *Service) sweepMissingDecisionOpens(ctx context.Context) error {
	cursorOrg, cursorSubject := "", ""
	var errs []error
	for {
		if ctx.Err() != nil {
			return errors.Join(errs...)
		}
		rows, err := s.pool.Query(ctx, listOpenRecoverySQL,
			cursorOrg, cursorSubject, sweepBatchSize, liveCheckStates, KindDecisionOpen)
		if err != nil {
			return fmt.Errorf("list open recovery candidates: %w", err)
		}
		var batch []openRecoveryCandidate
		for rows.Next() {
			var c openRecoveryCandidate
			if err := rows.Scan(&c.Org, &c.Subject, &c.Repo, &c.PR); err != nil {
				rows.Close()
				return fmt.Errorf("scan open recovery candidate: %w", err)
			}
			batch = append(batch, c)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("read open recovery candidates: %w", err)
		}
		rows.Close()
		if len(batch) == 0 {
			break
		}
		for _, c := range batch {
			cursorOrg, cursorSubject = c.Org, c.Subject
			if ctx.Err() != nil {
				return errors.Join(errs...)
			}
			if err := s.recoverDecisionOpen(ctx, c); err != nil {
				errs = append(errs, fmt.Errorf("flow: recovery enqueue decision.open %s %s#%d: %w", c.Org, c.Repo, c.PR, err))
			}
		}
		if len(batch) < sweepBatchSize {
			break
		}
	}
	return errors.Join(errs...)
}

// recoverDecisionOpen re-checks one candidate under the org head lock before
// enqueueing decision.open: the latest pr.input must still be built for the
// current policy, the latest snapshot must match it, and no decision may exist
// for the current key. The candidate query selects the latest pr.input when
// it is newer than the latest policy.version or when its manifest
// policy_hash matches the current policy (an older input reinstated by a fast
// A->B->A rollback); inputs built for another policy are left to the
// reconciler, which knows which PRs are open and re-ingests them.
func (s *Service) recoverDecisionOpen(ctx context.Context, c openRecoveryCandidate) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("sweep open begin: %w", err)
	}
	defer tx.Rollback(context.Background())
	if err := lockHead(ctx, tx, c.Org); err != nil {
		return err
	}
	_, policyHash, err := facts.LatestPolicy(ctx, tx, c.Org)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return tx.Commit(ctx)
		}
		return err
	}
	snap, err := facts.LatestSnapshot(ctx, tx, c.Org, c.Repo, c.PR)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return tx.Commit(ctx)
		}
		return err
	}
	in, err := facts.LatestInput(ctx, tx, c.Org, c.Repo, c.PR)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return tx.Commit(ctx)
		}
		return err
	}
	if snap.Repo != c.Repo || in.Repo != c.Repo || snap.PR != c.PR || in.PR != c.PR {
		return tx.Commit(ctx)
	}
	if snap.Head != in.Head || snap.Base != in.Base || snap.BaseRef != in.BaseRef {
		return tx.Commit(ctx)
	}
	built, err := s.inputBuiltForPolicy(ctx, tx, c.Org, in.InputHash, policyHash)
	if err != nil {
		return err
	}
	if !built {
		return tx.Commit(ctx)
	}
	key := engine.Key{
		Org:        c.Org,
		Repo:       c.Repo,
		Head:       snap.Head,
		Base:       snap.Base,
		BaseRef:    snap.BaseRef,
		PolicyHash: policyHash,
	}
	if engine.DecisionID(key) == "" {
		return errors.New("flow: sweep decision key cannot be hashed")
	}
	if _, err := queries.New(tx).GetDecisionByKey(ctx, queries.GetDecisionByKeyParams{
		OrgID:      c.Org,
		Repo:       c.Repo,
		HeadSha:    snap.Head,
		BaseSha:    snap.Base,
		BaseRef:    snap.BaseRef,
		PolicyHash: policyHash,
	}); err == nil {
		return tx.Commit(ctx)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("flow: sweep lookup decision: %w", err)
	}
	if _, err := s.producer.InsertTx(ctx, tx, DecisionOpenArgs{Org: c.Org, Repo: c.Repo, PR: c.PR}, nil); err != nil {
		return fmt.Errorf("flow: sweep enqueue decision.open: %w", err)
	}
	return tx.Commit(ctx)
}

// listOpenDecisionRecoverySQL searches decision.recorded for bytes instead of
// parsing it, so one damaged row can't make the query fail for every org.
const listOpenDecisionRecoverySQL = `
SELECT d.org_id, d.decision_id, d.opened_seq, d.snapshot_seq, d.input_hash,
       d.repo, d.pr, d.head_sha, d.base_sha, d.base_ref, d.policy_hash,
       e.at AS opened_at
FROM public.decisions d
JOIN public.events e ON e.org_id = d.org_id AND e.seq = d.opened_seq
LEFT JOIN public.events dr ON dr.org_id = d.org_id AND dr.seq = d.recorded_seq
WHERE (d.recorded_seq IS NULL OR (NOT d.complete
       AND position('"deny":"stops"'::bytea IN dr.body) > 0))
  AND (SELECT pe.subject FROM public.events pe
       WHERE pe.org_id = d.org_id AND pe.type = 'policy.version'
       ORDER BY pe.seq DESC LIMIT 1) = d.policy_hash
  AND EXISTS (
      SELECT 1 FROM public.events se
      WHERE se.org_id = d.org_id
        AND se.type = 'pr.snapshot'
        AND se.subject = d.repo || '#' || d.pr::text
        AND se.seq = (SELECT max(s2.seq) FROM public.events s2
                      WHERE s2.org_id = d.org_id AND s2.type = 'pr.snapshot'
                        AND s2.subject = d.repo || '#' || d.pr::text)
        AND (convert_from(se.body, 'UTF8')::jsonb -> 'payload' ->> 'head') = d.head_sha
        AND (convert_from(se.body, 'UTF8')::jsonb -> 'payload' ->> 'base') = d.base_sha
        AND COALESCE(convert_from(se.body, 'UTF8')::jsonb -> 'payload' ->> 'base_ref', '') = d.base_ref
  )
  AND d.base_ref <> ''
  AND (d.org_id, d.decision_id) > ($1::text, $2::text)
ORDER BY d.org_id, d.decision_id
LIMIT $3::int`

type openDecisionCandidate struct {
	OrgID       string
	DecisionID  string
	OpenedSeq   int64
	SnapshotSeq int64
	InputHash   string
	Repo        string
	Pr          int64
	HeadSha     string
	BaseSha     string
	BaseRef     string
	PolicyHash  string
	OpenedAt    time.Time
}

func (s *Service) sweepUnrecordedDecisions(ctx context.Context, cutoff, now time.Time) error {
	cursorOrg, cursorDecision := "", ""
	var errs []error
	for {
		if ctx.Err() != nil {
			return errors.Join(errs...)
		}
		rows, err := s.pool.Query(ctx, listOpenDecisionRecoverySQL, cursorOrg, cursorDecision, sweepBatchSize)
		if err != nil {
			return fmt.Errorf("list unrecorded decision candidates: %w", err)
		}
		var batch []openDecisionCandidate
		for rows.Next() {
			var c openDecisionCandidate
			if err := rows.Scan(&c.OrgID, &c.DecisionID, &c.OpenedSeq, &c.SnapshotSeq, &c.InputHash,
				&c.Repo, &c.Pr, &c.HeadSha, &c.BaseSha, &c.BaseRef, &c.PolicyHash, &c.OpenedAt); err != nil {
				rows.Close()
				return fmt.Errorf("scan unrecorded decision candidate: %w", err)
			}
			batch = append(batch, c)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("read unrecorded decision candidates: %w", err)
		}
		rows.Close()
		if len(batch) == 0 {
			break
		}
		for _, c := range batch {
			cursorOrg, cursorDecision = c.OrgID, c.DecisionID
			if ctx.Err() != nil {
				return errors.Join(errs...)
			}
			if err := s.sweepUnrecordedDecision(ctx, c, cutoff, now); err != nil {
				errs = append(errs, fmt.Errorf("flow: recovery sweep decision %s/%s: %w", c.OrgID, c.DecisionID, err))
			}
		}
		if len(batch) < sweepBatchSize {
			break
		}
	}
	return errors.Join(errs...)
}

func (s *Service) sweepUnrecordedDecision(ctx context.Context, cand openDecisionCandidate, cutoff, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("sweep begin: %w", err)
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
		return fmt.Errorf("sweep lock decision: %w", err)
	}
	stopped := row.RecordedSeq.Valid
	if stopped {
		recorded, err := facts.LoadDecisionRecorded(ctx, tx, row.OrgID, row.DecisionID, row.RecordedSeq.Int64)
		if err != nil {
			return fmt.Errorf("sweep load decision.recorded: %w", err)
		}
		if recorded.Complete || recorded.Deny != facts.DecisionDenyStops {
			return tx.Commit(ctx)
		}
	}
	current, err := decisionKeyCurrentTx(ctx, tx, row)
	if err != nil {
		return err
	}
	if !current {
		return tx.Commit(ctx)
	}
	opened, err := facts.DecisionOpenedAt(ctx, tx, row.OrgID, row.OpenedSeq, row.DecisionID)
	if err != nil {
		return err
	}
	if opened.InputHash != row.InputHash || opened.SnapshotSeq != row.SnapshotSeq {
		return errors.New("flow: sweep decision.opened does not match decision row")
	}
	verdicts, err := listVerdictKindsTx(ctx, tx, row.OrgID, row.DecisionID)
	if err != nil {
		return err
	}
	checks := append([]string(nil), opened.Checks...)
	sort.Strings(checks)
	var missing []string
	for _, check := range checks {
		if _, ok := verdicts[check]; !ok {
			missing = append(missing, check)
		}
	}
	// The opened event's at time is authoritative for the deadline; use the
	// loaded decision.opened event's time from the candidate row.
	pastDeadline := !cand.OpenedAt.After(cutoff)
	var drafts []events.Draft
	var enqueueChecks []string
	for _, check := range missing {
		live, err := hasPendingCheckTx(ctx, tx, row.OrgID, row.DecisionID, check)
		if err != nil {
			return err
		}
		if live {
			continue
		}
		if !pastDeadline {
			enqueueChecks = append(enqueueChecks, check)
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
			digest, err := s.putBlobTx(ctx, tx, row.OrgID, raw)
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
	for _, check := range enqueueChecks {
		if _, err := s.producer.InsertTx(ctx, tx, CheckRunArgs{
			Org:        row.OrgID,
			DecisionID: row.DecisionID,
			Check:      check,
		}, nil); err != nil {
			return fmt.Errorf("flow: sweep enqueue check.run: %w", err)
		}
	}
	if len(drafts) > 0 {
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
	// A decision with all verdicts (or an early held verdict) may be missing
	// its combine job. Enqueue one when none is pending; combine itself is
	// idempotent and records nothing when the outcome cannot change yet.
	needCombine := len(missing) == 0
	if !needCombine && !stopped {
		for _, kind := range verdicts {
			if kind == "error" || kind == "deny" {
				needCombine = true
				break
			}
		}
	}
	if needCombine {
		pending, err := hasPendingCombineTx(ctx, tx, row.OrgID, row.DecisionID)
		if err != nil {
			return err
		}
		if !pending {
			if _, err := s.producer.InsertTx(ctx, tx, DecisionCombineArgs{
				Org:        row.OrgID,
				DecisionID: row.DecisionID,
			}, nil); err != nil {
				return fmt.Errorf("flow: sweep enqueue combine: %w", err)
			}
		}
	}
	return tx.Commit(ctx)
}

func listVerdictKindsTx(ctx context.Context, tx pgx.Tx, org, decisionID string) (map[string]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT check_id, kind
		FROM public.verdicts
		WHERE org_id = $1 AND decision_id = $2`, org, decisionID)
	if err != nil {
		return nil, fmt.Errorf("sweep list verdicts: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var check, kind string
		if err := rows.Scan(&check, &kind); err != nil {
			return nil, fmt.Errorf("sweep scan verdict: %w", err)
		}
		out[check] = kind
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sweep read verdicts: %w", err)
	}
	return out, nil
}

const listSettleRecoverySQL = `
SELECT d.org_id, d.decision_id
FROM public.decisions d
JOIN public.events dr ON dr.org_id = d.org_id AND dr.seq = d.recorded_seq
WHERE d.recorded_seq IS NOT NULL
  AND dr.type = 'decision.recorded'
  AND (SELECT pe.subject FROM public.events pe
       WHERE pe.org_id = d.org_id AND pe.type = 'policy.version'
       ORDER BY pe.seq DESC LIMIT 1) = d.policy_hash
  AND EXISTS (
      SELECT 1 FROM public.events se
      WHERE se.org_id = d.org_id
        AND se.type = 'pr.snapshot'
        AND se.subject = d.repo || '#' || d.pr::text
        AND se.seq = (SELECT max(s2.seq) FROM public.events s2
                      WHERE s2.org_id = d.org_id AND s2.type = 'pr.snapshot'
                        AND s2.subject = d.repo || '#' || d.pr::text)
        AND (convert_from(se.body, 'UTF8')::jsonb -> 'payload' ->> 'head') = d.head_sha
        AND (convert_from(se.body, 'UTF8')::jsonb -> 'payload' ->> 'base') = d.base_sha
        AND COALESCE(convert_from(se.body, 'UTF8')::jsonb -> 'payload' ->> 'base_ref', '') = d.base_ref
  )
  AND d.base_ref <> ''
  AND (d.org_id, d.decision_id) > ($1::text, $2::text)
  AND (
      (SELECT (convert_from(ss.body, 'UTF8')::jsonb -> 'payload' ->> 'passes')::boolean
       FROM public.events ss
       WHERE ss.org_id = d.org_id
         AND ss.type = 'signer.settled'
         AND ss.subject = d.decision_id
         AND ss.writer = 'mc_signer'
         AND ss.seq >= d.recorded_seq
       ORDER BY ss.seq DESC LIMIT 1) IS DISTINCT FROM
      (convert_from(dr.body, 'UTF8')::jsonb -> 'payload' ->> 'passes')::boolean
      OR EXISTS (
          SELECT 1 FROM public.decisions o
          JOIN public.events other ON other.org_id = o.org_id
            AND other.type = 'signer.settled'
            AND other.subject = o.decision_id
            AND other.writer = 'mc_signer'
          WHERE o.org_id = d.org_id
            AND o.repo = d.repo
            AND o.head_sha = d.head_sha
            AND o.base_ref = d.base_ref
            AND o.policy_hash <> d.policy_hash
            AND other.seq > COALESCE((
                SELECT max(ss.seq) FROM public.events ss
                WHERE ss.org_id = d.org_id
                  AND ss.type = 'signer.settled'
                  AND ss.subject = d.decision_id
                  AND ss.writer = 'mc_signer'
            ), 0)
      )
  )
  AND NOT EXISTS (
      SELECT 1 FROM public.river_job j
      WHERE j.kind = $5::text
        AND j.state::text = ANY($4::text[])
        AND j.args->>'org' = d.org_id
        AND j.args->>'decision_id' = d.decision_id
        AND j.args->>'passes' = (convert_from(dr.body, 'UTF8')::jsonb -> 'payload' ->> 'passes')
  )
ORDER BY d.org_id, d.decision_id
LIMIT $3::int`

func (s *Service) sweepUnsettledDecisions(ctx context.Context) error {
	cursorOrg, cursorDecision := "", ""
	var errs []error
	for {
		if ctx.Err() != nil {
			return errors.Join(errs...)
		}
		rows, err := s.pool.Query(ctx, listSettleRecoverySQL,
			cursorOrg, cursorDecision, sweepBatchSize, liveCheckStates, KindSettle)
		if err != nil {
			return fmt.Errorf("list settle recovery candidates: %w", err)
		}
		type cand struct{ org, decision string }
		var batch []cand
		for rows.Next() {
			var c cand
			if err := rows.Scan(&c.org, &c.decision); err != nil {
				rows.Close()
				return fmt.Errorf("scan settle recovery candidate: %w", err)
			}
			batch = append(batch, c)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("read settle recovery candidates: %w", err)
		}
		rows.Close()
		if len(batch) == 0 {
			break
		}
		for _, c := range batch {
			cursorOrg, cursorDecision = c.org, c.decision
			if ctx.Err() != nil {
				return errors.Join(errs...)
			}
			if err := s.sweepUnsettledDecision(ctx, c.org, c.decision); err != nil {
				errs = append(errs, fmt.Errorf("flow: recovery sweep settle %s/%s: %w", c.org, c.decision, err))
			}
		}
		if len(batch) < sweepBatchSize {
			break
		}
	}
	return errors.Join(errs...)
}

func (s *Service) sweepUnsettledDecision(ctx context.Context, org, decisionID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("sweep settle begin: %w", err)
	}
	defer tx.Rollback(context.Background())
	q := queries.New(tx)
	row, err := q.GetDecisionByIDForUpdate(ctx, queries.GetDecisionByIDForUpdateParams{
		OrgID:      org,
		DecisionID: decisionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tx.Commit(ctx)
		}
		return fmt.Errorf("sweep settle lock decision: %w", err)
	}
	if !row.RecordedSeq.Valid {
		return tx.Commit(ctx)
	}
	// A base branch whose name cannot encode a per-base check name can never be
	// posted by the signer; the decision records base_ref_unencodable and stays
	// blocked. Do not re-enqueue settle for it on every sweep.
	if checkname.ContextFor(row.BaseRef) == "" {
		return tx.Commit(ctx)
	}
	current, err := decisionKeyCurrentTx(ctx, tx, row)
	if err != nil {
		return err
	}
	if !current {
		return tx.Commit(ctx)
	}
	recorded, err := facts.LoadDecisionRecorded(ctx, tx, row.OrgID, row.DecisionID, row.RecordedSeq.Int64)
	if err != nil {
		return fmt.Errorf("sweep settle load decision.recorded: %w", err)
	}
	hasSettled, err := hasCurrentSettledTx(ctx, tx, row.OrgID, row.DecisionID, row.RecordedSeq.Int64, recorded.Passes)
	if err != nil {
		return err
	}
	// GitHub's check belongs to the head SHA and base branch check name: if
	// another decision under a different policy hash settled the same head and
	// base_ref after this decision's latest settlement, this current decision
	// (for example one whose policy hash was reinstated by a rollback) must
	// settle again so the check matches it. Decisions under the same policy
	// hash are not treated as later settlements, and decisions for another
	// base_ref post a different per-base check name (#187).
	later, err := hasLaterSettlementOnHeadTx(ctx, tx, row.OrgID, row.DecisionID, row.Repo, row.HeadSha, row.BaseRef, row.PolicyHash)
	if err != nil {
		return err
	}
	if hasSettled && !later {
		return tx.Commit(ctx)
	}
	pending, err := hasPendingSettleTx(ctx, tx, row.OrgID, row.DecisionID, recorded.Passes)
	if err != nil {
		return err
	}
	if pending {
		return tx.Commit(ctx)
	}
	if !later {
		// Only skip a terminal no-op when the head's latest check belongs to
		// this decision. A later settlement from another policy means the
		// head may show that policy's (for example success) check while this
		// decision recomputes held; settle once to post the held result.
		canMatch, err := s.recordedPassesRecomputable(ctx, tx, row, recorded.Passes)
		if err != nil {
			return err
		}
		if !canMatch {
			return tx.Commit(ctx)
		}
	}
	if _, err := s.producer.InsertTx(ctx, tx, SettleArgs{
		Org:        row.OrgID,
		Repo:       row.Repo,
		PR:         row.Pr,
		Head:       row.HeadSha,
		Base:       row.BaseSha,
		BaseRef:    row.BaseRef,
		PolicyHash: row.PolicyHash,
		DecisionID: row.DecisionID,
		Passes:     recorded.Passes,
	}, nil); err != nil {
		return fmt.Errorf("flow: sweep enqueue settle: %w", err)
	}
	return tx.Commit(ctx)
}

// recordedPassesRecomputable reports whether recomputing the decision from
// the current facts could still produce recordedPasses. A release-backed
// decision.recorded passes:true whose release approvals have all expired (or
// been superseded by an action that no longer reaches quorum) will always
// settle as held; re-enqueueing settle every sweep would only repeat a
// terminal no-op until new facts arrive (a fresh approval triggers combine; a
// new push or policy changes the key). If a fact can't be read or verified the
// signer can only post a failure, so it is asked once, until that failure is
// recorded, and again if the fact becomes readable.
func (s *Service) recordedPassesRecomputable(ctx context.Context, tx pgx.Tx, row queries.Decision, recordedPasses bool) (bool, error) {
	key := engine.Key{
		Org:        row.OrgID,
		Repo:       row.Repo,
		Head:       row.HeadSha,
		Base:       row.BaseSha,
		BaseRef:    row.BaseRef,
		PolicyHash: row.PolicyHash,
	}
	d, _, err := release.DecideLatest(ctx, tx, key, row.Pr, s.clock(), 0)
	if errors.Is(err, facts.ErrStale) {
		return false, nil
	}
	if err != nil {
		if release.DatabaseUnavailable(err) {
			return false, err
		}
		failed, err := hasCurrentSettledTx(ctx, tx, row.OrgID, row.DecisionID, row.RecordedSeq.Int64, false)
		return !failed, err
	}
	return d.Passes() == recordedPasses, nil
}

// listReleaseCombineSQL finds current recorded decisions with a release.recorded
// event after decision.recorded that has no completed combine job. Completed
// River jobs are pruned after River's completed-job retention period (24h by
// default); a release that verifies but never flips the decision can therefore
// be recombined at most about once per retention period, which is bounded.
const listReleaseCombineSQL = `
SELECT d.org_id, d.decision_id
FROM public.decisions d
WHERE d.recorded_seq IS NOT NULL
  AND (SELECT pe.subject FROM public.events pe
       WHERE pe.org_id = d.org_id AND pe.type = 'policy.version'
       ORDER BY pe.seq DESC LIMIT 1) = d.policy_hash
  AND EXISTS (
      SELECT 1 FROM public.events se
      WHERE se.org_id = d.org_id
        AND se.type = 'pr.snapshot'
        AND se.subject = d.repo || '#' || d.pr::text
        AND se.seq = (SELECT max(s2.seq) FROM public.events s2
                      WHERE s2.org_id = d.org_id AND s2.type = 'pr.snapshot'
                        AND s2.subject = d.repo || '#' || d.pr::text)
        AND (convert_from(se.body, 'UTF8')::jsonb -> 'payload' ->> 'head') = d.head_sha
        AND (convert_from(se.body, 'UTF8')::jsonb -> 'payload' ->> 'base') = d.base_sha
        AND COALESCE(convert_from(se.body, 'UTF8')::jsonb -> 'payload' ->> 'base_ref', '') = d.base_ref
  )
  AND d.base_ref <> ''
  AND (d.org_id, d.decision_id) > ($1::text, $2::text)
  AND EXISTS (
      SELECT 1 FROM public.events r
      WHERE r.org_id = d.org_id
        AND r.type = 'release.recorded'
        AND r.subject = d.decision_id
        AND r.seq > d.recorded_seq
        AND NOT EXISTS (
            SELECT 1 FROM public.river_job j
            WHERE j.kind = $5::text
              AND j.state::text = 'completed'
              AND j.args->>'org' = r.org_id
              AND j.args->>'decision_id' = r.subject
              AND j.args->>'trigger' IN ('release:' || r.seq::text, 'recover:release:' || r.seq::text)
        )
  )
  AND NOT EXISTS (
      SELECT 1 FROM public.river_job j
      WHERE j.kind = $5::text
        AND j.state::text = ANY($4::text[])
        AND j.args->>'org' = d.org_id
        AND j.args->>'decision_id' = d.decision_id
  )
ORDER BY d.org_id, d.decision_id
LIMIT $3::int`

func (s *Service) sweepReleaseCombines(ctx context.Context) error {
	cursorOrg, cursorDecision := "", ""
	var errs []error
	for {
		if ctx.Err() != nil {
			return errors.Join(errs...)
		}
		rows, err := s.pool.Query(ctx, listReleaseCombineSQL,
			cursorOrg, cursorDecision, sweepBatchSize, liveCheckStates, KindDecisionCombine)
		if err != nil {
			return fmt.Errorf("list release combine candidates: %w", err)
		}
		type cand struct{ org, decision string }
		var batch []cand
		for rows.Next() {
			var c cand
			if err := rows.Scan(&c.org, &c.decision); err != nil {
				rows.Close()
				return fmt.Errorf("scan release combine candidate: %w", err)
			}
			batch = append(batch, c)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("read release combine candidates: %w", err)
		}
		rows.Close()
		if len(batch) == 0 {
			break
		}
		for _, c := range batch {
			cursorOrg, cursorDecision = c.org, c.decision
			if ctx.Err() != nil {
				return errors.Join(errs...)
			}
			if err := s.sweepReleaseCombine(ctx, c.org, c.decision); err != nil {
				errs = append(errs, fmt.Errorf("flow: recovery sweep combine %s/%s: %w", c.org, c.decision, err))
			}
		}
		if len(batch) < sweepBatchSize {
			break
		}
	}
	return errors.Join(errs...)
}

func (s *Service) sweepReleaseCombine(ctx context.Context, org, decisionID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("sweep combine begin: %w", err)
	}
	defer tx.Rollback(context.Background())
	q := queries.New(tx)
	row, err := q.GetDecisionByIDForUpdate(ctx, queries.GetDecisionByIDForUpdateParams{
		OrgID:      org,
		DecisionID: decisionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tx.Commit(ctx)
		}
		return fmt.Errorf("sweep combine lock decision: %w", err)
	}
	if !row.RecordedSeq.Valid {
		return tx.Commit(ctx)
	}
	// A base branch whose name cannot encode a per-base check name can never be
	// posted by the signer; the decision records base_ref_unencodable and stays
	// blocked. Do not re-enqueue settle for it on every sweep.
	if checkname.ContextFor(row.BaseRef) == "" {
		return tx.Commit(ctx)
	}
	current, err := decisionKeyCurrentTx(ctx, tx, row)
	if err != nil {
		return err
	}
	if !current {
		return tx.Commit(ctx)
	}
	pending, err := hasPendingCombineTx(ctx, tx, row.OrgID, row.DecisionID)
	if err != nil {
		return err
	}
	if pending {
		return tx.Commit(ctx)
	}
	var releaseSeq int64
	err = tx.QueryRow(ctx, `
		SELECT r.seq
		FROM public.events r
		WHERE r.org_id = $1
		  AND r.type = $2
		  AND r.subject = $3
		  AND r.seq > $4::bigint
		  AND NOT EXISTS (
		      SELECT 1 FROM public.river_job j
		      WHERE j.kind = $5::text
		        AND j.state::text = 'completed'
		        AND j.args->>'org' = r.org_id
		        AND j.args->>'decision_id' = r.subject
		        AND j.args->>'trigger' IN ('release:' || r.seq::text, 'recover:release:' || r.seq::text)
		  )
		ORDER BY r.seq DESC
		LIMIT 1`,
		row.OrgID, facts.TypeReleaseRecorded, row.DecisionID, row.RecordedSeq.Int64, KindDecisionCombine).Scan(&releaseSeq)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tx.Commit(ctx)
		}
		return fmt.Errorf("sweep combine find release: %w", err)
	}
	if _, err := s.producer.InsertTx(ctx, tx, DecisionCombineArgs{
		Org:        row.OrgID,
		DecisionID: row.DecisionID,
		Trigger:    fmt.Sprintf("recover:release:%d", releaseSeq),
	}, nil); err != nil {
		return fmt.Errorf("flow: sweep enqueue release combine: %w", err)
	}
	return tx.Commit(ctx)
}

// decisionKeyCurrentTx reports whether the decision's policy, head and base
// are still the latest facts for its org and PR, matching facts.LoadInput. A
// superseded decision is skipped by every recovery phase so repeated sweeps
// never re-enqueue work that combine or the signer would only reject as stale.
func decisionKeyCurrentTx(ctx context.Context, tx pgx.Tx, row queries.Decision) (bool, error) {
	_, policyHash, err := facts.LatestPolicy(ctx, tx, row.OrgID)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("flow: sweep load current policy: %w", err)
	}
	if policyHash != row.PolicyHash {
		return false, nil
	}
	snap, err := facts.LatestSnapshot(ctx, tx, row.OrgID, row.Repo, row.Pr)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("flow: sweep load current snapshot: %w", err)
	}
	return snap.Head == row.HeadSha && snap.Base == row.BaseSha && snap.BaseRef == row.BaseRef, nil
}

// hasCurrentSettledTx reports whether the latest signer.settled for the
// decision at or after recordedSeq has the recorded passes value. A later
// settlement with the other passes value means the current GitHub check is not
// the one the recorded decision calls for, so settle must be recovered.
func hasCurrentSettledTx(ctx context.Context, tx pgx.Tx, org, decisionID string, recordedSeq int64, passes bool) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `
		SELECT COALESCE(
			(SELECT (convert_from(ss.body, 'UTF8')::jsonb -> 'payload' ->> 'passes')::boolean
			 FROM public.events ss
			 WHERE ss.org_id = $1
			   AND ss.type = $2
			   AND ss.subject = $3
			   AND ss.writer = $4
			   AND ss.seq >= $5::bigint
			 ORDER BY ss.seq DESC
			 LIMIT 1),
			NOT $6::boolean
		) = $6::boolean`, org, facts.TypeSignerSettled, decisionID, facts.WriterSigner, recordedSeq, passes).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("flow: sweep check settled: %w", err)
	}
	return ok, nil
}

// hasLaterSettlementOnHeadTx reports whether another decision under a
// different policy hash appended a signer.settled event for the same org,
// repo and head SHA after this decision's latest signer.settled. The signer's
// existingCurrentSettlement guard refuses to suppress this decision in that
// case; recovery must enqueue settle so the current decision is posted again
// when a policy hash is reinstated by rollback. A later settlement under the
// same policy hash (two open PRs sharing one head with different bases) is
// ignored so recovery and the signer guard converge instead of alternating
// the shared head's check.
func hasLaterSettlementOnHeadTx(ctx context.Context, tx pgx.Tx, org, decisionID, repo, head, baseRef, policyHash string) (bool, error) {
	var later bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM public.decisions o
			JOIN public.events other ON other.org_id = o.org_id
			  AND other.type = $2
			  AND other.subject = o.decision_id
			  AND other.writer = $3
			WHERE o.org_id = $1
			  AND o.decision_id <> $4
			  AND o.repo = $5
			  AND o.head_sha = $6
			  AND o.base_ref = $7
			  AND o.policy_hash IS DISTINCT FROM $8
			  AND other.seq > COALESCE((
			      SELECT max(ss.seq) FROM public.events ss
			      WHERE ss.org_id = $1
			        AND ss.type = $2
			        AND ss.subject = $4
			        AND ss.writer = $3
			  ), 0)
		)`, org, facts.TypeSignerSettled, facts.WriterSigner, decisionID, repo, head, baseRef, policyHash).Scan(&later)
	if err != nil {
		return false, fmt.Errorf("flow: sweep check later settlement on head: %w", err)
	}
	return later, nil
}

func hasPendingCombineTx(ctx context.Context, tx pgx.Tx, org, decisionID string) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM public.river_job
			WHERE kind = $1
			  AND state::text = ANY($2::text[])
			  AND args->>'org' = $3
			  AND args->>'decision_id' = $4
		)`, KindDecisionCombine, liveCheckStates, org, decisionID).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("flow: sweep check pending combine: %w", err)
	}
	return ok, nil
}

func hasPendingSettleTx(ctx context.Context, tx pgx.Tx, org, decisionID string, passes bool) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM public.river_job
			WHERE kind = $1
			  AND state::text = ANY($2::text[])
			  AND args->>'org' = $3
			  AND args->>'decision_id' = $4
			  AND args->>'passes' = $5
		)`, KindSettle, liveCheckStates, org, decisionID, strconv.FormatBool(passes)).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("flow: sweep check pending settle: %w", err)
	}
	return ok, nil
}

func hasPendingCheckTx(ctx context.Context, tx pgx.Tx, org, decisionID, check string) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM public.river_job
			WHERE kind = $1
			  AND state::text = ANY($2::text[])
			  AND args->>'org' = $3
			  AND args->>'decision_id' = $4
			  AND args->>'check' = $5
		)`, KindCheckRun, liveCheckStates, org, decisionID, check).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("flow: sweep check pending check.run: %w", err)
	}
	return ok, nil
}
