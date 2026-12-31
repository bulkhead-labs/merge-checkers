-- name: InsertPolicyVersion :exec
INSERT INTO public.policy_versions (org_id, policy_hash, seq, body)
VALUES ($1, $2, $3, $4);

-- name: InsertDecision :exec
INSERT INTO public.decisions (
    org_id, decision_id, repo, pr, head_sha, base_sha, base_ref, policy_hash,
    class, snapshot_seq, input_hash, opened_seq
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12);

-- name: MarkDecisionRecorded :execrows
UPDATE public.decisions
SET outcome = $3, complete = $4, valid = $5, recorded_seq = $6
WHERE org_id = $1 AND decision_id = $2
  AND (recorded_seq IS NULL OR recorded_seq < $6);

-- name: InsertRun :exec
INSERT INTO public.runs (
    org_id, run_id, decision_id, check_id, input_hash, attempts, outcome,
    error, provider, model, output_digest, cost_micros, tokens_in, tokens_out,
    latency_ms, seq
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16);

-- name: InsertVerdict :exec
INSERT INTO public.verdicts (
    org_id, decision_id, check_id, kind, run_id, at, seq
) VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: GetDecisionByID :one
SELECT org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash,
       class, snapshot_seq, input_hash, opened_seq, outcome, complete, valid, recorded_seq, base_ref
FROM public.decisions
WHERE org_id = $1 AND decision_id = $2;

-- name: GetDecisionByIDForUpdate :one
SELECT org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash,
       class, snapshot_seq, input_hash, opened_seq, outcome, complete, valid, recorded_seq, base_ref
FROM public.decisions
WHERE org_id = $1 AND decision_id = $2
FOR UPDATE;

-- name: GetDecisionByKey :one
SELECT org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash,
       class, snapshot_seq, input_hash, opened_seq, outcome, complete, valid, recorded_seq, base_ref
FROM public.decisions
WHERE org_id = $1 AND repo = $2 AND head_sha = $3 AND base_sha = $4 AND base_ref = $5 AND policy_hash = $6;

-- name: GetVerdict :one
SELECT org_id, decision_id, check_id, kind, run_id, at, seq
FROM public.verdicts
WHERE org_id = $1 AND decision_id = $2 AND check_id = $3;

-- name: PolicyVersionOrgs :many
SELECT DISTINCT org_id FROM public.policy_versions ORDER BY org_id;

-- name: ListLatestDecisionPerPRPage :many
-- A decision's effective order is the later of its opened_seq and the newest
-- policy.version seq for its policy hash, so reinstalling a historical policy
-- hash (A -> B -> A) makes the existing decision under A the latest one again.
-- A PR can also go back to a commit it had before: decision.open starts nothing
-- then, so that commit's own decision is the current one although another was
-- opened later. moved holds the few PRs with a snapshot newer than the one their
-- latest decision was opened from, and returned picks their decision for that
-- snapshot's commit and base, if there is one. It only searches the
-- snapshot's bytes (a string inside canonical JSON can't hold an unescaped quote), so
-- a damaged body can't make the query fail; the caller compares the row with the
-- verified snapshot.
-- Cursors stay correct because every PR still has one row, keyed by its opened_seq.
-- needs_release keeps recorded decisions whose passes is not true: held, pending
-- and denied ones, whose outcome may be approved. A missing event counts as not
-- passing, so the caller still sees the row and rejects it.
WITH latest AS (
    SELECT DISTINCT ON (d.repo, d.pr)
        d.org_id, d.decision_id, d.repo, d.pr, d.head_sha, d.base_sha, d.policy_hash,
        d.class, d.snapshot_seq, d.input_hash, d.opened_seq, d.outcome, d.complete,
        d.valid, d.recorded_seq, d.base_ref
    FROM public.decisions d
    WHERE d.org_id = $1
    ORDER BY d.repo, d.pr,
        GREATEST(d.opened_seq, COALESCE((
            SELECT max(pe.seq) FROM public.events pe
            WHERE pe.org_id = d.org_id AND pe.type = 'policy.version'
              AND pe.subject = d.policy_hash
        ), d.opened_seq)) DESC,
        d.opened_seq DESC,
        d.decision_id DESC
), moved AS (
    SELECT l.repo, l.pr, s.body
    FROM latest l
    CROSS JOIN LATERAL (
        SELECT e.seq, e.body FROM public.events e
        WHERE e.org_id = l.org_id AND e.type = 'pr.snapshot'
          AND e.subject = l.repo || '#' || l.pr::text
        ORDER BY e.seq DESC
        LIMIT 1
    ) s
    WHERE s.seq > l.snapshot_seq
), returned AS (
    SELECT DISTINCT ON (d.repo, d.pr)
        d.org_id, d.decision_id, d.repo, d.pr, d.head_sha, d.base_sha, d.policy_hash,
        d.class, d.snapshot_seq, d.input_hash, d.opened_seq, d.outcome, d.complete,
        d.valid, d.recorded_seq, d.base_ref
    FROM moved m
    JOIN public.decisions d ON d.org_id = $1 AND d.repo = m.repo AND d.pr = m.pr
    WHERE position(convert_to('"head":"' || d.head_sha || '"', 'UTF8') IN m.body) > 0
      AND position(convert_to('"base":"' || d.base_sha || '"', 'UTF8') IN m.body) > 0
      AND CASE d.base_ref
            WHEN '' THEN position('"base_ref":'::bytea IN m.body) = 0
            ELSE position(convert_to('"base_ref":' || to_json(d.base_ref)::text, 'UTF8') IN m.body) > 0
          END
    ORDER BY d.repo, d.pr,
        GREATEST(d.opened_seq, COALESCE((
            SELECT max(pe.seq) FROM public.events pe
            WHERE pe.org_id = d.org_id AND pe.type = 'policy.version'
              AND pe.subject = d.policy_hash
        ), d.opened_seq)) DESC,
        d.opened_seq DESC,
        d.decision_id DESC
), shown AS (
    SELECT * FROM returned
    UNION ALL
    SELECT * FROM latest l
    WHERE NOT EXISTS (SELECT 1 FROM returned r WHERE r.repo = l.repo AND r.pr = l.pr)
)
SELECT org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash,
       class, snapshot_seq, input_hash, opened_seq, outcome, complete, valid, recorded_seq, base_ref
FROM shown
WHERE ($2::bigint = 0 OR opened_seq < $2::bigint)
  AND ($3::text = '' OR lower(repo) = lower($3::text))
  AND CASE $4::text
        WHEN '' THEN true
        WHEN 'needs_release' THEN outcome IS NOT NULL AND NOT COALESCE((
            SELECT convert_from(e.body, 'UTF8')::jsonb -> 'payload' ->> 'passes' = 'true'
            FROM public.events e
            WHERE e.org_id = shown.org_id AND e.seq = shown.recorded_seq
        ), false)
        ELSE COALESCE(outcome, 'deciding') = $4::text
      END
ORDER BY opened_seq DESC
LIMIT $5::int;

-- name: ListDecisionsForPR :many
SELECT d.org_id, d.decision_id, d.repo, d.pr, d.head_sha, d.base_sha, d.policy_hash,
       d.class, d.snapshot_seq, d.input_hash, d.opened_seq, d.outcome, d.complete,
       d.valid, d.recorded_seq, d.base_ref
FROM public.decisions d
WHERE d.org_id = $1 AND lower(d.repo) = lower($2::text) AND d.pr = $3::bigint
ORDER BY GREATEST(d.opened_seq, COALESCE((
            SELECT max(pe.seq) FROM public.events pe
            WHERE pe.org_id = d.org_id AND pe.type = 'policy.version'
              AND pe.subject = d.policy_hash
        ), d.opened_seq)) DESC,
        d.opened_seq DESC,
        d.decision_id DESC
LIMIT $4::int;

-- name: GetLatestDecisionForPR :one
-- The latest decision is the one with the greatest effective order: the later
-- of opened_seq and the newest policy.version seq for the decision's policy
-- hash. Reinstalling a historical policy hash makes its existing decision
-- current again without re-opening the same decision key.
SELECT d.org_id, d.decision_id, d.repo, d.pr, d.head_sha, d.base_sha, d.policy_hash,
       d.class, d.snapshot_seq, d.input_hash, d.opened_seq, d.outcome, d.complete,
       d.valid, d.recorded_seq, d.base_ref
FROM public.decisions d
WHERE d.org_id = $1 AND lower(d.repo) = lower($2::text) AND d.pr = $3::bigint
ORDER BY GREATEST(d.opened_seq, COALESCE((
            SELECT max(pe.seq) FROM public.events pe
            WHERE pe.org_id = d.org_id AND pe.type = 'policy.version'
              AND pe.subject = d.policy_hash
        ), d.opened_seq)) DESC,
        d.opened_seq DESC,
        d.decision_id DESC
LIMIT 1;

-- name: ListVerdictsWithRuns :many
SELECT v.org_id, v.decision_id, v.check_id, v.kind, v.run_id, v.at, v.seq,
       r.run_id AS run_run_id,
       r.attempts AS run_attempts,
       r.outcome AS run_outcome,
       r.error AS run_error,
       r.provider AS run_provider,
       r.model AS run_model,
       r.output_digest AS run_output_digest,
       r.cost_micros AS run_cost_micros,
       r.tokens_in AS run_tokens_in,
       r.tokens_out AS run_tokens_out,
       r.latency_ms AS run_latency_ms
FROM public.verdicts v
LEFT JOIN public.runs r
  ON r.org_id = v.org_id AND r.run_id = v.run_id
WHERE v.org_id = $1 AND v.decision_id = $2
ORDER BY v.check_id ASC;

-- name: CountRecentRunsForPR :one
SELECT count(*)::bigint
FROM public.runs r
JOIN public.decisions d ON d.org_id = r.org_id AND d.decision_id = r.decision_id
JOIN public.events e ON e.org_id = r.org_id AND e.seq = r.seq
WHERE r.org_id = $1
  AND lower(d.repo) = lower($2::text)
  AND d.pr = $3::bigint
  AND r.check_id = $4::text
  AND e.at >= $5::timestamptz;

-- name: SumRecentRunCostForCheck :one
SELECT COALESCE(SUM(r.cost_micros), 0)::bigint
FROM public.runs r
JOIN public.events e ON e.org_id = r.org_id AND e.seq = r.seq
WHERE r.org_id = $1
  AND r.check_id = $2::text
  AND e.at >= $3::timestamptz;

-- name: LastPostOnCommit :one
-- The last thing the signer wrote about the GitHub check on one commit and base
-- branch, a success it was about to post or a post GitHub accepted, since the
-- org's first deny. Without a deny there is no row.
SELECT d.decision_id, ss.type, ss.seq
FROM public.decisions d
JOIN public.events ss ON ss.org_id = d.org_id AND ss.type IN ('signer.settled', 'signer.posting')
    AND ss.subject = d.decision_id AND ss.writer = 'mc_signer'
WHERE d.org_id = $1 AND lower(d.repo) = lower(sqlc.arg(repo)::text) AND d.head_sha = $2 AND d.base_ref = $3
  AND ss.seq > (SELECT min(fd.seq) FROM public.events fd WHERE fd.org_id = $1 AND fd.type = 'deny.recorded')
ORDER BY ss.seq DESC
LIMIT 1;

-- name: ListDecisionsOnCommit :many
SELECT org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash,
       class, snapshot_seq, input_hash, opened_seq, outcome, complete, valid, recorded_seq, base_ref
FROM public.decisions
WHERE org_id = $1 AND lower(repo) = lower($2::text) AND head_sha = $3
ORDER BY recorded_seq DESC NULLS LAST, decision_id;

-- name: ListHeadsDecidedForPR :many
SELECT DISTINCT head_sha FROM public.decisions
WHERE org_id = $1 AND lower(repo) = lower(sqlc.arg(repo)::text) AND pr = $2
ORDER BY head_sha;
