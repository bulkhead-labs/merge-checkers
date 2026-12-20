-- name: InsertPolicyVersion :exec
INSERT INTO public.policy_versions (org_id, policy_hash, seq, body)
VALUES ($1, $2, $3, $4);

-- name: InsertDecision :exec
INSERT INTO public.decisions (
    org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash,
    class, snapshot_seq, input_hash, opened_seq
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11);

-- name: MarkDecisionRecorded :execrows
UPDATE public.decisions
SET outcome = $3, complete = $4, valid = $5, recorded_seq = $6
WHERE org_id = $1 AND decision_id = $2 AND recorded_seq IS NULL;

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
       class, snapshot_seq, input_hash, opened_seq, outcome, complete, valid, recorded_seq
FROM public.decisions
WHERE org_id = $1 AND decision_id = $2;

-- name: GetDecisionByIDForUpdate :one
SELECT org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash,
       class, snapshot_seq, input_hash, opened_seq, outcome, complete, valid, recorded_seq
FROM public.decisions
WHERE org_id = $1 AND decision_id = $2
FOR UPDATE;

-- name: GetDecisionByKey :one
SELECT org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash,
       class, snapshot_seq, input_hash, opened_seq, outcome, complete, valid, recorded_seq
FROM public.decisions
WHERE org_id = $1 AND repo = $2 AND head_sha = $3 AND base_sha = $4 AND policy_hash = $5;

-- name: ListSweepCandidates :many
SELECT d.org_id, d.decision_id, d.opened_seq, d.snapshot_seq, d.input_hash,
       d.repo, d.pr, d.head_sha, d.base_sha, d.policy_hash
FROM public.decisions d
JOIN public.events e ON e.org_id = d.org_id AND e.seq = d.opened_seq
WHERE d.recorded_seq IS NULL AND e.at <= $1
ORDER BY d.org_id, d.decision_id;

-- name: ListVerdictChecks :many
SELECT check_id
FROM public.verdicts
WHERE org_id = $1 AND decision_id = $2;

-- name: GetVerdict :one
SELECT org_id, decision_id, check_id, kind, run_id, at, seq
FROM public.verdicts
WHERE org_id = $1 AND decision_id = $2 AND check_id = $3;

-- name: PolicyVersionOrgs :many
SELECT DISTINCT org_id FROM public.policy_versions ORDER BY org_id;
