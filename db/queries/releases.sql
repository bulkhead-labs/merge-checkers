-- name: InsertReleaseRequest :exec
INSERT INTO public.release_requests (
    org_id, release_request_id, decision_id, repo, pr, head_sha, base_sha, base_ref,
    policy_hash, nonce, expires, created_seq, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13);

-- name: GetReleaseRequestByID :one
SELECT org_id, release_request_id, decision_id, repo, pr, head_sha, base_sha,
       policy_hash, nonce, expires, created_seq, created_at, base_ref
FROM public.release_requests
WHERE org_id = $1 AND release_request_id = $2;

-- name: LatestReleaseRequestForDecision :one
SELECT org_id, release_request_id, decision_id, repo, pr, head_sha, base_sha,
       policy_hash, nonce, expires, created_seq, created_at, base_ref
FROM public.release_requests
WHERE org_id = $1 AND decision_id = $2
ORDER BY created_seq DESC
LIMIT 1;

-- name: GetIdempotency :one
SELECT org_id, operation, idempotency_key, request_hash, resource_id, created_at
FROM public.api_idempotency
WHERE org_id = $1 AND operation = $2 AND idempotency_key = $3;

-- name: InsertIdempotency :exec
INSERT INTO public.api_idempotency (
    org_id, operation, idempotency_key, request_hash, resource_id, created_at
) VALUES ($1, $2, $3, $4, $5, $6);
