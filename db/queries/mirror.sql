-- name: EnsureMirrorState :exec
INSERT INTO public.mirror_state (org_id, last_seq, last_hash)
VALUES ($1, 0, decode(repeat('00', 32), 'hex'))
ON CONFLICT (org_id) DO NOTHING;

-- name: GetMirrorState :one
SELECT org_id, last_seq, last_hash, last_manifest_key, last_anchor_key,
       last_success_at, last_attempt_at, last_error, consecutive_failures
FROM public.mirror_state
WHERE org_id = $1;

-- name: AdvanceMirrorState :execrows
UPDATE public.mirror_state
SET last_seq = $2,
    last_hash = $3,
    last_manifest_key = $4,
    last_anchor_key = $5,
    last_success_at = $6,
    last_attempt_at = $6,
    last_error = NULL,
    consecutive_failures = 0
WHERE org_id = $1 AND last_seq = $7;

-- name: RecordMirrorFailure :exec
UPDATE public.mirror_state
SET last_attempt_at = $2,
    last_error = $3,
    consecutive_failures = consecutive_failures + 1
WHERE org_id = $1;

-- name: MarkMirrorHealthy :execrows
UPDATE public.mirror_state
SET last_success_at = $2,
    last_attempt_at = $2,
    last_error = NULL,
    consecutive_failures = 0
WHERE org_id = $1;
