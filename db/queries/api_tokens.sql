-- name: InsertAPIToken :exec
INSERT INTO public.api_tokens (
    org_id, token_id, hash, scope, owner, created_at, expires_at, revoked_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, NULL
);

-- name: RevokeAPIToken :execrows
UPDATE public.api_tokens
SET revoked_at = $3
WHERE org_id = $1 AND token_id = $2 AND revoked_at IS NULL;

-- name: GetAPITokenByHash :one
SELECT org_id, token_id, hash, scope, owner, created_at, expires_at, revoked_at
FROM public.api_tokens
WHERE hash = $1;

-- name: GetAPIToken :one
SELECT org_id, token_id, hash, scope, owner, created_at, expires_at, revoked_at
FROM public.api_tokens
WHERE org_id = $1 AND token_id = $2;

-- name: GetAPITokenByOrgAndHash :one
SELECT org_id, token_id, hash, scope, owner, created_at, expires_at, revoked_at
FROM public.api_tokens
WHERE org_id = $1 AND hash = $2;

-- name: ListAPITokens :many
SELECT org_id, token_id, hash, scope, owner, created_at, expires_at, revoked_at
FROM public.api_tokens
WHERE org_id = $1
ORDER BY created_at DESC, token_id DESC;
