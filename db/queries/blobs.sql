-- name: PutBlob :exec
INSERT INTO public.blobs (org_id, digest, size, data, created_at)
VALUES ($1, $2, $3, $4, clock_timestamp())
ON CONFLICT (org_id, digest) DO NOTHING;

-- name: GetBlob :one
SELECT size, data
FROM public.blobs
WHERE org_id = $1 AND digest = $2;
