-- name: InsertEvent :exec
INSERT INTO public.events (
    org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
);

-- name: EventsPage :many
SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
FROM public.events
WHERE org_id = $1 AND seq > $2
ORDER BY seq ASC
LIMIT $3;

-- name: GetEvent :one
SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
FROM public.events
WHERE org_id = $1 AND seq = $2;

-- name: GetHead :one
SELECT org_id, seq, hash, updated_at
FROM public.event_heads
WHERE org_id = $1;

-- name: ListOrgs :many
SELECT org_id FROM (
    SELECT org_id FROM public.events
    UNION
    SELECT org_id FROM public.event_heads
) AS orgs
ORDER BY org_id;

-- name: LatestEventByType :one
SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
FROM public.events
WHERE org_id = $1 AND type = $2
ORDER BY seq DESC
LIMIT 1;

-- name: LatestEventByTypeSubject :one
SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
FROM public.events
WHERE org_id = $1 AND type = $2 AND subject = $3
ORDER BY seq DESC
LIMIT 1;

-- name: LatestEventByTypeSubjectBefore :one
SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
FROM public.events
WHERE org_id = $1 AND type = $2 AND subject = $3 AND seq < $4
ORDER BY seq DESC
LIMIT 1;

-- name: EventsByTypeSubject :many
SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
FROM public.events
WHERE org_id = $1 AND type = $2 AND subject = $3
ORDER BY seq ASC;

-- name: ListEventSubjectsByType :many
SELECT DISTINCT subject
FROM public.events
WHERE org_id = $1 AND type = $2
ORDER BY subject;

-- name: LatestEventByTypeSubjectFold :one
SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
FROM public.events
WHERE org_id = $1 AND type = $2 AND lower(subject) = lower($3)
ORDER BY seq DESC
LIMIT 1;

-- name: EventsByTypeBefore :many
SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
FROM public.events
WHERE org_id = $1 AND type = $2 AND seq < $3
ORDER BY seq ASC;

-- name: EventsByTypeSubjectFoldBefore :many
SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
FROM public.events
WHERE org_id = $1 AND type = $2 AND lower(subject) = lower($3) AND seq < $4
ORDER BY seq ASC;
