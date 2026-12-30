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

-- name: EventsByTypeSubjectFold :many
SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
FROM public.events
WHERE org_id = $1 AND type = $2 AND lower(subject) = lower($3)
ORDER BY seq ASC;

-- name: SnapshotsNamingHead :many
-- The pr.snapshot rows of these PRs that name the commit, and every one whose
-- hash is wrong, whatever it names. The caller still verifies each row: this
-- only leaves out rows with a right hash that can't name the commit. It searches
-- bytes, so a damaged body is found and can't make the query fail.
SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
FROM public.events
WHERE org_id = sqlc.arg(org_id)
  AND type = 'pr.snapshot'
  AND lower(subject) IN (SELECT lower(s) FROM unnest(sqlc.arg(subjects)::text[]) AS s)
  AND seq < sqlc.arg(before)
  AND (position(convert_to(sqlc.arg(head)::text, 'UTF8') IN body) > 0
       OR sha256(prev_hash || body) <> hash)
ORDER BY seq ASC;

-- name: OrgHasDeny :one
SELECT EXISTS (SELECT 1 FROM public.events WHERE org_id = $1 AND type = 'deny.recorded');
