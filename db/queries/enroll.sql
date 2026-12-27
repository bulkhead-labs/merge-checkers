-- name: InsertEnrollInvite :exec
INSERT INTO public.enroll_invites (
    org_id, invite_id, token_hash, kind, person_id, approved_github_login,
    expires_at, created_at, created_by, proposal_id
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: GetEnrollInviteByTokenHash :one
SELECT org_id, invite_id, token_hash, kind, person_id, approved_github_login,
       expires_at, created_at, redeemed_at, consumed_at, created_by, proposal_id
FROM public.enroll_invites
WHERE token_hash = $1;

-- name: CountEnrollInvitesForProposal :one
SELECT count(*)::bigint AS count
FROM public.enroll_invites
WHERE org_id = $1 AND proposal_id = $2;

-- name: MarkEnrollInviteRedeemed :execrows
UPDATE public.enroll_invites
SET redeemed_at = COALESCE(redeemed_at, $3)
WHERE org_id = $1 AND invite_id = $2 AND consumed_at IS NULL;

-- name: ConsumeEnrollInvite :execrows
UPDATE public.enroll_invites
SET consumed_at = $3
WHERE org_id = $1 AND invite_id = $2 AND consumed_at IS NULL;

-- name: InsertEnrollChallenge :exec
INSERT INTO public.enroll_challenges (
    org_id, challenge_id, invite_id, challenge, expires_at, created_at
) VALUES ($1, $2, $3, $4, $5, $6);

-- name: GetEnrollChallenge :one
SELECT org_id, challenge_id, invite_id, challenge, expires_at, created_at, consumed_at
FROM public.enroll_challenges
WHERE org_id = $1 AND challenge_id = $2;

-- name: ConsumeEnrollChallenge :execrows
UPDATE public.enroll_challenges
SET consumed_at = $3
WHERE org_id = $1 AND challenge_id = $2 AND consumed_at IS NULL;

-- name: CountEnrollInvitesForOrg :one
SELECT count(*)::bigint AS count
FROM public.enroll_invites
WHERE org_id = $1;

-- name: CountCredentialsForOrg :one
SELECT count(*)::bigint AS count
FROM public.credentials
WHERE org_id = $1;

-- name: ListActiveCredentialsForPerson :many
SELECT credential_id
FROM public.credentials
WHERE org_id = $1 AND person_id = $2 AND revoked_at IS NULL
ORDER BY credential_id;

-- name: ListPersonsForOrg :many
SELECT org_id, person_id, roles, github_login, github_id, added_seq, added_at, linked_seq, linked_at, removed_seq, removed_at
FROM public.persons
WHERE org_id = $1 AND removed_seq IS NULL
ORDER BY person_id;

-- name: PersonHasCredential :one
SELECT EXISTS (
    SELECT 1 FROM public.credentials
    WHERE org_id = $1 AND person_id = $2
)::boolean AS has_credential;

-- name: CloseOpenBootstrapInvites :exec
UPDATE public.enroll_invites
SET consumed_at = $2
WHERE org_id = $1 AND kind = 'bootstrap' AND consumed_at IS NULL;

-- name: AnyCredentialExists :one
SELECT EXISTS (
    SELECT 1 FROM public.credentials
)::boolean AS exists;

-- name: ListOpenEnrollInviteExpiriesByOrg :many
SELECT person_id, max(expires_at)::timestamptz AS expires_at
FROM public.enroll_invites
WHERE org_id = $1 AND consumed_at IS NULL AND expires_at > $2
GROUP BY person_id
ORDER BY person_id;
