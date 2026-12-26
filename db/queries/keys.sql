-- name: InsertGateRP :exec
INSERT INTO public.gate_rp (org_id, rp_id, origin, seq, at)
VALUES ($1, $2, $3, $4, $5);

-- name: GetGateRP :one
SELECT org_id, rp_id, origin, seq, at
FROM public.gate_rp
WHERE org_id = $1;

-- name: ListGateRPOrgs :many
SELECT org_id
FROM public.gate_rp
ORDER BY org_id;

-- name: OrgHasPeopleOrCredentials :one
SELECT (
    EXISTS (SELECT 1 FROM public.persons WHERE persons.org_id = $1::text)
    OR EXISTS (SELECT 1 FROM public.credentials WHERE credentials.org_id = $1::text)
)::boolean AS has_any;

-- name: InsertPerson :exec
INSERT INTO public.persons (org_id, person_id, roles, added_seq, added_at)
VALUES ($1, $2, $3, $4, $5);

-- name: GetPerson :one
SELECT org_id, person_id, roles, github_login, github_id, added_seq, added_at, linked_seq, linked_at, removed_seq, removed_at
FROM public.persons
WHERE org_id = $1 AND person_id = $2;

-- name: LinkPersonGitHub :execrows
UPDATE public.persons
SET github_login = $3, github_id = $4, linked_seq = $5, linked_at = $6
WHERE org_id = $1 AND person_id = $2 AND linked_seq IS NULL AND removed_seq IS NULL;

-- name: GetPersonByGitHubID :one
SELECT org_id, person_id, roles, github_login, github_id, added_seq, added_at, linked_seq, linked_at, removed_seq, removed_at
FROM public.persons
WHERE org_id = $1 AND github_id = $2 AND removed_seq IS NULL;

-- name: GetPersonByGitHubLogin :one
SELECT org_id, person_id, roles, github_login, github_id, added_seq, added_at, linked_seq, linked_at, removed_seq, removed_at
FROM public.persons
WHERE org_id = $1 AND lower(github_login) = lower($2::text) AND removed_seq IS NULL;

-- name: InsertCredential :exec
INSERT INTO public.credentials (
    org_id, credential_id, person_id, alg, public_key, aaguid,
    backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0, $9, $10);

-- name: GetCredential :one
SELECT org_id, credential_id, person_id, alg, public_key, aaguid, backup_eligible,
       usable_after, sign_count, enrolled_seq, enrolled_at, revoked_seq, revoked_at
FROM public.credentials
WHERE org_id = $1 AND credential_id = $2;

-- name: ListCredentialOrgs :many
SELECT org_id
FROM public.credentials
WHERE credential_id = $1
ORDER BY org_id;

-- name: ListCredentialsByOrg :many
SELECT org_id, credential_id, person_id, alg, public_key, aaguid, backup_eligible,
       usable_after, sign_count, enrolled_seq, enrolled_at, revoked_seq, revoked_at
FROM public.credentials
WHERE org_id = $1
ORDER BY credential_id;

-- name: RevokeCredential :execrows
UPDATE public.credentials
SET revoked_at = $3, revoked_seq = $4
WHERE org_id = $1 AND credential_id = $2 AND revoked_at IS NULL;

-- name: UpdateCredentialSignCount :execrows
UPDATE public.credentials
SET sign_count = $3
WHERE org_id = $1 AND credential_id = $2 AND revoked_at IS NULL AND sign_count = $4;

-- name: InsertNonceUse :exec
INSERT INTO public.nonce_uses (org_id, credential_id, nonce, seq, purpose, action, at)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: NonceUseExists :one
SELECT EXISTS (
    SELECT 1 FROM public.nonce_uses
    WHERE org_id = $1 AND credential_id = $2 AND nonce = $3
)::boolean AS used;

-- name: InsertSession :exec
INSERT INTO public.sessions (
    org_id, session_id, person_id, credential_id, token_hash,
    created_at, expires_at, started_seq
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: GetSession :one
SELECT org_id, session_id, person_id, credential_id, token_hash, created_at,
       expires_at, started_seq, ended_at, ended_seq
FROM public.sessions
WHERE org_id = $1 AND session_id = $2;

-- name: GetSessionByTokenHash :one
SELECT org_id, session_id, person_id, credential_id, token_hash, created_at,
       expires_at, started_seq, ended_at, ended_seq
FROM public.sessions
WHERE org_id = $1 AND token_hash = $2;

-- name: GetSessionByTokenHashAnyOrg :one
SELECT org_id, session_id, person_id, credential_id, token_hash, created_at,
       expires_at, started_seq, ended_at, ended_seq
FROM public.sessions
WHERE token_hash = $1;

-- name: EndSession :execrows
UPDATE public.sessions
SET ended_at = $3, ended_seq = $4
WHERE org_id = $1 AND session_id = $2 AND ended_seq IS NULL;

-- name: CountPersonsForOrg :one
SELECT count(*)::bigint AS count
FROM public.persons
WHERE org_id = $1;

-- name: ListPersonsByOrg :many
SELECT org_id, person_id, roles, github_login, github_id, added_seq, added_at, linked_seq, linked_at, removed_seq, removed_at
FROM public.persons
WHERE org_id = $1
ORDER BY person_id;

-- name: MarkPersonRemoved :execrows
UPDATE public.persons
SET removed_seq = $3, removed_at = $4
WHERE org_id = $1 AND person_id = $2 AND removed_seq IS NULL;

-- name: InsertPersonAccess :exec
INSERT INTO public.person_access (
    org_id, person_id, seq, previous_seq, proposal_id,
    authority_permission, authority_seq, access, at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: ListPersonAccessForOrg :many
SELECT org_id, person_id, seq, previous_seq, proposal_id,
       authority_permission, authority_seq, access, at
FROM public.person_access
WHERE org_id = $1
ORDER BY person_id, seq;

-- name: InsertRepoIdentity :exec
INSERT INTO public.repo_identities (org_id, repo_id, name, seq, at)
VALUES ($1, $2, $3, $4, $5);

-- name: ListRepoIdentitiesForOrg :many
SELECT org_id, repo_id, name, seq, at
FROM public.repo_identities
WHERE org_id = $1
ORDER BY seq, repo_id;
