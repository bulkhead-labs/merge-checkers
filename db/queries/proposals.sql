-- name: InsertProposal :exec
INSERT INTO public.proposals (
    org_id, proposal_id, action_type, action_body, action_hash, digest,
    base_policy_hash, policy_hash, applies_at, expires_at, created_seq,
    created_at, status, quorum_required, proposer_person_id, idempotency_key
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16);

-- name: GetProposal :one
SELECT org_id, proposal_id, action_type, action_body, action_hash, digest,
       base_policy_hash, policy_hash, applies_at, expires_at, created_seq,
       created_at, status, quorum_required, proposer_person_id, idempotency_key,
       applied_seq, applied_at, superseded_seq, superseded_at, superseded_reason
FROM public.proposals
WHERE org_id = $1 AND proposal_id = $2;

-- name: GetProposalByIdempotencyKey :one
SELECT org_id, proposal_id, action_type, action_body, action_hash, digest,
       base_policy_hash, policy_hash, applies_at, expires_at, created_seq,
       created_at, status, quorum_required, proposer_person_id, idempotency_key,
       applied_seq, applied_at, superseded_seq, superseded_at, superseded_reason
FROM public.proposals
WHERE org_id = $1 AND idempotency_key = $2;

-- name: ListProposalsForOrg :many
SELECT org_id, proposal_id, action_type, action_body, action_hash, digest,
       base_policy_hash, policy_hash, applies_at, expires_at, created_seq,
       created_at, status, quorum_required, proposer_person_id, idempotency_key,
       applied_seq, applied_at, superseded_seq, superseded_at, superseded_reason
FROM public.proposals
WHERE org_id = $1
ORDER BY created_seq DESC;

-- name: ListOpenProposalsForOrg :many
SELECT org_id, proposal_id, action_type, action_body, action_hash, digest,
       base_policy_hash, policy_hash, applies_at, expires_at, created_seq,
       created_at, status, quorum_required, proposer_person_id, idempotency_key,
       applied_seq, applied_at, superseded_seq, superseded_at, superseded_reason
FROM public.proposals
WHERE org_id = $1 AND status IN ('pending', 'approved')
ORDER BY created_seq ASC;

-- name: ListProposalOrgs :many
SELECT DISTINCT org_id
FROM public.proposals
ORDER BY org_id;

-- name: MarkProposalApproved :execrows
UPDATE public.proposals
SET status = 'approved'
WHERE org_id = $1 AND proposal_id = $2 AND status = 'pending';

-- name: MarkProposalApplied :execrows
UPDATE public.proposals
SET status = 'applied', applied_seq = $3, applied_at = $4
WHERE org_id = $1 AND proposal_id = $2 AND status IN ('pending', 'approved');

-- name: MarkProposalSuperseded :execrows
UPDATE public.proposals
SET status = 'superseded', superseded_seq = $3, superseded_at = $4, superseded_reason = $5
WHERE org_id = $1 AND proposal_id = $2 AND status IN ('pending', 'approved');

-- name: InsertProposalApproval :exec
INSERT INTO public.proposal_approvals (
    org_id, proposal_id, person_id, credential_id, digest, signed_at, seq
) VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: ListProposalApprovals :many
SELECT org_id, proposal_id, person_id, credential_id, digest, signed_at, seq
FROM public.proposal_approvals
WHERE org_id = $1 AND proposal_id = $2
ORDER BY seq ASC;

-- name: CountProposalApprovalPeople :one
SELECT count(DISTINCT person_id)::bigint AS people
FROM public.proposal_approvals
WHERE org_id = $1 AND proposal_id = $2;

-- name: ListAppliedPersonAddProposalsForOrg :many
SELECT proposal_id
FROM public.proposals
WHERE org_id = $1 AND action_type = 'person.add' AND status = 'applied'
ORDER BY applied_seq ASC;
