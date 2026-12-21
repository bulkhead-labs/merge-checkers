-- +goose Up
-- Proposal facts and projections: proposal.created, proposal.approved,
-- proposal.applied and proposal.superseded are app-written facts projected
-- into proposals and proposal_approvals in the same transaction and rebuilt
-- byte for byte by events.Replay. mc_app has SELECT/INSERT/UPDATE with no
-- DELETE; PUBLIC and mc_signer get no grants.

CREATE TABLE public.proposals (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    proposal_id text NOT NULL CHECK (proposal_id ~ '^prp_[0-9a-f]{32}$'),
    action_type text NOT NULL CHECK (action_type IN ('policy.change', 'person.add', 'key.enroll', 'key.revoke')),
    action_body bytea NOT NULL CHECK (octet_length(action_body) BETWEEN 1 AND 65536),
    action_hash text NOT NULL CHECK (action_hash ~ '^[0-9a-f]{64}$'),
    digest text NOT NULL CHECK (digest ~ '^[A-Za-z0-9_-]{43}$'),
    base_policy_hash text NOT NULL CHECK (base_policy_hash ~ '^[0-9a-f]{64}$'),
    policy_hash text NOT NULL CHECK (policy_hash ~ '^([0-9a-f]{64})?$'),
    applies_at bigint NOT NULL CHECK (applies_at BETWEEN 1 AND 9007199254740992),
    expires_at bigint NOT NULL CHECK (expires_at BETWEEN 1 AND 9007199254740992),
    created_seq bigint NOT NULL CHECK (created_seq >= 1),
    created_at timestamptz NOT NULL,
    status text NOT NULL CHECK (status IN ('pending', 'approved', 'applied', 'superseded')),
    quorum_required bigint NOT NULL CHECK (quorum_required BETWEEN 1 AND 1000),
    proposer_person_id text NOT NULL CHECK (proposer_person_id = '' OR proposer_person_id ~ '^per_[0-9a-f]{32}$'),
    idempotency_key text CHECK (idempotency_key IS NULL OR octet_length(idempotency_key) BETWEEN 1 AND 128),
    applied_seq bigint CHECK (applied_seq IS NULL OR applied_seq >= 1),
    applied_at timestamptz,
    superseded_seq bigint CHECK (superseded_seq IS NULL OR superseded_seq >= 1),
    superseded_at timestamptz,
    superseded_reason text CHECK (superseded_reason IS NULL OR superseded_reason IN ('stale_base', 'precondition')),
    PRIMARY KEY (org_id, proposal_id),
    UNIQUE (org_id, created_seq),
    CONSTRAINT proposals_applied_together CHECK ((applied_seq IS NULL) = (applied_at IS NULL)),
    CONSTRAINT proposals_superseded_together CHECK (
        (superseded_seq IS NULL) = (superseded_at IS NULL)
        AND (superseded_seq IS NULL) = (superseded_reason IS NULL)
    )
);

CREATE INDEX proposals_org_created_idx ON public.proposals (org_id, created_seq DESC);
CREATE INDEX proposals_org_status_applies_idx ON public.proposals (org_id, status, applies_at);
CREATE UNIQUE INDEX proposals_org_idempotency_key
    ON public.proposals (org_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE public.proposal_approvals (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    proposal_id text NOT NULL CHECK (proposal_id ~ '^prp_[0-9a-f]{32}$'),
    person_id text NOT NULL CHECK (person_id ~ '^per_[0-9a-f]{32}$'),
    credential_id text NOT NULL CHECK (
        octet_length(credential_id) BETWEEN 1 AND 1364
        AND credential_id ~ '^[A-Za-z0-9_-]+$'
    ),
    digest text NOT NULL CHECK (digest ~ '^[A-Za-z0-9_-]{43}$'),
    signed_at timestamptz NOT NULL,
    seq bigint NOT NULL CHECK (seq >= 1),
    PRIMARY KEY (org_id, proposal_id, seq),
    UNIQUE (org_id, proposal_id, credential_id),
    CONSTRAINT proposal_approvals_proposal_fk FOREIGN KEY (org_id, proposal_id)
        REFERENCES public.proposals (org_id, proposal_id)
);

CREATE INDEX proposal_approvals_person_idx
    ON public.proposal_approvals (org_id, proposal_id, person_id);

REVOKE ALL ON TABLE public.proposals, public.proposal_approvals FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON TABLE public.proposals TO mc_app;
GRANT SELECT, INSERT ON TABLE public.proposal_approvals TO mc_app;

-- +goose Down
SELECT 1;
