-- +goose Up
-- Release request projection (rebuildable from the release.requested event
-- log) and transient api_idempotency operational state. The projection is
-- written by mc_app and read by mc_app and mc_signer (SELECT only); the
-- transient idempotency table is a named non-projection exception with
-- mc_app SELECT/INSERT and no signer grant.

CREATE TABLE public.release_requests (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    release_request_id text NOT NULL CHECK (release_request_id ~ '^rrq_[0-9a-f]{32}$'),
    decision_id text NOT NULL CHECK (decision_id ~ '^[0-9a-f]{64}$'),
    repo text NOT NULL CHECK (octet_length(repo) BETWEEN 1 AND 255),
    pr bigint NOT NULL CHECK (pr BETWEEN 1 AND 9007199254740992),
    head_sha text NOT NULL CHECK (head_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    base_sha text NOT NULL CHECK (base_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    policy_hash text NOT NULL CHECK (policy_hash ~ '^[0-9a-f]{64}$'),
    nonce text NOT NULL CHECK (nonce ~ '^[A-Za-z0-9_-]{43}$'),
    expires bigint NOT NULL CHECK (expires BETWEEN 1 AND 9007199254740992),
    created_seq bigint NOT NULL CHECK (created_seq >= 1),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, release_request_id)
);

CREATE INDEX release_requests_decision_idx
    ON public.release_requests (org_id, decision_id, created_seq DESC);

CREATE TABLE public.api_idempotency (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    operation text NOT NULL CHECK (octet_length(operation) BETWEEN 1 AND 64),
    idempotency_key text NOT NULL CHECK (octet_length(idempotency_key) BETWEEN 1 AND 128),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    resource_id text NOT NULL CHECK (octet_length(resource_id) BETWEEN 1 AND 256),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, operation, idempotency_key)
);

REVOKE ALL ON TABLE public.release_requests, public.api_idempotency FROM PUBLIC;

GRANT SELECT, INSERT ON TABLE public.release_requests TO mc_app;
GRANT SELECT, INSERT ON TABLE public.api_idempotency TO mc_app;

GRANT SELECT ON TABLE public.release_requests TO mc_signer;

-- +goose Down
SELECT 1;
