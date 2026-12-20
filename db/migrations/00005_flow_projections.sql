-- +goose Up
-- Projections of the decision-flow events: policy.version, decision.opened,
-- run.recorded, verdict.recorded and decision.recorded. Every table is
-- rebuildable from the event log. decisions carries the unique index that
-- fixes one decision per (org_id, repo, head_sha, base_sha, policy_hash); the
-- index columns are the decision id's inputs.

CREATE TABLE public.policy_versions (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    policy_hash text NOT NULL CHECK (policy_hash ~ '^[0-9a-f]{64}$'),
    seq bigint NOT NULL CHECK (seq >= 1),
    body bytea NOT NULL CHECK (octet_length(body) > 0),
    PRIMARY KEY (org_id, policy_hash)
);

CREATE TABLE public.decisions (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    decision_id text NOT NULL CHECK (decision_id ~ '^[0-9a-f]{64}$'),
    repo text NOT NULL CHECK (octet_length(repo) BETWEEN 1 AND 255),
    pr bigint NOT NULL CHECK (pr >= 0),
    head_sha text NOT NULL CHECK (head_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    base_sha text NOT NULL CHECK (base_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    policy_hash text NOT NULL CHECK (policy_hash ~ '^[0-9a-f]{64}$'),
    class text NOT NULL CHECK (class IN ('ordinary', 'sensitive', 'privileged')),
    snapshot_seq bigint NOT NULL CHECK (snapshot_seq >= 1),
    input_hash text NOT NULL CHECK (input_hash ~ '^[0-9a-f]{64}$'),
    opened_seq bigint NOT NULL CHECK (opened_seq >= 1),
    outcome text CHECK (outcome IS NULL OR outcome IN ('held', 'pending', 'approved')),
    complete boolean NOT NULL DEFAULT false,
    valid boolean NOT NULL DEFAULT false,
    recorded_seq bigint CHECK (recorded_seq IS NULL OR recorded_seq >= 1),
    PRIMARY KEY (org_id, decision_id),
    UNIQUE (org_id, repo, head_sha, base_sha, policy_hash),
    CONSTRAINT decision_recorded_together CHECK ((outcome IS NULL) = (recorded_seq IS NULL))
);

CREATE TABLE public.runs (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    run_id text NOT NULL CHECK (run_id ~ '^[0-9a-f]{64}$'),
    decision_id text NOT NULL CHECK (decision_id ~ '^[0-9a-f]{64}$'),
    check_id text NOT NULL CHECK (octet_length(check_id) BETWEEN 1 AND 128),
    input_hash text NOT NULL CHECK (input_hash ~ '^[0-9a-f]{64}$'),
    attempts bigint NOT NULL CHECK (attempts BETWEEN 1 AND 1000),
    outcome text NOT NULL CHECK (outcome IN ('pass', 'deny', 'grey', 'error')),
    error text NOT NULL,
    provider text NOT NULL,
    model text NOT NULL,
    output_digest text NOT NULL CHECK (output_digest ~ '^[0-9a-f]{64}$'),
    cost_micros bigint NOT NULL CHECK (cost_micros >= 0),
    tokens_in bigint NOT NULL CHECK (tokens_in >= 0),
    tokens_out bigint NOT NULL CHECK (tokens_out >= 0),
    latency_ms bigint NOT NULL CHECK (latency_ms >= 0),
    seq bigint NOT NULL CHECK (seq >= 1),
    PRIMARY KEY (org_id, run_id),
    UNIQUE (org_id, decision_id, check_id)
);

CREATE TABLE public.verdicts (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    decision_id text NOT NULL CHECK (decision_id ~ '^[0-9a-f]{64}$'),
    check_id text NOT NULL CHECK (octet_length(check_id) BETWEEN 1 AND 128),
    kind text NOT NULL CHECK (kind IN ('pass', 'deny', 'grey', 'error')),
    run_id text NOT NULL CHECK (octet_length(run_id) BETWEEN 1 AND 128),
    at bigint NOT NULL CHECK (at >= 0),
    seq bigint NOT NULL CHECK (seq >= 1),
    PRIMARY KEY (org_id, decision_id, check_id)
);

REVOKE ALL ON TABLE public.policy_versions, public.decisions, public.runs, public.verdicts FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE public.policy_versions TO mc_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.decisions TO mc_app;
GRANT SELECT, INSERT ON TABLE public.runs TO mc_app;
GRANT SELECT, INSERT ON TABLE public.verdicts TO mc_app;
GRANT SELECT ON TABLE public.policy_versions, public.decisions, public.runs, public.verdicts TO mc_signer;

-- +goose Down
SELECT 1;
