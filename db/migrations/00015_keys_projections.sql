-- +goose Up
-- Projections of the people, credential, session and relying-party events:
-- gate.rp_configured, person.added, person.github_linked, credential.enrolled,
-- credential.revoked, credential.asserted, credential.counter_regression,
-- session.started and session.ended. Every table is rebuildable from the event
-- log; projectors enforce the state rules inside the append (and Replay)
-- transaction. Signer gets SELECT only.

CREATE TABLE public.gate_rp (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    rp_id text NOT NULL CHECK (
        octet_length(rp_id) BETWEEN 1 AND 253
        AND rp_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
    ),
    origin text NOT NULL CHECK (
        octet_length(origin) BETWEEN 8 AND 512
        AND (
            origin ~ '^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[1-9][0-9]{0,4})?$'
            OR origin ~ '^http://localhost(:[1-9][0-9]{0,4})?$'
        )
    ),
    seq bigint NOT NULL CHECK (seq >= 1),
    at timestamptz NOT NULL,
    PRIMARY KEY (org_id)
);

CREATE TABLE public.persons (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    person_id text NOT NULL CHECK (person_id ~ '^per_[0-9a-f]{32}$'),
    roles text[] NOT NULL CHECK (
        cardinality(roles) BETWEEN 1 AND 2
        AND roles <@ ARRAY['admin', 'member']::text[]
    ),
    github_login text CHECK (github_login IS NULL OR octet_length(github_login) BETWEEN 1 AND 39),
    github_id bigint CHECK (github_id IS NULL OR github_id > 0),
    added_seq bigint NOT NULL CHECK (added_seq >= 1),
    added_at timestamptz NOT NULL,
    linked_seq bigint CHECK (linked_seq IS NULL OR linked_seq >= 1),
    linked_at timestamptz,
    PRIMARY KEY (org_id, person_id),
    CONSTRAINT persons_link_together CHECK (
        (github_login IS NULL) = (github_id IS NULL)
        AND (github_login IS NULL) = (linked_seq IS NULL)
        AND (github_login IS NULL) = (linked_at IS NULL)
    )
);

CREATE UNIQUE INDEX persons_org_github_id_key
    ON public.persons (org_id, github_id)
    WHERE github_id IS NOT NULL;

CREATE UNIQUE INDEX persons_org_github_login_key
    ON public.persons (org_id, lower(github_login))
    WHERE github_login IS NOT NULL;

CREATE TABLE public.credentials (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    credential_id text NOT NULL CHECK (
        octet_length(credential_id) BETWEEN 1 AND 1364
        AND credential_id ~ '^[A-Za-z0-9_-]+$'
    ),
    person_id text NOT NULL CHECK (person_id ~ '^per_[0-9a-f]{32}$'),
    alg bigint NOT NULL CHECK (alg = -7),
    public_key bytea NOT NULL CHECK (octet_length(public_key) BETWEEN 1 AND 1024),
    aaguid text NOT NULL CHECK (aaguid ~ '^[0-9a-f]{32}$'),
    backup_eligible boolean NOT NULL,
    usable_after bigint NOT NULL CHECK (usable_after BETWEEN 0 AND 9007199254740992),
    sign_count bigint NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    enrolled_seq bigint NOT NULL CHECK (enrolled_seq >= 1),
    enrolled_at timestamptz NOT NULL,
    revoked_seq bigint CHECK (revoked_seq IS NULL OR revoked_seq >= 1),
    revoked_at timestamptz,
    PRIMARY KEY (org_id, credential_id),
    CONSTRAINT credentials_revoked_together CHECK ((revoked_at IS NULL) = (revoked_seq IS NULL))
);

CREATE TABLE public.nonce_uses (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    credential_id text NOT NULL CHECK (
        octet_length(credential_id) BETWEEN 1 AND 1364
        AND credential_id ~ '^[A-Za-z0-9_-]+$'
    ),
    nonce text NOT NULL CHECK (octet_length(nonce) BETWEEN 1 AND 256),
    seq bigint NOT NULL CHECK (seq >= 1),
    purpose text NOT NULL CHECK (purpose IN ('sign_in', 'enroll', 'release', 'proposal', 'revoke')),
    action text NOT NULL CHECK (
        (purpose = 'sign_in' AND action = '')
        OR (purpose <> 'sign_in' AND octet_length(action) BETWEEN 1 AND 256)
    ),
    at timestamptz NOT NULL,
    PRIMARY KEY (org_id, credential_id, nonce)
);

CREATE TABLE public.sessions (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    session_id text NOT NULL CHECK (session_id ~ '^ses_[0-9a-f]{32}$'),
    person_id text NOT NULL CHECK (person_id ~ '^per_[0-9a-f]{32}$'),
    credential_id text NOT NULL CHECK (
        octet_length(credential_id) BETWEEN 1 AND 1364
        AND credential_id ~ '^[A-Za-z0-9_-]+$'
    ),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    started_seq bigint NOT NULL CHECK (started_seq >= 1),
    ended_at timestamptz,
    ended_seq bigint CHECK (ended_seq IS NULL OR ended_seq >= 1),
    PRIMARY KEY (org_id, session_id),
    CONSTRAINT sessions_ended_together CHECK ((ended_at IS NULL) = (ended_seq IS NULL)),
    CONSTRAINT sessions_expire_after_creation CHECK (expires_at > created_at)
);

REVOKE ALL ON TABLE public.gate_rp, public.persons, public.credentials, public.nonce_uses, public.sessions FROM PUBLIC;

GRANT SELECT, INSERT ON TABLE public.gate_rp TO mc_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.persons TO mc_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.credentials TO mc_app;
GRANT SELECT, INSERT ON TABLE public.nonce_uses TO mc_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.sessions TO mc_app;

GRANT SELECT ON TABLE public.gate_rp, public.persons, public.credentials, public.nonce_uses, public.sessions TO mc_signer;

-- +goose Down
SELECT 1;
