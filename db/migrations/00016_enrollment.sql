-- +goose Up
-- Transient operational state for one-time enrollment invites and WebAuthn
-- registration challenges. These tables are not projections of the event log
-- (a named non-projection exception like blobs): invites and challenges are
-- short-lived, consumed in-place and never deleted. mc_app has SELECT, INSERT
-- and UPDATE only; no role gets DELETE and mc_signer gets nothing.

CREATE TABLE public.enroll_invites (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    invite_id text NOT NULL CHECK (invite_id ~ '^inv_[0-9a-f]{32}$'),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    kind text NOT NULL CHECK (kind IN ('bootstrap', 'enroll')),
    person_id text NOT NULL CHECK (person_id ~ '^per_[0-9a-f]{32}$'),
    approved_github_login text NOT NULL CHECK (octet_length(approved_github_login) BETWEEN 1 AND 39),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    redeemed_at timestamptz,
    consumed_at timestamptz,
    created_by text NOT NULL CHECK (octet_length(created_by) BETWEEN 1 AND 128),
    PRIMARY KEY (org_id, invite_id),
    CONSTRAINT enroll_invites_times CHECK (expires_at > created_at)
);

CREATE TABLE public.enroll_challenges (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    challenge_id text NOT NULL CHECK (challenge_id ~ '^chl_[0-9a-f]{32}$'),
    invite_id text NOT NULL CHECK (invite_id ~ '^inv_[0-9a-f]{32}$'),
    challenge bytea NOT NULL CHECK (octet_length(challenge) = 32),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    consumed_at timestamptz,
    PRIMARY KEY (org_id, challenge_id),
    CONSTRAINT enroll_challenges_invite_fk FOREIGN KEY (org_id, invite_id)
        REFERENCES public.enroll_invites (org_id, invite_id),
    CONSTRAINT enroll_challenges_times CHECK (expires_at > created_at)
);

REVOKE ALL ON TABLE public.enroll_invites, public.enroll_challenges FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON TABLE public.enroll_invites TO mc_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.enroll_challenges TO mc_app;

-- +goose Down
SELECT 1;
