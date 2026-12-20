-- +goose Up
-- Projection of api_token.issued and api_token.revoked events
-- (docs/spec/decision-events.md, docs/spec/api.md). Tokens are stored only as
-- SHA-256 hashes; the plaintext never touches the database or the log.
CREATE TABLE public.api_tokens (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    token_id text NOT NULL CHECK (octet_length(token_id) BETWEEN 1 AND 128),
    hash bytea NOT NULL UNIQUE CHECK (octet_length(hash) = 32),
    scope text NOT NULL CHECK (scope IN ('read', 'propose')),
    owner text NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (org_id, token_id)
);

REVOKE ALL ON TABLE public.api_tokens FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE public.api_tokens TO mc_app;

-- +goose Down
DROP TABLE IF EXISTS public.api_tokens;
