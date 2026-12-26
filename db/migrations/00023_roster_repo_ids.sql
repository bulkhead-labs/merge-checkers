-- +goose Up
-- A3 PR 1 (#236): roster and repo identity events.
--
-- Adds append-only projections for the new person.roles_set / person.removed
-- facts (person_access) and repo.identified facts (repo_identities), allows
-- v2 person.added rows with no legacy roles, marks removed people, and widens
-- the proposals action/reason checks ahead of A3 PR 3. Existing people keep
-- their persons.roles values untouched. mc_app gets SELECT/INSERT only (no
-- UPDATE/DELETE), mc_signer gets SELECT only and mc_worker gets nothing.

ALTER TABLE public.persons
    DROP CONSTRAINT IF EXISTS persons_roles_check;
ALTER TABLE public.persons
    ADD CONSTRAINT persons_roles_check CHECK (
        cardinality(roles) BETWEEN 0 AND 2
        AND roles <@ ARRAY['admin', 'member']::text[]
    );

ALTER TABLE public.persons
    ADD COLUMN removed_seq bigint CHECK (removed_seq IS NULL OR removed_seq >= 1),
    ADD COLUMN removed_at timestamptz;
ALTER TABLE public.persons
    ADD CONSTRAINT persons_removed_together CHECK (
        (removed_seq IS NULL) = (removed_at IS NULL)
    );

DROP INDEX IF EXISTS public.persons_org_github_id_key;
CREATE UNIQUE INDEX persons_org_github_id_key
    ON public.persons (org_id, github_id)
    WHERE github_id IS NOT NULL AND removed_seq IS NULL;

DROP INDEX IF EXISTS public.persons_org_github_login_key;
CREATE UNIQUE INDEX persons_org_github_login_key
    ON public.persons (org_id, lower(github_login))
    WHERE github_login IS NOT NULL AND removed_seq IS NULL;

ALTER TABLE public.proposals
    DROP CONSTRAINT IF EXISTS proposals_action_type_check;
ALTER TABLE public.proposals
    ADD CONSTRAINT proposals_action_type_check CHECK (
        action_type IN (
            'policy.change', 'person.add', 'key.enroll', 'key.revoke',
            'person.set_roles', 'person.remove'
        )
    );

ALTER TABLE public.proposals
    DROP CONSTRAINT IF EXISTS proposals_superseded_reason_check;
ALTER TABLE public.proposals
    ADD CONSTRAINT proposals_superseded_reason_check CHECK (
        superseded_reason IS NULL
        OR superseded_reason IN (
            'stale_base', 'precondition', 'authority_changed', 'stale_access'
        )
    );

CREATE TABLE public.person_access (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    person_id text NOT NULL CHECK (person_id ~ '^per_[0-9a-f]{32}$'),
    seq bigint NOT NULL CHECK (seq >= 1),
    previous_seq bigint NOT NULL CHECK (previous_seq >= 0),
    proposal_id text NOT NULL CHECK (proposal_id ~ '^prp_[0-9a-f]{32}$'),
    authority_permission text NOT NULL CHECK (octet_length(authority_permission) BETWEEN 1 AND 128),
    authority_seq bigint NOT NULL CHECK (authority_seq >= 1),
    access bytea NOT NULL CHECK (octet_length(access) BETWEEN 2 AND 1048576),
    at timestamptz NOT NULL,
    PRIMARY KEY (org_id, person_id, seq)
);

CREATE INDEX person_access_org_seq_idx
    ON public.person_access (org_id, seq);

CREATE TABLE public.repo_identities (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    repo_id bigint NOT NULL CHECK (repo_id BETWEEN 1 AND 9007199254740992),
    name text NOT NULL CHECK (
        octet_length(name) BETWEEN 1 AND 100
        AND name ~ '^[A-Za-z0-9._-]+$'
        AND name NOT IN ('.', '..')
    ),
    seq bigint NOT NULL CHECK (seq >= 1),
    at timestamptz NOT NULL,
    PRIMARY KEY (org_id, repo_id, seq)
);

CREATE INDEX repo_identities_org_name_seq_idx
    ON public.repo_identities (org_id, lower(name), seq DESC);

REVOKE ALL ON TABLE public.person_access, public.repo_identities FROM PUBLIC, mc_signer, mc_worker;

GRANT SELECT, INSERT ON TABLE public.person_access, public.repo_identities TO mc_app;
GRANT SELECT ON TABLE public.person_access, public.repo_identities TO mc_signer;

-- +goose Down
-- Down restores the old shape, but refuses if any new roster or repo event
-- exists because old code could not read that log.

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM public.events
        WHERE type IN ('person.roles_set', 'person.removed', 'repo.identified')
           OR (
               type = 'person.added'
               AND pg_catalog.convert_from(body, 'UTF8')::jsonb
                   -> 'payload' ->> 'access_version' = '2'
           )
    ) THEN
        RAISE EXCEPTION 'mc: refusing to downgrade migration 00023: new roster or repo events exist'
            USING ERRCODE = '23514';
    END IF;
END;
$$;
-- +goose StatementEnd

DROP TABLE IF EXISTS public.person_access;
DROP TABLE IF EXISTS public.repo_identities;

ALTER TABLE public.persons
    DROP CONSTRAINT IF EXISTS persons_removed_together;
ALTER TABLE public.persons
    DROP COLUMN IF EXISTS removed_at,
    DROP COLUMN IF EXISTS removed_seq;

DROP INDEX IF EXISTS public.persons_org_github_id_key;
CREATE UNIQUE INDEX persons_org_github_id_key
    ON public.persons (org_id, github_id)
    WHERE github_id IS NOT NULL;

DROP INDEX IF EXISTS public.persons_org_github_login_key;
CREATE UNIQUE INDEX persons_org_github_login_key
    ON public.persons (org_id, lower(github_login))
    WHERE github_login IS NOT NULL;

ALTER TABLE public.persons
    DROP CONSTRAINT IF EXISTS persons_roles_check;
ALTER TABLE public.persons
    ADD CONSTRAINT persons_roles_check CHECK (
        cardinality(roles) BETWEEN 1 AND 2
        AND roles <@ ARRAY['admin', 'member']::text[]
    );

ALTER TABLE public.proposals
    DROP CONSTRAINT IF EXISTS proposals_action_type_check;
ALTER TABLE public.proposals
    ADD CONSTRAINT proposals_action_type_check CHECK (
        action_type IN ('policy.change', 'person.add', 'key.enroll', 'key.revoke')
    );

ALTER TABLE public.proposals
    DROP CONSTRAINT IF EXISTS proposals_superseded_reason_check;
ALTER TABLE public.proposals
    ADD CONSTRAINT proposals_superseded_reason_check CHECK (
        superseded_reason IS NULL
        OR superseded_reason IN ('stale_base', 'precondition')
    );
