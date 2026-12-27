-- +goose Up
-- #187: bind decisions and release requests to the base branch name. The
-- base_ref is empty on pre-#187 rows and legacy events (omitted on the wire),
-- and new decisions carry the GitHub base ref so a pass for one branch cannot
-- satisfy another on the same head/base SHA.
ALTER TABLE public.decisions
    ADD COLUMN base_ref text NOT NULL DEFAULT ''
    CHECK (octet_length(base_ref) <= 1024);

ALTER TABLE public.decisions
    DROP CONSTRAINT decisions_org_id_repo_head_sha_base_sha_policy_hash_key;

ALTER TABLE public.decisions
    ADD CONSTRAINT decisions_org_id_repo_head_sha_base_sha_base_ref_policy_hash_key
    UNIQUE (org_id, repo, head_sha, base_sha, base_ref, policy_hash);

ALTER TABLE public.release_requests
    ADD COLUMN base_ref text NOT NULL DEFAULT ''
    CHECK (octet_length(base_ref) <= 1024);

-- +goose Down
-- Down fails if two decisions differ only by base_ref: dropping base_ref
-- would make them collide under the restored pre-#187 unique key. Resolve
-- such duplicates before rolling back.
ALTER TABLE public.release_requests
    DROP COLUMN base_ref;

ALTER TABLE public.decisions
    DROP CONSTRAINT decisions_org_id_repo_head_sha_base_sha_base_ref_policy_hash_key;

ALTER TABLE public.decisions
    ADD CONSTRAINT decisions_org_id_repo_head_sha_base_sha_policy_hash_key
    UNIQUE (org_id, repo, head_sha, base_sha, policy_hash);

ALTER TABLE public.decisions
    DROP COLUMN base_ref;
