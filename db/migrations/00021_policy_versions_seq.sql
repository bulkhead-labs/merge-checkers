-- +goose Up
-- Allow reinstalling a historical policy hash (A -> B -> A): the
-- policy_versions projection is keyed by the policy.version event position
-- (org_id, policy_hash, seq) instead of policy hash alone, so the same policy
-- hash may recur with a new seq. Existing grants are unchanged (mc_app
-- SELECT/INSERT, mc_signer SELECT, no DELETE).

ALTER TABLE public.policy_versions
    DROP CONSTRAINT policy_versions_pkey;

ALTER TABLE public.policy_versions
    ADD CONSTRAINT policy_versions_pkey PRIMARY KEY (org_id, policy_hash, seq);

-- +goose Down
-- Restore the one-row-per-hash key. If a hash was reinstalled, keep the latest
-- event row (highest seq) for that (org_id, policy_hash) so the old key can be
-- restored.
DELETE FROM public.policy_versions older
USING public.policy_versions newer
WHERE older.org_id = newer.org_id
  AND older.policy_hash = newer.policy_hash
  AND older.seq < newer.seq;

ALTER TABLE public.policy_versions
    DROP CONSTRAINT policy_versions_pkey;

ALTER TABLE public.policy_versions
    ADD CONSTRAINT policy_versions_pkey PRIMARY KEY (org_id, policy_hash);
