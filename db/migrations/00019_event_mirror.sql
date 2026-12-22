-- +goose Up
-- Off-host event-log mirror checkpoint state: a named non-projection
-- operational exception like blobs/enroll_invites, rebuildable from the
-- write-once S3 manifests. mc_mirror gets SELECT on events/event_heads and
-- SELECT/INSERT/UPDATE on mirror_state only; mc_app gets SELECT on
-- mirror_state for the watcher/doctor; mc_signer and PUBLIC get nothing. No
-- role gets DELETE on mirror_state.

CREATE TABLE public.mirror_state (
    org_id text PRIMARY KEY CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    last_seq bigint NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
    last_hash bytea NOT NULL CHECK (octet_length(last_hash) = 32),
    last_manifest_key text,
    last_anchor_key text,
    last_success_at timestamptz,
    last_attempt_at timestamptz,
    last_error text,
    consecutive_failures integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0)
);

REVOKE ALL ON TABLE public.mirror_state FROM PUBLIC, mc_app, mc_signer, mc_mirror;

GRANT SELECT ON TABLE public.mirror_state TO mc_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.mirror_state TO mc_mirror;
GRANT SELECT ON TABLE public.events, public.event_heads TO mc_mirror;

-- +goose Down
SELECT 1;
