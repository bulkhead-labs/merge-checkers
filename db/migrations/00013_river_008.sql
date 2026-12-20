-- +goose Up
-- River queue schema, github.com/riverqueue/river v0.51.3 main migration 8 (goose migration 13).
-- River's tables are the named org_id exception after goose_db_version; job args carry org.
-- RIVER_SCHEMA_BEGIN
-- No-op. Postgres sequences already prevent automatically generated job IDs
-- from being reused.
SELECT 1;

-- RIVER_SCHEMA_END
INSERT INTO public.river_migration (line, version) VALUES ('main', 8);

REVOKE ALL ON TABLE public.river_migration, public.river_job, public.river_leader,
    public.river_queue, public.river_notification FROM PUBLIC;
REVOKE ALL ON SEQUENCE public.river_job_id_seq, public.river_notification_id_seq FROM PUBLIC;
REVOKE ALL ON TYPE public.river_job_state FROM PUBLIC;
REVOKE ALL ON FUNCTION public.river_job_state_in_bitmask(bit, public.river_job_state) FROM PUBLIC;

GRANT SELECT ON TABLE public.river_migration TO mc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.river_job, public.river_leader, public.river_queue, public.river_notification TO mc_app;
GRANT USAGE, SELECT ON SEQUENCE
    public.river_job_id_seq, public.river_notification_id_seq TO mc_app;
GRANT USAGE ON TYPE public.river_job_state TO mc_app;
GRANT EXECUTE ON FUNCTION public.river_job_state_in_bitmask(bit, public.river_job_state) TO mc_app;

-- mc_signer and PUBLIC get nothing on River tables.

-- +goose Down
SELECT 1;
