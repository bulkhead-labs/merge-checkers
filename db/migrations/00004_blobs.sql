-- +goose Up
-- Content-addressed blobs: Postgres in v0.1, S3 later behind the same
-- interface. The database enforces content addressing, the size cap and
-- insert-only semantics.

CREATE TABLE public.blobs (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    size bigint NOT NULL CHECK (size >= 0 AND size <= 16777216),
    data bytea NOT NULL CHECK (octet_length(data) = size),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, digest)
);

-- +goose StatementBegin
CREATE FUNCTION public.blobs_before_insert()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.size IS DISTINCT FROM pg_catalog.octet_length(NEW.data) THEN
        RAISE EXCEPTION 'mc: blob size does not match data length'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.size > 16777216 THEN
        RAISE EXCEPTION 'mc: blob exceeds the 16 MiB limit'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.digest IS DISTINCT FROM pg_catalog.sha256(NEW.data) THEN
        RAISE EXCEPTION 'mc: blob digest does not match data'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION public.blobs_refuse_change()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'mc: blobs are insert-only';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER blobs_before_insert
BEFORE INSERT ON public.blobs
FOR EACH ROW EXECUTE FUNCTION public.blobs_before_insert();

CREATE TRIGGER blobs_refuse_update_delete
BEFORE UPDATE OR DELETE ON public.blobs
FOR EACH ROW EXECUTE FUNCTION public.blobs_refuse_change();

CREATE TRIGGER blobs_refuse_truncate
BEFORE TRUNCATE ON public.blobs
FOR EACH STATEMENT EXECUTE FUNCTION public.blobs_refuse_change();

ALTER TABLE public.blobs ENABLE ALWAYS TRIGGER blobs_before_insert;
ALTER TABLE public.blobs ENABLE ALWAYS TRIGGER blobs_refuse_update_delete;
ALTER TABLE public.blobs ENABLE ALWAYS TRIGGER blobs_refuse_truncate;

REVOKE ALL ON TABLE public.blobs FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE public.blobs TO mc_app;
GRANT SELECT ON TABLE public.blobs TO mc_signer;

REVOKE ALL ON FUNCTION public.blobs_before_insert() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.blobs_refuse_change() FROM PUBLIC;

-- +goose Down
-- No destructive down migration: blobs are referenced by events.
SELECT 1;
