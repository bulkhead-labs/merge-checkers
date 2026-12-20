-- +goose Up
-- The append-only, hash-chained event log. Postgres never re-serializes the
-- hashed preimage: events.body holds the exact canonical JSON bytes produced
-- and checked in Go (docs/spec/event-log.md).

CREATE TABLE public.events (
    org_id text NOT NULL CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    seq bigint NOT NULL CHECK (seq >= 1),
    at timestamptz NOT NULL,
    type text NOT NULL,
    actor text NOT NULL,
    subject text NOT NULL,
    writer name NOT NULL,
    body bytea NOT NULL CHECK (octet_length(body) <= 1048576),
    prev_hash bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
    hash bytea NOT NULL CHECK (octet_length(hash) = 32),
    PRIMARY KEY (org_id, seq)
);

CREATE TABLE public.event_heads (
    org_id text PRIMARY KEY CHECK (octet_length(org_id) BETWEEN 1 AND 255),
    seq bigint NOT NULL CHECK (seq >= 0),
    hash bytea NOT NULL CHECK (octet_length(hash) = 32),
    updated_at timestamptz NOT NULL
);

-- +goose StatementBegin
CREATE FUNCTION public.mc_lock_head(org text)
RETURNS TABLE (seq bigint, hash bytea, writer name)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_seq bigint;
    v_hash bytea;
BEGIN
    IF org IS NULL OR pg_catalog.octet_length(org) < 1 OR pg_catalog.octet_length(org) > 255 THEN
        RAISE EXCEPTION 'mc: invalid org' USING ERRCODE = '22023';
    END IF;

    INSERT INTO public.event_heads AS h (org_id, seq, hash, updated_at)
    VALUES (
        org,
        0,
        pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex'),
        pg_catalog.clock_timestamp()
    )
    ON CONFLICT (org_id) DO NOTHING;

    SELECT h.seq, h.hash
    INTO v_seq, v_hash
    FROM public.event_heads AS h
    WHERE h.org_id = org
    FOR UPDATE;

    seq := v_seq;
    hash := v_hash;
    writer := session_user::name;
    RETURN NEXT;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION public.events_before_insert()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_seq bigint;
    v_hash bytea;
    v_body jsonb;
BEGIN
    -- Lock the head row for this org, creating genesis when needed. Holding
    -- the row lock for the rest of the transaction serializes appenders.
    INSERT INTO public.event_heads AS h (org_id, seq, hash, updated_at)
    VALUES (
        NEW.org_id,
        0,
        pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex'),
        pg_catalog.clock_timestamp()
    )
    ON CONFLICT (org_id) DO NOTHING;

    SELECT h.seq, h.hash
    INTO v_seq, v_hash
    FROM public.event_heads AS h
    WHERE h.org_id = NEW.org_id
    FOR UPDATE;

    IF NEW.seq IS DISTINCT FROM v_seq + 1 THEN
        RAISE EXCEPTION 'mc: event seq % does not follow head seq %', NEW.seq, v_seq
            USING ERRCODE = '23514';
    END IF;
    IF NEW.prev_hash IS DISTINCT FROM v_hash THEN
        RAISE EXCEPTION 'mc: event prev_hash does not match head hash'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.hash IS DISTINCT FROM pg_catalog.sha256(NEW.prev_hash || NEW.body) THEN
        RAISE EXCEPTION 'mc: event hash does not match prev_hash and body'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.writer IS DISTINCT FROM session_user::name THEN
        RAISE EXCEPTION 'mc: event writer does not match session_user'
            USING ERRCODE = '23514';
    END IF;

    -- Read-side consistency check only: nothing that gets hashed comes from
    -- this jsonb value.
    v_body := pg_catalog.convert_from(NEW.body, 'UTF8')::jsonb;
    IF pg_catalog.jsonb_typeof(v_body) IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'mc: event body is not a JSON object' USING ERRCODE = '23514';
    END IF;
    IF NEW.org_id IS DISTINCT FROM (v_body ->> 'org')
        OR NEW.seq IS DISTINCT FROM (v_body ->> 'seq')::bigint
        OR NEW.at IS DISTINCT FROM (v_body ->> 'at')::timestamptz
        OR NEW.type IS DISTINCT FROM (v_body ->> 'type')
        OR NEW.actor IS DISTINCT FROM (v_body ->> 'actor')
        OR NEW.subject IS DISTINCT FROM (v_body ->> 'subject')
        OR NEW.writer::text IS DISTINCT FROM (v_body ->> 'writer') THEN
        RAISE EXCEPTION 'mc: event columns do not match body' USING ERRCODE = '23514';
    END IF;

    UPDATE public.event_heads AS h
    SET seq = NEW.seq, hash = NEW.hash, updated_at = NEW.at
    WHERE h.org_id = NEW.org_id;

    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION public.events_refuse_change()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'mc: events are append-only';
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION public.event_heads_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.org_id IS DISTINCT FROM OLD.org_id THEN
            RAISE EXCEPTION 'mc: event head org cannot change' USING ERRCODE = '23514';
        END IF;
        IF NEW.seq <= OLD.seq THEN
            RAISE EXCEPTION 'mc: event head seq must increase' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'mc: event_heads are append-only';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER events_before_insert
BEFORE INSERT ON public.events
FOR EACH ROW EXECUTE FUNCTION public.events_before_insert();

CREATE TRIGGER events_refuse_update_delete
BEFORE UPDATE OR DELETE ON public.events
FOR EACH ROW EXECUTE FUNCTION public.events_refuse_change();

CREATE TRIGGER events_refuse_truncate
BEFORE TRUNCATE ON public.events
FOR EACH STATEMENT EXECUTE FUNCTION public.events_refuse_change();

ALTER TABLE public.events ENABLE ALWAYS TRIGGER events_before_insert;
ALTER TABLE public.events ENABLE ALWAYS TRIGGER events_refuse_update_delete;
ALTER TABLE public.events ENABLE ALWAYS TRIGGER events_refuse_truncate;

CREATE TRIGGER event_heads_guard_update_delete
BEFORE UPDATE OR DELETE ON public.event_heads
FOR EACH ROW EXECUTE FUNCTION public.event_heads_guard();

CREATE TRIGGER event_heads_guard_truncate
BEFORE TRUNCATE ON public.event_heads
FOR EACH STATEMENT EXECUTE FUNCTION public.event_heads_guard();

ALTER TABLE public.event_heads ENABLE ALWAYS TRIGGER event_heads_guard_update_delete;
ALTER TABLE public.event_heads ENABLE ALWAYS TRIGGER event_heads_guard_truncate;

CREATE VIEW public.signer_facts
WITH (security_invoker = true, security_barrier = true) AS
SELECT
    e.org_id,
    e.seq,
    e.at,
    e.type,
    e.subject,
    (pg_catalog.convert_from(e.body, 'UTF8')::jsonb -> 'payload') AS payload,
    e.body
FROM public.events AS e
WHERE e.writer = 'mc_signer'::name;

-- Runtime roles read the log, append events, read heads and signer facts,
-- and call mc_lock_head. Nothing else. Public gets nothing.
REVOKE ALL ON TABLE public.events FROM PUBLIC;
REVOKE ALL ON TABLE public.event_heads FROM PUBLIC;
REVOKE ALL ON TABLE public.signer_facts FROM PUBLIC;

GRANT SELECT, INSERT ON TABLE public.events TO mc_app, mc_signer;
GRANT SELECT ON TABLE public.event_heads TO mc_app, mc_signer;
GRANT SELECT ON TABLE public.signer_facts TO mc_app, mc_signer;

REVOKE ALL ON FUNCTION public.mc_lock_head(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mc_lock_head(text) TO mc_app, mc_signer;

-- Trigger functions default to PUBLIC EXECUTE. Runtime roles must not be able
-- to attach them to their own TEMP tables and run the SECURITY DEFINER body
-- outside the public.events insert path. Trigger execution itself does not
-- require the invoking role to hold EXECUTE.
REVOKE ALL ON FUNCTION public.events_before_insert() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.events_refuse_change() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.event_heads_guard() FROM PUBLIC;

-- +goose Down
-- No destructive down migration: a migration never drops the event log.
SELECT 1;
