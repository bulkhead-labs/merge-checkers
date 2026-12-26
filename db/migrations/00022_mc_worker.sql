-- +goose Up
-- M2 (#209): add the least-privilege mc_worker database role. The event-log
-- insert trigger maps the database session user (writer) to the event types
-- it may append: mc_worker may append only run.recorded and verdict.recorded;
-- mc_signer may append only signer.*; mc_app may append everything except
-- signer.*; anyone else (including the owner) may append nothing.
-- key.recovery_* events (planned in #198) are therefore refused for the
-- worker and allowed for mc_app without another migration.

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.events_before_insert()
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
    IF NEW.writer IS DISTINCT FROM session_user::name THEN
        RAISE EXCEPTION 'mc: event writer does not match session_user'
            USING ERRCODE = '23514';
    END IF;
    IF session_user::name = 'mc_worker'::name THEN
        IF NEW.type NOT IN ('run.recorded', 'verdict.recorded') THEN
            RAISE EXCEPTION 'mc: event type % is not allowed for writer %', NEW.type, session_user
                USING ERRCODE = '23514';
        END IF;
    ELSIF session_user::name = 'mc_signer'::name THEN
        IF NEW.type NOT LIKE 'signer.%' OR pg_catalog.length(NEW.type) <= 7 THEN
            RAISE EXCEPTION 'mc: event type % is not allowed for writer %', NEW.type, session_user
                USING ERRCODE = '23514';
        END IF;
    ELSIF session_user::name = 'mc_app'::name THEN
        IF pg_catalog.split_part(NEW.type, '.', 1) = 'signer' THEN
            RAISE EXCEPTION 'mc: event type % is not allowed for writer %', NEW.type, session_user
                USING ERRCODE = '23514';
        END IF;
    ELSE
        RAISE EXCEPTION 'mc: database role % is not allowed to append events', session_user
            USING ERRCODE = '23514';
    END IF;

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

-- mc_lock_decision locks a decisions row for the worker without granting
-- UPDATE on the decisions table (SELECT ... FOR UPDATE would require it).
-- It returns true when the row existed and is now locked, false otherwise.
-- +goose StatementBegin
CREATE FUNCTION public.mc_lock_decision(p_org text, p_decision_id text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_found boolean;
BEGIN
    IF p_org IS NULL OR pg_catalog.octet_length(p_org) < 1 OR pg_catalog.octet_length(p_org) > 255 THEN
        RAISE EXCEPTION 'mc: invalid org' USING ERRCODE = '22023';
    END IF;
    IF p_decision_id IS NULL OR p_decision_id !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'mc: invalid decision id' USING ERRCODE = '22023';
    END IF;

    SELECT true
    INTO v_found
    FROM public.decisions AS d
    WHERE d.org_id = p_org AND d.decision_id = p_decision_id
    FOR UPDATE;

    RETURN COALESCE(v_found, false);
END;
$$;
-- +goose StatementEnd

REVOKE ALL ON TABLE public.events, public.blobs, public.runs, public.verdicts,
    public.decisions, public.river_job, public.river_queue FROM mc_worker;
REVOKE ALL ON SEQUENCE public.river_job_id_seq FROM mc_worker;
REVOKE ALL ON TYPE public.river_job_state FROM mc_worker;
REVOKE ALL ON FUNCTION public.river_job_state_in_bitmask(bit, public.river_job_state) FROM mc_worker;
REVOKE ALL ON FUNCTION public.mc_lock_head(text) FROM mc_worker;
REVOKE ALL ON FUNCTION public.mc_lock_decision(text, text) FROM PUBLIC, mc_worker;

GRANT SELECT, INSERT ON TABLE public.events, public.blobs, public.runs, public.verdicts TO mc_worker;
GRANT SELECT ON TABLE public.decisions TO mc_worker;
GRANT SELECT, INSERT, UPDATE ON TABLE public.river_job, public.river_queue TO mc_worker;
GRANT USAGE ON SEQUENCE public.river_job_id_seq TO mc_worker;
GRANT USAGE ON TYPE public.river_job_state TO mc_worker;
GRANT EXECUTE ON FUNCTION public.river_job_state_in_bitmask(bit, public.river_job_state) TO mc_worker;
GRANT EXECUTE ON FUNCTION public.mc_lock_head(text), public.mc_lock_decision(text, text) TO mc_worker;

-- +goose Down
-- Restore the pre-00022 writer check (session_user match only) and remove the
-- worker role's functions and grants. The mc_worker role itself is cluster
-- state created by store.EnsureRoles and is not dropped here.

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.events_before_insert()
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

REVOKE ALL ON FUNCTION public.mc_lock_decision(text, text) FROM PUBLIC, mc_worker;
DROP FUNCTION public.mc_lock_decision(text, text);

REVOKE ALL ON TABLE public.events, public.blobs, public.runs, public.verdicts,
    public.decisions, public.river_job, public.river_queue FROM mc_worker;
REVOKE ALL ON SEQUENCE public.river_job_id_seq FROM mc_worker;
REVOKE ALL ON TYPE public.river_job_state FROM mc_worker;
REVOKE ALL ON FUNCTION public.river_job_state_in_bitmask(bit, public.river_job_state) FROM mc_worker;
REVOKE ALL ON FUNCTION public.mc_lock_head(text) FROM mc_worker;
