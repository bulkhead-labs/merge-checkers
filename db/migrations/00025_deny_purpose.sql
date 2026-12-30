-- +goose Up
-- Denying a pull request (#356): a key may also sign a deny, so the nonce_uses
-- projection accepts that purpose. deny.recorded itself needs no table: every
-- decision reads the denies from the event log.

ALTER TABLE public.nonce_uses
    DROP CONSTRAINT nonce_uses_purpose_check;
ALTER TABLE public.nonce_uses
    ADD CONSTRAINT nonce_uses_purpose_check CHECK (
        purpose IN ('sign_in', 'enroll', 'release', 'proposal', 'revoke', 'deny')
    );

-- Denies are found by PR and by commit, and repository names match without case.
CREATE INDEX events_org_type_subject_fold_idx
    ON public.events (org_id, type, lower(subject));
CREATE INDEX decisions_org_head_idx
    ON public.decisions (org_id, head_sha);

-- +goose Down
-- Down refuses once a deny exists: old code does not know denies, so it would
-- let a denied pull request pass.

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.events WHERE type = 'deny.recorded')
        OR EXISTS (SELECT 1 FROM public.nonce_uses WHERE purpose = 'deny') THEN
        RAISE EXCEPTION 'mc: refusing to downgrade migration 00025: signed denies exist'
            USING ERRCODE = '23514';
    END IF;
END;
$$;
-- +goose StatementEnd

ALTER TABLE public.nonce_uses
    DROP CONSTRAINT nonce_uses_purpose_check;
ALTER TABLE public.nonce_uses
    ADD CONSTRAINT nonce_uses_purpose_check CHECK (
        purpose IN ('sign_in', 'enroll', 'release', 'proposal', 'revoke')
    );

DROP INDEX public.decisions_org_head_idx;
DROP INDEX public.events_org_type_subject_fold_idx;
