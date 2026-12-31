-- +goose Up
-- Rejecting a suggested change (#377): proposal.rejected is a third way for a
-- proposal to close, next to applied and superseded, and a key may also sign a
-- reject.

ALTER TABLE public.proposals
    ADD COLUMN rejected_seq bigint CHECK (rejected_seq IS NULL OR rejected_seq >= 1),
    ADD COLUMN rejected_at timestamptz,
    ADD COLUMN rejected_by text CHECK (rejected_by IS NULL OR rejected_by ~ '^per_[0-9a-f]{32}$');

ALTER TABLE public.proposals
    DROP CONSTRAINT proposals_status_check;
ALTER TABLE public.proposals
    ADD CONSTRAINT proposals_status_check CHECK (
        status IN ('pending', 'approved', 'applied', 'superseded', 'rejected')
    );
ALTER TABLE public.proposals
    ADD CONSTRAINT proposals_rejected_together CHECK (
        (rejected_seq IS NOT NULL) = (status = 'rejected')
        AND (rejected_at IS NOT NULL) = (status = 'rejected')
        AND (rejected_by IS NOT NULL) = (status = 'rejected')
    );

ALTER TABLE public.nonce_uses
    DROP CONSTRAINT nonce_uses_purpose_check;
ALTER TABLE public.nonce_uses
    ADD CONSTRAINT nonce_uses_purpose_check CHECK (
        purpose IN ('sign_in', 'enroll', 'release', 'proposal', 'revoke', 'deny', 'reject')
    );

-- +goose Down
-- Down refuses once a reject exists: old code does not know rejects, so it
-- would let a rejected change be approved and applied.

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.events WHERE type = 'proposal.rejected')
        OR EXISTS (SELECT 1 FROM public.nonce_uses WHERE purpose = 'reject')
        OR EXISTS (SELECT 1 FROM public.proposals WHERE status = 'rejected') THEN
        RAISE EXCEPTION 'mc: refusing to downgrade migration 00026: rejected changes exist'
            USING ERRCODE = '23514';
    END IF;
END;
$$;
-- +goose StatementEnd

ALTER TABLE public.nonce_uses
    DROP CONSTRAINT nonce_uses_purpose_check;
ALTER TABLE public.nonce_uses
    ADD CONSTRAINT nonce_uses_purpose_check CHECK (
        purpose IN ('sign_in', 'enroll', 'release', 'proposal', 'revoke', 'deny')
    );

ALTER TABLE public.proposals
    DROP CONSTRAINT proposals_rejected_together;
ALTER TABLE public.proposals
    DROP CONSTRAINT proposals_status_check;
ALTER TABLE public.proposals
    ADD CONSTRAINT proposals_status_check CHECK (
        status IN ('pending', 'approved', 'applied', 'superseded')
    );
ALTER TABLE public.proposals
    DROP COLUMN rejected_by,
    DROP COLUMN rejected_at,
    DROP COLUMN rejected_seq;
