-- +goose Up
-- Bind an enrollment invite to the applied key.enroll proposal that authorized
-- it so one proposal mints at most one invite. Bootstrap and assertion-
-- authorized invites keep proposal_id NULL. Additive only: existing grants
-- (mc_app SELECT/INSERT/UPDATE, no DELETE, no signer grant) are unchanged.

ALTER TABLE public.enroll_invites
    ADD COLUMN proposal_id text
        CHECK (proposal_id IS NULL OR (kind = 'enroll' AND proposal_id ~ '^prp_[0-9a-f]{32}$'));

CREATE UNIQUE INDEX enroll_invites_org_proposal_idx
    ON public.enroll_invites (org_id, proposal_id)
    WHERE proposal_id IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS public.enroll_invites_org_proposal_idx;
ALTER TABLE public.enroll_invites DROP COLUMN IF EXISTS proposal_id;
