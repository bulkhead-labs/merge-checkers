-- +goose Up
-- Additive index for the signer fact loader (docs/spec/decision-events.md):
-- facts are read by (org_id, type, subject). No other schema change.
CREATE INDEX events_org_type_subject_idx
    ON public.events (org_id, type, subject);

-- +goose Down
DROP INDEX IF EXISTS public.events_org_type_subject_idx;
