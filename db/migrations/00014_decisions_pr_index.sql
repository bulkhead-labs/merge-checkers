-- +goose Up
-- Latest-decision-per-PR and PR history lookups in the read API. Additive only:
-- decisions keeps its existing keys and constraints.
CREATE INDEX decisions_org_repo_pr_opened_idx
ON public.decisions (org_id, repo, pr, opened_seq DESC);

-- +goose Down
DROP INDEX IF EXISTS public.decisions_org_repo_pr_opened_idx;
