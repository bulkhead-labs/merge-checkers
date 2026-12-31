import type { PRSummary } from "../api/client";

/** Overrides for prSummary; decision fields merge into the base decision. */
export type PRSummaryOverrides = Pick<
  Partial<PRSummary>,
  | "owner"
  | "repo"
  | "number"
  | "title"
  | "passes"
  | "outdated_by"
  | "decided_in_pr"
  | "released_by"
  | "denied_by"
> & {
  decision?: Partial<PRSummary["decision"]>;
};

/** A list or Home row with the shape the list API sends, typed without a cast. */
export function prSummary(overrides: PRSummaryOverrides = {}): PRSummary {
  const base: PRSummary = {
    owner: "acme",
    repo: "app",
    number: 7,
    title: "Edit CI",
    passes: false,
    outdated_by: null,
    decided_in_pr: null,
    released_by: null,
    denied_by: null,
    decision: {
      deny_state: "none",
      decision_id: "d".repeat(64),
      head_sha: "1".repeat(40),
      base_sha: "2".repeat(40),
      base_ref: "main",
      policy_hash: "p".repeat(64),
      class: "ordinary",
      status: "held",
      complete: true,
      valid: true,
      opened_seq: 12,
      recorded_seq: 15,
      verdicts: [{ check: "ci-workflow-edits", kind: "deny" }],
    },
  };
  const { decision, ...rest } = overrides;
  return { ...base, ...rest, decision: { ...base.decision, ...(decision ?? {}) } };
}
