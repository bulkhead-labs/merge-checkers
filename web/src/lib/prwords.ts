import type {
  ExplainHold,
  PRContent,
  PRDetail,
  PRSummary,
  PolicyView,
} from "../api/client";

/** How many non-passing check phrases a list row shows before "and N more". */
export const ROW_REASON_LIMIT = 3;

export type CheckKind = "ai" | "rule";

/** Check id -> AI or rule, valid only for one policy hash. */
export interface PolicyKinds {
  policyHash: string;
  kinds: Record<string, CheckKind>;
}

export function policyKinds(view: PolicyView | null | undefined): PolicyKinds | null {
  if (!view || !view.policy || typeof view.policy !== "object") {
    return null;
  }
  const checks = Array.isArray(view.policy.checks) ? view.policy.checks : [];
  const kinds: Record<string, CheckKind> = {};
  for (const check of checks) {
    if (!check || typeof check.id !== "string") {
      continue;
    }
    kinds[check.id] = check.kind === "llm" ? "ai" : "rule";
  }
  return { policyHash: view.policy_hash, kinds };
}

/** Policy check kinds for a row, only when the policy hash equals the row's. */
export function rowPolicyKinds(
  item: PRSummary,
  policy: PolicyKinds | null | undefined,
): PolicyKinds | null {
  if (!policy || !item.decision) {
    return null;
  }
  return policy.policyHash === item.decision.policy_hash ? policy : null;
}

export function rowIsReleased(item: PRSummary): boolean {
  const status = item.decision?.status;
  return (status === "held" || status === "pending") && item.passes === true;
}

export function rowNeedsRelease(item: PRSummary): boolean {
  const status = item.decision?.status;
  return (status === "held" || status === "pending") && item.passes !== true;
}

export function rowBadgeStatus(item: PRSummary): string {
  if (rowIsReleased(item)) {
    return "released";
  }
  const status = item.decision?.status;
  if (status === "deciding" || item.decision?.recorded_seq === null) {
    return "deciding";
  }
  return status ? status : "unknown";
}

function checkPrefix(check: string, kind: CheckKind | null): string {
  if (kind === "ai") {
    return `AI check \`${check}\``;
  }
  if (kind === "rule") {
    return `Rule \`${check}\``;
  }
  return `Check \`${check}\``;
}

function verdictPhrase(
  check: string,
  kind: string,
  checkKind: CheckKind | null,
): string | null {
  const prefix = checkPrefix(check, checkKind);
  switch (kind) {
    case "deny":
      return `${prefix} objected.`;
    case "grey":
      return `${prefix} wasn't sure.`;
    case "error":
      return `${prefix} couldn't finish.`;
    default:
      return null;
  }
}

export function rowHasAIObjection(
  item: PRSummary,
  policy: PolicyKinds | null | undefined,
): boolean {
  const scoped = rowPolicyKinds(item, policy);
  if (!scoped) {
    return false;
  }
  const verdicts = Array.isArray(item.decision?.verdicts) ? item.decision.verdicts : [];
  return verdicts.some((verdict) => verdict.kind === "deny" && scoped.kinds[verdict.check] === "ai");
}

/** One plain-language reason sentence (or list of sentences) for a list row. */
export function rowReason(item: PRSummary, policy?: PolicyKinds | null): string {
  const decision = item.decision;
  const status = decision?.status;
  if (rowIsReleased(item)) {
    return "Released with a key.";
  }
  if (
    status === "deciding" ||
    item.passes === null ||
    item.passes === undefined ||
    decision?.recorded_seq === null
  ) {
    return "Checks are still running.";
  }
  if (status === "approved" || item.passes === true) {
    return "Passed its checks.";
  }
  const scoped = rowPolicyKinds(item, policy);
  const verdicts = Array.isArray(decision?.verdicts) ? decision.verdicts : [];
  const phrases: Array<{ phrase: string; order: number }> = [];
  for (const verdict of verdicts) {
    if (!verdict || typeof verdict.check !== "string") {
      continue;
    }
    const kind = scoped ? (scoped.kinds[verdict.check] ?? null) : null;
    const phrase = verdictPhrase(verdict.check, verdict.kind, kind);
    if (phrase) {
      phrases.push({ phrase, order: kind === "ai" ? 0 : 1 });
    }
  }
  if (phrases.length === 0) {
    return "Not enough checks approved it.";
  }
  const ordered = phrases
    .map((entry, index) => ({ ...entry, index }))
    .sort((a, b) => a.order - b.order || a.index - b.index)
    .map((entry) => entry.phrase);
  const shown = ordered.slice(0, ROW_REASON_LIMIT);
  if (ordered.length > ROW_REASON_LIMIT) {
    shown.push(`and ${ordered.length - ROW_REASON_LIMIT} more.`);
  }
  return shown.join(" ");
}

/** Row title, or a safe fallback for a PR without recorded input. */
export function rowTitle(item: PRSummary): string {
  if (typeof item.title === "string" && item.title !== "") {
    return item.title;
  }
  return `Pull request #${item.number}`;
}

export function rowReviewLabel(item: PRSummary): string {
  return `Review and release ${item.repo} #${item.number}`;
}

