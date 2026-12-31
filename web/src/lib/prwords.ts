import type {
  PRDetail,
  PRSummary,
  PolicyView,
} from "../api/client";
import { rowDenyState } from "./denywords";
import type { MatchedContent } from "./prcontent";
import { checksState, isDenied, showsReleased, type Known } from "./releasefacts";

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
  const denied = rowDenyState(item);
  if (denied === "stops" || denied === "overruled") {
    return denied === "overruled";
  }
  const status = item.decision?.status;
  return (status === "held" || status === "pending") && item.passes === true;
}

/** True while the row's checks have no recorded outcome. */
function rowIsDeciding({ decision, passes }: PRSummary): boolean {
  return (
    decision?.status === "deciding" ||
    passes === null ||
    passes === undefined ||
    decision?.recorded_seq === null
  );
}

export function rowNeedsRelease(item: PRSummary): boolean {
  const denied = rowDenyState(item);
  if (denied === "stops") {
    return !rowIsDeciding(item) && item.decision.complete && item.decision.valid;
  }
  if (denied === "overruled") {
    return false;
  }
  const status = item.decision?.status;
  return (status === "held" || status === "pending") && item.passes !== true;
}

export function rowBadgeStatus(item: PRSummary): string {
  if (rowDenyState(item) === "stops") {
    return "denied";
  }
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
  switch (rowDenyState(item)) {
    case "stops":
      return `Denied by a person. ${
        rowIsDeciding(item)
          ? "Checks are still running."
          : rowNeedsRelease(item)
            ? "Needs a release that overrules it."
            : "This decision is incomplete."
      }`;
    case "overruled":
      return "Released with a key, overruling a deny.";
    case "below":
      return `${checksReason(item, policy)} Denied, but not by enough people to stop it.`;
    default:
      return checksReason(item, policy);
  }
}

/** The reason without any deny: what the checks said, or that it was released. */
function checksReason(item: PRSummary, policy?: PolicyKinds | null): string {
  const decision = item.decision;
  const status = decision?.status;
  if (rowIsReleased(item)) {
    return "Released with a key.";
  }
  if (rowIsDeciding(item)) {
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

/** A person's login, "(You)" for the session person, or a shortened unknown id. */
export function personName(
  id: string,
  names: Record<string, string> | null | undefined,
  sessionPersonId?: string | null,
): string {
  const login = names && Object.prototype.hasOwnProperty.call(names, id) ? names[id] : "";
  const base = login
    ? login
    : `Unknown person (${id.length > 8 ? `${id.slice(0, 8)}…` : id})`;
  return sessionPersonId && id === sessionPersonId ? `${base} (You)` : base;
}

/** Names for a list of ids, or only how many while no names have loaded. */
export function peopleLine(ids: readonly string[], names: Record<string, string> | null): string {
  if (names === null) {
    return `${ids.length} ${ids.length === 1 ? "person" : "people"}`;
  }
  return ids.map((id) => personName(id, names)).join(", ");
}

function checkIsAI(detail: PRDetail, check: string): boolean {
  const verdict = detail.decision?.verdicts.find((entry) => entry.check === check);
  return Boolean(verdict?.run?.provider);
}

interface PRFindingWithCheck {
  check: string;
  kind: string;
  protected: string;
  path: string;
  line: number;
  message: string;
}

/**
 * The checks that certainly hold this decision. One that objected or wasn't sure doesn't
 * always: what an advisory check found holds nothing, and the weight of a required one can
 * be too small. The page is told neither, only the engine's reasons
 * (`internal/engine/decide.go`):
 * - `check_error`: every check that couldn't finish holds it, an advisory one too.
 * - `deny_threshold`: required checks that objected hold it.
 * - `needs_person`: too few required checks passed. A policy whose required checks can't
 *   pass it together isn't valid, so at least one of them didn't pass.
 * So for the last two the page knows which check only when a single one comes into question.
 */
export function holdingChecks(decision: PRDetail["decision"]): string[] {
  const reasons = (decision?.reasons ?? []).map(({ code }) => code);
  const having = (...kinds: string[]) =>
    (decision?.verdicts ?? []).filter(({ kind }) => kinds.includes(kind)).map(({ check }) => check);
  if (reasons.includes("check_error")) {
    return having("error");
  }
  const possible = reasons.includes("deny_threshold")
    ? having("deny")
    : reasons.includes("needs_person")
      ? having("deny", "grey")
      : [];
  return possible.length === 1 ? possible : [];
}

/** Findings of the checks that hold this decision, in verdict order. */
function holdingFindings(detail: PRDetail, content: MatchedContent): PRFindingWithCheck[] {
  const holding = holdingChecks(detail.decision);
  const out: PRFindingWithCheck[] = [];
  for (const verdict of detail.decision?.verdicts ?? []) {
    // A check that couldn't finish holds it because of that, not because of a finding.
    if (verdict.kind === "error" || !holding.includes(verdict.check)) {
      continue;
    }
    for (const finding of content.runs.get(verdict.check)?.findings ?? []) {
      out.push({
        check: verdict.check,
        kind: finding.kind,
        protected: finding.protected,
        path: finding.path,
        line: finding.line,
        message: finding.message,
      });
    }
  }
  return out;
}

/**
 * Why it is held, as "it …", from the findings of the check that holds it. Null when the
 * page can't tell which check that is, or when it doesn't fit in a few words.
 */
export function prCause(detail: PRDetail, content: MatchedContent): string | null {
  const findings = holdingFindings(detail, content);
  if (findings.length === 0) {
    return null;
  }
  const rule = findings.filter((finding) => finding.kind !== "model");
  const ai = findings.filter((finding) => finding.kind === "model" || checkIsAI(detail, finding.check));
  if (rule.length > 0) {
    if (rule.every((f) => f.kind === "protected-path" && f.protected === ".github/workflows")) {
      return "it edits a workflow";
    }
    if (rule.some((f) => f.kind === "protected-path")) {
      return "it changes a protected file";
    }
    if (rule.some((f) => f.kind === "irregular-path")) {
      return "it has an unusual file path";
    }
  }
  if (ai.length > 0) {
    const counts = new Map<string, number>();
    for (const finding of ai) {
      counts.set(finding.check, (counts.get(finding.check) ?? 0) + 1);
    }
    const parts: string[] = [];
    for (const [check, count] of counts) {
      parts.push(`\`${check}\` found ${count} ${count === 1 ? "problem" : "problems"}`);
    }
    return parts.join(" and ");
  }
  return null;
}

/** Why a viewer hint refuses a release, for Home and for a refused signature. */
export function viewerReasonText(viewer: string | null | undefined): string | null {
  switch (viewer) {
    case "already_signed":
      return "You've signed. Waiting for someone else.";
    case "key_waiting":
      return "Your key is too new to release yet. See My keys for when it's ready.";
    case "key_type_refused":
      return "The policy doesn't accept your type of key.";
    case "not_on_release_list":
      return "You're not on the list of people who can release.";
    case "worked_on_pr":
      return "You worked on this pull request, so someone else has to release it.";
    case "authors_unknown":
      return "The gate can't tell who worked on this, so nobody can release it. Push a new commit.";
    default:
      return null;
  }
}

/** The badge of a decision in the history, where only its deny state is known. */
export function historyBadgeStatus({ status, deny_state }: PRDetail["history"][number]): string {
  return deny_state === "stops" ? "denied" : deny_state === "overruled" ? "released" : status;
}

export function prBadgeStatus(known: Known): string {
  const decision = known.detail?.decision;
  if (isDenied(known)) {
    return "denied";
  }
  if (!decision) {
    return "not_checked";
  }
  if (showsReleased(known)) {
    return "released";
  }
  const checks = checksState(known);
  return checks === "recorded" ? decision.status || "unknown" : checks === "finished" ? "finished" : "deciding";
}

/** One check card: AI when the verdict's run carries a provider; unknown without a run. */
export function checkKindLabel(
  detail: PRDetail,
  check: string,
): "AI check" | "Rule check" | "Check" {
  if (!detail.decision?.verdicts.find((entry) => entry.check === check)?.run) {
    return "Check";
  }
  return checkIsAI(detail, check) ? "AI check" : "Rule check";
}
