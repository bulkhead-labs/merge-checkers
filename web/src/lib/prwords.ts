import type {
  PRDetail,
  PRSummary,
  PolicyView,
} from "../api/client";
import type { Sentence } from "./decisionbox";
import type { MatchedContent } from "./prcontent";
import { classifyRow } from "./prlist";
import { checksState, decisionDenyState, denyNotRead, isDenied, showsReleased, type Known } from "./releasefacts";
import { textHasHiddenCharacters } from "./text";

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

function checkPrefix(check: string, kind: CheckKind | null): string {
  if (kind === "ai") {
    return `AI check \`${check}\``;
  }
  if (kind === "rule") {
    return `Rule \`${check}\``;
  }
  return `Check \`${check}\``;
}

function verdictPhrase(check: string, kind: string, checkKind: CheckKind | null): string | null {
  const prefix = checkPrefix(check, checkKind);
  switch (kind) {
    case "deny":
      return `${prefix} found a problem.`;
    case "grey":
      return `${prefix} wasn't sure.`;
    case "error":
      return `${prefix} couldn't finish.`;
    default:
      return null;
  }
}

/** What the checks that didn't pass said, AI checks first, three at most. */
function checkPhrases(item: PRSummary, policy?: PolicyKinds | null): Sentence {
  const scoped = rowPolicyKinds(item, policy);
  const verdicts = Array.isArray(item.decision?.verdicts) ? item.decision.verdicts : [];
  const phrases: Array<{ phrase: string; order: number; index: number }> = [];
  verdicts.forEach((verdict, index) => {
    if (!verdict || typeof verdict.check !== "string") {
      return;
    }
    const kind = scoped ? (scoped.kinds[verdict.check] ?? null) : null;
    const phrase = verdictPhrase(verdict.check, verdict.kind, kind);
    if (phrase) {
      phrases.push({ phrase, order: kind === "ai" ? 0 : 1, index });
    }
  });
  if (phrases.length === 0) {
    return [];
  }
  const ordered = phrases
    .sort((a, b) => a.order - b.order || a.index - b.index)
    .map((entry) => entry.phrase);
  const shown = ordered.slice(0, ROW_REASON_LIMIT);
  if (ordered.length > ROW_REASON_LIMIT) {
    shown.push(`and ${ordered.length - ROW_REASON_LIMIT} more.`);
  }
  return [shown.join(" ")];
}

/** Joins pieces inside one sentence, with nothing added between them. */
function concat(...pieces: Array<Sentence | string | null | undefined>): Sentence {
  const out: Sentence = [];
  for (const piece of pieces) {
    if (piece === null || piece === undefined) {
      continue;
    }
    const words: Sentence = typeof piece === "string" ? (piece === "" ? [] : [piece]) : piece;
    out.push(...words);
  }
  return out;
}

/** Joins whole sentences with one space between them. */
function sentence(...pieces: Array<Sentence | string | null | undefined>): Sentence {
  const out: Sentence = [];
  for (const piece of pieces) {
    const words = concat(piece);
    if (words.length === 0) {
      continue;
    }
    if (out.length > 0) {
      out.push(" ");
    }
    out.push(...words);
  }
  return out;
}

/** Person names as untrusted text, sorted as the API gave them; a count until names load. */
function namesSentence(ids: readonly string[], names: Record<string, string> | null | undefined): Sentence {
  if (ids.length === 0) {
    return [];
  }
  if (names === null || names === undefined) {
    return [peopleLine(ids, null)];
  }
  const labels = ids.map((id) => personName(id, names));
  const out: Sentence = [];
  labels.forEach((label, index) => {
    if (index > 0) {
      out.push(index === labels.length - 1 ? " and " : ", ");
    }
    out.push({ untrusted: label });
  });
  return out;
}

/** "Denied by alice: “reason”": the reason only when there is exactly one deny. */
function deniedWords(
  start: string,
  denied: NonNullable<PRSummary["denied_by"]>,
  names: Record<string, string> | null | undefined,
): Sentence {
  const by = concat(`${start} by `, namesSentence(denied.people, names));
  if (denied.reason === null) {
    return concat(by, ".");
  }
  if (textHasHiddenCharacters(denied.reason)) {
    return concat(by, ". Open it to read the reason.");
  }
  return concat(by, ": \u201c", [{ untrusted: denied.reason }], "\u201d");
}

/** "1 of 2 denies, by bob." */
function denyCount(
  denied: NonNullable<PRSummary["denied_by"]>,
  names: Record<string, string> | null | undefined,
): Sentence {
  return concat(
    `${denied.people.length} of ${denied.needed} denies, by `,
    namesSentence(denied.people, names),
    ".",
  );
}

/**
 * What people's denies say on a row whose decision another pull request holds. A
 * deny is about a commit, so it is told as what happened: a release on the other
 * pull request may have overruled it since.
 */
function deniesElsewhere(item: PRSummary, names: Record<string, string> | null | undefined): Sentence {
  const denied = item.denied_by;
  if (!denied) {
    return [];
  }
  const sameCommit = item.outdated_by === "rules";
  if (item.decision.deny_state === "below") {
    return sameCommit
      ? denyCount(denied, names)
      : concat("The version before had ", denyCount(denied, names));
  }
  return sameCommit
    ? deniedWords("This commit was denied", denied, names)
    : concat("The version before was denied by ", namesSentence(denied.people, names), ".");
}

function unabbreviated(sentenceWords: Sentence, text: string): Sentence {
  return sentenceWords.length > 0 ? sentenceWords : [text];
}

/**
 * One plain-language reason sentence for a list row, in pieces. Names and deny
 * reasons are untrusted text, drawn through Words.tsx.
 */
export function rowReason(
  item: PRSummary,
  policy?: PolicyKinds | null,
  names?: Record<string, string> | null,
): Sentence {
  const cls = classifyRow(item);
  if (cls.kind === "incomplete" || !item.decision) {
    return ["The gate's answer for this one is incomplete. Open it to see more."];
  }
  const decision = item.decision;
  const denied = item.denied_by;
  let base: Sentence;
  switch (cls.kind) {
    case "outdated_pr": {
      const before =
        decision.deny_state === "stops" && denied
          ? concat("The version before was denied by ", namesSentence(denied.people, names), ".")
          : [];
      base = sentence("It changed after the last decision. Wait for the new checks.", before);
      break;
    }
    case "other_pr":
      // Only what stays true whatever the other pull request does next.
      return sentence(
        `The checks that count for this version were started for pull request #${item.decided_in_pr}, which had the same commit then. This row can't show their result.`,
        deniesElsewhere(item, names),
      );
    case "denied": {
      if (!denied) {
        base = ["The gate's answer for this one is incomplete. Open it to see more."];
        break;
      }
      base = deniedWords("Denied", denied, names);
      break;
    }
    case "overruled":
    case "released": {
      const overrules = cls.kind === "overruled";
      const ids = item.released_by ?? [];
      if (ids.length > 0) {
        base = concat(
          "Released by ",
          namesSentence(ids, names),
          overrules ? ", overruling a deny." : ".",
        );
      } else {
        base = [overrules ? "Released with a key, overruling a deny." : "Released with a key."];
      }
      break;
    }
    case "passed": {
      const verdicts = decision.verdicts;
      if (verdicts.length === 0) {
        base = ["Passed."];
      } else if (verdicts.every((verdict) => verdict.kind === "pass")) {
        base = ["Every check passed."];
      } else {
        base = sentence("Passed, but not every check did.", checkPhrases(item, policy));
      }
      break;
    }
    case "checking":
      base = sentence("Checks are still running.", checkPhrases(item, policy));
      break;
    case "outdated_rules":
      base = sentence(
        checkPhrases(item, policy),
        "The rules have changed since. It has to be checked again first.",
      );
      break;
    case "held": {
      if (!decision.valid) {
        base = ["The gate can't accept a release for this decision. Open it to see why."];
      } else {
        base = unabbreviated(
          checkPhrases(item, policy),
          "The checks can't pass this on their own.",
        );
      }
      break;
    }
    default:
      base = ["The gate's answer for this one is incomplete. Open it to see more."];
  }
  if (decision.deny_state === "below" && denied) {
    return sentence(base, denyCount(denied, names));
  }
  return base;
}

/** Row title, or a safe fallback for a PR without recorded input. */
export function rowTitle(item: PRSummary): string {
  if (typeof item.title === "string" && item.title !== "") {
    return item.title;
  }
  return `Pull request #${item.number}`;
}

export function rowReviewLabel(item: PRSummary): string {
  return `Review ${item.repo} #${item.number}`;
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
export function historyBadgeStatus({
  status,
  deny_state,
}: Pick<PRDetail["history"][number], "deny_state"> & { status: string }): string {
  return deny_state === "stops" ? "denied" : deny_state === "overruled" ? "released" : status;
}

export function prBadgeStatus(known: Known): string {
  const decision = known.detail?.decision;
  if (known.detail && denyNotRead(known)) {
    return "deny_recorded";
  }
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
  switch (checks) {
    case "recorded":
      return decision.status || "unknown";
    case "waiting":
      // Only an objection or a failed check gives a result this early, and that holds it.
      return "held";
    case "behind":
    case "finished":
      return checks;
    case "checking":
      return "deciding";
  }
}

/**
 * "Decision state" in Technical details. A decision that isn't valid says nothing about its
 * checks: `complete` is false for it whatever they said.
 */
export function decisionStateWords(known: Known, decision: NonNullable<PRDetail["decision"]>): string {
  const checks = checksState(known);
  if (denyNotRead(known)) {
    return "a newer deny isn't loaded";
  }
  if (checks === "checking") {
    return "Deciding";
  }
  if (checks === "behind" || checks === "finished") {
    return "a newer result isn't loaded";
  }
  const verdicts = checks === "waiting" ? "a check has no verdict yet" : "complete";
  const result =
    decisionDenyState(known) === "stops"
      ? "denied by a person"
      : decision.passes === true || showsReleased(known)
        ? "passes"
        : decision.passes === false
          ? "does not pass"
          : "passes unknown";
  return decision.valid ? `${verdicts}; valid; ${result}` : `invalid; ${result}`;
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
