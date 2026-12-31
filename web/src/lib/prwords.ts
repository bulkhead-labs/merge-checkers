import type {
  PRDetail,
  PRSummary,
  PolicyView,
} from "../api/client";
import { deniedBy, rowDenyState, theDenies } from "./denywords";
import type { MatchedContent } from "./prcontent";
import {
  checksState,
  hasSignedPage,
  isDenied,
  isUndone,
  noReleaseNow,
  pageDenies,
  readerHint,
  showsReleased,
  startWasRefused,
  type Known,
} from "./releasefacts";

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

const PERSON_ID_RE = /per_[0-9a-f]{32}/g;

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

/** Replaces per_ ids in the released summary with logins; unresolved ids fall back. */
export function releasedLine(
  summary: string | null | undefined,
  names: Record<string, string> | null | undefined,
): string {
  // An explanation read before the release still describes the hold.
  if (!summary?.startsWith("Released")) {
    return "Released with a key.";
  }
  const ids = summary.match(PERSON_ID_RE) ?? [];
  if (ids.length === 0) {
    return summary;
  }
  let unresolved = false;
  const replaced = summary.replace(PERSON_ID_RE, (id) => {
    const login = names && Object.prototype.hasOwnProperty.call(names, id) ? names[id] : "";
    if (!login) {
      unresolved = true;
      return id;
    }
    return login;
  });
  return unresolved ? "Released with a key." : replaced;
}

function checkIsAI(detail: PRDetail, check: string): boolean {
  const verdict = detail.decision?.verdicts.find((entry) => entry.check === check);
  return Boolean(verdict?.run?.provider);
}

function capitalize(sentence: string): string {
  return sentence.length > 0 ? sentence[0]!.toUpperCase() + sentence.slice(1) : sentence;
}

interface PRFindingWithCheck {
  check: string;
  kind: string;
  protected: string;
  path: string;
  line: number;
  message: string;
}

/** Findings from this decision's checks that did not pass, in verdict order. */
export function heldFindings(detail: PRDetail, content: MatchedContent): PRFindingWithCheck[] {
  const out: PRFindingWithCheck[] = [];
  for (const verdict of detail.decision?.verdicts ?? []) {
    if (verdict.kind === "pass") {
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

export function prCause(detail: PRDetail, content: MatchedContent): string | null {
  const findings = heldFindings(detail, content);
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

/** When explainHold failed, or answered for another decision. */
const RELEASE_NOT_KNOWN = "Couldn't check who can release it. Use Refresh.";
const SIGNED = "You've signed. Waiting for someone else.";
const WAIT_FOR_CHECKS = "There's a newer commit, base or policy. Wait for the new checks.";

/** One sentence on the PR page saying what happened or what is needed. */
export function prSummarySentence(known: Known, content: MatchedContent): string {
  const { state, text } = releasePanelState(known);
  const denied = isDenied(known) && state !== "undone";
  const denies = pageDenies(known);
  const lead = denied ? `${deniedBy(denies)} ` : "";
  switch (state) {
    case "none":
      return `${lead}The gate hasn't checked this pull request yet.`;
    case "released":
      return releasedText(known);
    case "approved":
      return "Passed its checks.";
    case "deciding":
      return `${lead}Checks are still running.`;
    case "invalid":
      return `${lead}This decision is incomplete.`;
    // The panel says these in the same words.
    case "changed":
    case "blocked":
    case "undone":
    case "finished":
    case "stale":
      return text;
    default:
      break;
  }
  // What the checks found stands in the cards; the deny is what stops it.
  const cause = denied ? null : prCause(known.detail!, content);
  const parts: string[] = [];
  if (cause) {
    parts.push(`${capitalize(cause)}.`);
  }
  const overrules = denied ? `, which overrules ${theDenies(denies)}` : "";
  const scoped = readerHint(known);
  const required = scoped?.release.required_approvals;
  if (!scoped) {
    parts.push(state === "already_signed" ? SIGNED : RELEASE_NOT_KNOWN);
  } else if (typeof required === "number" && required > 0) {
    parts.push(`Needs ${required} ${required === 1 ? "person" : "people"} to release it${overrules}.`);
  } else {
    parts.push(`A person with a key can release it${overrules}.`);
  }
  return lead + parts.join(" ");
}

function releasedText(known: Known): string {
  return pageDenies(known).state === "overruled"
    ? "Released for this commit, overruling a deny."
    : "Released for this commit.";
}

export type ReleasePanelStateName =
  | "none"
  /** explainHold names a newer decision than getPR. */
  | "changed"
  /** It needs a release, and the gate takes none for this decision now. */
  | "blocked"
  | "released"
  /** A deny undid the release, and no answer names it yet. */
  | "undone"
  | "approved"
  | "deciding"
  /** The checks have finished, but getPR is from before that. */
  | "finished"
  | "stale"
  | "invalid"
  | "can_sign"
  | "already_signed"
  | "key_waiting"
  | "key_type_refused"
  | "not_on_release_list"
  | "worked_on_pr"
  | "authors_unknown"
  | "unknown";

export interface ReleasePanelState {
  state: ReleasePanelStateName;
  text: string;
  /** What `text` starts with when a deny stops the pull request, else "". */
  denied: string;
  /** A person who may be able to sign gets the dialog; others the page to share. */
  button: { label: string; variant: "primary" | "secondary"; opens: "dialog" | "page" } | null;
  keysLink?: boolean;
  githubPending?: boolean;
}

/**
 * Panel state for the PR page; first match wins. A deny doesn't change the names of
 * the states, only which one matches: a denied pull request is never "approved" or
 * "released".
 */
export function releasePanelState(known: Known): ReleasePanelState {
  const state = panelState(known);
  if (!isDenied(known) || state.state === "undone") {
    return { ...state, denied: "" };
  }
  const denies = pageDenies(known);
  if (denies.people === 0) {
    return { ...state, denied: "" };
  }
  const denied = `${deniedBy(denies)}${
    state.button ? ` Releasing it overrules ${theDenies(denies)}.` : ""
  } `;
  const text =
    state.state === "none"
      ? "The gate hasn't checked this pull request yet, so it can't be released."
      : state.state === "deciding"
        ? "It can't be released until its checks finish."
        : state.text;
  return { ...state, denied, text: denied + text };
}

const REVIEW = { label: "Review and release", variant: "primary", opens: "dialog" } as const;
const ASK_SOMEONE = { label: "Open a request for someone else", variant: "secondary", opens: "page" } as const;

function panelState(known: Known): Omit<ReleasePanelState, "denied"> {
  const { detail, newer } = known;
  const decision = detail?.decision;
  if (newer) {
    return {
      state: "changed",
      text: "There's a newer commit, base or policy. Use Refresh to see it.",
      button: null,
    };
  }
  if (!detail || !decision) {
    return {
      state: "none",
      text: "The gate hasn't checked this pull request yet.",
      button: null,
    };
  }
  if (noReleaseNow(known)) {
    return detail.current
      ? {
          state: "blocked",
          text: "There's a newer commit, base or policy, or the gate is checking this one again. Wait for the new result.",
          button: null,
        }
      : { state: "stale", text: WAIT_FOR_CHECKS, button: null };
  }
  if (showsReleased(known)) {
    const githubPending = decision.settlement?.conclusion !== "success";
    return {
      state: "released",
      text: releasedText(known) + (githubPending ? " GitHub hasn't been updated yet." : ""),
      button: null,
      githubPending,
    };
  }
  if (isUndone(known)) {
    return {
      state: "undone",
      text: "Someone denied this, so the release doesn't count. Use Refresh to read the deny.",
      button: null,
    };
  }
  if (!isDenied(known) && decision.status === "approved") {
    return {
      state: "approved",
      text: "Passed its checks. Nothing to release.",
      button: null,
    };
  }
  const checks = checksState(known);
  if (checks === "finished") {
    return {
      state: "finished",
      text: "The checks have finished. Use Refresh to see the result.",
      button: null,
    };
  }
  if (checks === "checking") {
    return { state: "deciding", text: "Checks are still running.", button: null };
  }
  if (!detail.current) {
    return { state: "stale", text: WAIT_FOR_CHECKS, button: null };
  }
  if (!decision.complete || !decision.valid) {
    return {
      state: "invalid",
      text: "This decision is incomplete, so it can't be released.",
      button: null,
    };
  }
  const hint = readerHint(known);
  const viewer = hint?.viewer;
  if (viewer === "already_signed" || ((!viewer || viewer === "can_sign") && hasSignedPage(known))) {
    return {
      state: "already_signed",
      text: SIGNED,
      button: { label: "Open the request", variant: "secondary", opens: "page" },
    };
  }
  switch (viewer) {
    case "can_sign":
      return { state: "can_sign", text: "You can release it.", button: REVIEW };
    case "key_waiting":
    case "key_type_refused":
    case "not_on_release_list":
    case "worked_on_pr":
      return {
        state: viewer,
        text: viewerReasonText(viewer)!,
        button: ASK_SOMEONE,
        ...(viewer === "key_waiting" ? { keysLink: true } : {}),
      };
    case "authors_unknown":
      return { state: viewer, text: viewerReasonText(viewer)!, button: null };
    default:
      return {
        state: "unknown",
        text: hint ? "A person with a key can release it." : RELEASE_NOT_KNOWN,
        // The gate has just refused to start one, and nothing says yet that it would now.
        button: startWasRefused(known) ? null : REVIEW,
      };
  }
}

/** Why a viewer hint refuses a release, in the same words as the panel. */
export function viewerReasonText(viewer: string | null | undefined): string | null {
  switch (viewer) {
    case "already_signed":
      return SIGNED;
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
