import type { PRSummary } from "../api/client";

/** Which part of the one pull request list a row belongs in. */
export type PRPart = "needs" | "waiting" | "decided";

/** The badge a list row shows. */
export type PRBadge = "unknown" | "checking" | "held" | "released" | "approved" | "denied";

/** How the row was placed; the sentence depends on it. */
export type PRRowKind =
  | "incomplete"
  | "outdated_pr"
  | "other_pr"
  | "denied"
  | "overruled"
  | "checking"
  | "released"
  | "passed"
  | "outdated_rules"
  | "held";

export interface PRClassification {
  part: PRPart;
  badge: PRBadge;
  kind: PRRowKind;
  /**
   * Table rows 1, 1b and 10: the gate's answer is missing or not understood, or
   * another pull request holds it. The page can't say then that nothing is left.
   */
  incomplete: boolean;
}

export const PR_BADGE_LABELS: Record<PRBadge, string> = {
  unknown: "Unknown",
  checking: "Checking",
  held: "Held",
  released: "Released",
  approved: "Passed",
  denied: "Denied",
};

const STATUSES = new Set(["deciding", "held", "pending", "approved"]);
const DENY_STATES = new Set(["none", "below", "stops", "overruled"]);
const VERDICT_KINDS = new Set(["pass", "deny", "grey", "error"]);
const OUTDATED_BY = new Set(["pull_request", "rules"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string");
}

/** True when every field this list needs is present and has a known value. */
function fieldsAreKnown(item: PRSummary): boolean {
  if (!isRecord(item)) {
    return false;
  }
  const decision = (item as unknown as Record<string, unknown>).decision;
  if (!isRecord(decision)) {
    return false;
  }
  if (typeof decision.status !== "string" || !STATUSES.has(decision.status)) {
    return false;
  }
  if (typeof decision.deny_state !== "string" || !DENY_STATES.has(decision.deny_state)) {
    return false;
  }
  const raw = item as unknown as Record<string, unknown>;
  if (raw.passes !== null && typeof raw.passes !== "boolean") {
    return false;
  }
  if (
    decision.recorded_seq !== null &&
    !(typeof decision.recorded_seq === "number" && Number.isFinite(decision.recorded_seq))
  ) {
    return false;
  }
  if (typeof decision.complete !== "boolean" || typeof decision.valid !== "boolean") {
    return false;
  }
  if (
    !Array.isArray(decision.verdicts) ||
    !decision.verdicts.every(
      (verdict) =>
        isRecord(verdict) &&
        typeof verdict.check === "string" &&
        typeof verdict.kind === "string" &&
        VERDICT_KINDS.has(verdict.kind),
    )
  ) {
    return false;
  }
  const outdated = raw.outdated_by;
  if (outdated !== null && !(typeof outdated === "string" && OUTDATED_BY.has(outdated))) {
    return false;
  }
  const elsewhere = raw.decided_in_pr;
  if (elsewhere !== null && !(typeof elsewhere === "number" && Number.isSafeInteger(elsewhere) && elsewhere > 0)) {
    return false;
  }
  const released = raw.released_by;
  if (released !== null && !isStringArray(released)) {
    return false;
  }
  const denied = raw.denied_by;
  if (denied !== null) {
    if (!isRecord(denied) || !isStringArray(denied.people)) {
      return false;
    }
    if (typeof denied.needed !== "number" || !Number.isFinite(denied.needed)) {
      return false;
    }
    if (denied.reason !== null && typeof denied.reason !== "string") {
      return false;
    }
  }
  // A deny state other than none needs the deny summary with who denied;
  // none means no denies.
  if (decision.deny_state === "none") {
    if (denied !== null) {
      return false;
    }
  } else if (!isRecord(denied) || (denied.people as string[]).length === 0) {
    return false;
  }
  return true;
}

/**
 * Which part, badge and sentence kind a list row gets. First match wins, and a
 * field that is missing or unknown comes first (#366 section 4).
 */
export function classifyRow(item: PRSummary): PRClassification {
  if (!fieldsAreKnown(item)) {
    return { part: "waiting", badge: "unknown", kind: "incomplete", incomplete: true };
  }
  const decision = item.decision!;
  const status = decision.status;
  const denyState = decision.deny_state;
  const outdated = item.outdated_by;
  const passes = item.passes;
  // Another pull request holds the decision that counts for this one's version, so
  // no new checks will come for this one. The row's own decision is an old one,
  // whatever it says, and the other pull request can move on or be released: the
  // row can't tell the result.
  if (item.decided_in_pr !== null) {
    return { part: "waiting", badge: "unknown", kind: "other_pr", incomplete: true };
  }
  if (outdated === "pull_request") {
    return { part: "waiting", badge: "checking", kind: "outdated_pr", incomplete: false };
  }
  if (denyState === "stops") {
    return { part: "decided", badge: "denied", kind: "denied", incomplete: false };
  }
  if (denyState === "overruled") {
    return { part: "decided", badge: "released", kind: "overruled", incomplete: false };
  }
  if (status === "deciding" || decision.recorded_seq === null) {
    return { part: "waiting", badge: "checking", kind: "checking", incomplete: false };
  }
  if ((status === "held" || status === "pending") && passes === true) {
    return { part: "decided", badge: "released", kind: "released", incomplete: false };
  }
  if (status === "approved" && passes === true) {
    return { part: "decided", badge: "approved", kind: "passed", incomplete: false };
  }
  if ((status === "held" || status === "pending") && outdated === "rules") {
    return { part: "waiting", badge: "held", kind: "outdated_rules", incomplete: false };
  }
  if ((status === "held" || status === "pending") && passes === false) {
    return { part: "needs", badge: "held", kind: "held", incomplete: false };
  }
  return { part: "waiting", badge: "unknown", kind: "incomplete", incomplete: true };
}

export function isIncompleteRow(item: PRSummary): boolean {
  return classifyRow(item).incomplete;
}
