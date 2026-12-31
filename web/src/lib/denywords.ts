import type { DenyBeginResponse, DenyView, PRSummary, ReleaseAction } from "../api/client";
import { namesDeny, readerDenied, type Known } from "./releasefacts";
import type { ReleaseLine } from "./releasewords";

/**
 * What people's denies mean for a pull request, in words. Every screen looks here
 * before it looks at `passes` or `status`: the recorded decision follows a deny a
 * moment later, so those two can still say that a denied pull request passed.
 */
export type DenyState = DenyView["state"];

/** The deny state of a list row's decision. */
export function rowDenyState(item: PRSummary): DenyState {
  return item.decision?.deny_state ?? "none";
}

/** The ids of the denies that a release signs, from the signed action itself. */
export function overruledIds(action: ReleaseAction): string[] {
  return action.overrules ? action.overrules.split(",") : [];
}

/** "1 deny" or "2 denies". */
export function denyCount(count: number): string {
  return `${count} ${count === 1 ? "deny" : "denies"}`;
}

export const REASON_HIDDEN = "The reason for a deny has hidden or direction-changing characters.";

/**
 * Who signed a release and when the last one did, from the summary of explainHold; null
 * when it isn't about a release. An explanation from before the release describes the hold.
 */
export function releaseSigners(summary: string | null | undefined): { ids: string[]; at: string } | null {
  const [, who, at] = /^Released: .* \(by (per_[0-9a-f]{32}(?:, per_[0-9a-f]{32})*) at ([^ ()]+)\)\.$/.exec(summary ?? "") ?? [];
  return who && at ? { ids: who.split(", "), at } : null;
}

// ---- Denying a pull request ----

/** The same limit as the gate's, in code points. */
export const DENY_REASON_MAX = 500;

/** How long the gate keeps a deny that was started. */
export const DENY_TTL_MS = 5 * 60_000;

/** Tabs, line breaks and other spaces become plain ones, so that what is on screen is what is signed. */
export function plainSpaces(text: string): string {
  return text.replace(/\r\n/g, " ").replace(/[\t-\r\u0085\p{Z}]/gu, " ");
}

/**
 * The first character that the gate refuses in a reason, as "U+FE0F", or null. The rule is
 * facts.ValidateDenyReason's: what Go's unicode.IsPrint takes, without what renders as nothing.
 */
export function refusedCharacter(reason: string): string | null {
  const refused = [...reason].find(
    (char) => !/^[\p{L}\p{M}\p{N}\p{P}\p{S} ]$/u.test(char) || /^[\p{Default_Ignorable_Code_Point}\u2800]$/u.test(char),
  );
  return refused === undefined ? null : `U+${refused.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`;
}

/** Counts a reason as the gate does. */
export const reasonLength = (reason: string): number => [...reason].length;

export function reasonIsReady(reason: string): boolean {
  return reason.trim() !== "" && reasonLength(reason) <= DENY_REASON_MAX && refusedCharacter(reason) === null;
}

export const DENY_TOO_LATE = "This took longer than 5 minutes. Start again.";
export const DENY_ALREADY = "You've already denied this pull request.";
export const DENY_WRONG_ANSWER = "The gate's answer isn't for what you asked, so nothing was signed.";

/** What the gate says when a refusal has no sentence of its own. */
const GENERAL = new Set([
  "caller is not allowed to perform this operation",
  "resource state does not allow this operation",
  "resource conflict",
  "not found",
]);

/** A failed request. The gate's own refusals have a code; without one, the text isn't the gate's. */
interface Refusal {
  status?: number;
  code?: string;
  message: string;
}

/** The gate's own sentence about a deny, if it gave one. No other refusal has one of these codes. */
const gateSentence = ({ code, message }: Refusal): string | null =>
  (code === "forbidden" || code === "invalid_state" || code === "conflict") && !GENERAL.has(message) ? message : null;

/** Why a deny couldn't start. Nothing was signed: no key prompt opens without an answer. */
export function denyStartError(refusal: Refusal): string {
  const { status, code } = refusal;
  if (code === "chain_invalid") {
    return "The gate's event log failed its check, so it couldn't start the deny.";
  }
  if (!code || status === undefined || status < 400 || status >= 500) {
    return "The gate gave no usable answer, so nothing was signed. Try again.";
  }
  if (status === 400) {
    return "The gate didn't accept this reason. Change it and try again.";
  }
  return gateSentence(refusal) ?? "The gate didn't start this deny.";
}

/**
 * Why the gate refused a signature. It can have recorded the deny all the same, when the
 * request was sent twice, so this never says that nothing was recorded.
 */
export function denyRefusal(refusal: Refusal): string {
  if (!refusal.code) {
    return "The gate gave no usable answer to your signature. Start again.";
  }
  return gateSentence(refusal) ?? "The gate refused your signature. Start again.";
}

/** What a deny does, from the gate's answer to starting it. `known`: what the page says now. */
export function denyEffects({ action, needed }: Pick<DenyBeginResponse, "action" | "needed">, known: Known): string[] {
  const { decision } = known.detail ?? {};
  const onScreen = decision?.decision_id === action.decision && !known.newer ? decision : null;
  return [
    ...(needed > 1
      ? [
          `It takes ${needed} people to stop it. The gate counts each person once.`,
          "Your deny stays after a new push.",
        ]
      : ["The gate won't pass it unless a release overrules the deny. A new push doesn't change that."]),
    ...(needed <= 1 && onScreen?.settlement?.conclusion === "success"
      ? ["Until GitHub is updated, it can still merge."]
      : []),
    "This doesn't undo a merge, and the gate can't tell whether it has merged.",
    onGitHub(),
  ];
}

/**
 * What GitHub shows of a deny. It doesn't say what the check will show: that can be "Error"
 * when the key of an earlier release was revoked, and the page can't know that. The signer
 * never posts the reason. #469 will show who denied it and why, and changes this.
 */
function onGitHub(): string {
  return "GitHub doesn't show your reason.";
}

/** The last thing that is known about one attempt to deny. */
export interface DenyLine {
  deny: string;
  /** The first two take the place of the page's own state and its buttons. */
  state: "sent" | "unconfirmed" | "cancelled" | "failed";
  text: string;
}

export function isDenyLine(line: ReleaseLine | DenyLine): line is DenyLine {
  return "deny" in line;
}

/**
 * True when what is known now ends this line. A read without the deny, a new decision or a
 * release says nothing about it. `refreshed`: a Refresh that began after the line, and in
 * which every read worked.
 */
export function denyLineEnds({ deny, state }: DenyLine, known: Known, refreshed: boolean): boolean {
  if (namesDeny(known, deny)) {
    return true;
  }
  return state === "sent" ? false : refreshed || (state !== "unconfirmed" && readerDenied(known));
}
