import type { Proposal, ProposalPolicy, RejectBeginResponse } from "../api/client";
import type { SignedFieldRow } from "../components/SignedFields";
import { failureAfterRead, type SigningFailureLine } from "./signing";
import { formatExpiresUnix } from "./releasewords";

/** How long the gate keeps a started reject (facts.RejectTTLSeconds). */
export const REJECT_TTL_MS = 300_000;

/** What the key does, in the dialog's first line. */
export const REJECT_SENTENCE = "Your key rejects this change. It doesn't approve it.";

/** What a reject does, whatever happens next. */
export const REJECT_EFFECTS = [
  "One admin's reject is enough. After it, the change can't be approved or applied.",
  "Rejecting changes no rules, people or keys.",
  "Rejecting doesn't stop anyone from suggesting it again.",
];

/** Why the reader can't reject it. Both are fixed when the change is suggested. */
export const OWN_KEY_GOES = "This removes your own key, and nobody can reject the removal of their own key.";
export const OWN_PLACE_GOES =
  "This change leaves you off the admin list, and nobody can reject a change that takes them off it.";

/**
 * True when the change takes this admin off the admin list (proposals.CheckRejecter). A list
 * that is empty or missing counts every admin, so it takes nobody off.
 */
export function leavesOffAdmins({ base, proposed }: ProposalPolicy, adminId: string): boolean {
  const before = base.governance?.admins ?? [];
  const after = proposed.governance?.admins ?? [];
  return (before.length === 0 || before.includes(adminId)) && after.length > 0 && !after.includes(adminId);
}

/** Every signed field of a reject, under the gate's own names. */
export function rejectActionRows(action: RejectBeginResponse["action"]): SignedFieldRow[] {
  return [
    { label: "action", value: action.action },
    { label: "org", value: action.org },
    { label: "proposal_id", value: action.proposal_id, mono: true },
    { label: "proposal_digest", value: action.proposal_digest, mono: true },
    { label: "nonce", value: action.nonce, mono: true },
    { label: "expires", value: formatExpiresUnix(action.expires), mono: true },
  ];
}

export const REJECT_TOO_LATE = "This took longer than 5 minutes. Start again.";
export const REJECT_WRONG_ANSWER = "The gate's answer isn't for what you asked, so nothing was signed.";
const NOT_OPEN = "The change was no longer open.";

/** What the gate says when a refusal has no sentence of its own. */
const GENERAL = new Set([
  "caller is not allowed to perform this operation",
  "resource state does not allow this operation",
  "resource conflict",
  "not found",
  // The sign-in checks, which every call goes through (server.go).
  "session does not allow this operation",
  "cross-origin request refused",
  "origin does not match",
]);

/** A failed request. The gate's own refusals have a code; without one, the text isn't the gate's. */
interface Refusal {
  status?: number;
  code?: string;
  message: string;
}

/** The gate's own sentence about a reject, if it gave one. */
const gateSentence = ({ code, message }: Refusal): string | null =>
  (code === "forbidden" || code === "invalid_state") && !GENERAL.has(message) ? message : null;

/**
 * "invalid_state": how the change stands has the last word, and the line may stay beside it.
 * "refused": the line goes once the change is closed.
 */
type RejectLine = SigningFailureLine & { reject: true };
const line = (kind: RejectLine["kind"], message: string): RejectLine => ({ kind, message, reject: true });
export const refusedLine = (message: string) => line("refused", message);

/** Why a reject couldn't start. Nothing was signed: no key prompt opens without an answer. */
export function rejectStartLine(refusal: Refusal): RejectLine {
  const { status, code } = refusal;
  if (code === "chain_invalid") {
    return refusedLine("The gate's event log failed its check, so it couldn't start the reject.");
  }
  if (!code || status === undefined || status < 400 || status >= 500) {
    return refusedLine("The gate gave no usable answer, so nothing was signed. Try again.");
  }
  const own = gateSentence(refusal);
  if (own) {
    return refusedLine(own);
  }
  return code === "invalid_state"
    ? line("invalid_state", NOT_OPEN)
    : refusedLine(
        code === "forbidden"
          ? // Also said to an admin, so it doesn't say which of the two was missing.
            "The gate didn't let you reject this change. Only admins can, with a key that the rules accept."
          : "The gate didn't start the reject.",
      );
}

/**
 * Why the gate refused a signature. It can have recorded the reject all the same, when the
 * request was sent twice, so this never says that nothing was recorded.
 */
export function rejectRefusalLine(refusal: Refusal): RejectLine {
  const own = gateSentence(refusal);
  return !own && refusal.code === "invalid_state"
    ? line("invalid_state", NOT_OPEN)
    : refusedLine(own ?? "The gate refused your signature. Start again.");
}

/** What a line about a reject may still say once the change was read again. */
export function rejectLineAfterRead(
  failure: SigningFailureLine,
  { status, rejection }: Pick<Proposal, "status" | "rejection">,
  readerId: string,
): SigningFailureLine | null {
  // The state says it all: the reader's reject is on record.
  return status === "rejected" && rejection?.person_id === readerId
    ? null
    : failureAfterRead(failure, "shown", !canBeRejected(status));
}

/** True while a reject still closes it. Who may reject it is up to the gate. */
export function canBeRejected(status: Proposal["status"]): boolean {
  return status === "pending" || status === "approved";
}
