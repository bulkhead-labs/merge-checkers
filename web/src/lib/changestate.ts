import type { Proposal } from "../api/client";
import { lookup } from "./activity";
import { formatTimestamp, formatWhen } from "./keystate";
import { canBeRejected } from "./rejectwords";

/** How a change stands: the box, the button and the confirmation all say this and nothing else. */
export interface ChangeState {
  title: string;
  text: string[];
  /** It still takes an approval, and the reader hasn't given theirs. */
  open: boolean;
  /** A reject can still close it: until it takes effect. */
  rejectable: boolean;
  /** The reader's own approval is on it. */
  signed: boolean;
}

/** Who rejected the change and when, or "An admin" while no login is known. */
export function proposalRejectedSentence(
  proposal: Pick<Proposal, "rejection">,
  names: Record<string, string> | null,
): string {
  const rejection = proposal.rejection;
  const who = (rejection && lookup(names, rejection.person_id)) ?? "An admin";
  const when = rejection ? ` on ${formatTimestamp(rejection.signed_at)}` : "";
  return `${who} rejected this change${when}. It was not applied.`;
}

export function signedBy(proposal: Pick<Proposal, "approvals">, personId: string): boolean {
  return proposal.approvals.some((approval) => approval.person_id === personId);
}

/**
 * The state of a change in words, from one answer of the gate. What each status
 * means, and what it doesn't, is in api/openapi.yaml. No answer says whether the reader
 * may approve or reject, and an Admin whom the rules don't list may not, so nothing here says
 * who may.
 */
export function changeState(
  proposal: Proposal,
  readerId: string,
  names: Record<string, string> | null,
  now: number,
): ChangeState {
  const { status, quorum, effect } = proposal;
  const applies = Date.parse(proposal.applies_at);
  const appliesAt = formatWhen(proposal.applies_at);
  const expiresAt = formatWhen(proposal.expires_at);
  const signed = signedBy(proposal, readerId);
  const rejectable = canBeRejected(status);
  const closed = (title: string, ...text: string[]) => ({ title, text, open: false, rejectable, signed });
  switch (status) {
    case "pending": {
      const missing = Math.max(1, quorum.required_people - quorum.approved_people);
      return {
        title: signed ? "You approved this" : "Waiting for approval",
        text: [
          `${missing} more ${missing === 1 ? "admin needs" : "admins need"} to approve this.`,
          effect.waits && applies > now
            ? `It can't start before ${appliesAt}.`
            : "It can start as soon as enough admins approve.",
          Date.parse(proposal.expires_at) > now
            ? `It runs out ${expiresAt}.`
            : `It was due to run out ${expiresAt}.`,
        ],
        open: !signed,
        rejectable,
        signed,
      };
    }
    case "approved":
      return closed(
        "Approved, not in effect yet",
        applies > now
          ? `It can't start before ${appliesAt}. It won't start if it is rejected or the rules change first.`
          : `It was due ${appliesAt}. The gate hasn't applied it yet.`,
      );
    case "applied":
      return closed("Applied", "This change was applied. A later change may have replaced it.");
    case "expired":
      return closed("This ran out", `Not enough admins approved it by ${expiresAt}. It wasn't applied.`);
    case "superseded":
      return closed(
        "Out of date",
        "The rules changed, a newer copy replaced it, or it couldn't be applied when it was due. It hasn't been applied.",
      );
    case "rejected":
      return closed("Rejected", proposalRejectedSentence(proposal, names));
    default:
      return closed("We don't know how this stands", "The gate gave an answer that this page doesn't know.");
  }
}
