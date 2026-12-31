import type {
  AddKeyBeginResponse,
  CredentialSummary,
  PolicyDocument,
  Proposal,
  ProposalSummary,
  Session,
} from "../api/client";
import { errorMessage, FlowError, gateErrorMessage, signingFailure } from "../auth/flows";
import { formatWait } from "../policy/setup";
import { proposalRejectedSentence } from "../screens/Proposal";
import { formatWhen } from "./keystate";

/**
 * What My keys says while a person adds another key. The page never decides that
 * a key was added: only the gate's 201, or the key in the key list, does.
 * An earlier try whose answer was lost may still have added one, so when a try
 * fails the page says what happened "this time", never what the account has.
 */
const NOT_THIS_TIME = "No key was added this time";

export const START_AGAIN = "Choose Add another key to start again.";
export const GO_ON = "Choose Add another key to go on.";
export const CLOSED = `${NOT_THIS_TIME}. ${GO_ON}`;
const OTHER_PERSON = "This browser is now signed in as someone else. Reload this page.";
const NO_MATCH = "The gate's answer doesn't match your request, so your key wasn't asked to sign it.";

/** Null when there is no wait or the rules aren't known. */
export function newKeyWaitText(policy: PolicyDocument | null): string | null {
  // The gate's own default (Policy.EnrollmentDelay) is 24 hours.
  const seconds = policy ? (policy.governance?.enrollment_delay_seconds ?? 86400) : 0;
  return seconds > 0
    ? `With the current rules, a new key can't release or approve until ${formatWait(seconds)} after you add it.`
    : null;
}

/** The time of day, for a step that is open for a few minutes. */
const timeOfDay = (at: string) => formatWhen(at).slice(11);
export const openUntil = (step: 1 | 2, expiresAt: string) =>
  `Step ${step} of 2. This step is open until ${timeOfDay(expiresAt)}.`;
export const ranOut = (expiresAt: string) =>
  `This step was open until ${timeOfDay(expiresAt)}. ${START_AGAIN}`;

/**
 * Why begin's answer must not be shown or signed, or null. The gate decides who
 * is asking from the cookie, which another tab may have changed.
 */
export function beginProblem({ proposal, confirm }: AddKeyBeginResponse, session: Session): string | null {
  const { action } = proposal;
  if (action.action !== "key.enroll") {
    return NO_MATCH;
  }
  if (action.person_id !== session.person.person_id || action.org !== session.org) {
    return OTHER_PERSON;
  }
  if (!confirm) {
    return null;
  }
  const signsRequest = confirm.options.challenge === proposal.digest && confirm.display === proposal.display;
  return (proposal.status === "applied" || (proposal.status === "pending" && signsRequest)) &&
    confirm.options.allow_credential_ids?.length === 1
    ? null
    : NO_MATCH;
}

/** After a sent confirmation that didn't open step 2. Only finish adds a key, so none was. */
export function confirmFailure(error: unknown): string {
  const failed = signingFailure(error);
  switch (failed.kind) {
    case "refused":
      return `${NOT_THIS_TIME}. The gate refused this signature. ${START_AGAIN}`;
    case "unconfirmed":
      return isChainInvalid(error)
        ? `${NOT_THIS_TIME}. ${gateErrorMessage(error)}`
        : `${NOT_THIS_TIME}, but we couldn't confirm that your signature arrived. ${GO_ON}`;
    default:
      return `${NOT_THIS_TIME}. ${failed.message}`;
  }
}

/** After a key prompt in step 2 that gave no new key, so nothing was sent. */
export function createFailure(error: unknown): string {
  const code = error instanceof FlowError ? error.code : undefined;
  if (code === "webauthn_cancelled") {
    return `${NOT_THIS_TIME}. The prompt was cancelled or timed out. Try again when you're ready.`;
  }
  if (code === "webauthn_already_registered") {
    return `${NOT_THIS_TIME}. This key is already on your account. Use a different one.`;
  }
  return `${NOT_THIS_TIME}. ${errorMessage(error)}`;
}

export function isChainInvalid(error: unknown): boolean {
  return error instanceof FlowError && error.code === "chain_invalid";
}

/** What the gate said about the new key. */
export type FinishAnswer =
  | { kind: "added"; credential: CredentialSummary }
  /** The step is still open for another key. */
  | { kind: "refused"; reason: string }
  | { kind: "conflict" }
  | { kind: "stopped"; reason: string }
  /** No answer, or none that says what happened. */
  | { kind: "lost"; warning: string | null };

/** The gate's two reasons for refusing a kind of key; its other 403 text says nothing. */
export const KEY_REFUSALS = [
  "This key is a synced passkey, and the current policy doesn't allow synced passkeys.",
  "The current policy doesn't allow this kind of key.",
];

export function finishFailure(error: unknown): FinishAnswer {
  const { kind, status, message } = signingFailure(error);
  if (kind === "unconfirmed") {
    return { kind: "lost", warning: isChainInvalid(error) ? gateErrorMessage(error) : null };
  }
  if (kind === "conflict") {
    return { kind };
  }
  if (status === 403 || status === 400) {
    const known = KEY_REFUSALS.some((reason) => message.startsWith(reason));
    return { kind: "refused", reason: known ? message : "The gate refused this key." };
  }
  return { kind: "stopped", reason: message };
}

/** One new key that was sent to the gate. */
export interface AddKeyAttempt {
  credentialId: string;
  personId: string;
  /** Null until the gate answered or the answer was lost. */
  finish: FinishAnswer | null;
  /** The key list's `started` at that moment: only later reads can miss the key. */
  after: number;
}

/** What the page knows from the key list. Reads are numbered as they start. */
export interface KeyRead {
  /** Every key on the gate from the last read that worked (number `readAt`), or null. */
  items: CredentialSummary[] | null;
  readAt: number;
  /** The number of the newest read when that one failed, or null. */
  failedAt: number | null;
  error: string | null;
}

export interface AddKeyResult {
  /**
   * "retry": the key was refused and the step is still open. "ended": it isn't.
   * "unknown": the gate may have added the key, or may still do it.
   */
  kind: "adding" | "checking" | "added" | "retry" | "ended" | "unknown";
  text: string;
}

function addedText(key: CredentialSummary): string {
  return Date.parse(key.usable_after) > Date.parse(key.enrolled_at)
    ? `Your new key was added. It can't release or approve before ${formatWhen(key.usable_after)}, because your rules make new keys wait.`
    : "Your new key was added.";
}

function notAdded(finish: Exclude<FinishAnswer, { kind: "added" }>): AddKeyResult {
  switch (finish.kind) {
    case "refused": {
      const again = finish.reason.endsWith("Try another key.") ? "" : " Try another key.";
      return {
        kind: "retry",
        text: `${NOT_THIS_TIME}. ${finish.reason}${again} Your browser may still show the passkey you just made. It won't work here, so you can delete it.`,
      };
    }
    case "conflict":
      return {
        kind: "retry",
        text: `${NOT_THIS_TIME}. This key is already known to this gate. Use a different one.`,
      };
    case "stopped":
      return { kind: "ended", text: `${NOT_THIS_TIME}. ${finish.reason}` };
    case "lost":
      return {
        kind: "unknown",
        text: "We couldn't confirm that your new key was added. It wasn't on your account when we checked. Use Refresh to check again.",
      };
  }
}

/**
 * What can be said about a new key now. It is worked out from the newest key list
 * each time, so an older sentence can't outlive a newer answer. Null: the key was
 * added and has been revoked since, which the table says.
 */
export function addKeyResult(attempt: AddKeyAttempt, keys: KeyRead): AddKeyResult | null {
  const { finish } = attempt;
  if (!finish) {
    return { kind: "adding", text: "Adding your new key…" };
  }
  const found = keys.items?.find(
    (key) => key.credential_id === attempt.credentialId && key.person.person_id === attempt.personId,
  );
  if (found?.status === "revoked" && finish.kind !== "conflict") {
    return null;
  }
  if (finish.kind === "added") {
    return { kind: "added", text: addedText(finish.credential) };
  }
  if (found?.status === "active") {
    return finish.kind === "conflict"
      ? { kind: "ended", text: "This key is already on your account." }
      : { kind: "added", text: addedText(found) };
  }
  const warning = finish.kind === "lost" && finish.warning ? `${finish.warning} ` : "";
  if (keys.readAt > attempt.after) {
    const result = notAdded(finish);
    return { ...result, text: warning + result.text };
  }
  return keys.failedAt !== null && keys.failedAt > attempt.after
    ? {
        kind: "unknown",
        text: `${warning}We couldn't check whether your new key was added. Use Refresh to check again.`,
      }
    : { kind: "checking", text: "Checking whether your new key was added…" };
}

/**
 * The result of a try from before this one. What a refused key said about "this
 * time" and the passkey "you just made" would now be read as about another key.
 */
export const earlierText = ({ text }: AddKeyResult) =>
  `About an earlier try: ${text.startsWith(NOT_THIS_TIME) ? "No key was added then." : text}`;

/** The person's own request to add a key; only getProposal's answer has the approvals. */
export type KeyRequest = ProposalSummary | Proposal;

export interface RequestPanel {
  title: string;
  lines: string[];
  /** Someone still has to approve it. */
  open: boolean;
}

/** Why the key can't be added yet, as of the last answer about the request. */
export function requestPanel(
  request: KeyRequest,
  reader: { session: Session; isAdmin: boolean; names: Record<string, string> | null },
  now: number,
): RequestPanel {
  const { quorum, applies_at: appliesAt, expires_at: expiresAt } = request;
  const ahead = Date.parse(appliesAt) > now;
  switch (request.status) {
    case "pending": {
      const signed =
        "approvals" in request &&
        request.approvals.some((approval) => approval.person_id === reader.session.person.person_id);
      return {
        title: "Your request needs approval first.",
        lines: [
          `${quorum.approved_people} of ${quorum.required_people} admins have approved it. It runs out ${formatWhen(expiresAt)}. Once it is approved, choose Add another key here to go on.`,
          ...(ahead ? [`It can't take effect before ${formatWhen(appliesAt)}.`] : []),
          ...(reader.isAdmin && !signed
            ? ["If your rules let you approve changes, you can sign it there too."]
            : []),
        ],
        open: true,
      };
    }
    case "approved":
      return {
        title: "Approved, but not in effect yet.",
        lines: [
          `${ahead ? `It takes effect after ${formatWhen(appliesAt)}.` : "The gate checks about once a minute."} Then choose Add another key here to go on.`,
        ],
        open: false,
      };
    case "applied":
      return { title: "Your request was approved.", lines: [GO_ON], open: false };
    case "rejected":
      return {
        title: "Your request was rejected.",
        lines: [proposalRejectedSentence(request, reader.names), "Add another key opens a new request."],
        open: false,
      };
    case "expired":
    case "superseded":
      return {
        title: "This request can't be used any more.",
        lines: ["Add another key opens a new one."],
        open: false,
      };
  }
}
