import type { DenyAction, PRDetail, ReleaseAction, ReleaseRequest } from "../api/client";
import type { SignedFieldRow } from "../components/SignedFields";
import { checkContextFor } from "./checkname";
import { decisionState } from "./decisionbox";
import { denyCount, overruledIds } from "./denywords";
import {
  hasSignedPage,
  isComplete,
  isDenied,
  isOver,
  isPast,
  isReleased,
  missesDeny,
  pageReadRelease,
  readerHint,
  requestFacts,
  type Known,
} from "./releasefacts";

export function formatExpiresUnix(unixSeconds: number): string {
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) {
    return String(unixSeconds);
  }
  return `${unixSeconds} (${date.toISOString().replace(".000Z", "Z")})`;
}

/** The fields that a release and a deny both name. */
function actionRows(action: ReleaseAction | DenyAction): SignedFieldRow[] {
  return [
    { label: "action", value: action.action },
    { label: "org", value: action.org },
    { label: "repo", value: action.repo },
    { label: "pr", value: String(action.pr) },
    { label: "head", value: action.head, mono: true },
    { label: "base", value: action.base, mono: true },
    { label: "base_ref", value: action.base_ref, mono: true },
    {
      label: "check",
      value: checkContextFor(action.base_ref) || "—",
      mono: true,
      hint: `base ${action.base.length > 7 ? action.base.slice(0, 7) : action.base}`,
    },
    { label: "decision", value: action.decision, mono: true },
    { label: "policy_hash", value: action.policy_hash, mono: true },
  ];
}

const endRows = ({ nonce, expires }: ReleaseAction | DenyAction): SignedFieldRow[] => [
  { label: "nonce", value: nonce, mono: true },
  { label: "expires", value: formatExpiresUnix(expires), mono: true },
];

export function denyActionRows(action: DenyAction): SignedFieldRow[] {
  return [...actionRows(action), { label: "reason", value: action.reason }, ...endRows(action)];
}

export function releaseActionRows(action: ReleaseAction): SignedFieldRow[] {
  return [
    ...actionRows(action),
    ...endRows(action),
    // An ordinary release signs no such field.
    ...overruledIds(action).map((id) => ({ label: "overrules", value: id, mono: true })),
  ];
}

export function releaseApprovalNotice(updated: ReleaseRequest): string {
  if (isComplete(updated)) {
    return "Release recorded.";
  }
  if (updated.status === "expired" || updated.status === "superseded") {
    return "Approval recorded — the request is no longer open.";
  }
  const remaining = Math.max(0, updated.quorum.required_people - updated.quorum.approved_people);
  return `Approval recorded — waiting for ${remaining} more people.`;
}

export function releaseRefusalMessage(viewerReason: string | null): string {
  const base = "Nothing was released. You're not allowed to release this.";
  return viewerReason ? `${base} ${viewerReason}` : base;
}

/** The parts of the confirmation's sentence. All of them come from what is signed. */
export interface ReleaseSentence {
  lead: string;
  pull: string;
  /** Null for an old request that doesn't name its branch. */
  branch: string | null;
  commit: string;
  /** "This overrules 1 deny.", or null for a release that overrules none. */
  overrules: string | null;
}

/** Says what a release does; `moreToSign` when one signature won't be enough. */
export function releaseSentence(action: ReleaseAction, moreToSign: boolean): ReleaseSentence {
  const denies = overruledIds(action).length;
  return {
    lead: moreToSign ? "You're agreeing to let" : "You're letting",
    pull: `${action.org}/${action.repo} #${action.pr}`,
    branch: action.base_ref || null,
    commit: action.head.slice(0, 7),
    overrules: denies > 0 ? `This overrules ${denyCount(denies)}.` : null,
  };
}

/** True when this person's signature is already on the request. */
export function hasSigned(request: ReleaseRequest, personId: string): boolean {
  return request.approvals.some((approval) => approval.person_id === personId);
}

/** True when any answer shows this reader's signature on this request. */
export function isSigned(request: ReleaseRequest, known: Known): boolean {
  return (
    hasSigned(request, known.personId) ||
    (requestFacts(known, request.release_request_id)?.signed ?? null) !== null
  );
}

/** True when the request is for the decision and commit that the page shows as current. */
export function requestMatchesPage(action: ReleaseAction, detail: PRDetail): boolean {
  const { decision } = detail;
  return (
    action.org === detail.owner &&
    action.repo === detail.repo &&
    action.pr === detail.number &&
    action.decision === decision?.decision_id &&
    action.head === decision.head_sha &&
    detail.current
  );
}

/** An expired request can't say whether another one released the pull request. */
export const REQUEST_EXPIRED = "This request expired before enough people signed it.";

export interface ReleaseBlock {
  tone: "good" | "warning";
  text: string;
  /** What to do about it while the confirmation is open. */
  advice?: string;
  /**
   * What the decision box makes of it once the confirmation is closed. "recorded"
   * and "stale" leave nothing to sign; after a "notice" the reader can start again.
   * "failure": it says why the attempt failed. Null when the page says it itself: a new
   * deny is on it, and can be overruled, or the page is read again to tell.
   */
  panel: "recorded" | "stale" | "notice" | "failure" | null;
}

/** True when the pull request on screen has moved on from what this request is for. */
export function hasMovedOn(request: ReleaseRequest, known: Known): boolean {
  return !known.detail || !requestMatchesPage(request.action, known.detail) || isPast(known);
}

/**
 * Why this request can't be signed from the pull request page any more, or null.
 * The gate decides in any case; this keeps the page from offering a signature
 * that can't count, or that isn't for what is on screen. What was released comes
 * before what ran out, so no line says that nothing happened when something did.
 */
export function releaseBlock(
  request: ReleaseRequest,
  { changed, known }: { changed: boolean; known: Known },
): ReleaseBlock | null {
  const { quorum, status, action, release_request_id: id } = request;
  if (changed) {
    return {
      tone: "warning",
      text: "What your key would sign has changed.",
      advice: "Close this and start again.",
      panel: "notice",
    };
  }
  const pageMoved = hasMovedOn(request, known);
  const facts = requestFacts(known, id);
  const superseded = facts ? facts.superseded !== null : status === "superseded";
  const movedOn = pageMoved || superseded;
  // Whichever answer named it first, a deny that the request doesn't list ends it.
  const newDeny = missesDeny(known, overruledIds(action));
  if (isComplete(request)) {
    const complete = `Release complete: ${quorum.approved_people} of ${quorum.required_people} people approved this exact action.`;
    if (!pageMoved && newDeny && isDenied(known)) {
      return {
        tone: "warning",
        text: `${complete} Someone has denied the pull request since.`,
        advice: "Close this and read the new deny.",
        panel: "notice",
      };
    }
    return movedOn
      ? {
          tone: "warning",
          text: `${complete} The pull request has changed since.`,
          advice: "Close this and read what changed.",
          panel: "recorded",
        }
      : { tone: "good", text: complete, panel: "recorded" };
  }
  if (!pageMoved && isReleased(known, action.decision)) {
    return {
      tone: "good",
      text: "This is already released. There's nothing left to sign.",
      panel: "recorded",
    };
  }
  if (!pageMoved && newDeny) {
    return {
      tone: "warning",
      text: "Someone denied this pull request, so this can't be signed any more.",
      advice: "Close this and read the new deny.",
      panel: null,
    };
  }
  if (movedOn) {
    return {
      tone: "warning",
      text: pageMoved
        ? "This pull request changed, so this can't be signed any more."
        : "This pull request changed or was denied, so this can't be signed any more.",
      advice: "Close this and read what changed.",
      panel: "stale",
    };
  }
  if (status === "expired" || facts?.ended === "expired") {
    return {
      tone: "warning",
      text: REQUEST_EXPIRED,
      advice: "Close this and start again.",
      panel: "notice",
    };
  }
  // Another request may be newer, or it is open again and this answer is from before.
  const unsure = facts !== null && facts.ended === null && (facts.unsure !== null || status === "superseded");
  if (isOver(known, id) && !unsure) {
    return {
      tone: "warning",
      text: "This request ran out or was replaced, so it can't be signed any more.",
      advice: "Close this and start again.",
      panel: "notice",
    };
  }
  if (unsure) {
    return {
      tone: "warning",
      text: "We can't tell whether this request can still be signed.",
      advice: "Close this and start again.",
      panel: null,
    };
  }
  if (isSigned(request, known)) {
    return { tone: "good", text: "You've signed. Waiting for someone else.", panel: "recorded" };
  }
  if (facts?.refused) {
    return {
      tone: "warning",
      text: "The gate refused your signature, so this can't be signed any more.",
      advice: "Close this and read what changed.",
      panel: "failure",
    };
  }
  return null;
}

/** The last thing that the confirmation, or a late answer, said about one attempt. */
export interface ReleaseLine {
  decision: string;
  /** The request that was, or would be, signed. */
  request: string;
  /** The first four take the place of the page's own state and its button. */
  state: "recorded" | "sent" | "stale" | "unconfirmed" | "cancelled" | "failed" | "notice";
  text: string;
  /** Enough people signed. */
  complete?: boolean;
}

/** True for a line that takes the place of the page's own state. */
export function insteadOfState({ state }: ReleaseLine): boolean {
  return state === "recorded" || state === "sent" || state === "stale";
}

/**
 * True when what is known now contradicts this line, or the page's own state says as
 * much. `read`: how that state was read, "older" when it may be older than the line, else
 * by a live reread or a Refresh that began after the line.
 */
export function lineEnds(line: ReleaseLine, known: Known, read: "older" | "live" | "refresh"): boolean {
  if (line.decision !== known.detail?.decision?.decision_id || known.newer) {
    return true;
  }
  const { state, opens } = decisionState(known);
  const hint = readerHint(known);
  const released = isReleased(known, line.decision);
  if (line.complete) {
    if (released ? pageReadRelease(known) : isDenied(known)) {
      return true;
    }
  } else if (released || hint?.viewer === "already_signed") {
    return true;
  } else if (insteadOfState(line) && line.state !== "sent") {
    // It is about one request, which a deny or anything else can have ended since.
    const lists = requestFacts(known, line.request)?.lists ?? [];
    if (line.state === "recorded" ? isOver(known, line.request) : missesDeny(known, lists)) {
      return true;
    }
  } else if (hasSignedPage(known)) {
    return true;
  }
  // Only getPR and explainHold can say more than the line. While a release is being
  // recorded they can't say who may sign: that is no news.
  const told = state !== "unknown" && !(state === "already_signed" && !hint?.viewer) && !(state === "released" && !pageReadRelease(known));
  if (line.state === "sent" || !told) {
    return false;
  }
  // The lines beside the state are about an attempt: they stay until the reader moves on.
  return insteadOfState(line) ? read !== "older" || opens === null : read === "refresh";
}
