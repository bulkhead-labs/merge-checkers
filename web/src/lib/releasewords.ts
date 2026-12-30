import type { ExplainHold, PRDetail, ReleaseAction, ReleaseRequest } from "../api/client";
import type { SignedFieldRow } from "../components/SignedFields";
import { checkContextFor } from "./checkname";
import { denyCount, isDenied, isOverruled, missesDeny, overruledIds } from "./denywords";
import { releasePanelState } from "./prwords";

export function formatExpiresUnix(unixSeconds: number): string {
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) {
    return String(unixSeconds);
  }
  return `${unixSeconds} (${date.toISOString().replace(".000Z", "Z")})`;
}

export function releaseActionRows(action: ReleaseAction): SignedFieldRow[] {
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
    { label: "nonce", value: action.nonce, mono: true },
    { label: "expires", value: formatExpiresUnix(action.expires), mono: true },
    // An ordinary release signs no such field.
    ...overruledIds(action).map((id) => ({ label: "overrules", value: id, mono: true })),
  ];
}

export function releaseApprovalNotice(updated: ReleaseRequest): string {
  if (updated.status === "released" || updated.quorum.satisfied) {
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

/** True when the request, or the page, shows that this person has signed. */
export function isSigned(
  request: ReleaseRequest,
  page: { detail: PRDetail; explain: ExplainHold | null; personId: string },
): boolean {
  return (
    hasSigned(request, page.personId) ||
    (page.detail.decision?.decision_id === request.action.decision &&
      releasePanelState(page.detail, page.explain).state === "already_signed")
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

/**
 * True when the request, or a decision the page read, shows that this was released.
 * A denied pull request isn't, although its record can say for a moment that it passes.
 */
export function isReleased(request: ReleaseRequest, detail: PRDetail): boolean {
  return (
    isComplete(request) ||
    (detail.decision?.decision_id === request.action.decision &&
      !isDenied(detail) &&
      (isOverruled(detail) || detail.decision.passes === true))
  );
}

/** True when enough people signed it, whatever happened to the pull request since. */
export function isComplete({ status, quorum }: ReleaseRequest): boolean {
  return status === "released" || quorum.satisfied;
}

export interface ReleaseBlock {
  tone: "good" | "warning";
  text: string;
  /** What to do about it while the confirmation is open. */
  advice?: string;
  /**
   * What the release panel makes of it once the confirmation is closed. "recorded"
   * and "stale" leave nothing to sign; after a "notice" the reader can start again.
   * Null when the page already says it: a new deny is on it, and can be overruled.
   */
  panel: "recorded" | "stale" | "notice" | null;
}

/**
 * Why this request can't be signed from the pull request page any more, or null.
 * The gate decides in any case; this keeps the page from offering a signature
 * that can't count, or that isn't for what is on screen. What was released comes
 * before what ran out, so no line says that nothing happened when something did.
 */
export function releaseBlock(
  request: ReleaseRequest,
  page: { changed: boolean; detail: PRDetail; explain: ExplainHold | null; personId: string },
): ReleaseBlock | null {
  const { quorum, status } = request;
  if (page.changed) {
    return {
      tone: "warning",
      text: "What your key would sign has changed.",
      advice: "Close this and start again.",
      panel: "notice",
    };
  }
  const pageMoved = !requestMatchesPage(request.action, page.detail);
  const movedOn = pageMoved || status === "superseded";
  // Whichever read saw it first, a deny that the request doesn't list ends it.
  const newDeny = missesDeny(request.action, page.detail);
  if (isComplete(request)) {
    const complete = `Release complete: ${quorum.approved_people} of ${quorum.required_people} people approved this exact action.`;
    if (!pageMoved && newDeny && isDenied(page.detail)) {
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
  if (!pageMoved && isReleased(request, page.detail)) {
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
  if (status === "expired") {
    return {
      tone: "warning",
      text: REQUEST_EXPIRED,
      advice: "Close this and start again.",
      panel: "notice",
    };
  }
  if (isSigned(request, page)) {
    return { tone: "good", text: "You've signed. Waiting for someone else.", panel: "recorded" };
  }
  return null;
}
