/**
 * The kinds of reader that the random walks cover, by what the server lets them do,
 * and the words that claim a reader may do something. Written from the server's code:
 * CheckApprover (internal/proposals/approver.go), signerRefusals and releaseViewer
 * (internal/api/explain.go, internal/engine/release.go), loadDenyStanding and
 * viewerDeny (internal/api/deny.go), loadRejectable (internal/api/reject.go) with
 * CheckRejecter (internal/proposals/reject.go), and CreateReleaseRequest (internal/api/release.go).
 *
 * This file imports nothing, and no page's words or code: a test's expectations must not
 * come from the page it checks.
 */

export type ReaderName =
  | "listed admin"
  | "unlisted admin"
  | "admin losing a key"
  | "admin losing their place"
  | "member"
  | "on release list"
  | "not on release list"
  | "worked on it"
  | "already denied";

export type ReaderPage = "change" | "pullRequest";

export interface May {
  approve: boolean;
  reject: boolean;
  start: boolean;
  release: boolean;
  deny: boolean;
}

/**
 * What each kind of reader may do. Only the page that defines a kind relies on its
 * fields for that page: CheckApprover takes only an effective admin, CheckRejecter refuses
 * one whose own key or place the change takes, and an error
 * from loadDenyStanding or releaseViewer names the reason for the pull request page.
 * Any verified session may start a release request.
 */
export const MAY: Record<ReaderName, May> = {
  "listed admin": { approve: true, reject: true, start: true, release: false, deny: false },
  "admin losing a key": { approve: true, reject: false, start: true, release: false, deny: false },
  "admin losing their place": { approve: true, reject: false, start: true, release: false, deny: false },
  "unlisted admin": { approve: false, reject: false, start: true, release: false, deny: false },
  member: { approve: false, reject: false, start: true, release: false, deny: false },
  "on release list": { approve: false, reject: false, start: true, release: true, deny: true },
  "not on release list": { approve: false, reject: false, start: true, release: false, deny: false },
  "worked on it": { approve: false, reject: false, start: true, release: false, deny: true },
  "already denied": { approve: false, reject: false, start: true, release: true, deny: false },
};

/** How a failure names the reader. */
export const READER_LABEL: Record<ReaderName, string> = {
  "listed admin": "an Admin whom the rules list",
  "unlisted admin": "an Admin whom the rules don't list",
  "admin losing a key": "an admin whose own key the change removes",
  "admin losing their place": "an admin whom the change leaves off the list",
  member: "a Member",
  "on release list": "a reader on the release list",
  "not on release list": "a reader who isn't on the release list",
  "worked on it": "a reader who worked on it",
  "already denied": "a reader who already denied it",
};

/** The approval page's readers, in the order its walks pick one by seed. */
export const CHANGE_READERS = ["member", "listed admin", "unlisted admin"] as const satisfies readonly ReaderName[];

/** Who a listed admin is for a change that takes something from them. */
export const LOSING = { key: "admin losing a key", place: "admin losing their place" } as const satisfies Record<string, ReaderName>;

/** The pull request page's readers. */
export const RELEASE_READERS = [
  "on release list",
  "not on release list",
  "worked on it",
  "already denied",
] as const satisfies readonly ReaderName[];

interface Claim {
  words: RegExp;
  needs: keyof May;
}

/** The first claim that matches says what the sentence asks of the reader. */
const CLAIMS: Record<ReaderPage, readonly Claim[]> = {
  change: [
    { words: /\byou (?:can|may|have to|need to|must)\b(?!'t)[^.]*\breject/i, needs: "reject" },
    { words: /\byour reject (?:counts|closes)/i, needs: "reject" },
    { words: /\byou (?:can|may)\b(?!'t)/i, needs: "approve" },
    { words: /\byour approval counts/i, needs: "approve" },
    { words: /(?<!an admin can )\b(?:create it when|start (?:it|one) with)/i, needs: "approve" },
    { words: /\buse New invite link/i, needs: "approve" },
  ],
  pullRequest: [
    { words: /\byou can still deny it\b/i, needs: "deny" },
    // The button, alone or beside the state's own button (side by side, one line).
    { words: /Deny$/, needs: "deny" },
    { words: /\byou (?:can|may)\b(?!'t)/i, needs: "release" },
    { words: /^Your decision$/, needs: "release" },
    { words: /\byou can be one of them\b/i, needs: "release" },
    { words: /\byou can overrule\b.*\brelease it\b/i, needs: "release" },
  ],
};

/**
 * Why `text` isn't true for `reader` on `page`, or null. What the reader may do comes
 * from MAY, never from the page under test.
 */
export function readerProblem(text: string, reader: ReaderName, page: ReaderPage): string | null {
  const claim = CLAIMS[page].find(({ words }) => words.test(text));
  if (!claim || MAY[reader][claim.needs]) {
    return null;
  }
  return `"${text}" isn't true for ${READER_LABEL[reader]}`;
}
