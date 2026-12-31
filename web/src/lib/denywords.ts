import type { DenyView, PRSummary, ReleaseAction } from "../api/client";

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
