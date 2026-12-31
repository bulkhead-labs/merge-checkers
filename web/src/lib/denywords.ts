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

/** "Denied by a person." or "Denied by 2 people." */
export function deniedBy(view: DenyView): string {
  return `Denied by ${view.people > 1 ? `${view.people} people` : "a person"}.`;
}

/** "the deny" or "the denies", for a release that overrules them all. */
export function theDenies(view: DenyView): string {
  return view.items.length > 1 ? "the denies" : "the deny";
}

/** "1 deny" or "2 denies". */
export function denyCount(count: number): string {
  return `${count} ${count === 1 ? "deny" : "denies"}`;
}

export const REASON_HIDDEN = "The reason for a deny has hidden or direction-changing characters.";
