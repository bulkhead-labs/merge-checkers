import type { DenyView, ExplainHold, PRDetail, PRSummary, ReleaseAction } from "../api/client";

/**
 * What people's denies mean for a pull request, in words. Every screen looks here
 * before it looks at `passes` or `status`: the recorded decision follows a deny a
 * moment later, so those two can still say that a denied pull request passed.
 */
export type DenyState = DenyView["state"];

const SEVERITY: Record<DenyState, number> = { none: 0, below: 1, overruled: 2, stops: 3 };

const worse = (a: DenyView, b: DenyView): DenyView => (SEVERITY[b.state] > SEVERITY[a.state] ? b : a);

/** The deny state of a list row's decision. */
export function rowDenyState(item: PRSummary): DenyState {
  return item.decision?.deny_state ?? "none";
}

/**
 * The denies to show on the pull request page. The latest commit's and those of
 * the decision on screen differ just after a push; the worse of the two counts.
 */
export function pageDenies({ denies, decision }: PRDetail): DenyView {
  return decision ? worse(denies, decision.denies) : denies;
}

/** True when a deny stops the pull request, whatever its recorded decision says. */
export function isDenied(detail: PRDetail): boolean {
  return pageDenies(detail).state === "stops";
}

/** True when a release that overrules the denies released the decision on screen. */
export function isOverruled(detail: PRDetail): boolean {
  return !isDenied(detail) && detail.decision?.denies.state === "overruled";
}

const denyIds = (view: DenyView | undefined): Set<string> =>
  new Set(view?.items.map((item) => item.deny_id));

const hasAll = (ids: Set<string>, wanted: Set<string>): boolean =>
  [...wanted].every((id) => ids.has(id));

/**
 * explainHold's answer, when it is about the decision on screen and knows every
 * deny the page knows. An older one can still say that the reader has signed a
 * request which a new deny replaced.
 */
export function currentHint(detail: PRDetail, explain: ExplainHold | null): ExplainHold | null {
  const { decision } = detail;
  return explain &&
    explain.decision_id === decision?.decision_id &&
    hasAll(denyIds(explain.denies), denyIds(decision.denies))
    ? explain
    : null;
}

/**
 * The pull request with the denies that only explainHold saw. The page reads both
 * at once, so either answer can be the newer one, and a deny is never taken back.
 */
export function withExplainedDenies(detail: PRDetail, explain: ExplainHold | null): PRDetail {
  const { decision } = detail;
  if (
    !explain?.denies ||
    explain.decision_id !== decision?.decision_id ||
    hasAll(denyIds(decision.denies), denyIds(explain.denies))
  ) {
    return detail;
  }
  const { denies } = explain;
  return {
    ...detail,
    denies: detail.current ? denies : detail.denies,
    decision: { ...decision, denies },
    history: detail.history.map((item) =>
      item.decision_id === decision.decision_id ? { ...item, deny_state: denies.state } : item,
    ),
  };
}

/** The ids of the denies that a release signs, from the signed action itself. */
export function overruledIds(action: ReleaseAction): string[] {
  return action.overrules ? action.overrules.split(",") : [];
}

/** True when the page knows a deny that the release doesn't list, so it can't be signed. */
export function missesDeny(action: ReleaseAction, detail: PRDetail): boolean {
  const listed = new Set(overruledIds(action));
  return ![detail.denies, detail.decision?.denies].every((view) => hasAll(listed, denyIds(view)));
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
