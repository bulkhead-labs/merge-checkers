import type { DenyView, ExplainHold, PRDetail, ReleaseRequest } from "../api/client";
import { overruledIds, type DenyState } from "./denywords";

/**
 * Everything the pull request page has been told about the release, from any answer.
 * Two answers can disagree, and the page can't always tell which one is newer. So they
 * are ordered by what only ever grows: denies, signatures, ended requests, finished
 * checks. Otherwise an answer is newer only when it was asked for after the other one
 * had arrived. Where neither helps, the answer that offers less wins.
 *
 * `learn` is the only way in. The release panel, the key confirmation, the sentence at
 * the top, the badge and the deny cards all read what it keeps, so they can't disagree.
 * It only decides what is offered: the gate decides what counts.
 */
export interface Known {
  /** Who is reading. */
  readonly personId: string;
  /** Counts what was learned. An answer's `asked` is the count when it was asked for. */
  readonly time: number;
  /** The pull request on screen. */
  readonly detail: PRDetail | null;
  /** The latest explainHold of the page; null when that failed. */
  readonly hint: { readonly explain: ExplainHold; readonly at: number } | null;
  /** When an attempt last failed: an older hint no longer says that the reader can sign. */
  readonly doubt: number;
  /** A decision that explainHold named and getPR doesn't have yet. */
  readonly newer: string | null;
  readonly decisions: Readonly<Record<string, DecisionFacts>>;
  readonly requests: Readonly<Record<string, RequestFacts>>;
}

export type DenyItem = DenyView["items"][number];

interface DecisionFacts {
  /** Every deny that any answer named, by id. */
  readonly denies: readonly DenyItem[];
  /** The DenyView that knows most of them. */
  readonly view: { state: DenyState; needed: number; ids: readonly string[]; at: number } | null;
  /** A release counted. `knew`: the denies that the answers saying so knew. */
  readonly released: {
    knew: readonly string[];
    overruled: readonly string[];
    /** A read of the page says so too, not only a request. */
    page: boolean;
    at: number;
  } | null;
  /**
   * The newest answer that says that no release counts, and the denies it knew.
   * `unnamed`: a deny that isn't among them undid the release. `stops`: a deny stops it.
   */
  readonly unreleased: { ids: readonly string[]; unnamed: boolean; stops: boolean; at: number } | null;
  readonly finished: boolean;
  /** When explainHold said that it needs a release and can't have one now. */
  readonly noRelease: number | null;
  /** When the gate refused to start a release. */
  readonly startRefused: number | null;
}

interface RequestFacts {
  readonly decision: string;
  /** The denies that it names. */
  readonly lists: readonly string[];
  /** When the page first knew of it, and of the reader's signature on it. */
  readonly first: number;
  readonly signed: number | null;
  readonly complete: boolean;
  /** It never comes back. "gone": only explainHold shows it, so the reason isn't known. */
  readonly ended: "expired" | "superseded" | "gone" | null;
  /** The gate refused the reader's signature with a 409. */
  readonly refused: boolean;
}

export type Answer =
  /** One read of the page. `explain` is null when explainHold failed. */
  | { kind: "page"; detail: PRDetail; explain: ExplainHold | null }
  /** An explainHold on its own. `reason`: looked up for the reason of a refusal. */
  | { kind: "explain"; explain: ExplainHold; reason: boolean }
  | { kind: "request"; request: ReleaseRequest }
  /** A 409 to a signature, and one to a start. */
  | { kind: "signature refused"; request: ReleaseRequest }
  | { kind: "start refused"; decision: string }
  /** An attempt failed, or a read did as the confirmation closed. */
  | { kind: "doubt" };

const NO_FACTS: DecisionFacts = {
  denies: [],
  view: null,
  released: null,
  unreleased: null,
  finished: false,
  noRelease: null,
  startRefused: null,
};

export function nothingKnown(personId: string): Known {
  return { personId, time: 0, detail: null, hint: null, doubt: 0, newer: null, decisions: {}, requests: {} };
}

/** What a good Refresh starts from: only what belongs to a request stays. */
export function startOver({ personId, time, requests }: Known): Known {
  return { ...nothingKnown(personId), time, requests };
}

/** One read of the page on its own. */
export function knownFrom(detail: PRDetail, explain: ExplainHold | null, personId = ""): Known {
  return learn(nothingKnown(personId), { kind: "page", detail, explain }, 0);
}

const has = (ids: readonly string[], wanted: readonly string[]): boolean =>
  wanted.every((id) => ids.includes(id));
const both = (a: readonly string[], b: readonly string[]): string[] => [...new Set([...a, ...b])];
const idsOf = (items: readonly { deny_id: string }[]): string[] => items.map((item) => item.deny_id);

// ---- Learning ----

export function learn(known: Known, answer: Answer, asked: number): Known {
  const at = known.time + 1;
  const next: Known = { ...known, time: at };
  switch (answer.kind) {
    case "page": {
      const read = learnDetail(next, answer.detail, asked);
      return answer.explain
        ? learnExplain({ ...read, hint: { explain: answer.explain, at } }, answer.explain, asked)
        : { ...read, hint: null };
    }
    case "explain":
      return learnExplain(
        answer.reason ? next : { ...next, hint: { explain: answer.explain, at } },
        answer.explain,
        asked,
      );
    case "request":
      return learnRequest(next, answer.request, asked);
    case "signature refused":
      return changeRequest(next, answer.request, { refused: true });
    case "start refused":
      return changeDecision(next, answer.decision, (facts) => ({ ...facts, startRefused: at }));
    case "doubt":
      return { ...next, doubt: at };
  }
}

function changeDecision(known: Known, id: string, change: (facts: DecisionFacts) => DecisionFacts): Known {
  return { ...known, decisions: { ...known.decisions, [id]: change(factsOf(known, id)) } };
}

function changeRequest(known: Known, request: ReleaseRequest, change: Partial<RequestFacts>): Known {
  const { release_request_id: id, action } = request;
  const before: RequestFacts = known.requests[id] ?? {
    decision: action.decision,
    lists: overruledIds(action),
    first: known.time,
    signed: null,
    complete: false,
    ended: null,
    refused: false,
  };
  return { ...known, requests: { ...known.requests, [id]: { ...before, ...change } } };
}

function withDenies(facts: DecisionFacts, items: readonly DenyItem[]): DecisionFacts {
  const denies = new Map(facts.denies.map((deny) => [deny.deny_id, deny]));
  for (const item of items) {
    denies.set(item.deny_id, {
      ...item,
      overruled: item.overruled || (denies.get(item.deny_id)?.overruled ?? false),
    });
  }
  return { ...facts, denies: [...denies.values()] };
}

/** Takes in one DenyView: every deny in it counts, its state only when it isn't an older one. */
function learnDenies(facts: DecisionFacts, view: DenyView, asked: number, at: number): DecisionFacts {
  const ids = idsOf(view.items);
  const old = facts.view;
  const newer =
    !old ||
    !has(old.ids, ids) ||
    // The same denies: a release grows, so "overruled" is newer unless this was asked for later.
    (has(ids, old.ids) && (asked >= old.at || view.state === "overruled"));
  const next: DecisionFacts = {
    ...withDenies(facts, view.items),
    view: newer ? { state: view.state, needed: view.needed, ids, at } : old,
  };
  return view.state === "stops" ? notReleased(next, { ids, unnamed: false, stops: true }, asked, at) : next;
}

/** An answer says that a release counted. It is an older one when it lacks a deny that undid that. */
function released(
  facts: DecisionFacts,
  claim: { knew: readonly string[]; overruled: readonly string[]; page: boolean },
  asked: number,
  at: number,
): DecisionFacts {
  const { released: before, unreleased } = facts;
  const newer =
    !unreleased ||
    asked >= unreleased.at ||
    (unreleased.unnamed ? !has(unreleased.ids, claim.overruled) : has(claim.knew, unreleased.ids));
  return newer
    ? {
        ...facts,
        unreleased: null,
        released: {
          knew: both(before?.knew ?? [], claim.knew),
          overruled: both(before?.overruled ?? [], claim.overruled),
          page: claim.page || (before?.page ?? false),
          at,
        },
      }
    : facts;
}

/** An answer says that no release counts. Only a deny undoes one, or an answer asked for later. */
function notReleased(
  facts: DecisionFacts,
  claim: { ids: readonly string[]; unnamed: boolean; stops: boolean },
  asked: number,
  at: number,
): DecisionFacts {
  const { released: before, unreleased } = facts;
  const newer = before
    ? asked >= before.at ||
      // Another release that overrules more than this request may have counted since.
      (claim.unnamed ? has(claim.ids, before.overruled) : !has(before.knew, claim.ids))
    : !unreleased ||
      asked >= unreleased.at ||
      (claim.unnamed ? has(claim.ids, unreleased.ids) : !has(unreleased.ids, claim.ids));
  return newer ? { ...facts, released: null, unreleased: { ...claim, at } } : facts;
}

function learnDetail(known: Known, detail: PRDetail, asked: number): Known {
  const { decision, history: decisions, current } = detail;
  const seen = [decision?.decision_id, ...decisions.map((item) => item.decision_id)];
  const next = { ...known, detail, newer: seen.includes(known.newer ?? undefined) ? null : known.newer };
  if (!decision) {
    return next;
  }
  const at = known.time;
  return changeDecision(next, decision.decision_id, (before) => {
    let facts = learnDenies(before, decision.denies, asked, at);
    if (current) {
      facts = learnDenies(facts, detail.denies, asked, at);
    }
    if (recordSaysReleased(detail)) {
      facts = released(facts, releaseIn(decision.denies), asked, at);
    }
    return {
      ...facts,
      finished: facts.finished || (decision.recorded_seq !== null && decision.status !== "deciding"),
      noRelease: decision.passes === true && asked >= (facts.noRelease ?? 0) ? null : facts.noRelease,
      startRefused: decision.denies.state === "stops" && asked >= (facts.startRefused ?? 0) ? null : facts.startRefused,
    };
  });
}

const releaseIn = ({ items }: DenyView) => ({
  knew: idsOf(items),
  overruled: idsOf(items.filter((item) => item.overruled)),
  page: true,
});

/** Whether getPR itself says that a release let the decision through. */
function recordSaysReleased({ decision }: PRDetail): boolean {
  return (
    decision !== null &&
    decision.denies.state !== "stops" &&
    (decision.denies.state === "overruled" ||
      ((decision.status === "held" || decision.status === "pending") && decision.passes === true))
  );
}

/** The request that explainHold is about: the open one of its decision. */
function openRequest({ release }: ExplainHold): string | null {
  return release.approve_url?.split("/").pop() ?? null;
}

function learnExplain(known: Known, explain: ExplainHold, asked: number): Known {
  const { decision_id: id, denies, outcome, passes, viewer } = explain;
  const at = known.time;
  const ids = idsOf(denies.items);
  let next = changeDecision(known, id, (before) => {
    let facts = learnDenies(before, denies, asked, at);
    if (denies.state === "overruled" || (passes && (outcome === "held" || outcome === "pending"))) {
      facts = released(facts, releaseIn(denies), asked, at);
    } else if (viewer) {
      // The gate names who can sign only while no release counts.
      facts = notReleased(facts, { ids, unnamed: false, stops: denies.state === "stops" }, asked, at);
    }
    const waits = explain.requires_person && !explain.release.allowed;
    return {
      ...facts,
      finished: facts.finished || outcome !== "deciding",
      noRelease: waits ? at : asked >= (facts.noRelease ?? 0) ? null : facts.noRelease,
      startRefused: viewer && asked >= (facts.startRefused ?? 0) ? null : facts.startRefused,
    };
  });
  const { detail } = known;
  if (detail) {
    const { decision, history: decisions } = detail;
    if (id !== decision?.decision_id && !decisions.some((item) => item.decision_id === id)) {
      next = { ...next, newer: id };
    }
  }
  if (!viewer) {
    return next;
  }
  const open = openRequest(explain);
  const requests = { ...next.requests };
  for (const [other, request] of Object.entries(requests)) {
    // A decision has one open request at most, so any other one that was known by then is over.
    const replaced = other !== open && asked >= request.first;
    const signable = viewer === "can_sign" && request.signed !== null && asked >= request.signed;
    if (request.decision === id && !request.ended && (replaced || signable)) {
      requests[other] = { ...request, ended: "gone" };
    }
  }
  if (open && viewer === "already_signed") {
    const request = requests[open];
    requests[open] = request
      ? { ...request, signed: request.signed ?? at }
      : { decision: id, lists: ids, first: at, signed: at, complete: false, ended: null, refused: false };
  }
  return { ...next, requests };
}

function learnRequest(known: Known, request: ReleaseRequest, asked: number): Known {
  const { release_request_id: id, action, status, quorum, approvals } = request;
  const at = known.time;
  const before = known.requests[id];
  const complete = isComplete(request);
  const lists = overruledIds(action);
  const signed = approvals.some((approval) => approval.person_id === known.personId);
  let next = changeRequest(known, request, {
    lists,
    complete,
    signed: before?.signed ?? (signed ? at : null),
    ended: before?.ended ?? (status === "expired" || status === "superseded" ? status : null),
  });
  if (status === "open" && !next.requests[id]!.ended) {
    // Of two open requests one is over. A new one is taken for the newer.
    const requests = { ...next.requests };
    for (const [other, one] of Object.entries(requests)) {
      if (other !== id && one.decision === action.decision && !one.ended && (!before || asked >= one.first)) {
        requests[other] = { ...one, ended: "gone" };
      }
    }
    next = { ...next, requests };
  }
  return changeDecision(next, action.decision, (old) => {
    const facts = {
      ...withDenies(old, request.overrules.map((deny) => ({ ...deny, overruled: complete }))),
      finished: true,
    };
    if (complete) {
      return released(facts, { knew: lists, overruled: lists, page: false }, asked, at);
    }
    if (quorum.approved_people >= quorum.required_people) {
      // Enough people signed it and it doesn't count: only a deny does that.
      return notReleased(facts, { ids: lists, unnamed: true, stops: true }, asked, at);
    }
    if (status !== "open") {
      return facts;
    }
    // It doesn't say whether its denies stop the decision, except when one undid a release.
    const stopped = facts.released ? !has(facts.released.knew, lists) : (facts.unreleased?.stops ?? false);
    return notReleased(facts, { ids: lists, unnamed: false, stops: stopped }, asked, at);
  });
}

// ---- What is known ----

function factsOf(known: Known, id: string | null | undefined): DecisionFacts {
  return (id ? known.decisions[id] : undefined) ?? NO_FACTS;
}

/** What is known about the decision on screen. */
function shown(known: Known): DecisionFacts {
  return factsOf(known, known.detail?.decision?.decision_id);
}

function stops({ released, unreleased, view }: DecisionFacts): boolean {
  return !released && (unreleased?.stops || view?.state === "stops");
}

function overrules({ released, view }: DecisionFacts): boolean {
  return released !== null && (view?.state === "overruled" || view?.state === "stops");
}

/** The deny state of the decision on screen alone, without a newer commit's. */
export function decisionDenyState(known: Known): DenyState {
  const facts = shown(known);
  return stops(facts) ? "stops" : overrules(facts) ? "overruled" : (facts.view?.state ?? "none");
}

/** Every deny that the page knows of, oldest first. */
function allDenies(known: Known): DenyItem[] {
  const byId = new Map<string, DenyItem>();
  for (const item of [
    ...shown(known).denies,
    ...(known.detail?.denies.items ?? []),
    ...factsOf(known, known.newer).denies,
  ]) {
    if (!byId.has(item.deny_id)) {
      byId.set(item.deny_id, item);
    }
  }
  return [...byId.values()].sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
}

/**
 * True when a deny stops the pull request, whatever its recorded decision says. Denies
 * on a newer commit count too, because they stop what would merge.
 */
export function isDenied(known: Known): boolean {
  const { detail, newer } = known;
  if (newer) {
    return stops(factsOf(known, newer));
  }
  const latest = detail && !(detail.current && detail.decision) ? detail.denies.state : "none";
  return stops(shown(known)) || latest === "stops";
}

/** The denies to show on the pull request page, and how many people made them. */
export function pageDenies(known: Known): DenyView {
  const items = allDenies(known);
  const { view, released } = shown(known);
  const own = decisionDenyState(known);
  return {
    // Without a stop on the newest decision, what stopped this one is in the past.
    state: isDenied(known) ? "stops" : own === "stops" ? "below" : own,
    needed: view?.needed ?? known.detail?.denies.needed ?? 0,
    people: new Set(items.map((item) => item.person_id)).size,
    items: items.map((item) => ({ ...item, overruled: item.overruled && released !== null })),
  };
}

/** True when a deny undid the release and no answer has named that deny yet. */
export function isUndone(known: Known): boolean {
  const { unreleased } = shown(known);
  return Boolean(unreleased?.unnamed) && !missesDeny(known, unreleased!.ids);
}

/** True when a release of this decision counts, whoever said so first. */
export function isReleased(known: Known, decision: string): boolean {
  return factsOf(known, decision).released !== null;
}

/**
 * Whether the page can say "Released" about the decision on screen. A release that isn't
 * on the record yet never will be once there is a newer commit, base or policy.
 */
export function showsReleased(known: Known): boolean {
  const { detail } = known;
  const { decision } = detail ?? {};
  return (
    Boolean(detail && decision) &&
    shown(known).released !== null &&
    !isDenied(known) &&
    (recordSaysReleased(detail!) ||
      (detail!.current && (!recordFinished(detail!) || (decision!.complete && decision!.valid))))
  );
}

/** True when a read of the page itself says that it was released. */
export function pageReadRelease(known: Known): boolean {
  return shown(known).released?.page ?? false;
}

function recordFinished({ decision }: PRDetail): boolean {
  return decision !== null && decision.recorded_seq !== null && decision.status !== "deciding";
}

/** "checking": as far as the page knows. "finished": they are done, but getPR is from before that. */
export function checksState(known: Known): "checking" | "finished" | "recorded" {
  return known.detail && recordFinished(known.detail)
    ? "recorded"
    : shown(known).finished
      ? "finished"
      : "checking";
}

/** True when it needs a release and the gate takes none for this decision now. */
export function noReleaseNow(known: Known): boolean {
  return shown(known).noRelease !== null;
}

/** True when the gate refused to start a release and nothing since says that one can. */
export function startWasRefused(known: Known): boolean {
  return shown(known).startRefused !== null;
}

/** True when nothing about the decision on screen can be released any more. */
export function isPast(known: Known): boolean {
  return known.newer !== null || noReleaseNow(known) || known.detail?.current !== true;
}

/** The latest explainHold, when it is about the decision on screen and knows every known deny. */
export function currentHint(known: Known): ExplainHold | null {
  const { hint, detail } = known;
  return hint &&
    hint.explain.decision_id === detail?.decision?.decision_id &&
    has(idsOf(hint.explain.denies.items), idsOf(allDenies(known)))
    ? hint.explain
    : null;
}

/** `currentHint`, when nothing since says otherwise about the reader. */
export function readerHint(known: Known): ExplainHold | null {
  const explain = currentHint(known);
  const open = explain && openRequest(explain);
  const outdated =
    (explain?.viewer === "can_sign" && known.hint!.at < known.doubt) ||
    (explain?.viewer === "already_signed" && open !== null && isOver(known, open));
  return outdated ? null : explain;
}

/** True when a request can't be signed any more. Nothing brings it back. */
export function isOver(known: Known, id: string): boolean {
  const request = known.requests[id];
  return (
    request !== undefined &&
    (request.ended !== null ||
      (missesDeny(known, request.lists) && (!request.complete || stops(factsOf(known, request.decision)))))
  );
}

/** What is known about one request, or null. */
export function requestFacts(known: Known, id: string): RequestFacts | null {
  return known.requests[id] ?? null;
}

/** True when the page knows a deny that a request doesn't list. */
export function missesDeny(known: Known, lists: readonly string[]): boolean {
  return !has(lists, idsOf(allDenies(known)));
}

/** True when the reader's signature waits on a request for the decision on screen. */
export function hasSignedPage(known: Known): boolean {
  const id = known.detail?.decision?.decision_id;
  return Object.entries(known.requests).some(
    ([request, facts]) => facts.decision === id && facts.signed !== null && !facts.complete && !isOver(known, request),
  );
}

/** True when enough people signed it, whatever happened to the pull request since. */
export function isComplete({ status, quorum }: ReleaseRequest): boolean {
  return status === "released" || quorum.satisfied;
}
