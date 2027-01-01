import type { DenyView, ExplainHold, PRDetail, ReleaseRequest } from "../api/client";
import { overruledIds, type DenyState } from "./denywords";

/**
 * Everything the pull request page has been told about the release, from any answer.
 * Two answers can disagree, and the page can't always tell which one is newer. So they
 * are ordered by what only ever grows: denies, signatures, requests that ran out or were
 * replaced by another one, finished checks. Everything else can be taken back: a policy,
 * a base or a commit can change and change back, and a request that was "superseded" is
 * then open again. There an answer is newer only when it was asked for after the other
 * one had arrived. Where neither helps, the answer that offers less wins, until a later
 * answer settles it.
 *
 * `learn` is the only way in. The state banner, the decision box, the key confirmation,
 * the badge and the deny cards all read what it keeps, so they can't disagree.
 * It only decides what is offered: the gate decides what counts.
 */
export interface Known {
  /** Who is reading. */
  readonly personId: string;
  /** Counts what was learned. An answer's `asked` is the count when it was asked for. */
  readonly time: number;
  /** The pull request on screen. */
  readonly detail: PRDetail | null;
  readonly detailAt: number;
  /** The latest explainHold of the page; null when that failed. */
  readonly hint: { readonly explain: ExplainHold; readonly at: number } | null;
  /** When an attempt last failed: an older hint no longer says that the reader can sign. */
  readonly doubt: number;
  /** The decision that explainHold named and that is newer than getPR's. */
  readonly newer: string | null;
  readonly newerAt: number;
  readonly decisions: Readonly<Record<string, DecisionFacts>>;
  readonly requests: Readonly<Record<string, RequestFacts>>;
  /** The reader's own denies that the gate recorded from this page. */
  readonly ownDenies: readonly DenyItem[];
}

/** `head_sha` is missing until a DenyView names the deny: a request only lists it. */
export type DenyItem = Omit<DenyView["items"][number], "head_sha"> & { head_sha?: string };

/** What a DenyView says, by all that the page knows. */
export type KnownDenies = Omit<DenyView, "items"> & { items: DenyItem[] };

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
    /** When the newest answer that said that it counts was asked for. */
    asked: number;
  } | null;
  /** The newest answer that says that no release counts, and the denies it knew. `stops`: a deny stops it. */
  readonly unreleased: { ids: readonly string[]; stops: boolean; at: number } | null;
  /**
   * The denies that a request lists which enough people signed and which doesn't count: a
   * deny that isn't among them undid it. That is final, for every release that overrules
   * no more than these. It says nothing about one that overrules more.
   */
  readonly spent: { ids: readonly string[]; at: number } | null;
  /** The gate has recorded a result. A check that has no verdict yet can still be running. */
  readonly finished: boolean;
  /** Every check that the policy asks, once an explainHold named them. */
  readonly checks: readonly string[] | null;
  /** The checks that any answer has a verdict from. A decision never loses one. */
  readonly answered: readonly string[];
  /** Every check has a verdict, whichever answer showed it. */
  readonly allIn: boolean;
  /** When the newest answer that shows that this is the current decision was asked for. */
  readonly current: number | null;
  /** When explainHold said that it needs a release and can't have one now. */
  readonly noRelease: number | null;
  /** When the gate refused to start a release. */
  readonly startRefused: number | null;
  /**
   * When an explainHold last allowed a release and named no open request, and the denies it
   * knew, until an answer that was asked for since shows an open one.
   */
  readonly noneOpen: { readonly ids: readonly string[]; readonly at: number } | null;
}

interface RequestFacts {
  readonly decision: string;
  /** The denies that it names. */
  readonly lists: readonly string[];
  /** When the gate made it; null while only explainHold has named it. */
  readonly created: string | null;
  /** When the page first knew of it, and of the reader's signature on it. */
  readonly first: number;
  readonly signed: number | null;
  readonly complete: boolean;
  /** Enough people signed it and it doesn't count, because of a deny. That is final. */
  readonly spent: boolean;
  /** It never comes back. "gone": another one replaced it, or the reason isn't known. */
  readonly ended: "expired" | "gone" | null;
  /**
   * When an answer said "superseded". The gate works that out at each read, from the policy
   * and the commit of that moment, so a later answer can say that it is open again.
   */
  readonly superseded: number | null;
  /** When the gate refused the reader's signature with a 409, until it is open again. */
  readonly refused: number | null;
  /**
   * When two answers disagreed on which request is open, or on whether the one that the reader
   * signed still is, and nothing told which is the newer answer. A later answer does.
   */
  readonly unsure: number | null;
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
  /** The gate recorded the reader's deny. It doesn't say what that did to the pull request. */
  | { kind: "deny recorded"; deny: DenyItem }
  /** An attempt failed, or a read did as the confirmation closed. */
  | { kind: "doubt" };

const NO_FACTS: DecisionFacts = {
  denies: [],
  view: null,
  released: null,
  unreleased: null,
  spent: null,
  finished: false,
  checks: null,
  answered: [],
  allIn: false,
  current: null,
  noRelease: null,
  startRefused: null,
  noneOpen: null,
};

export function nothingKnown(personId: string): Known {
  return {
    personId,
    time: 0,
    detail: null,
    detailAt: 0,
    hint: null,
    doubt: 0,
    newer: null,
    newerAt: 0,
    decisions: {},
    requests: {},
    ownDenies: [],
  };
}

/** What a good Refresh starts from: only what belongs to a request, and the reader's own denies, stay. */
export function startOver({ personId, time, requests, ownDenies }: Known): Known {
  return { ...nothingKnown(personId), time, requests, ownDenies };
}

/** One read of the page on its own. */
export function knownFrom(detail: PRDetail, explain: ExplainHold | null, personId = ""): Known {
  return learn(nothingKnown(personId), { kind: "page", detail, explain }, 0);
}

const has = (ids: readonly string[], wanted: readonly string[]): boolean =>
  wanted.every((id) => ids.includes(id));
const both = (a: readonly string[], b: readonly string[]): string[] => [...new Set([...a, ...b])];
/** Whether an answer asked for then is newer than what was learned at `at`, if anything was. */
const since = (asked: number, at: number | null | undefined): boolean => asked >= (at ?? 0);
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
      return changeRequest(next, answer.request, { refused: at });
    case "start refused":
      return changeDecision(next, answer.decision, (facts) => ({ ...facts, startRefused: at }));
    case "deny recorded":
      return { ...next, ownDenies: [...next.ownDenies, answer.deny] };
    case "doubt":
      return { ...next, doubt: at };
  }
}

function changeDecision(known: Known, id: string, change: (facts: DecisionFacts) => DecisionFacts): Known {
  return { ...known, decisions: { ...known.decisions, [id]: change(factsOf(known, id)) } };
}

const newRequest = (decision: string, lists: readonly string[], first: number): RequestFacts => ({
  decision,
  lists,
  created: null,
  first,
  signed: null,
  complete: false,
  spent: false,
  ended: null,
  superseded: null,
  refused: null,
  unsure: null,
});

function changeRequest(known: Known, request: ReleaseRequest, change: Partial<RequestFacts>): Known {
  const { release_request_id: id, action, created_at: created } = request;
  const before = known.requests[id] ?? newRequest(action.decision, overruledIds(action), known.time);
  return { ...known, requests: { ...known.requests, [id]: { ...before, created, ...change } } };
}

/** What an answer that says that a request is open takes back, when it was asked for since. */
function openAgain(request: RequestFacts, asked: number, canSign: boolean): RequestFacts {
  return {
    ...request,
    superseded: since(asked, request.superseded) ? null : request.superseded,
    unsure: since(asked, request.unsure) ? null : request.unsure,
    // It refused while the request was superseded, and takes the signature now.
    refused: canSign && since(asked, request.refused) ? null : request.refused,
  };
}

/**
 * Orders two requests for one decision. The gate makes a new one only when the last one ran
 * out or misses a deny, so the older one is over for good. True: `a` is the older one; null:
 * nothing tells.
 */
function isOlder(a: RequestFacts, b: RequestFacts): boolean | null {
  // Each lists every deny that there was when it was made.
  const [more, less] = [has(b.lists, a.lists), has(a.lists, b.lists)];
  if (more !== less) {
    return more;
  }
  const [one, other] = [Date.parse(a.created ?? ""), Date.parse(b.created ?? "")];
  return one < other ? true : one > other ? false : null;
}

/** True while the reader's signature on it waits for someone else, unless the request is over. */
const waitsSigned = ({ signed, ended, complete }: RequestFacts): boolean => signed !== null && !ended && !complete;

/**
 * Whether an answer that shows this request as open overlaps an explainHold that found none
 * open: it may have run out since. One that lists a deny which that explainHold didn't know is
 * newer. Only a request that the reader signed asks: the page would say that it still waits.
 */
function mayHaveRunOut(request: RequestFacts, { noneOpen }: DecisionFacts, asked: number): boolean {
  return waitsSigned(request) && noneOpen !== null && !since(asked, noneOpen.at) && has(noneOpen.ids, request.lists);
}

/** What an answer that shows that the decision is current takes back about a request that is over. */
function ranOut(request: RequestFacts, asked: number): RequestFacts {
  // The change that superseded it was taken back, so that isn't why it can't be signed. For one
  // that enough people signed it still says why the release doesn't count.
  const superseded = !request.complete && since(asked, request.superseded) ? null : request.superseded;
  return { ...request, ended: request.ended ?? "gone", superseded };
}

function withDenies(facts: DecisionFacts, items: readonly DenyItem[]): DecisionFacts {
  const denies = new Map(facts.denies.map((deny) => [deny.deny_id, deny]));
  for (const item of items) {
    denies.set(item.deny_id, {
      ...denies.get(item.deny_id),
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
  return view.state === "stops" ? notReleased(next, { ids, stops: true }, asked, at) : next;
}

/** An answer says that a release counted. It is an older one when it lacks a deny that undid that. */
function released(
  facts: DecisionFacts,
  claim: { knew: readonly string[]; overruled: readonly string[]; page: boolean },
  asked: number,
  at: number,
): DecisionFacts {
  const { released: before, unreleased, spent } = facts;
  const newer =
    (!unreleased || since(asked, unreleased.at) || has(claim.knew, unreleased.ids)) &&
    (!spent || since(asked, spent.at) || !has(spent.ids, claim.overruled));
  return newer
    ? {
        ...facts,
        unreleased: null,
        released: {
          knew: both(before?.knew ?? [], claim.knew),
          overruled: both(before?.overruled ?? [], claim.overruled),
          page: claim.page || (before?.page ?? false),
          at,
          asked: Math.max(before?.asked ?? 0, asked),
        },
      }
    : facts;
}

/** An answer says that no release counts. Only a deny undoes one, or an answer asked for later. */
function notReleased(
  facts: DecisionFacts,
  claim: { ids: readonly string[]; stops: boolean },
  asked: number,
  at: number,
): DecisionFacts {
  const { released: before, unreleased } = facts;
  const newer = before
    ? since(asked, before.at) || !has(before.knew, claim.ids)
    : !unreleased || since(asked, unreleased.at) || !has(unreleased.ids, claim.ids);
  return newer ? { ...facts, released: null, unreleased: { ...claim, at } } : facts;
}

/**
 * Enough people signed a request with this list and it doesn't count: only a deny does that.
 * However late that was read, it says nothing about a release that overrules more.
 */
function releaseUndone(facts: DecisionFacts, ids: readonly string[], at: number): DecisionFacts {
  const { released: before, spent } = facts;
  return {
    ...facts,
    released: before && has(ids, before.overruled) ? null : before,
    spent: spent && has(spent.ids, ids) ? spent : { ids, at },
  };
}

/** Takes in which checks have a verdict. `all`: the answer says that every one has. */
function learnChecks(
  facts: DecisionFacts,
  { checks, answered, all }: { checks: readonly string[] | null; answered: readonly string[]; all: boolean },
): DecisionFacts {
  const next = { ...facts, checks: checks ?? facts.checks, answered: both(facts.answered, answered) };
  return { ...next, allIn: facts.allIn || all || (next.checks !== null && has(next.answered, next.checks)) };
}

function learnDetail(known: Known, detail: PRDetail, asked: number): Known {
  const { decision, history: decisions, current } = detail;
  const seen = [decision?.decision_id, ...decisions.map((item) => item.decision_id)];
  const caughtUp = seen.includes(known.newer ?? undefined) || since(asked, known.newerAt);
  const next = { ...known, detail, detailAt: known.time, newer: caughtUp ? null : known.newer };
  if (!decision) {
    return next;
  }
  const at = known.time;
  return changeDecision(next, decision.decision_id, (before) => {
    let facts = learnDenies(before, decision.denies, asked, at);
    if (current) {
      facts = learnDenies(facts, detail.denies, asked, at);
    }
    facts = learnChecks(facts, {
      checks: null,
      answered: decision.verdicts.map(({ check }) => check),
      all: decision.complete,
    });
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
  // The gate allows a release only while the decision is the current one and none counts.
  const { allowed } = explain.release;
  const at = known.time;
  const ids = idsOf(denies.items);
  const open = allowed ? openRequest(explain) : null;
  const next = changeDecision(known, id, (before) => {
    let facts = learnDenies(before, denies, asked, at);
    if (denies.state === "overruled" || (passes && (outcome === "held" || outcome === "pending"))) {
      facts = released(facts, releaseIn(denies), asked, at);
    } else if (allowed) {
      facts = notReleased(facts, { ids, stops: denies.state === "stops" }, asked, at);
    }
    const answered = explain.reasons.map((reason) => reason.check_id);
    const checks = both(answered, explain.pending_checks);
    // Without a recorded result an empty list can also mean that nothing is known yet.
    facts = learnChecks(facts, {
      checks: checks.length > 0 || outcome !== "deciding" ? checks : null,
      answered,
      all: allowed,
    });
    const waits = explain.requires_person && !allowed;
    return {
      ...facts,
      finished: facts.finished || outcome !== "deciding",
      current: allowed ? Math.max(facts.current ?? 0, asked) : facts.current,
      noRelease: waits ? at : since(asked, facts.noRelease) ? null : facts.noRelease,
      startRefused: allowed && since(asked, facts.startRefused) ? null : facts.startRefused,
      noneOpen: learnNoneOpen(facts.noneOpen, allowed ? { ids, open: open !== null } : null, asked, at),
    };
  });
  const named = learnNewer(next, id, asked);
  if (!allowed) {
    return named;
  }
  const requests = { ...named.requests };
  if (open) {
    const request = openAgain(requests[open] ?? newRequest(id, ids, at), asked, viewer === "can_sign");
    const signed = viewer === "can_sign" && since(asked, request.signed) ? null : request.signed;
    const mine = { ...request, signed: signed ?? (viewer === "already_signed" ? at : null) };
    requests[open] = mayHaveRunOut(mine, factsOf(named, id), asked) ? { ...mine, unsure: at } : mine;
  }
  for (const [other, request] of Object.entries(requests)) {
    if (request.decision !== id || other === open) {
      continue;
    }
    // The decision is current, so one that isn't open now ran out or was replaced.
    if (request.ended || since(asked, request.first) || (open && isOlder(request, requests[open]!))) {
      requests[other] = ranOut(request, asked);
    } else if (!open) {
      if (mayHaveRunOut(request, factsOf(named, id), asked)) {
        requests[other] = { ...request, unsure: at };
      }
    } else if (isOlder(request, requests[open]!) === null && !requests[open]!.ended) {
      requests[other] = { ...request, unsure: at };
      requests[open] = { ...requests[open]!, unsure: at };
    }
  }
  return { ...named, requests };
}

/** `explain`: what an explainHold that allows a release says; null for one that doesn't. */
function learnNoneOpen(
  before: DecisionFacts["noneOpen"],
  explain: { ids: readonly string[]; open: boolean } | null,
  asked: number,
  at: number,
): DecisionFacts["noneOpen"] {
  if (!explain) {
    return before;
  }
  if (explain.open) {
    return since(asked, before?.at) ? null : before;
  }
  // One that misses a deny is from before the other.
  return before && !has(explain.ids, before.ids) ? before : { ids: explain.ids, at };
}

/**
 * explainHold is about the pull request's latest decision. One that isn't in getPR's history
 * is a newer one. One that is in it is older, unless this was asked for since: the gate goes
 * back to an old decision when its policy is installed again.
 */
function learnNewer(known: Known, id: string, asked: number): Known {
  const { detail, detailAt, newer, newerAt, time: at } = known;
  if (!detail) {
    return known;
  }
  const { decision, history: decisions } = detail;
  if (id === decision?.decision_id) {
    return newer && since(asked, newerAt) ? { ...known, newer: null } : known;
  }
  const listed = decisions.some((item) => item.decision_id === id);
  return !listed || since(asked, detailAt) ? { ...known, newer: id, newerAt: at } : known;
}

function learnRequest(known: Known, request: ReleaseRequest, asked: number): Known {
  const { release_request_id: id, action, status, quorum, approvals } = request;
  const at = known.time;
  const before = known.requests[id];
  const complete = isComplete(request);
  const enough = quorum.approved_people >= quorum.required_people;
  const spent = (before?.spent ?? false) || (enough && !complete);
  const lists = overruledIds(action);
  const signed = approvals.some((approval) => approval.person_id === known.personId);
  const learned = changeRequest(known, request, {
    lists,
    // It only grows until a deny undoes it, so fewer signatures are an older answer.
    complete: !spent && (complete || (before?.complete ?? false)),
    spent,
    signed: before?.signed ?? (signed ? at : null),
    ended: before?.ended ?? (status === "expired" ? status : null),
    superseded: status === "superseded" ? at : (before?.superseded ?? null),
  });
  const next = orderRequests(learned, id, status, asked, !signed);
  return changeDecision(next, action.decision, (old) => {
    const facts = {
      ...withDenies(old, request.overrules.map((deny) => ({ ...deny, overruled: complete }))),
      finished: true,
      // The gate makes a request only once every check has a verdict.
      allIn: true,
      // The gate says so only about the current decision.
      current: status === "open" || status === "released" ? Math.max(old.current ?? 0, asked) : old.current,
    };
    if (complete) {
      return released(facts, { knew: lists, overruled: lists, page: false }, asked, at);
    }
    if (enough) {
      return releaseUndone(facts, lists, at);
    }
    if (status !== "open") {
      return facts;
    }
    // It doesn't say whether its denies stop the decision, except when one undid a release.
    const stopped = facts.released ? !has(facts.released.knew, lists) : (facts.unreleased?.stops ?? false);
    // The gate has an open request only while a release can start.
    const allowed = {
      ...facts,
      noRelease: since(asked, facts.noRelease) ? null : facts.noRelease,
      startRefused: since(asked, facts.startRefused) ? null : facts.startRefused,
      noneOpen: since(asked, facts.noneOpen?.at) ? null : facts.noneOpen,
    };
    return notReleased(allowed, { ids: lists, stops: stopped }, asked, at);
  });
}

/** Works out which requests for one decision are over, now that the page has read this one. */
function orderRequests(
  known: Known,
  id: string,
  status: ReleaseRequest["status"],
  asked: number,
  canSign: boolean,
): Known {
  const open = status === "open";
  const requests = { ...known.requests };
  let mine = requests[id]!;
  if (status !== "superseded") {
    mine = { ...mine, superseded: since(asked, mine.superseded) ? null : mine.superseded };
  }
  if (open) {
    mine = openAgain(mine, asked, canSign);
    if (mayHaveRunOut(mine, factsOf(known, mine.decision), asked)) {
      mine = { ...mine, unsure: known.time };
    }
  }
  for (const [other, one] of Object.entries(requests)) {
    if (other === id || one.decision !== mine.decision) {
      continue;
    }
    // Only the newest is ever open, so this one is the newer of two that were known by then.
    const older = (open && since(asked, one.first)) || isOlder(one, mine);
    if (older) {
      requests[other] = status === "superseded" ? { ...one, ended: one.ended ?? "gone" } : ranOut(one, asked);
    } else if (older === false) {
      mine = { ...mine, ended: mine.ended ?? "gone" };
    } else if (!one.ended && !mine.ended) {
      // The answer may be from before the other one was made, or that one ran out since.
      mine = { ...mine, unsure: known.time };
      requests[other] = { ...one, unsure: known.time };
    }
  }
  requests[id] = mine;
  return { ...known, requests };
}

// ---- What is known ----

function factsOf(known: Known, id: string | null | undefined): DecisionFacts {
  return (id ? known.decisions[id] : undefined) ?? NO_FACTS;
}

/** What is known about the decision on screen. */
function shown(known: Known): DecisionFacts {
  return factsOf(known, known.detail?.decision?.decision_id);
}

function stops({ released, unreleased, spent, view }: DecisionFacts): boolean {
  return !released && (Boolean(unreleased?.stops) || spent !== null || view?.state === "stops");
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
    ...known.ownDenies,
  ]) {
    const seen = byId.get(item.deny_id);
    byId.set(item.deny_id, seen ? { ...seen, head_sha: seen.head_sha ?? item.head_sha } : item);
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
  const latest = detail && !(isCurrent(known) && detail.decision) ? detail.denies.state : "none";
  return stops(shown(known)) || latest === "stops";
}

/** Whether the decision on screen is the pull request's current one: a change can be taken back since getPR. */
export function isCurrent(known: Known): boolean {
  const { current } = shown(known);
  return known.detail?.current === true || (current !== null && current >= known.detailAt);
}

/** The denies to show on the pull request page, and how many people made them. */
export function pageDenies(known: Known): KnownDenies {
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

/** True when a DenyView for what is on screen names this deny, so the page can say what it did. */
export function namesDeny(known: Known, id: string): boolean {
  return allDenies(known).some((deny) => deny.deny_id === id && deny.head_sha !== undefined);
}

/**
 * True while the gate has recorded a deny by the reader and no DenyView names it. An answer
 * without it is an older one, whenever it was asked for: a deny never goes away. Until one
 * names it, nothing on the page can say whether the pull request passes or is denied.
 */
export function denyNotRead(known: Known): boolean {
  return known.ownDenies.some((deny) => !namesDeny(known, deny.deny_id));
}

/**
 * The denies that no release overrules now. A release covers one commit and a deny covers them
 * all, so on a newer version every deny stands again, also the ones that a release of the
 * decision on screen overruled.
 */
export function standingDenies(known: Known): KnownDenies["items"] {
  const newer = known.newer !== null || noReleaseNow(known) || !isCurrent(known);
  return pageDenies(known).items.filter((deny) => newer || !deny.overruled);
}

/** True when the page knows a standing deny of this pull request by the reader. */
export function readerDenied(known: Known): boolean {
  return standingDenies(known).some((deny) => deny.person_id === known.personId && deny.pr === known.detail?.number);
}

/**
 * Whether the reader can deny the pull request, as the last good getPR says. `viewer_deny` is
 * a hint: the gate checks again.
 */
export function canDeny(known: Known): boolean {
  return known.detail?.viewer_deny?.state === "can_deny" && !isDenied(known) && !readerDenied(known);
}

/** True when a deny undid the release and no answer has named that deny yet. */
export function isUndone(known: Known): boolean {
  const { released, spent } = shown(known);
  return !released && spent !== null && !missesDeny(known, spent.ids);
}

/** True when a release of this decision counts, whoever said so first. */
export function isReleased(known: Known, decision: string): boolean {
  return factsOf(known, decision).released !== null;
}

/**
 * Whether the page can say "Released" about the decision on screen. A release that isn't
 * on the record yet never will be once there is a newer commit, base or policy, unless
 * an answer from after that says that it counts. A `getPR` that still misses a verdict is
 * older than the release: the gate counts one only once every check has a verdict.
 */
export function showsReleased(known: Known): boolean {
  const { detail } = known;
  const { decision } = detail ?? {};
  const { released } = shown(known);
  return (
    Boolean(detail && decision) &&
    released !== null &&
    !isDenied(known) &&
    (recordSaysReleased(detail!) ||
      released.asked >= known.detailAt ||
      (detail!.current && (!recordFinished(detail!) || decision!.valid)))
  );
}

/** True when a read of the page itself says that it was released. */
export function pageReadRelease(known: Known): boolean {
  return shown(known).released?.page ?? false;
}

function recordFinished({ decision }: PRDetail): boolean {
  return decision !== null && decision.recorded_seq !== null && decision.status !== "deciding";
}

/** Whether an answer has a result of a decision that getPR shows as still deciding. */
export function missesResult(
  known: Known,
  { decision_id: id, recorded_seq: seq, status }: Pick<PRDetail["history"][number], "decision_id" | "recorded_seq" | "status">,
): boolean {
  return (seq === null || status === "deciding") && factsOf(known, id).finished;
}

/** The checks that another answer has a verdict from, and getPR doesn't. */
export function missingVerdicts(known: Known): string[] {
  const shownHere = (known.detail?.decision?.verdicts ?? []).map(({ check }) => check);
  return shown(known).answered.filter((check) => !shownHere.includes(check));
}

/**
 * True when another answer has a verdict or a result that the getPR on screen misses. The
 * check cards, the passed checks, the history and Technical details can only draw getPR. So
 * while this is true nothing on the page says what the checks concluded, or that something
 * is not there yet: it all says that there is something newer.
 */
export function isBehind(known: Known): boolean {
  const decision = known.detail?.decision;
  if (!decision) {
    return false;
  }
  const lastVerdict = decision.valid && !decision.complete && shown(known).finished && shown(known).allIn;
  return missingVerdicts(known).length > 0 || missesResult(known, decision) || lastVerdict;
}

/**
 * What the checks on screen have come to. "waiting": there is a result, and a check without
 * a verdict. "behind" and "finished": there is a newer result than getPR's, and in "finished"
 * every check has a verdict. The others say what getPR says.
 */
export function checksState(known: Known): "checking" | "waiting" | "behind" | "finished" | "recorded" {
  const { detail } = known;
  const recorded = detail !== null && recordFinished(detail);
  if (recorded && !detail.decision!.valid) {
    return "recorded";
  }
  const { finished, allIn } = shown(known);
  if (finished && isBehind(known)) {
    return allIn ? "finished" : "behind";
  }
  return !recorded ? "checking" : detail.decision!.complete ? "recorded" : "waiting";
}

/** The checks without a verdict, as far as any answer named them. */
export function waitingFor(known: Known): string[] {
  const { checks, answered } = shown(known);
  return (checks ?? []).filter((check) => !answered.includes(check));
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

/**
 * True when the reader signed a request that isn't open as far as is known, and nothing says
 * that it is over for good: they may have signed the one that is open now.
 */
function mayHaveSigned(known: Known, decision: string): boolean {
  return Object.values(known.requests).some(
    (request) =>
      request.decision === decision &&
      waitsSigned(request) &&
      (request.unsure !== null || request.superseded !== null) &&
      !missesDeny(known, request.lists),
  );
}

/** `currentHint`, when nothing that is known says otherwise about the reader. */
export function readerHint(known: Known): ExplainHold | null {
  const explain = currentHint(known);
  const open = explain && openRequest(explain);
  const outdated =
    (explain?.viewer === "can_sign" && (known.hint!.at < known.doubt || mayHaveSigned(known, explain.decision_id))) ||
    (explain?.viewer === "already_signed" && open !== null && isOver(known, open));
  return outdated ? null : explain;
}

/** True when a request can't be signed as far as is known. A later answer can say that it is open after all. */
export function isOver(known: Known, id: string): boolean {
  const request = known.requests[id];
  return (
    request !== undefined &&
    (request.ended !== null ||
      request.superseded !== null ||
      request.unsure !== null ||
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
