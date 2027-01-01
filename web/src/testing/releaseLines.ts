/**
 * Every sentence that the state banner, the decision box ("panel") and the key confirmation can show in the
 * random walks (releaseWalk.tsx), and what makes each one false. A sentence that
 * isn't here fails the walk, so a new line on any of them adds a row. `{…}` stands for
 * a value that the walk checks too.
 *
 * The rows are written by hand, and a walk is only as strict as they are: an answer that a
 * row doesn't look at can't make its sentence false. For each row, ask of every source
 * whether it can: getPR; explainHold, also about another decision, alone or looked up for a
 * reason; the release request with its status and denies; the answer to a start or a
 * signature, a 409 too. A live event says nothing itself, it only starts a read. Where a row
 * ignores one that could, say why beside it.
 */
import { PERSON_ID } from "./gate";
import type { ReaderName } from "./readers";
import {
  peopleIn,
  personOf,
  shortCommit,
  type DenyFact,
  type DenyStart,
  type Fact,
  type HintFact,
  type PRFact,
  type Refusal,
  type RequestFact,
} from "./releaseModel";

/** One read of the page that it used, and what it put on screen. */
export interface PageRead {
  pr: PRFact;
  /** The latest explainHold; null when that failed, or is about another decision. */
  hint: HintFact | null;
  /** The decision whose title and diff the page has. */
  content: number;
  /** The decision changed since the last Refresh. */
  changed: boolean;
}

/** One press of the key button. */
export interface Attempt {
  n: number;
  /** When it failed, was refused or lost its answer; null while it runs. */
  failed: number | null;
  /** The answer was lost and the request hasn't been read since. */
  unconfirmed: boolean;
}

/** One press of the key button in the deny dialog. */
export interface DenyAttempt {
  id: string;
  state: "prompt" | "sent" | "cancelled" | "refused" | "lost" | "recorded";
}

/** All that the page has been told, and what it still waits for. */
export interface Context {
  /** "dialog" is the key confirmation of a release, and "deny" both steps of the other dialog. */
  place: "banner" | "panel" | "dialog" | "deny";
  /** Every answer that the page used, oldest first. */
  facts: Fact[];
  /** Every 409 to a start or a signature, oldest first. */
  refusals: Refusal[];
  page: PageRead;
  dialog: { request: RequestFact; openedOn: PageRead } | null;
  /** The deny dialog, and the deny that it asks a key for. */
  deny: { openedOn: PageRead; start: DenyStart | null } | null;
  attempt: Attempt | null;
  /** The last attempt, when that was to deny. */
  denyAttempt: DenyAttempt | null;
  /** Every deny that the gate recorded and told the page so, oldest first. */
  recorded: DenyFact[];
  /** The last read that wasn't dropped. */
  last: Record<"page" | "request", "ok" | "failed" | "chain_invalid">;
  /**
   * An attempt failed then, or the confirmation closed after a failed read, so the page
   * no longer says who can sign by an older hint (web-ui.md, Decision box).
   */
  doubt: number;
  /** The decision that the reader last tried to release, until the confirmation opens or a Refresh. */
  started: number | null;
  waiting: {
    start: boolean;
    key: boolean;
    approve: number | null;
    lookup: boolean;
    denyStart: boolean;
    denySignature: boolean;
  };
  /** The line on screen that it is part of. */
  whole: string;
  /** Who is reading the page. */
  reader: ReaderName;
}

const PLACES = {
  both: ["panel", "dialog"],
  page: ["banner", "panel"],
  dialogs: ["dialog", "deny"],
  all: ["panel", "dialog", "deny"],
  denials: ["panel", "deny"],
} satisfies Record<string, Array<Context["place"]>>;

/** Why a sentence is false, or null. */
type Reason = string | null;

export interface Sentence {
  text: string;
  /**
   * "both": the box and the confirmation of a release. "page": the banner and the box.
   * "dialogs": that confirmation and the deny dialog. "all": the box and both dialogs.
   * "denials": the box and the deny dialog.
   */
  in: Context["place"] | keyof typeof PLACES;
  /** For a sentence that no answer can make false: why not. */
  stands?: string;
  falseWhen?: (c: Context, value: Record<string, string>) => Reason;
}

const told = (fact: Fact | Refusal | DenyFact, what: string): string => `the page has been told that ${what} (step ${fact.step})`;
const unless = (true_: unknown, otherwise: string): Reason => (true_ ? null : otherwise);

function newest<T extends Fact>(facts: T[]): T | null {
  return facts.reduce<T | null>(
    (best, fact) => (best && (best.asOf > fact.asOf || (best.asOf === fact.asOf && best.read > fact.read)) ? best : fact),
    null,
  );
}

/** The decision that this line is about. */
const about = (c: Context): number => (c.place === "dialog" ? c.dialog!.request.n : c.page.pr.n);

const known = (c: Context): Fact[] => c.facts.filter((fact) => fact.n === about(c));

/** What was said about this decision or a newer one. */
const sinceThen = (c: Context): Fact[] => c.facts.filter((fact) => fact.n >= about(c));

/** Whether `fact` knows a deny that `than` doesn't. A request knows those that it lists. */
const knowsMore = (fact: Fact, than: Fact): boolean => fact.denies.some((id) => !than.denies.includes(id));

/** Whether this release overrules a deny that `request` doesn't list. One that it only knows of doesn't count. */
const overrulesMore = (release: Fact, request: RequestFact): boolean =>
  (release.kind === "request" ? release.denies : release.overrules).some((id) => !request.denies.includes(id));

/**
 * The newest answer that says this decision was released, and a newer one that says that a
 * deny undid that. Any of the three reads can be the first to say either.
 */
function release(c: Context): { released: Fact | null; undone: Fact | null } {
  const facts = known(c);
  const released = newest(
    facts.filter((fact) => (fact.kind === "request" ? fact.complete : fact.released)),
  );
  // An open request: the gate has none once it is released. Or one that enough people
  // signed and that no longer counts; unless another one that overrules more denies does.
  const lost = (fact: RequestFact): boolean =>
    fact.status === "open" ||
    (!fact.complete && fact.signers.length >= fact.needed && !overrulesMore(released!, fact));
  const undone = sinceThen(c).find(
    (fact) => released && fact.asOf > released.asOf && (fact.kind === "request" ? lost(fact) : fact.denied),
  );
  return { released, undone: undone ?? null };
}

/** The newest answer that says it is released, when nothing newer undoes that. */
function releasedFact(c: Context): Fact | null {
  const { released, undone } = release(c);
  return undone ? null : released;
}

const saysMoved = (c: Context, fact: Fact): boolean =>
  fact.kind !== "request" &&
  (fact.n > about(c) || (fact.n === about(c) && (fact.kind === "pr" ? !fact.current : fact.stale)));
/** An answer that says that this decision is the current one. */
const saysCurrent = (c: Context, fact: Fact): boolean =>
  fact.n === about(c) &&
  (fact.kind === "pr" ? fact.current : fact.kind === "hint" ? fact.allowed : fact.status === "open" || fact.status === "released");
/**
 * An answer that, when it is the newer one, proves that the change that `fact` tells of was
 * taken back. An explainHold that says it can't be released now, and a later one that says it
 * passes: the gate records that, or counts a release, only while the decision is the current
 * one. After a getPR it proves nothing: a decision that passed before goes on saying so.
 */
const takesBack = (c: Context, one: Fact, fact: Fact): boolean =>
  saysCurrent(c, one) || (fact.kind === "hint" && one.kind === "hint" && one.n === fact.n && one.passes);
/**
 * An answer that says there is something newer than this decision, unless a newer answer says
 * that the change was taken back. A newer decision stays newer here.
 */
const movedFact = (c: Context): Fact | null =>
  c.facts.find(
    (fact) =>
      saysMoved(c, fact) &&
      (fact.n > about(c) || !c.facts.some((one) => one.asOf > fact.asOf && takesBack(c, one, fact))),
  ) ?? null;
/** An explainHold that says so, unless one that was asked for since says that a release can start. */
const maybeStale = (c: Context): Fact | null =>
  c.facts.find(
    (fact) =>
      fact.kind === "hint" &&
      (fact.n > about(c) ||
        (fact.n === about(c) &&
          fact.stale &&
          !c.facts.some((one) => one.kind === "hint" && one.n === fact.n && one.allowed && one.asked >= fact.read))),
  ) ?? null;
/**
 * The same as movedFact, for a line that says that it changed. The page can't always tell
 * which of two answers is newer, and then says that it changed. A getPR that says so counts
 * until the next one: the rest of the page is from that read too.
 */
const maybeMoved = (c: Context): Fact | null =>
  c.page.pr.n > about(c) || (c.page.pr.n === about(c) && !c.page.pr.current) ? c.page.pr : maybeStale(c);

/**
 * The same as movedFact, for a line about denies, which stand again on a newer version. Two
 * answers can overlap, and one say that there is a newer version and the other that there
 * isn't. The page can't tell which is newer, so the denies stand until an answer that was asked
 * for since says that the change was taken back (web-ui.md, What the page knows: the answer
 * that offers less wins). Of getPR only the one on screen counts.
 */
const deniesStand = (c: Context): Fact | null =>
  movedFact(c) ??
  c.facts.find(
    (fact) =>
      saysMoved(c, fact) &&
      (fact.kind === "hint" || fact === c.page.pr) &&
      !c.facts.some((one) => one.asked >= fact.read && takesBack(c, one, fact)),
  ) ??
  null;

const signs = (fact: Fact): boolean =>
  fact.kind === "hint" ? fact.viewer === "already_signed" : fact.kind === "request" && fact.signers.includes(PERSON_ID);
const ended = (fact: Fact): boolean =>
  fact.kind === "request" && (fact.status === "expired" || fact.status === "superseded");
const canSign = (fact: Fact): boolean =>
  !signs(fact) && (fact.kind === "hint" ? fact.viewer === "can_sign" : fact.kind === "request" && fact.status === "open");
/** A deny that the request, or the hint about it, doesn't know: that request is over. */
const newDeny = (fact: Fact, than: Fact): boolean =>
  fact.kind !== "request" && knowsMore(fact, than);

/**
 * True when an answer that knows this deny says that a release counts: it overrules the deny,
 * or had counted before and this deny is too few to undo that. A complete request knows the
 * denies that it lists, and overrules them all.
 */
const outlived = (c: Context, deny: Fact): boolean =>
  deny.kind !== "request" &&
  // A release never covers a newer decision.
  deny.n === about(c) &&
  known(c).some(
    (fact) =>
      (fact.kind === "hint" ? fact.passes : fact.kind === "pr" ? fact.released : fact.complete) &&
      deny.denies.every((id) => fact.denies.includes(id)),
  );

/** The request that an answer is about. */
const requestOf = (fact: Fact): string | null =>
  fact.kind === "request" ? fact.id : fact.kind === "hint" ? fact.request : null;

/** The end of a request undoes the signature on it, not one on the request that replaced it. */
const ends = (request: Fact, signed: Fact): boolean => ended(request) && requestOf(request) === requestOf(signed);

/**
 * The newest answer that says the reader has signed, when nothing read since undoes it.
 * `request`: only a signature on that request.
 */
function signedFact(c: Context, request?: string): Fact | null {
  const facts = known(c);
  const signed = newest(
    facts.filter((fact) => signs(fact) && !ended(fact) && (request === undefined || requestOf(fact) === request)),
  );
  const undone = facts.some(
    (fact) => signed && (newDeny(fact, signed) || (fact.asOf > signed.asOf && (ends(fact, signed) || canSign(fact)))),
  );
  return undone ? null : signed;
}

const RELEASED = "the pull request was released";
const MOVED = "there is a newer commit, base or policy";
const SIGNED = "the reader has signed";
const ENDED = "that request was replaced or ran out";
const DENIED = "someone has denied it since";
const AGAIN = "the reader can sign";
const RELEASABLE = "it still waits for a release";
const FINISHED = "the checks have finished";
const NEVER = "the page has never been told so";
const LOST = "a deny has undone that release";
const MORE = "more people have denied it";
const REFUSED = "the gate has refused that";
const UNDONE = "nothing that the page has been told says so now";

/** The latest explainHold, unless the page has been told of a deny that it doesn't know. */
const hintNow = ({ page: { hint }, facts, recorded }: Context): HintFact | null =>
  hint && !facts.some((fact) => knowsMore(fact, hint)) && recorded.every(({ id }) => hint.denies.includes(id)) ? hint : null;

/**
 * The gate recorded the reader's deny and no answer names it yet. A read without it is an
 * older one, however late it was asked for or read, so until then nothing says that the pull
 * request passes, waits for a release or is released.
 */
function unread(c: Context): Reason {
  const deny = c.recorded.find(({ id }) => !readDeny(c, id));
  return deny ? told(deny, "the reader's deny was recorded, and no answer names it yet") : null;
}

/** An answer with a DenyView that names this deny. */
const readDeny = (c: Context, id: string): Fact | undefined =>
  c.facts.find((fact) => fact.kind !== "request" && fact.denies.includes(id));

/** The reader's own deny, when no release that still counts overruled it. */
function ownDeny(c: Context): Reason {
  const id = openDenies(c).find((one) => personOf(one) === PERSON_ID);
  const fact = id && readDeny(c, id);
  return fact ? told(fact, "the reader has denied it") : null;
}

/** "You've signed" and "Approval recorded": false once the signature no longer waits for anyone. */
function signatureWaits(c: Context): Reason {
  const facts = known(c);
  const over = unread(c) ?? waitsForRelease(c);
  if (over) {
    return over;
  }
  const shown = hintNow(c) && signs(hintNow(c)!) ? hintNow(c) : null;
  const signatures = facts.filter((fact) => signs(fact) && !ended(fact));
  const signed = newest(signatures);
  if (!signed) {
    return NEVER;
  }
  // A line may be as new as the last answer that showed the signature.
  const line = Math.max(...signatures.map((fact) => fact.read));
  for (const fact of facts) {
    // Who can sign says nothing any more once the page has a deny that it doesn't know.
    const again = canSign(fact) && !newDeny(c.page.pr, fact);
    const deny = newDeny(fact, signed) && !outlived(c, fact);
    const what = ends(fact, signed) ? ENDED : deny ? DENIED : again ? AGAIN : null;
    // The line stays when the page can't tell which answer is newer (web-ui.md, Decision
    // box: only a read that began after the line ends it). A deny is never taken back,
    // so an answer with one more is always the newer one.
    const newer =
      fact.asOf > signed.asOf && (deny || signed === shown || c.place === "dialog" || fact.asked >= line);
    if (newer && what) {
      return told(fact, what);
    }
  }
  return null;
}

/** The newest 409 to a start for this decision. */
const lastRefusal = (c: Context, n: number | null): Refusal | undefined =>
  c.refusals.filter((one) => one.request === null && one.n === n).at(-1);

/**
 * That a new release can start. A refused start says no, until an answer from after it says
 * who can sign, or that a deny stops the decision: only a release takes that away again.
 */
function canStart(c: Context): Reason {
  const refused = lastRefusal(c, about(c));
  const since = refused && known(c).some((fact) => fact.asOf > refused.asOf && releasable(fact));
  // As far as the page knows, a check has no verdict yet. The gate refuses to start one then.
  const missing = lastVerdict(c) ? null : "no answer says that every check has a verdict";
  return (
    unread(c) ??
    waitsForRelease(c) ??
    missing ??
    (refused && !since ? told(refused, REFUSED) : null)
  );
}

/**
 * An answer that proves that the decision still waits for a release. A getPR without a deny
 * doesn't: it looks the same while the gate still has to record the release.
 */
const releasable = (fact: Fact): boolean =>
  fact.kind === "hint"
    ? fact.viewer !== null
    : fact.kind === "request"
      ? fact.status === "open"
      : fact.current && fact.complete && fact.denied;

/** That a decision still waits for a release. */
function waitsForRelease(c: Context): Reason {
  const released = releasedFact(c);
  const moved = movedFact(c);
  return released ? told(released, RELEASED) : moved ? told(moved, MOVED) : null;
}

/** The gate's newest 409 to a signature on the request of the open confirmation. */
const refusal = (c: Context): Refusal | undefined =>
  c.refusals.filter((one) => one.request === c.dialog!.request.id).at(-1);
/** The same, unless the request can be signed again by an answer from after it. */
const standingRefusal = (c: Context): Refusal | undefined =>
  c.refusals.find(
    (one) =>
      one.request === c.dialog!.request.id &&
      !known(c).some((fact) => fact.asOf > one.asOf && requestOf(fact) === one.request && canSign(fact)),
  );

/** The key button of the confirmation. */
function offersKey(c: Context): Reason {
  const { request } = c.dialog!;
  const { pr } = c.page;
  const waits = waitsForRelease(c);
  const signed = signedFact(c);
  const deny =
    known(c).find((fact) => newDeny(fact, request)) ?? c.recorded.find(({ id }) => !request.denies.includes(id));
  const refused = standingRefusal(c);
  return (
    waits ??
    (pr.n !== request.n
      ? told(pr, "there is a new decision")
      : ended(request)
        ? told(request, `the request is ${request.status}`)
        : signed
          ? told(signed, SIGNED)
          : deny
            ? told(deny, "there is a deny that the request doesn't list")
            : c.attempt?.unconfirmed
              ? "an answer was lost and the request hasn't been read since"
              : refused
                ? told(refused, REFUSED)
                : null)
  );
}

/** What a refused start left behind: false once a live read found another decision than the reload. */
const refusedStart = (c: Context): Reason =>
  !lastRefusal(c, c.started) ? NEVER : c.page.changed ? told(c.page.pr, "there is a new decision") : null;

/** The reader's signature, unless its request may be over as far as the page can tell. */
function signatureStands(c: Context): Fact | null {
  const signed = signedFact(c);
  return signed?.kind === "hint" && (unordered(c, signed) || maybeReplaced(c, signed)) ? null : signed;
}

/**
 * Whether an explainHold that was asked for since says that this release doesn't count: the
 * pull request changed before the gate had recorded it.
 */
const lapsed = (c: Context, release: Fact): boolean =>
  known(c).some((fact) => fact.kind === "hint" && fact.stale && fact.asked >= release.read);

/** What an attempt left behind: a newer fact about the pull request beats it. */
function aboutAttempt(c: Context, signed = signatureStands(c)): Reason {
  const counted = releasedFact(c);
  const released = counted && !lapsed(c, counted) ? counted : null;
  const n = c.attempt?.n ?? about(c);
  const decided = c.facts.find((fact) => fact.n > n);
  return released
    ? told(released, RELEASED)
    : signed
      ? told(signed, SIGNED)
      : decided
        ? told(decided, "there is a new decision")
        : null;
}

/**
 * "Nothing was signed" and "Nothing was released". On the panel a newer commit without a
 * decision, or the end of the request, doesn't end them (web-ui.md, Decision box).
 */
function nothingHappened(c: Context): Reason {
  if (c.denyAttempt && c.place !== "dialog") {
    return unless(c.denyAttempt.state === "cancelled", "that signature was sent") ?? ownDeny(c);
  }
  if (c.place === "panel") {
    return aboutAttempt(c);
  }
  const { request } = c.dialog!;
  const moved = movedFact(c);
  return (
    aboutAttempt(c) ??
    (ended(request) ? told(request, `the request is ${request.status}`) : moved ? told(moved, MOVED) : null)
  );
}

/** Every deny that any answer has named. */
const allDenies = (c: Context): Set<string> =>
  new Set([...c.facts.flatMap((fact) => fact.denies), ...c.recorded.map(({ id }) => id)]);

/** An answer says that a deny stops this decision or a newer one, or that one undid its release. */
const stopped = (c: Context): boolean =>
  release(c).undone !== null ||
  sinceThen(c).some((fact) =>
    fact.kind === "pr" ? fact.stopped : fact.kind === "hint" ? fact.denied : fact.signers.length >= fact.needed && !fact.complete,
  );

/** How many people have denied it: every answer can name one that the others don't. */
function deniedBy(c: Context, people: number): Reason {
  const released = deniesStand(c) ? null : releasedFact(c);
  const count = peopleIn([...allDenies(c)]);
  return released
    ? told(released, RELEASED)
    : (unless(count === people, count > people ? `${MORE}: ${count}` : NEVER) ??
        unless(stopped(c), "no answer says that this stops it"));
}

/** "You can overrule the deny…", or "the denies": that the reader can still release it, too. */
function overruling(c: Context, many: boolean): Reason {
  const count = allDenies(c).size;
  return isStopped(c) ?? unless(count > 1 === many, `the page has been told of ${count} denies`) ?? canRelease(c);
}

/** A deny that nothing overrules: a denied pull request never reads as let through (web-ui.md, Denied pull requests). */
function denied(c: Context): Reason {
  const deny = sinceThen(c).find(
    (fact) => ((fact.kind === "pr" && fact.stopped) || (fact.kind === "hint" && fact.denied)) && !outlived(c, fact),
  );
  return deny ? told(deny, DENIED) : null;
}

/** Whether each of two answers was asked for before the other arrived, so either can be the newer one. */
const overlap = (one: Fact, other: Fact): boolean => one.asked < other.read && other.asked < one.read;

/**
 * Whether a request answer names another open request than this hint, and the two overlap.
 * Then nothing tells the page which request is over.
 */
const unordered = (c: Context, hint: HintFact): boolean =>
  known(c).some(
    (fact) =>
      fact.kind === "request" &&
      fact.status === "open" &&
      fact.id !== hint.request &&
      overlap(fact, hint) &&
      fact.denies.length === hint.denies.length,
  );

/** Whether an answer says that this request is open. An explainHold only names an open one. */
const saysOpen = (fact: Fact, id: string): boolean =>
  requestOf(fact) === id && (fact.kind !== "request" || fact.status === "open");

/**
 * Whether an answer says that this request is over for good: it expired, or an answer that was
 * asked for once the page knew of it shows that a release can start, and doesn't name it.
 */
const ranOut = (c: Context, id: string): boolean => {
  const first = Math.min(...known(c).filter((fact) => requestOf(fact) === id).map((fact) => fact.read));
  return known(c).some((fact) =>
    requestOf(fact) === id
      ? fact.kind === "request" && fact.status === "expired"
      : fact.asked >= first && (fact.kind === "request" ? fact.status === "open" : fact.kind === "hint" && fact.allowed),
  );
};

/** The answers that show the reader's signature on a superseded request, unless that is over for good. */
const signedSuperseded = (c: Context, hint: HintFact): RequestFact[] =>
  known(c).filter(
    (fact): fact is RequestFact =>
      fact.kind === "request" &&
      fact.status === "superseded" &&
      signs(fact) &&
      fact.denies.length === hint.denies.length &&
      !ranOut(c, fact.id),
  );

/**
 * Whether the reader may have signed the request that is open now, though this hint says that
 * they can sign. A request answer shows their signature and says that the request is open, and
 * the two overlap; or it says superseded, and the hint wasn't asked for since. It is settled
 * once an answer asked for after both says that the signed request is open.
 */
const maybeSigned = (c: Context, hint: HintFact): boolean =>
  signedSuperseded(c, hint).some(
    (fact) =>
      hint.asked < fact.read &&
      !known(c).some((one) => saysOpen(one, fact.id) && one.asked >= fact.read),
  ) ||
  known(c).some(
    (fact) =>
      fact.kind === "request" &&
      fact.status === "open" &&
      signs(fact) &&
      fact.id !== hint.request &&
      fact.denies.length === hint.denies.length &&
      overlap(fact, hint) &&
      !ranOut(c, fact.id) &&
      !known(c).some((one) => saysOpen(one, fact.id) && one.asked >= Math.max(fact.read, hint.read)),
  );

/**
 * Whether an answer says that this hint's request was replaced, and was read after the hint was
 * asked for, and none that was asked for since says that it is open again. The hint can be the
 * older of the two.
 */
const maybeReplaced = (c: Context, hint: HintFact): boolean =>
  known(c).some(
    (fact) =>
      fact.kind === "request" &&
      fact.id === hint.request &&
      fact.status === "superseded" &&
      !known(c).some((one) => requestOf(one) === fact.id && one.asked >= fact.read && (one.kind === "hint" || saysCurrent(c, one))),
  );

/**
 * What only an explainHold can say, and what the page has words for that come first. A later
 * answer that a release counts takes back that this decision can't have one.
 */
function movedAway(c: Context): Reason {
  const over = c.facts.find(
    (fact) =>
      fact.kind === "hint" &&
      (fact.n > about(c) ||
        (fact.n === about(c) && fact.stale &&
          !known(c).some((one) => one.asOf > fact.asOf && (saysCurrent(c, one) || (one.kind !== "request" && one.released))))),
  );
  return over ? told(over, MOVED) : null;
}

/** "Released for this commit" and the lines under it. */
function released(c: Context, overruling: boolean | null): Reason {
  const { released: said, undone } = release(c);
  const mine = unread(c);
  if (mine) {
    return mine;
  }
  if (!said || undone) {
    return undone ? told(undone, LOST) : NEVER;
  }
  // The answer that knows most denies is the newest about them.
  const views = known(c).filter((fact): fact is PRFact | HintFact => fact.kind !== "request");
  const most = Math.max(0, ...views.map((fact) => fact.denies.length));
  const overruled = views.some((fact) => fact.denies.length === most && (fact.overruled || fact.denied));
  return (
    denied(c) ??
    movedAway(c) ??
    unless(overruling === null || overruling === overruled, `it ${overruled ? "overruled a" : "didn't overrule any"} deny`)
  );
}

/** "Release recorded." and "Release complete": a newer deny, unless the line names one. */
function deniedSince(c: Context, recorded: Fact[]): Fact | undefined {
  return sinceThen(c).find(
    (fact) =>
      fact.kind !== "request" &&
      fact.denied &&
      recorded.every((one) => fact.asked >= one.read || newDeny(fact, one)) &&
      !outlived(c, fact),
  );
}

const sameCount = (value: string | undefined, count: number, what: string): Reason =>
  unless(Number(value) === count, `the page has been told that ${what} is ${count}`);

const lists = (c: Context) => c.dialog!.request.denies.length;
/** The reader's signature as far as it can be on this request, which may not show it yet. */
function signedHere(c: Context): Fact | null {
  const { request } = c.dialog!;
  const signed = signs(request) ? request : signedFact(c);
  // The signature on another request isn't on this one.
  if (signed && requestOf(signed) !== request.id) {
    return null;
  }
  return signed && !(signed !== request && (ended(request) || newDeny(signed, request))) ? signed : null;
}
/** Whether more people must sign after the reader; null when they signed another request instead. */
function agreeing(c: Context): boolean | null {
  const { request } = c.dialog!;
  const signed = signedHere(c);
  return !signed && signedFact(c) ? null : request.needed - request.signers.length > (signed ? 0 : 1);
}
const blocked = (c: Context) => c.dialog!.request;
/** Whether an answer shows that a request that the page knows is over, without its status. */
const replaced = (c: Context): boolean => {
  const facts = known(c);
  const requests = c.place === "dialog" ? [blocked(c)] : facts.filter((fact) => fact.kind === "request");
  return requests.some((request) =>
    facts.some(
      (fact) =>
        fact.asOf > request.asOf &&
        ((fact.kind === "request" && fact.id !== requestOf(request) && fact.status === "open") ||
          (fact.kind === "hint" && fact.viewer !== null && fact.request !== requestOf(request))),
    ),
  );
};
const ATTEMPT = "It is about one attempt, which newer answers don't undo.";
const ADVICE = "It is advice, and always follows the sentence that it belongs to.";
const SIGNS = "It comes from what is signed, which never changes while it is on screen.";

export const SENTENCES: Sentence[] = [
  // The banner and the box: what the page itself has read.
  { text: "Your decision", in: "panel", falseWhen: canRelease },
  {
    text: "You can't release yet",
    in: "panel",
    falseWhen: notOnReleaseList,
  },
  {
    text: "Ask an admin to add you on People.",
    in: "panel",
    falseWhen: notOnReleaseList,
  },
  {
    text: "You can't release your own work",
    in: "panel",
    falseWhen: workedOnIt,
  },
  {
    text: "You worked on this pull request. Someone else on the release list has to release it.",
    in: "panel",
    falseWhen: workedOnIt,
  },
  {
    text: "Open a request for someone else",
    in: "panel",
    falseWhen: openForSomeoneElse,
  },
  { text: "One person needs to release it. You can.", in: "panel", falseWhen: (c) => canRelease(c) ?? needs(c, 1) },
  {
    text: "{count} people need to release it. You can be one of them.",
    in: "panel",
    falseWhen: (c, { count }) => canRelease(c) ?? needs(c, Number(count)),
  },
  { text: "You've signed", in: "panel", falseWhen: signatureWaits },
  { text: "Waiting for someone else.", in: "panel", falseWhen: signatureWaits },
  { text: "1 of 2 people released this", in: "panel", falseWhen: (c) => signatureWaits(c) ?? needs(c, 2) },
  {
    text: "You've signed. One more person on the release list has to.",
    in: "panel",
    falseWhen: (c) => signatureWaits(c) ?? needs(c, 2),
  },
  { text: "You've signed. Waiting for someone else.", in: "both", falseWhen: signatureWaits },
  { text: "Needs a person", in: "panel", falseWhen: noHint },
  { text: "A person with a key can release it.", in: "panel", falseWhen: noHint },
  {
    text: "Couldn't check who can release it",
    in: "panel",
    falseWhen: (c) => {
      const hint = hintNow(c);
      // Nothing says who can sign now after a failed attempt, or once the request that the
      // reader had signed is over, or while they may have signed the open one.
      const old = hint && (signs(hint) ? !signatureStands(c) : hint.viewer === "can_sign" && (hint.read <= c.doubt || maybeSigned(c, hint)));
      return unread(c) ?? waitsForRelease(c) ?? (hint && !old ? told(hint, "explainHold answered") : null);
    },
  },
  { text: "Use Refresh.", in: "panel", stands: ADVICE },
  { text: "Held", in: "banner", falseWhen: (c) => cardsMiss(c) ?? unread(c) ?? waitsForRelease(c) ?? denied(c) },
  { text: "Denied", in: "page", falseWhen: isStopped },
  {
    text: "Denied by {person}",
    in: "banner",
    falseWhen: (c, { person }) => deniedBy(c, 1) ?? unless(who(c, person!).length > 0, NEVER),
  },
  { text: "Denied by {count} people", in: "banner", falseWhen: (c, { count }) => deniedBy(c, Number(count)) },
  { text: "“It logs the token.”", in: "banner", falseWhen: isStopped },
  {
    text: "The gate won't let it merge. After a new push it is checked again, and still needs a person to release it.",
    in: "banner",
    falseWhen: isStopped,
  },
  {
    text: "GitHub may still show it as passed.",
    in: "banner",
    falseWhen: (c) => isStopped(c) ?? unless(c.page.pr.settled, NEVER),
  },
  { text: "You can overrule the deny and release it.", in: "panel", falseWhen: (c) => overruling(c, false) ?? needs(c, 1) },
  { text: "You can overrule the denies and release it.", in: "panel", falseWhen: (c) => overruling(c, true) ?? needs(c, 1) },
  {
    text: "It takes {count} people to overrule the deny and release it. You can be one of them.",
    in: "panel",
    falseWhen: (c, { count }) => overruling(c, false) ?? needs(c, Number(count)),
  },
  {
    text: "It takes {count} people to overrule the denies and release it. You can be one of them.",
    in: "panel",
    falseWhen: (c, { count }) => overruling(c, true) ?? needs(c, Number(count)),
  },
  {
    text: "Denied before, so a person decides",
    in: "panel",
    falseWhen: (c) =>
      canRelease(c) ??
      isStopped(c) ??
      unless([...allDenies(c)].every((id) => madeEarlier(c, id)), "it was denied on this commit, or nothing says on which"),
  },
  {
    text: "{person} denied an earlier version: “It logs the token.”",
    in: "panel",
    falseWhen: (c, { person }) =>
      isStopped(c) ?? unless(who(c, person!).some((id) => madeEarlier(c, id)), NEVER),
  },
  { text: "Every check passes on this one.", in: "panel", falseWhen: (c) => unless(c.page.pr.allPass, NEVER) },
  { text: "Not every check passes on this one.", in: "panel", falseWhen: (c) => unless(!c.page.pr.allPass, "every check passed") },
  { text: "It takes {count} people to release it.", in: "panel", falseWhen: (c, { count }) => needs(c, Number(count)) },
  {
    text: "{count} of {needed} denies",
    in: "banner",
    falseWhen: (c, { count, needed }) =>
      tooFew(c) ??
      unless(Number(count) === peopleIn(openDenies(c)), `${peopleIn(openDenies(c))} people have denied it and weren't overruled`) ??
      unless(Number(needed) === 2, NEVER),
  },
  {
    text: "{person} denied this: “It logs the token.”",
    in: "banner",
    falseWhen: (c, { person }) => tooFew(c) ?? unless(openDenies(c).some((id) => who(c, person!).includes(id)), NEVER),
  },
  {
    text: "One more person has to deny it.",
    in: "banner",
    falseWhen: (c) => tooFew(c) ?? unless(peopleIn(openDenies(c)) === 1, MORE),
  },
  { text: "Until then it stays held.", in: "banner", falseWhen: (c) => unread(c) ?? waitsForRelease(c) ?? denied(c) },
  {
    text: "Until then the gate still lets it merge.",
    in: "banner",
    falseWhen: (c) => (releasedFact(c) ? letsMerge(c) : passed(c)),
  },
  { text: "A newer version is waiting", in: "page", falseWhen: newerWaits },
  { text: "There's a newer commit, base or set of rules. Wait for the new checks.", in: "panel", falseWhen: newerWaits },
  { text: "This changed while you were reading", in: "page", falseWhen: changedSince },
  { text: "There's a new commit, base or set of rules. Read it before you decide.", in: "panel", falseWhen: changedSince },
  { text: "Show the new version", in: "panel", falseWhen: changedSince },
  { text: "This can't be released now", in: "page", falseWhen: takesNoRelease },
  {
    text: "There's a newer commit, base or policy, or the gate is checking this one again. Wait for the new result.",
    in: "panel",
    falseWhen: takesNoRelease,
  },
  { text: "Waiting for the other checks", in: "panel", falseWhen: (c) => cardsMiss(c) ?? checkMissing(c) },
  { text: "There's a newer result", in: "page", falseWhen: newerResult },
  { text: "This page was read before the newest result. Use Refresh to see it.", in: "panel", falseWhen: newerResult },
  {
    text: "Still waiting for {checks}.",
    in: "panel",
    falseWhen: (c, { checks }) =>
      checkMissing(c) ?? unless(checks!.split(" and ").sort().join() === [...new Set(namesMissing(c))].sort().join(), NEVER),
  },
  {
    text: "Still waiting for at least one check.",
    in: "panel",
    falseWhen: (c) => checkMissing(c) ?? unless(namesMissing(c).length === 0, "an answer has named the check"),
  },
  { text: "A release has to wait until every check finishes.", in: "panel", falseWhen: checkMissing },
  { text: "The checks have finished", in: "page", falseWhen: resultMissing },
  { text: "The checks have finished. Use Refresh to see the result.", in: "panel", falseWhen: resultMissing },
  {
    text: "Someone denied this, so the release doesn't count. Use Refresh to read the deny.",
    in: "panel",
    falseWhen: (c) => {
      const undoing = newest(
        known(c).filter((fact) => fact.kind === "request" && !fact.complete && fact.signers.length >= fact.needed),
      );
      const released = releasedFact(c);
      const named = undoing && c.facts.find((fact) => knowsMore(fact, undoing));
      return !undoing
        ? NEVER
        : released
          ? told(released, RELEASED)
          : named
            ? told(named, "who denied it")
            : movedAway(c);
    },
  },
  {
    text: "Your deny is recorded",
    in: "page",
    // It stays true. But once the page itself has read the deny, it has to say what that did.
    falseWhen: (c) => {
      const id = c.recorded.at(-1)?.id;
      return !id ? NEVER : c.recorded.every((one) => c.page.pr.denies.includes(one.id)) ? told(c.page.pr, "what the deny did") : null;
    },
  },
  { text: "Use Refresh to see what it changed.", in: "panel", stands: ADVICE },
  { text: "Deny", in: "panel", falseWhen: canDeny },
  { text: "You can still deny it.", in: "panel", falseWhen: (c) => canDeny(c) ?? (c.page.pr.approved ? passed(c) : letsMerge(c)) },
  { text: "Refresh", in: "panel", stands: "It is a button that always works." },
  { text: "Checking now", in: "page", falseWhen: checksRun },
  { text: "There's nothing to decide yet.", in: "panel", falseWhen: checksRun },
  {
    text: "It can't be released until its checks finish.",
    in: "panel",
    // Of the newer version, when one waits.
    falseWhen: (c) => (c.page.pr.current ? checksRun(c) : newerWaits(c)) ?? isStopped(c),
  },
  { text: "Passed", in: "page", falseWhen: passed },
  { text: "The gate lets it merge.", in: "panel", falseWhen: passed },
  { text: "Released", in: "page", falseWhen: letsMerge },
  { text: "Released by {person}", in: "banner", falseWhen: (c, { person }) => letsMerge(c) ?? releasedByReader(c, person) },
  { text: "This overruled the earlier deny.", in: "banner", falseWhen: (c) => letsMerge(c) ?? released(c, true) },
  { text: "The gate lets it merge into main. A new push is checked again.", in: "banner", falseWhen: letsMerge },
  { text: "Signed with a key.", in: "panel", falseWhen: letsMerge },
  {
    text: "Signed by {person} at {when}.",
    in: "panel",
    falseWhen: (c, { person }) => letsMerge(c) ?? releasedByReader(c, person),
  },
  {
    text: "GitHub may not show it as passed.",
    in: "panel",
    // Only getPR says what GitHub has.
    falseWhen: ({ page }) => unless(!page.pr.settled, told(page.pr, "GitHub has been updated")),
  },
  // It stays when the reader has signed: a hint never locks signing (web-ui.md, Decision box).
  { text: "Release", in: "panel", falseWhen: (c) => canStart(c) ?? denied(c) },
  { text: "Overrule and release", in: "panel", falseWhen: (c) => canStart(c) ?? isStopped(c) },
  { text: "You'll need your release key.", in: "panel", falseWhen: canStart },
  { text: "Open the request", in: "panel", falseWhen: signatureWaits },
  {
    text: "Starting release…",
    in: "panel",
    falseWhen: ({ waiting }) => unless(waiting.start, "the gate has answered"),
  },

  // The box: what became of an attempt.
  // The title, and the same as a note when the event log failed its check.
  { text: "Release recorded", in: "panel", falseWhen: releaseRecorded },
  { text: "Release recorded.", in: "panel", falseWhen: releaseRecorded },
  { text: "Your signature is recorded", in: "panel", falseWhen: signatureWaits },
  { text: "This can't be signed any more", in: "panel", falseWhen: (c) => unless(maybeMoved(c) || !requestReplaced(c), NEVER) },
  {
    text: "Approval recorded — waiting for {count} more people.",
    in: "panel",
    falseWhen: (c, { count }) => {
      const mine = newest(known(c).filter((fact): fact is RequestFact => fact.kind === "request" && signs(fact)));
      return (
        signatureWaits(c) ??
        (mine ? sameCount(count, mine.needed - mine.signers.length, "the number still missing") : NEVER)
      );
    },
  },
  // One slot holds the line of the last attempt, so a line that both kinds have is about that one.
  { text: "Waiting for the gate", in: "panel", falseWhen: stillSent },
  { text: "Your signature was sent. Waiting for the gate's answer.", in: "panel", falseWhen: stillSent },
  // The title, and a note when the event log failed its check.
  { text: "We can't tell if that went through", in: "panel", falseWhen: (c) => (c.denyAttempt ? denyLost(c) : aboutAttempt(c)) },
  { text: "We can't tell if that went through.", in: "panel", falseWhen: (c) => (c.denyAttempt ? denyLost(c) : aboutAttempt(c)) },
  {
    text: "Your key signed the deny, but we lost the answer. Use Refresh to see if it is here.",
    in: "panel",
    falseWhen: denyLost,
  },
  { text: "Your key signed the deny, but we lost the answer.", in: "panel", falseWhen: denyLost },
  { text: "Your key signed, but we lost the answer.", in: "panel", falseWhen: (c) => aboutAttempt(c) },
  { text: "Check the state shown here before you try again.", in: "panel", stands: ADVICE },
  { text: "The key prompt was closed or timed out.", in: "panel", falseWhen: nothingHappened },
  { text: "Try again when you're ready.", in: "panel", falseWhen: canStart },
  { text: "This pull request changed while the release was starting. Read what changed, then try again.", in: "panel",
    falseWhen: ({ started, facts }) =>
      unless(
        started !== null &&
          facts.some((fact) => fact.kind === "pr" && (fact.n > started || (fact.n === started && !fact.current))),
        NEVER,
      ) },
  {
    text: "This decision is no longer releasable; the state was refreshed.",
    in: "panel",
    falseWhen: (c) => refusedStart(c) ?? unless(waitsForRelease(c) ?? maybeMoved(c), RELEASABLE),
  },
  {
    text: "The release couldn't start. Read what changed, then try again.",
    in: "panel",
    falseWhen: (c) => refusedStart(c) ?? waitsForRelease(c),
  },
  {
    text: "Your signature was recorded, but someone has denied this pull request since.",
    in: "panel",
    falseWhen: (c) => {
      const mine = known(c).filter((fact) => fact.kind === "request" && signs(fact));
      return (
        unless(mine.some((fact) => c.facts.some((other) => newDeny(other, fact) && other.n >= fact.n)), NEVER) ??
        aboutAttempt(c)
      );
    },
  },

  // What became of an attempt, on either.
  { text: "Nothing was signed.", in: "all", falseWhen: nothingHappened },
  { text: "The key prompt was cancelled or timed out. Try again when you're ready.", in: "dialogs", falseWhen: nothingHappened },
  { text: "Nothing was released. You're not allowed to release this.", in: "both", falseWhen: nothingHappened },
  {
    text: "You're not on the list of people who can release.",
    in: "both",
    // The reason that the refusal appends, from the explainHold read for it.
    falseWhen: (c) => refusedBecause(c, "not_on_release_list", "not on release list"),
  },
  {
    text: "You worked on this pull request, so someone else has to release it.",
    in: "both",
    falseWhen: (c) => refusedBecause(c, "worked_on_pr", "worked on it"),
  },
  {
    text: "We couldn't confirm that your signature arrived.",
    in: "both",
    // The confirmation keeps it beside what the request says by now (S-364-T12).
    falseWhen: (c) => (c.place === "panel" ? aboutAttempt(c) : unless(c.attempt?.failed, NEVER)),
  },
  {
    text: "This release request changed.",
    in: "both",
    // The reader's own signature elsewhere is one such change. In the confirmation it stands
    // for as long as that is open: the gate did refuse the signature because it changed.
    falseWhen: (c) => (c.place === "panel" ? aboutAttempt(c, null) : null),
  },
  { text: "problem conflict", in: "both", stands: ATTEMPT },
  { text: "problem invalid_state", in: "both", stands: ATTEMPT },
  { text: "problem internal", in: "panel", stands: ATTEMPT },
  { text: "network request failed: failed to fetch", in: "panel", stands: ATTEMPT },
  {
    text: "We couldn't load the latest state. Close this and use Refresh before you try again.",
    in: "dialog",
    // It is about the read of the request. The release and the signature on this request
    // answer what that read was for. A newer commit, a deny or a signature on another
    // request doesn't, and the advice still holds.
    falseWhen: (c) => {
      const since = c.facts.find(
        (fact) => fact.kind === "request" && fact.id === c.dialog!.request.id && fact.read > (c.attempt?.failed ?? 0),
      );
      const released = releasedFact(c);
      const signed = signedFact(c, c.dialog!.request.id);
      return since
        ? told(since, "what the request is now")
        : released
          ? told(released, RELEASED)
          : signed
            ? told(signed, SIGNED)
            : null;
    },
  },

  // Why there is nothing to sign.
  {
    text: "This request expired before enough people signed it.",
    in: "both",
    falseWhen: (c) => {
      const expired = known(c).find((fact) => fact.kind === "request" && fact.status === "expired");
      const released = releasedFact(c);
      return expired
        ? c.place === "panel"
          ? aboutAttempt(c)
          : released && told(released, RELEASED)
        : NEVER;
    },
  },
  {
    text: "Release complete: {count} of {needed} people approved this exact action.",
    in: "both",
    falseWhen: (c, { count, needed }) => {
      const complete = (c.place === "dialog" ? [blocked(c)] : known(c)).filter(
        (fact) =>
          fact.kind === "request" && fact.complete && fact.signers.length === Number(count) && fact.needed === Number(needed),
      );
      // The line can go on to say that it was denied or has changed since.
      const named = c.whole.includes(" since.");
      const over = deniedSince(c, complete);
      // In the confirmation it is about "this exact action", whatever came after it.
      const moved = c.place === "panel" ? movedFact(c) : null;
      return complete.length === 0
        ? NEVER
        : named
          ? null
          : over
            ? told(over, DENIED)
            : moved
              ? told(moved, MOVED)
              : null;
    },
  },
  {
    text: "Someone has denied the pull request since.",
    // The panel says who denied it instead.
    in: "dialog",
    falseWhen: (c) => unless(known(c).some((fact) => fact.kind !== "request" && fact.denied), NEVER),
  },
  {
    text: "The pull request has changed since.",
    in: "both",
    falseWhen: (c) =>
      unless(
        maybeMoved(c) ||
          known(c).some((fact) => fact.kind === "request" && fact.status === "superseded") ||
          (c.dialog && c.page.pr.n !== blocked(c).n),
        NEVER,
      ),
  },
  {
    text: "This is already released. There's nothing left to sign.",
    // The panel says "Released…" itself as soon as the page has read it. A newer commit
    // doesn't make it false: it is about the decision that this request is for.
    in: "dialog",
    falseWhen: (c) =>
      unless(releasedFact(c), UNDONE),
  },
  {
    text: "This request ran out or was replaced, so it can't be signed any more.",
    in: "both",
    // Only explainHold shows it: another request is open, or the reader can sign again.
    falseWhen: (c) => (c.place === "panel" ? aboutAttempt(c) : waitsForRelease(c)) ?? unless(replaced(c), NEVER),
  },
  {
    text: "The gate refused your signature, so this can't be signed any more.",
    in: "dialog",
    falseWhen: (c) => {
      const refused = refusal(c);
      const again =
        refused && known(c).find((fact) => fact.asked >= refused.read && requestOf(fact) === refused.request && canSign(fact));
      return again ? told(again, AGAIN) : unless(refused, NEVER);
    },
  },
  {
    text: "Someone denied this pull request, so this can't be signed any more.",
    in: "dialog",
    falseWhen: (c) => unless(known(c).some((fact) => newDeny(fact, blocked(c))), NEVER),
  },
  {
    text: "This pull request changed, so this can't be signed any more.",
    in: "dialog",
    falseWhen: (c) => unless(c.page.pr.n !== blocked(c).n || maybeMoved(c), NEVER),
  },
  {
    text: "This pull request changed or was denied, so this can't be signed any more.",
    in: "both",
    falseWhen: requestReplaced,
  },
  {
    text: "We can't tell whether this request can still be signed.",
    in: "dialog",
    // Another request may be newer, or a newer answer than the request's own says that it is open
    // again. Or the reader signed it, and an explainHold that overlaps that found no open request.
    falseWhen: (c) => {
      const mine = blocked(c);
      const expired = known(c).find(
        (fact) => fact.kind === "request" && fact.id === mine.id && fact !== mine && fact.status === "expired",
      );
      if (expired) {
        return told(expired, "the request ran out");
      }
      const signatures = known(c).filter((fact) => signs(fact) && requestOf(fact) === mine.id);
      const others = known(c).filter((fact) =>
        requestOf(fact) === null
          ? fact.kind === "hint" && fact.allowed && signatures.some((signed) => overlap(signed, fact))
          : fact !== mine && (requestOf(fact) !== mine.id || mine.status === "superseded"),
      );
      // One that was asked for after all of them says which request is open, if any is.
      const settles = known(c).find(
        (fact) =>
          fact.kind === "hint" &&
          fact.allowed &&
          (fact.request !== mine.id || mine.status === "open") &&
          [mine, ...others].every((one) => one === fact || fact.asked >= one.read),
      );
      return (
        waitsForRelease(c) ??
        (others.length === 0
          ? NEVER
          : settles
            ? told(settles, "whether it is open")
            : others.every((fact) => mine.status === "open" && mine.asked >= fact.read)
              ? told(mine, "it is open")
              : null)
      );
    },
  },
  { text: "Use Refresh to see what changed.", in: "panel", stands: ADVICE },
  { text: "Close this and start again.", in: "dialog", stands: ADVICE },
  { text: "Close this and read what changed.", in: "dialog", stands: ADVICE },
  { text: "Close this and read the new deny.", in: "dialog", stands: ADVICE },

  // Failed reads.
  { text: "The gate's event log failed its check. Don't release anything until an admin has looked at it.", in: "dialog", falseWhen: logWorks },
  { text: "Don't release anything", in: "page", falseWhen: logWorks },
  { text: "The activity log failed its check: it has been damaged or changed. Tell whoever runs this server.", in: "panel", falseWhen: logWorks },
  {
    text: "Couldn't check for changes.",
    in: "dialog",
    falseWhen: ({ last }) => unless(last.page === "failed" || last.request === "failed", "the last reads worked"),
  },
  { text: "The gate checks again when you sign.", in: "dialog", stands: "It is how the gate works." },

  // The rest of the confirmation.
  {
    text: "Release “Change {change}”",
    in: "dialog",
    falseWhen: (c, { change }) => unless(Number(change) === c.dialog!.request.n, "that is the title of another commit"),
  },
  {
    text: "Release app #7",
    in: "dialog",
    falseWhen: ({ dialog }) => unless(dialog!.openedOn.content !== dialog!.request.n, "the page had read the title"),
  },
  { text: "and overrule the deny", in: "dialog", falseWhen: (c) => unless(lists(c) === 1, NEVER) },
  { text: "and overrule {count} denies", in: "dialog", falseWhen: (c, { count }) => unless(Number(count) === lists(c), NEVER) },
  { text: "?", in: "dialogs", stands: "It ends the heading." },
  {
    text: "You're letting acme/app #7 merge into main.",
    in: "dialog",
    falseWhen: (c) => unless(agreeing(c) !== true, "the page has been told that more people must sign after this one"),
  },
  {
    text: "You're agreeing to let acme/app #7 merge into main.",
    in: "dialog",
    falseWhen: (c) =>
      unless(agreeing(c) !== false, "the page has been told that this signature is the last one needed"),
  },
  { text: "This overrules 1 deny.", in: "dialog", falseWhen: (c) => unless(lists(c) === 1, NEVER) },
  { text: "This overrules {count} denies.", in: "dialog", falseWhen: (c, { count }) => unless(Number(count) === lists(c), NEVER) },
  { text: "{person} denied it at {when}: “It logs the token.”", in: "dialog", stands: SIGNS },
  {
    text: "This covers commit {commit} only. If the code or the rules change, it is checked again.",
    in: "dialog",
    falseWhen: (c, { commit }) => unless(commit === shortCommit(c.dialog!.request.n), "that is another commit"),
  },
  {
    text: "{count} of {needed} people have signed.",
    in: "dialog",
    falseWhen: (c, { count }) => signedCount(c, Number(count), []),
  },
  {
    text: "{count} of {needed} people have signed: {people}",
    in: "dialog",
    falseWhen: (c, { count, people }) => signedCount(c, Number(count), people!.split(", ")),
  },
  { text: "It is recorded as alice.", in: "dialogs", stands: "It is who is signed in." },
  { text: "Exactly what your key signs", in: "dialogs", stands: "It is the heading of a closed section." },
  {
    text: "The latest title, description and diff aren't loaded on this page.",
    in: "dialog",
    falseWhen: ({ dialog, page }) =>
      unless(dialog!.openedOn.content !== dialog!.openedOn.pr.n || page.content !== page.pr.n, "the page had read them"),
  },
  { text: "Both decisions stay in the activity log.", in: "dialog", falseWhen: (c) => unless(lists(c) > 0, NEVER) },
  { text: "Release with your key", in: "dialog", falseWhen: (c) => offersKey(c) ?? unless(lists(c) === 0, "it overrules a deny") },
  { text: "Overrule with your key", in: "dialog", falseWhen: (c) => offersKey(c) ?? unless(lists(c) > 0, NEVER) },
  { text: "Waiting for your key…", in: "dialogs", falseWhen: ({ waiting }) => unless(waiting.key, "no key prompt is open") },
  {
    text: "Sending your signature…",
    in: "dialogs",
    falseWhen: ({ place, waiting }) =>
      unless(place === "deny" ? waiting.denySignature : waiting.approve !== null, "the gate has answered"),
  },
  {
    text: "Checking the latest state…",
    in: "dialogs",
    falseWhen: ({ waiting }) => unless(waiting.lookup, "nothing is being read"),
  },
  { text: "Cancel", in: "dialogs", stands: "It is a button that is always there." },
  { text: "Close", in: "dialogs", stands: "It is a button that is always there." },

  // The deny dialog: the reason.
  {
    text: "Deny “Change {change}”",
    in: "deny",
    falseWhen: ({ deny }, { change }) => unless(Number(change) === deny!.openedOn.pr.n, "that is the title of another commit"),
  },
  {
    text: "Deny app #7",
    in: "deny",
    falseWhen: ({ deny }) => unless(deny!.openedOn.content !== deny!.openedOn.pr.n, "the page had read the title"),
  },
  { text: "Why?", in: "deny", stands: "It is the name of the field." },
  { text: "It logs the token.", in: "deny", stands: "The reader typed it." },
  { text: "18 of 500", in: "deny", stands: "The reader always types the same reason." },
  { text: "Everyone who can read this gate can see your reason.", in: "deny", stands: "It is how the gate works." },
  { text: "Continue", in: "deny", stands: "It is a button that always works with a good reason." },
  { text: "Starting…", in: "deny", falseWhen: ({ waiting }) => unless(waiting.denyStart, "the gate has answered") },
  { text: "The gate gave no usable answer, so nothing was signed. Try again.", in: "deny", stands: ATTEMPT },
  { text: "This took longer than 5 minutes. Start again.", in: "deny", stands: ATTEMPT },
  {
    text: "You've already denied this pull request.",
    in: "deny",
    falseWhen: (c) => unless(c.facts.some((fact) => fact.kind !== "request" && fact.denies.some((id) => personOf(id) === PERSON_ID)), NEVER),
  },
  // In the past tense. The gate can have recorded the deny all the same, and they don't say.
  {
    text: "You had already denied this pull request, and that deny still stood for its latest commit.",
    in: "denials",
    // The dialog also says it when the gate doesn't start another deny, and then it is about any earlier one.
    falseWhen: (c) => (c.place === "deny" ? null : saysRecorded(c)),
  },
  { text: "The gate refused your signature. Start again.", in: "denials", falseWhen: saysRecorded },
  {
    text: "The gate had no open deny of this pull request from this sign-in. It may have run out, been used or replaced, or the gate may have restarted. Start again.",
    in: "denials",
    falseWhen: saysRecorded,
  },

  // The key.
  { text: "You're denying acme/app #7: “It logs the token.”", in: "deny", stands: SIGNS },
  {
    text: "The gate won't pass it unless a release overrules the deny. A new push doesn't change that.",
    in: "deny",
    falseWhen: ({ deny }) => unless(deny!.start?.needed === 1, "it takes more people"),
  },
  {
    text: "It takes {count} people to stop it. The gate counts each person once.",
    in: "deny",
    falseWhen: ({ deny }, { count }) => unless(deny!.start?.needed === Number(count), "it takes another number"),
  },
  { text: "Your deny stays after a new push.", in: "deny", falseWhen: ({ deny }) => unless(deny!.start, NEVER) },
  {
    text: "Until GitHub is updated, it can still merge.",
    in: "deny",
    falseWhen: ({ deny, page }) =>
      unless(deny!.start?.needed === 1 && page.pr.n === deny!.start.n && page.pr.settled, "no answer says that GitHub shows a success"),
  },
  {
    text: "This doesn't undo a merge, and the gate can't tell whether it has merged.",
    in: "deny",
    stands: "It is how the gate works: it records no merges.",
  },
  { text: "GitHub doesn't show your reason.", in: "deny", stands: "The signer never posts the reason, whatever the check shows." },
  {
    text: "Deny with your key",
    in: "deny",
    falseWhen: (c) =>
      ownDeny(c) ??
      unless(
        c.deny!.start && (c.denyAttempt?.id !== c.deny!.start.id || c.denyAttempt.state === "cancelled"),
        "the gate has had that signature",
      ),
  },
  { text: "Back", in: "deny", falseWhen: ({ waiting }) => unless(!waiting.denySignature, "the signature is on its way") },
];

/** The reader can deny it, and the page has read the newest result that it knows of. */
function canDeny(c: Context): Reason {
  const { pr } = c.page;
  const released = releasedFact(c);
  return (
    unread(c) ??
    denied(c) ??
    ownDeny(c) ??
    unless(pr.viewerDeny === "can_deny", "getPR doesn't say that the reader can") ??
    (released ? null : cardsMiss(c)) ??
    unless(released || pr.decided, "there is no result yet") ??
    (c.page.changed ? told(pr, "there is a new decision") : movedAway(c))
  );
}

/** That nobody knows if the deny was recorded: an answer that names it says so. */
function denyLost(c: Context): Reason {
  const { denyAttempt: attempt } = c;
  const named = attempt && readDeny(c, attempt.id);
  return attempt?.state !== "lost" ? NEVER : named ? told(named, "that deny was recorded") : null;
}

/** A refusal: once an answer names the deny, the page has to say that it was recorded. */
function saysRecorded(c: Context): Reason {
  const named = c.denyAttempt && readDeny(c, c.denyAttempt.id);
  return named ? told(named, "that deny was recorded") : null;
}

/** An answer about decision `from` or a later one that says that its checks have finished. That never goes back. */
function checksFinished(c: Context, from: number): Reason {
  const over = c.facts.find((fact) => fact.n >= from && (fact.kind === "request" || fact.decided));
  return over ? told(over, FINISHED) : null;
}

/** An answer that says that every check of this decision has a verdict. The gate makes a request only then. */
const lastVerdict = (c: Context): Fact | undefined =>
  known(c).find((fact) => fact.kind === "request" || fact.complete);

/** That it has a result and a check of it still has no verdict. */
function checkMissing(c: Context): Reason {
  const over = lastVerdict(c);
  const held = known(c).some((fact) => fact.kind !== "request" && fact.decided);
  return over ? told(over, FINISHED) : (unless(held, NEVER) ?? movedAway(c));
}

/** The checks that an explainHold named as still running, and that no answer has a verdict from. */
const namesMissing = (c: Context): string[] => {
  const answered = known(c).flatMap((fact) => (fact.kind === "request" ? [] : Object.keys(fact.verdicts)));
  return known(c)
    .flatMap((fact) => (fact.kind === "hint" ? fact.waitsFor : []))
    .filter((check) => !answered.includes(check));
};

/** An answer with a verdict or a result that the check cards don't have: they only draw getPR. */
function cardsMiss({ facts, page: { pr } }: Context): Reason {
  const newer = facts.find(
    (fact) =>
      fact.n === pr.n &&
      (fact.kind === "request"
        ? !pr.complete
        : (fact.decided && !pr.decided) || (fact.complete && !pr.complete) || Object.keys(fact.verdicts).some((check) => !(check in pr.verdicts))),
  );
  return newer ? told(newer, "there is a result that the check cards don't have") : null;
}

/** That there is a result that the page doesn't have, and a check without a verdict. */
function newerResult(c: Context): Reason {
  return cardsMiss(c) ? checkMissing(c) : NEVER;
}

function checksRun(c: Context): Reason {
  return c.page.pr.decided ? NEVER : (checksFinished(c, c.page.pr.n) ?? movedAway(c));
}

/** Its signers' names: only the reader's is known here. */
function releasedByReader(c: Context, person: string | undefined): Reason {
  return unless(person === "alice" && (hintNow(c)?.summary ?? "").includes(`(by ${PERSON_ID} at `), NEVER);
}

/** That the reader can release it: the page has been told so, and nothing since says otherwise. */
function canRelease(c: Context): Reason {
  const hint = hintNow(c);
  // A superseded request isn't open, but the reader can't sign it again when that is taken back.
  const signed = signedFact(c) ?? (hint && signedSuperseded(c, hint).find((fact) => fact.asOf > hint.asOf));
  return (
    canStart(c) ??
    (signed
      ? told(signed, SIGNED)
      : unless(hintNow(c) && canSign(hintNow(c)!), NEVER) ??
        // Behind the confirmation the box is told when the attempt is over.
        unless(c.dialog || hintNow(c)!.read > c.doubt, "an attempt has failed since that was read"))
  );
}

/**
 * A box that says why the reader can't release it themselves, even when it is denied.
 * Only current, decided, complete answers show that box, and the hint says which one.
 */
function pageViewerBox(c: Context, viewers: string[]): Reason {
  const shown =
    unread(c) ??
    waitsForRelease(c) ??
    unless(c.page.pr.current, MOVED) ??
    unless(c.page.pr.decided && c.page.pr.complete, "the page hasn't a finished result") ??
    unless(!c.page.pr.approved || denied(c) !== null, "the gate lets it merge");
  const viewer = hintNow(c)?.viewer;
  return shown ?? unless(viewer !== null && viewer !== undefined && viewers.includes(viewer), NEVER);
}

function notOnReleaseList(c: Context): Reason {
  if (c.reader !== "not on release list") {
    return "the reader is on the release list or isn't a pull request reader";
  }
  return pageViewerBox(c, ["not_on_release_list"]);
}

function workedOnIt(c: Context): Reason {
  if (c.reader !== "worked on it") {
    return "the reader isn't a pull request reader who worked on it";
  }
  return pageViewerBox(c, ["worked_on_pr"]);
}

function openForSomeoneElse(c: Context): Reason {
  return pageViewerBox(c, ["not_on_release_list", "worked_on_pr"]);
}

/** The refusal line's reason: the page was told why the reader can't release it. */
function refusedBecause(c: Context, viewer: string, reader: ReaderName): Reason {
  const said = newest(known(c).filter((fact): fact is HintFact => fact.kind === "hint" && fact.viewer !== null));
  return (
    nothingHappened(c) ??
    unless(c.reader === reader, "the reader is another kind") ??
    (said?.viewer === viewer
      ? null
      : said
        ? told(said, "the page says what the reader can do")
        : NEVER)
  );
}

/** How many people have to sign: only explainHold says so. */
const needs = (c: Context, count: number): Reason => unless(hintNow(c)?.needed === count, NEVER);

function noHint(c: Context): Reason {
  return canStart(c) ?? unless(hintNow(c)?.viewer === null, NEVER);
}

/** That a deny stops it, whoever made it. */
function isStopped(c: Context): Reason {
  const over = deniesStand(c) ? null : releasedFact(c);
  return over ? told(over, RELEASED) : unless(stopped(c), "no answer says that a deny stops it");
}

/** The denies that this person made, of all that the page has been told of. */
const who = (c: Context, person: string): string[] =>
  [...allDenies(c)].filter((id) =>
    person.startsWith("alice") ? personOf(id) === PERSON_ID : person.includes(personOf(id).slice(0, 8)),
  );

/** Whether an answer says that a deny was made on another commit than the one on screen. */
const madeEarlier = (c: Context, id: string): boolean => {
  const heads = c.facts.flatMap((fact) => (fact.kind === "request" ? [] : (fact.madeOn[id] ?? [])));
  return heads.length > 0 && heads.every((n) => n !== about(c));
};

/**
 * The denies that no release which still counts has overruled. A deny is on every commit of
 * the pull request and a release on only one, so all of them stand on a newer version.
 */
const openDenies = (c: Context): string[] => {
  const over = !deniesStand(c) && releasedFact(c)
    ? known(c).flatMap((fact) => (fact.kind !== "request" ? fact.overrules : fact.complete ? fact.denies : []))
    : [];
  return [...allDenies(c)].filter((id) => !over.includes(id));
};

/** That there are denies, and not enough of them to stop it. */
function tooFew(c: Context): Reason {
  const deny = unread(c) ?? denied(c);
  return deny ?? unless(openDenies(c).length > 0, NEVER);
}

/** That a newer version waits for its checks. */
function newerWaits(c: Context): Reason {
  return c.page.pr.current ? NEVER : checksFinished(c, c.page.pr.n + 1);
}

function changedSince(c: Context): Reason {
  return unless(c.page.changed || c.facts.some((fact) => fact.n > c.page.pr.n), "nothing newer than the page is known");
}

/** Once it needs a release and can't have one, only a new decision changes that. */
function takesNoRelease(c: Context): Reason {
  return checksFinished(c, c.page.pr.n + 1) ?? unless(maybeStale(c), NEVER);
}

/** That the checks have finished and the page doesn't have their result. */
function resultMissing(c: Context): Reason {
  const released = releasedFact(c);
  return c.page.pr.complete
    ? told(c.page.pr, "what the result is")
    : released
      ? told(released, RELEASED)
      : (unless(lastVerdict(c), NEVER) ?? movedAway(c));
}

/** That the gate lets it merge now: an answer that there is a newer version ends that too. */
function stillCurrent(c: Context): Reason {
  const moved = movedFact(c);
  return moved ? told(moved, MOVED) : null;
}

function passed(c: Context): Reason {
  return unless(c.page.pr.approved, NEVER) ?? unread(c) ?? denied(c) ?? movedAway(c) ?? stillCurrent(c);
}

function letsMerge(c: Context): Reason {
  return released(c, null) ?? stillCurrent(c);
}

function releaseRecorded(c: Context): Reason {
  const recorded = known(c).filter((fact) => fact.kind === "request" && fact.complete);
  const over = deniedSince(c, recorded);
  const moved = movedFact(c);
  return recorded.length === 0 ? NEVER : over ? told(over, DENIED) : moved ? told(moved, MOVED) : null;
}

function stillSent(c: Context): Reason {
  if (c.denyAttempt) {
    return unless(c.waiting.denySignature, "the gate has answered, or the answer was lost") ?? saysRecorded(c);
  }
  return aboutAttempt(c) ?? unless(c.waiting.approve === c.page.pr.n, "the gate has answered, or the answer was lost");
}

function requestReplaced(c: Context): Reason {
  const replaced = newest(known(c).filter((fact) => fact.kind === "request" && fact.status === "superseded"));
  const hint = hintNow(c);
  const over = replaced && c.place === "panel" && hint && (hint.asked >= replaced.read || newDeny(hint, replaced)) ? hint : null;
  // The gate can take that back, and then says that the same request is open.
  const back =
    replaced && known(c).find((fact) => fact.kind === "request" && fact.id === requestOf(replaced) && fact.status === "open" && fact.asked >= replaced.read);
  return over?.viewer
    ? told(over, "the reader can sign or has signed")
    : back
      ? told(back, "that request is open again")
      : unless(replaced, NEVER);
}

function logWorks({ last }: Context): Reason {
  return unless(last.page === "chain_invalid" || last.request === "chain_invalid", "the reads that said so work again");
}

function signedCount(c: Context, count: number, people: string[]): Reason {
  const { request } = c.dialog!;
  const { signers } = request;
  const signed = signedHere(c);
  const released = request.complete ? null : releasedFact(c);
  const conflict = signs(request)
    ? undefined
    : c.refusals.find((one) => one.request === request.id && one.code === "conflict");
  return released
    ? told(released, RELEASED)
    : signed && !signs(request)
      ? told(signed, "the reader has signed too")
      : conflict
        ? told(conflict, "this key has signed it before")
      : unless(
          count === signers.length && people.length === count && people.includes("alice (You)") === signers.includes(PERSON_ID),
          `the page has been told that ${signers.length} people have signed`,
        );
}

const PERSON = "(?:alice(?: \\(You\\))?|Unknown person \\(per_[bc]{4}…\\))";
const VALUES: Record<string, string> = {
  change: "\\d+",
  checks: "[a-z0-9-]+(?: and [a-z0-9-]+)?",
  commit: "[0-9a-f]{7}",
  count: "\\d+",
  needed: "\\d+",
  people: `${PERSON}(?:, ${PERSON})*`,
  person: PERSON,
  when: "[0-9-]+ [0-9:]+ UTC",
};

const PATTERNS = SENTENCES.map((sentence) => ({
  sentence,
  pattern: new RegExp(
    sentence.text
      .replace(/[.?()|]/g, "\\$&")
      .replace(/\{(\w+)\}/g, (_, name: string) => `(?<${name}>${VALUES[name]!})`),
    "y",
  ),
}));

/** The places that a sentence belongs to. */
export const placesOf = ({ in: place }: Sentence): Array<Context["place"]> =>
  place in PLACES ? PLACES[place as keyof typeof PLACES] : [place as Context["place"]];
const isIn = (sentence: Sentence, place: Context["place"]): boolean => placesOf(sentence).includes(place);

export interface Found {
  sentence: Sentence;
  said: string;
  value: Record<string, string>;
}

/**
 * The known sentences of one line, read from the left; several can share a line.
 * `unknown` is what is left when none fits.
 */
export function readLine(line: string, place: Context["place"]): { found: Found[]; unknown: string | null } {
  const found: Found[] = [];
  for (let at = 0; at < line.length; ) {
    if (line[at] === " ") {
      at += 1;
      continue;
    }
    let best: Found | null = null;
    for (const { sentence, pattern } of PATTERNS) {
      pattern.lastIndex = at;
      const match = isIn(sentence, place) ? pattern.exec(line) : null;
      if (match && match[0].length > (best?.said.length ?? 0)) {
        best = { sentence, said: match[0], value: { ...match.groups } };
      }
    }
    if (!best) {
      return { found, unknown: line.slice(at) };
    }
    found.push(best);
    at += best.said.length;
  }
  return { found, unknown: null };
}
