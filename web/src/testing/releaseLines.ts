/**
 * Every sentence that the release panel and the key confirmation can show in the
 * random walks (releaseWalk.tsx), and what makes each one false. A sentence that
 * isn't here fails the walk, so a new line on either adds a row. `{…}` stands for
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
import {
  shortCommit,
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

/** All that the page has been told, and what it still waits for. */
export interface Context {
  place: "panel" | "dialog";
  /** Every answer that the page used, oldest first. */
  facts: Fact[];
  /** Every 409 to a start or a signature, oldest first. */
  refusals: Refusal[];
  page: PageRead;
  dialog: { request: RequestFact; openedOn: PageRead } | null;
  attempt: Attempt | null;
  /** The last read that wasn't dropped. */
  last: Record<"page" | "request", "ok" | "failed" | "chain_invalid">;
  /**
   * An attempt failed then, or the confirmation closed after a failed read, so the page
   * no longer says who can sign by an older hint (web-ui.md, Release panel).
   */
  doubt: number;
  /** The decision that the reader last tried to release, until the confirmation opens or a Refresh. */
  started: number | null;
  waiting: { start: boolean; key: boolean; approve: number | null; lookup: boolean };
  /** The line on screen that it is part of. */
  whole: string;
}

/** Why a sentence is false, or null. */
type Reason = string | null;

export interface Sentence {
  text: string;
  in: "panel" | "dialog" | "both";
  /** For a sentence that no answer can make false: why not. */
  stands?: string;
  falseWhen?: (c: Context, value: Record<string, string>) => Reason;
}

const told = (fact: Fact | Refusal, what: string): string => `the page has been told that ${what} (step ${fact.step})`;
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
    (!fact.complete && fact.signers.length >= fact.needed && !knowsMore(released!, fact));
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
 * An answer that says there is something newer than this decision, unless a newer answer says
 * that the change was taken back. A newer decision stays newer here.
 */
const movedFact = (c: Context): Fact | null =>
  c.facts.find(
    (fact) =>
      saysMoved(c, fact) &&
      (fact.n > about(c) || !c.facts.some((one) => saysCurrent(c, one) && one.asOf > fact.asOf)),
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

/** The newest answer that says the reader has signed, when nothing read since undoes it. */
function signedFact(c: Context): Fact | null {
  const facts = known(c);
  const signed = newest(facts.filter((fact) => signs(fact) && !ended(fact)));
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
const hintNow = ({ page: { hint }, facts }: Context): HintFact | null =>
  hint && !facts.some((fact) => knowsMore(fact, hint)) ? hint : null;

/** "You've signed" and "Approval recorded": false once the signature no longer waits for anyone. */
function signatureWaits(c: Context): Reason {
  const facts = known(c);
  const over = waitsForRelease(c);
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
    // The line stays when the page can't tell which answer is newer (web-ui.md, Release
    // panel: only a read that began after the line ends it). A deny is never taken back,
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
  return (
    waitsForRelease(c) ??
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
      : fact.current && fact.decided && fact.denied;

/** "You can release it.", and that a decision still waits for a release. */
function waitsForRelease(c: Context): Reason {
  const released = releasedFact(c);
  const moved = movedFact(c);
  return released ? told(released, RELEASED) : moved ? told(moved, MOVED) : null;
}

/** The gate's 409 to a signature on the request of the open confirmation. */
const refusal = (c: Context): Refusal | undefined => c.refusals.find((one) => one.request === c.dialog!.request.id);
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
  const deny = known(c).find((fact) => newDeny(fact, request));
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

/** What an attempt left behind: a newer fact about the pull request beats it. */
function aboutAttempt(c: Context, signed = signedFact(c)): Reason {
  const released = releasedFact(c);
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
 * decision, or the end of the request, doesn't end them (web-ui.md, Release panel).
 */
function nothingHappened(c: Context): Reason {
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

/** Every deny that any answer has named. Each person denies once here, so it counts people too. */
const allDenies = (c: Context): Set<string> => new Set(c.facts.flatMap((fact) => fact.denies));

/** An answer says that a deny stops this decision or a newer one, or that one undid its release. */
const stopped = (c: Context): boolean =>
  release(c).undone !== null ||
  sinceThen(c).some((fact) =>
    fact.kind === "pr" ? fact.stopped : fact.kind === "hint" ? fact.denied : fact.signers.length >= fact.needed && !fact.complete,
  );

/** How many people have denied it: every answer can name one that the others don't. */
function deniedBy(c: Context, people: number): Reason {
  const moved = movedFact(c);
  const released = moved ? null : releasedFact(c);
  const count = allDenies(c).size;
  return released
    ? told(released, RELEASED)
    : (unless(count === people, count > people ? `${MORE}: ${count}` : NEVER) ??
        unless(stopped(c), "no answer says that this stops it"));
}

/** "Releasing it overrules…": that it can still be released, too. */
const overruling = (c: Context, people: number): Reason => deniedBy(c, people) ?? canStart(c);

/** A deny that nothing overrules: a denied pull request never reads as let through (web-ui.md, Denied pull requests). */
function denied(c: Context): Reason {
  const deny = sinceThen(c).find(
    (fact) => ((fact.kind === "pr" && fact.stopped) || (fact.kind === "hint" && fact.denied)) && !outlived(c, fact),
  );
  return deny ? told(deny, DENIED) : null;
}

/**
 * Whether a request answer names another open request than this hint, and the two overlap: each
 * was asked for before the other arrived. Then nothing tells the page which request is over.
 */
const unordered = (c: Context, hint: HintFact): boolean =>
  known(c).some(
    (fact) =>
      fact.kind === "request" &&
      fact.status === "open" &&
      fact.id !== hint.request &&
      fact.asked < hint.read &&
      hint.asked < fact.read &&
      fact.denies.length === hint.denies.length,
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
const openedChanged = (c: Context, commit: string | undefined, loaded: boolean): Reason => {
  const { pr, changed, content } = c.dialog!.openedOn;
  return unless(changed && commit === shortCommit(pr.n) && (content === pr.n) === loaded, NEVER);
};

const ATTEMPT = "It is about one attempt, which newer answers don't undo.";
const ADVICE = "It is advice, and always follows the sentence that it belongs to.";
const SIGNS = "It comes from what is signed, which never changes while it is on screen.";

export const SENTENCES: Sentence[] = [
  // The panel: what the page itself has read.
  { text: "Release", in: "panel", stands: "It is the heading." },
  {
    text: "You can release it.",
    in: "panel",
    falseWhen: (c) => {
      const signed = signedFact(c);
      return (
        canStart(c) ??
        (signed
          ? told(signed, SIGNED)
          : unless(hintNow(c) && canSign(hintNow(c)!), NEVER) ??
            // Behind the confirmation the panel is told when the attempt is over.
            unless(c.dialog || hintNow(c)!.read > c.doubt, "an attempt has failed since that was read"))
      );
    },
  },
  { text: "You've signed. Waiting for someone else.", in: "both", falseWhen: signatureWaits },
  {
    text: "A person with a key can release it.",
    in: "panel",
    falseWhen: (c) => canStart(c) ?? unless(hintNow(c)?.viewer === null, NEVER),
  },
  {
    text: "Couldn't check who can release it. Use Refresh.",
    in: "panel",
    falseWhen: (c) => {
      const hint = hintNow(c);
      // Nothing says who can sign now after a failed attempt, or once the request that the
      // reader had signed is over.
      const old = hint && (signs(hint) ? !signedFact(c) || unordered(c, hint) : hint.viewer === "can_sign" && hint.read <= c.doubt);
      return waitsForRelease(c) ?? (hint && !old ? told(hint, "explainHold answered") : null);
    },
  },
  { text: "Denied by a person.", in: "panel", falseWhen: (c) => deniedBy(c, 1) },
  { text: "Denied by {count} people.", in: "panel", falseWhen: (c, { count }) => deniedBy(c, Number(count)) },
  { text: "Releasing it overrules the deny.", in: "panel", falseWhen: (c) => overruling(c, 1) },
  { text: "Releasing it overrules the denies.", in: "panel", falseWhen: (c) => overruling(c, 2) },
  {
    text: "There's a newer commit, base or policy. Wait for the new checks.",
    in: "panel",
    // The second half is about the newer decision.
    falseWhen: (c) => (c.page.pr.current ? NEVER : checksFinished(c, c.page.pr.n + 1)),
  },
  {
    text: "There's a newer commit, base or policy. Use Refresh to see it.",
    in: "panel",
    falseWhen: (c) => unless(c.facts.some((fact) => fact.n > c.page.pr.n), "nothing newer than the page is known"),
  },
  {
    text: "There's a newer commit, base or policy, or the gate is checking this one again. Wait for the new result.",
    in: "panel",
    // Once it needs a release and can't have one, only a new decision changes that.
    falseWhen: (c) => checksFinished(c, c.page.pr.n + 1) ?? unless(maybeStale(c), NEVER),
  },
  {
    text: "The checks have finished. Use Refresh to see the result.",
    in: "panel",
    falseWhen: (c) => {
      const released = releasedFact(c);
      return c.page.pr.decided
        ? told(c.page.pr, "what the result is")
        : released
          ? told(released, RELEASED)
          : (unless(checksFinished(c, c.page.pr.n), NEVER) ?? movedAway(c));
    },
  },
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
  { text: "Checks are still running.", in: "panel", falseWhen: checksRun },
  {
    text: "It can't be released until its checks finish.",
    in: "panel",
    falseWhen: (c) => checksRun(c) ?? unless(stopped(c), NEVER),
  },
  {
    text: "Passed its checks. Nothing to release.",
    in: "panel",
    falseWhen: (c) => unless(c.page.pr.approved, NEVER) ?? denied(c) ?? movedAway(c),
  },
  {
    text: "Released for this commit.",
    in: "panel",
    falseWhen: (c) => released(c, false),
  },
  {
    text: "Released for this commit, overruling a deny.",
    in: "panel",
    falseWhen: (c) => released(c, true),
  },
  {
    text: "GitHub hasn't been updated yet.",
    in: "panel",
    // Only getPR says what GitHub has.
    falseWhen: ({ page }) => unless(!page.pr.settled, told(page.pr, "GitHub has been updated")),
  },
  { text: "Released with a key.", in: "panel", falseWhen: (c) => released(c, null) },
  {
    text: "Released: a person released this decision with a key (by alice at {time}).",
    in: "panel",
    falseWhen: (c) => released(c, false) ?? unless(releasedByReader(c, false), NEVER),
  },
  {
    text: "Released: a person released this decision with a key and overruled a deny (by alice at {time}).",
    in: "panel",
    falseWhen: (c) => released(c, true) ?? unless(releasedByReader(c, true), NEVER),
  },
  // It stays when the reader has signed: a hint never locks signing (web-ui.md, Release panel).
  { text: "Review and release", in: "panel", falseWhen: canStart },
  { text: "Open the request", in: "panel", falseWhen: signatureWaits },
  {
    text: "Starting release…",
    in: "panel",
    falseWhen: ({ waiting }) => unless(waiting.start, "the gate has answered"),
  },

  // The panel: what became of an attempt.
  {
    text: "Release recorded.",
    in: "panel",
    falseWhen: (c) => {
      const recorded = known(c).filter((fact) => fact.kind === "request" && fact.complete);
      const over = deniedSince(c, recorded);
      const moved = movedFact(c);
      return recorded.length === 0 ? NEVER : over ? told(over, DENIED) : moved ? told(moved, MOVED) : null;
    },
  },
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
  {
    text: "Your signature was sent. Waiting for the gate's answer.",
    in: "panel",
    falseWhen: (c) =>
      aboutAttempt(c) ?? unless(c.waiting.approve === c.page.pr.n, "the gate has answered, or the answer was lost"),
  },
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
  { text: "Nothing was signed.", in: "both", falseWhen: nothingHappened },
  { text: "The key prompt was cancelled or timed out. Try again when you're ready.", in: "both", falseWhen: nothingHappened },
  { text: "Nothing was released. You're not allowed to release this.", in: "both", falseWhen: nothingHappened },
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
    // It is about the read of the request. The release and the signature answer what that
    // read was for; a newer commit or a deny doesn't, and the advice still holds.
    falseWhen: (c) => {
      const since = c.facts.find(
        (fact) => fact.kind === "request" && fact.id === c.dialog!.request.id && fact.read > (c.attempt?.failed ?? 0),
      );
      const released = releasedFact(c);
      const signed = signedFact(c);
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
    falseWhen: (c) => {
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
    },
  },
  {
    text: "We can't tell whether this request can still be signed.",
    in: "dialog",
    // Another request may be newer, or a newer answer than the request's own says that it is open again.
    falseWhen: (c) => {
      const mine = blocked(c);
      const others = known(c).filter((fact) => fact !== mine && requestOf(fact) !== null && (requestOf(fact) !== mine.id || mine.status === "superseded"));
      return (
        waitsForRelease(c) ??
        (others.length === 0 ? NEVER : others.every((fact) => mine.status === "open" && mine.asked >= fact.read) ? told(mine, "it is open") : null)
      );
    },
  },
  { text: "Use Refresh to see what changed.", in: "panel", stands: ADVICE },
  { text: "Close this and start again.", in: "dialog", stands: ADVICE },
  { text: "Close this and read what changed.", in: "dialog", stands: ADVICE },
  { text: "Close this and read the new deny.", in: "dialog", stands: ADVICE },

  // Failed reads.
  {
    text: "The gate's event log failed its check. Don't release anything until an admin has looked at it.",
    in: "both",
    falseWhen: ({ last }) =>
      unless(last.page === "chain_invalid" || last.request === "chain_invalid", "the reads that said so work again"),
  },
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
  { text: "?", in: "dialog", stands: "It ends the heading." },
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
  { text: "It is recorded as alice.", in: "dialog", stands: "It is who is signed in." },
  { text: "Exactly what your key signs", in: "dialog", stands: "It is the heading of a closed section." },
  {
    text: "This pull request changed while you were reading. You're now looking at commit {commit}.",
    in: "dialog",
    falseWhen: (c, { commit }) => openedChanged(c, commit, true),
  },
  {
    text: "This pull request changed while you were reading. The decision shown is for commit {commit}.",
    in: "dialog",
    falseWhen: (c, { commit }) => openedChanged(c, commit, false),
  },
  {
    text: "The latest title, description and diff aren't loaded on this page.",
    in: "dialog",
    falseWhen: ({ dialog, page }) =>
      unless(dialog!.openedOn.content !== dialog!.openedOn.pr.n || page.content !== page.pr.n, "the page had read them"),
  },
  { text: "Release with your key", in: "dialog", falseWhen: offersKey },
  { text: "Waiting for your key…", in: "dialog", falseWhen: ({ waiting }) => unless(waiting.key, "no key prompt is open") },
  {
    text: "Sending your signature…",
    in: "dialog",
    falseWhen: ({ waiting }) => unless(waiting.approve !== null, "the gate has answered"),
  },
  {
    text: "Checking the latest state…",
    in: "dialog",
    falseWhen: ({ waiting }) => unless(waiting.lookup, "nothing is being read"),
  },
  { text: "Cancel", in: "dialog", stands: "It is a button that is always there." },
  { text: "Close", in: "dialog", stands: "It is a button that is always there." },
];

/** An answer about decision `from` or a later one that says that its checks have finished. That never goes back. */
function checksFinished(c: Context, from: number): Reason {
  const over = c.facts.find((fact) => fact.n >= from && (fact.kind === "request" || fact.decided));
  return over ? told(over, FINISHED) : null;
}

function checksRun(c: Context): Reason {
  return c.page.pr.decided ? NEVER : (checksFinished(c, c.page.pr.n) ?? movedAway(c));
}

function releasedByReader(c: Context, deny: boolean): boolean {
  const summary = hintNow(c)?.summary ?? "";
  return summary.includes(`(by ${PERSON_ID} at `) && summary.includes("overruled") === deny;
}

function signedCount(c: Context, count: number, people: string[]): Reason {
  const { request } = c.dialog!;
  const { signers } = request;
  const signed = signedHere(c);
  const released = request.complete ? null : releasedFact(c);
  const refused = signs(request) ? undefined : refusal(c);
  return released
    ? told(released, RELEASED)
    : signed && !signs(request)
      ? told(signed, "the reader has signed too")
      : refused?.code === "conflict"
        ? told(refused, "this key has signed it before")
      : unless(
          count === signers.length && people.length === count && people.includes("alice (You)") === signers.includes(PERSON_ID),
          `the page has been told that ${signers.length} people have signed`,
        );
}

const PERSON = "(?:alice(?: \\(You\\))?|Unknown person \\(per_[bc]{4}…\\))";
const VALUES: Record<string, string> = {
  change: "\\d+",
  commit: "[0-9a-f]{7}",
  count: "\\d+",
  needed: "\\d+",
  people: `${PERSON}(?:, ${PERSON})*`,
  person: PERSON,
  time: "[0-9TZ:-]+",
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
      const match = sentence.in === place || sentence.in === "both" ? pattern.exec(line) : null;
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
