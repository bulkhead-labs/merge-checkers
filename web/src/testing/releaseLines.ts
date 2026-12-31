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
  /** Null when explainHold failed, or is about another decision or from before a deny. */
  hint: HintFact | null;
  /** The decision whose title and diff the page has. */
  content: number;
  /** The decision changed since the last Refresh. */
  changed: boolean;
  /** The first load or a Refresh in which every read worked, with no newer commit between them. */
  goodRefresh: boolean;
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
  /** The request of the confirmation that closed last, until a read of the page says who can sign. */
  closed: RequestFact | null;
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
  /** The sentence that is being checked, as in SENTENCES and as it is on screen. */
  line: string;
  said: string;
  /** The line on screen that it is part of. */
  whole: string;
  /** What counts as fixed, in the test that proves that it is still there. */
  fixed: Fixed | null;
}

/** One known fault, for one sentence in one place. */
export interface Fixed {
  fault: KnownFault;
  place: Context["place"];
  said: string;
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

/**
 * What counts for a line in this place. Behind an open confirmation the panel says what
 * the page itself read and what the gate answered to a signature; it gets the rest once
 * the confirmation closes. After a getPR that failed the page keeps its old state and
 * says that it may be out of date; only the confirmation must go by the explainHold
 * beside it (web-ui.md, Release panel, Quiet and Key confirmation).
 */
const heard = (c: Context): Fact[] =>
  c.place === "dialog"
    ? c.facts
    : c.facts.filter(
        (fact) =>
          !(c.dialog && ((fact.kind === "request" && !fact.signature) || (fact.kind === "hint" && fact.reason))) &&
          !(fact.kind === "hint" && fact.alone),
      );

const known = (c: Context): Fact[] => heard(c).filter((fact) => fact.n === about(c));

/** What was said about this decision or a newer one. */
const sinceThen = (c: Context): Fact[] => heard(c).filter((fact) => fact.n >= about(c));

/** Whether `fact` knows a deny that `than` doesn't. A request knows those that it lists. */
const knowsMore = (fact: Fact, than: Fact): boolean => fact.denies.some((id) => !than.denies.includes(id));

/**
 * The newest answer that says this decision was released, and a newer one that says that a
 * deny undid that. Any of the three reads can be the first to say either.
 */
function release(c: Context): { released: Fact | null; undone: Fact | null } {
  const facts = known(c);
  const released = newest(
    facts.filter(
      (fact) => (fact.kind === "request" ? fact.complete : fact.released) && !isKnown(c, fact, RELEASED),
    ),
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

/** The answers that say there is something newer than this decision. */
const movedFacts = (c: Context): Fact[] =>
  heard(c).filter(
    (fact) =>
      fact.kind !== "request" &&
      (fact.n > about(c) || (fact.n === about(c) && (fact.kind === "pr" ? !fact.current : fact.stale))) &&
      !isKnown(c, fact, MOVED),
  );
const movedFact = (c: Context): Fact | null => movedFacts(c)[0] ?? null;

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
 * True when getPR or explainHold, knowing this deny, says that the decision passes: a release
 * overrules it, or had counted before and this deny is too few to undo that.
 */
const outlived = (c: Context, deny: Fact): boolean =>
  deny.kind !== "request" &&
  // A release never covers a newer decision.
  deny.n === about(c) &&
  known(c).some(
    (fact) =>
      (fact.kind === "hint" ? fact.passes : fact.kind === "pr" && fact.released) &&
      deny.denies.every((id) => fact.denies.includes(id)),
  );

/**
 * The end of a request undoes a signature on it, not one on the request that replaced
 * it: that one knows another deny, or was read after this request had ended.
 */
const ends = (c: Context, request: Fact, signed: Fact): boolean =>
  request.kind === "request" &&
  ended(request) &&
  signs(request) &&
  !newDeny(signed, request) &&
  !known(c).some(
    (fact) => fact.kind === "request" && fact.id === request.id && ended(fact) && fact.asOf <= signed.asOf,
  );

/** The newest answer that says the reader has signed, when nothing read since undoes it. */
function signedFact(c: Context): Fact | null {
  const facts = known(c);
  const signed = newest(facts.filter((fact) => signs(fact) && !ended(fact) && !isKnown(c, fact, SIGNED)));
  const undone = facts.some(
    (fact) => signed && (newDeny(fact, signed) || (fact.asOf > signed.asOf && (ends(c, fact, signed) || canSign(fact)))),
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

interface Exception {
  in: Array<Context["place"]>;
  /** The only sentences that it is about, and the only reasons why they are false. */
  lines: string[];
  why: string[];
  /**
   * Also after a load in which every read worked: two of its reads can disagree, a
   * refused start or a late answer adds its line afterwards, or the load shows less than
   * the page had read before.
   */
  afterRefresh?: true;
  /** Whether `over`, the answer that makes the sentence false, is this fault and no other. */
  covers(c: Context, over: Fact): boolean;
}

/** The line about an attempt that sent no signature, or whose signature was refused. */
const NOTHING_HAPPENED = [
  "Nothing was signed.",
  "The key prompt was cancelled or timed out. Try again when you're ready.",
  "Nothing was released. You're not allowed to release this.",
];

/** The other lines about an attempt. */
const ABOUT_ATTEMPT = [
  "Your signature was sent. Waiting for the gate's answer.",
  "We couldn't confirm that your signature arrived.",
  "We couldn't load the latest state. Close this and use Refresh before you try again.",
  "This request expired before enough people signed it.",
  "This release request changed.",
];

const OVERRULES = ["Releasing it overrules the deny.", "Releasing it overrules the denies."];
const DENIED_PANEL = ["Denied by a person.", "Denied by {count} people.", ...OVERRULES];
const RELEASED_PANEL = [
  "Released for this commit.",
  "Released for this commit, overruling a deny.",
  "Released with a key.",
  "Released: a person released this decision with a key (by alice at {time}).",
  "Released: a person released this decision with a key and overruled a deny (by alice at {time}).",
];
const COMPLETE = "Release complete: {count} of {needed} people approved this exact action.";
const COUNTS = ["{count} of {needed} people have signed.", "{count} of {needed} people have signed: {people}"];

/** An older answer to the page showed the signature; the latest says nothing about the reader. */
const forgotten = ({ page }: Context, over: Fact): boolean =>
  over.kind === "hint" && over.read < page.pr.read && !page.hint?.viewer;

/** The request of the open confirmation, or of the one just closed. */
const subject = (c: Context): RequestFact | null => c.dialog?.request ?? c.closed;

/**
 * The contradictions known so far, not all that there may be: https://github.com/bulkhead-labs/merge-checkers/issues/406
 * and https://github.com/bulkhead-labs/merge-checkers/issues/432, by the numbers there.
 * Whoever fixes one removes it here. s419_random_steps.test.tsx has the steps that
 * lead to each, and fails once they no longer do.
 */
export const KNOWN_FAULTS = {
  /** The request reads as replaced or expired; the page's own read of that moment failed or is older. */
  "#406 request ended": {
    in: ["panel"],
    lines: ["You've signed. Waiting for someone else.", "Open the request", "Approval recorded — waiting for {count} more people."],
    why: [ENDED],
    covers: (c, over) => !c.dialog && (c.page.pr.asOf <= over.asOf || c.page.hint === null),
  },
  /** Someone denied it, and explainHold doesn't say who can sign now: it failed, or it already knows of a newer commit. */
  "#406 denied": {
    in: ["panel"],
    lines: [
      "You've signed. Waiting for someone else.",
      "Approval recorded — waiting for {count} more people.",
      "Release recorded.",
      COMPLETE,
    ],
    why: [DENIED],
    covers: (c) => !c.dialog && !c.page.hint?.viewer,
  },
  /**
   * An answer to the page showed the signature, but its own state no longer does: the
   * latest read says nothing about the reader and this decision, or shows the release.
   */
  "#432 fault 1": {
    in: ["dialog"],
    lines: ["Release with your key", ...COUNTS],
    why: [SIGNED],
    covers: (c, over) =>
      forgotten(c, over) ||
      (over.kind === "hint" &&
        (c.page.pr.released || (over.read < c.page.pr.read && c.page.pr.n !== c.dialog!.request.n))),
  },
  /**
   * The request still reads as open with the signature on it; the page has read that
   * the reader can sign again. After Close the panel says it too, until a read says who can sign.
   */
  "#432 fault 2": {
    in: ["dialog", "panel"],
    lines: ["You've signed. Waiting for someone else."],
    why: [AGAIN],
    covers: (c, over) => {
      const request = subject(c);
      return over.kind === "hint" && request !== null && signs(request) && !ended(request);
    },
  },
  /** A start was refused, and the reload that followed or a later read found a deny or a new decision. */
  "#432 fault 3": {
    in: ["panel"],
    lines: ["This decision is no longer releasable; the state was refreshed."],
    why: [RELEASABLE],
    afterRefresh: true,
    covers: (c, over) => (over.kind !== "request" && over.denied) || c.page.pr.n !== c.started,
  },
  /** Only the look-up of the reason for a refusal showed it: a deny, a release, a newer commit or the signature. */
  "#432 fault 4": {
    in: ["dialog", "panel"],
    lines: [
      "Release with your key",
      ...NOTHING_HAPPENED,
      ...ABOUT_ATTEMPT,
      ...COUNTS,
      ...DENIED_PANEL,
      "Couldn't check who can release it. Use Refresh.",
      "Review and release",
    ],
    why: [DENIED, MORE, RELEASED, MOVED, SIGNED],
    covers: (_, over) => over.kind === "hint" && over.reason,
  },
  /**
   * The page read the signature on an older request than the one that a late answer
   * opened. After Close the panel says it too, until a read says who can sign.
   */
  "#432 fault 5": {
    in: ["dialog", "panel"],
    lines: [
      "You've signed. Waiting for someone else.",
      "Open the request",
      "You're agreeing to let acme/app #7 merge into main.",
    ],
    why: [AGAIN],
    covers: (c, over) =>
      over.kind === "request" && over.id === subject(c)?.id && c.page.hint !== null && signs(c.page.hint),
  },
  /**
   * A deny undid the release, and only the request reads so yet: replaced and no longer
   * complete, or a new one that is open or ran out. The dialog trusts the page's own older read,
   * which shows the release. After Close the panel does too.
   */
  "#432 fault 6": {
    in: ["dialog", "panel"],
    lines: ["This is already released. There's nothing left to sign.", ...RELEASED_PANEL],
    why: [UNDONE, LOST],
    covers: ({ page: { pr } }, over) =>
      over.kind === "request" &&
      !over.complete &&
      pr.released &&
      pr.n === over.n &&
      pr.asOf < over.asOf,
  },
  /**
   * The page's own read shows the release, and also a newer commit that is denied, which
   * hides it. Any newer commit hides the reader's signature in the same way.
   */
  "#432 fault 7": {
    in: ["panel", "dialog"],
    lines: [...NOTHING_HAPPENED, ...ABOUT_ATTEMPT],
    why: [RELEASED, SIGNED],
    afterRefresh: true,
    covers: ({ page: { hint, pr } }, over) =>
      !pr.current &&
      (signs(over) ? over === hint : over.kind !== "request" && pr.released && pr.stopped && !pr.denied),
  },
  /**
   * As fault 1, for the lines about an attempt: explainHold failed, or gives no hint while
   * the release is recorded. A new decision makes the page forget a release in the same way.
   */
  "#432 fault 8": {
    in: ["panel", "dialog"],
    lines: [...NOTHING_HAPPENED, ...ABOUT_ATTEMPT],
    why: [SIGNED, RELEASED],
    afterRefresh: true,
    covers: (c, over) => (signs(over) ? forgotten(c, over) : over.kind !== "request" && over.n < c.page.pr.n),
  },
  /** Only explainHold says so far that it was released; the getPR beside it was a moment too early. */
  "#432 fault 9": {
    in: ["panel", "dialog"],
    lines: [
      "A person with a key can release it.",
      "Couldn't check who can release it. Use Refresh.",
      "Review and release",
      ...DENIED_PANEL,
      "You've signed. Waiting for someone else.",
      "Approval recorded — waiting for {count} more people.",
      "Release with your key",
      ...NOTHING_HAPPENED,
      ...ABOUT_ATTEMPT,
    ],
    why: [RELEASED],
    afterRefresh: true,
    covers: ({ page: { hint, pr } }, over) =>
      over.kind === "hint" && !over.alone && (!over.reason || hint?.released === true) && !pr.released,
  },
  /** As fault 9, for a newer commit, base, policy or decision. */
  "#432 fault 10": {
    in: ["panel", "dialog"],
    lines: [
      "A person with a key can release it.",
      "Review and release",
      ...OVERRULES,
      "You've signed. Waiting for someone else.",
      "Approval recorded — waiting for {count} more people.",
      "Release recorded.",
      COMPLETE,
      "Release with your key",
      ...NOTHING_HAPPENED,
      ...ABOUT_ATTEMPT,
    ],
    why: [MOVED],
    afterRefresh: true,
    covers: ({ page: { hint, pr } }, over) =>
      over.kind === "hint" && !over.alone && (!over.reason || hint?.stale === true) && (pr.current || pr.n < over.n),
  },
  /** As fault 9, for checks that have finished: those of the decision shown, or of the newer one that it says to wait for. */
  "#432 fault 11": {
    in: ["panel"],
    lines: [
      "Checks are still running.",
      "It can't be released until its checks finish.",
      "There's a newer commit, base or policy. Wait for the new checks.",
    ],
    why: [FINISHED],
    afterRefresh: true,
    covers: () => true,
  },
  /** getPR failed, and the confirmation ignores the explainHold beside it. */
  "#432 fault 12": {
    in: ["dialog"],
    lines: [
      "Release with your key",
      "You've signed. Waiting for someone else.",
      ...NOTHING_HAPPENED,
      "This is already released. There's nothing left to sign.",
      ...ABOUT_ATTEMPT,
      ...COUNTS,
      COMPLETE,
    ],
    why: [RELEASED, MOVED, SIGNED, DENIED, UNDONE],
    covers: (_, over) => over.kind === "hint" && over.alone,
  },
  /** The page has read the release, and the confirmation still counts who signed by its older request. */
  "#432 fault 13": {
    in: ["dialog"],
    lines: COUNTS,
    why: [RELEASED],
    covers: () => true,
  },
  /** The answer to a signature came late, and its line covers a deny that the page had read before it. */
  "#432 fault 14": {
    in: ["panel"],
    lines: ["Release recorded.", "Approval recorded — waiting for {count} more people."],
    why: [DENIED],
    afterRefresh: true,
    covers: ({ facts, page: { hint } }, over) =>
      Boolean(hint?.viewer) && facts.some((fact) => fact.kind === "request" && signs(fact) && fact.read > over.asked),
  },
  /**
   * getPR knows one deny less than explainHold or the request. The page adds explainHold's
   * only when both are about the same, latest decision, and never the request's.
   */
  "#432 fault 15": {
    in: ["panel"],
    lines: ["Denied by a person.", "Releasing it overrules the deny."],
    why: [MORE],
    afterRefresh: true,
    covers: ({ page: { pr } }, over) => over.kind === "request" || over.n > pr.n || !pr.current,
  },
  /** The gate refused the signature with a 409, the read of the request after it failed, and the dialog goes by the older one. */
  "#432 fault 16": {
    in: ["dialog"],
    lines: ["Release with your key", ...COUNTS],
    why: [REFUSED],
    covers: () => true,
  },
  /** Only an explainHold about a newer decision knows the deny. */
  "#432 fault 17": {
    in: ["panel", "dialog"],
    lines: [
      "Passed its checks. Nothing to release.",
      ...RELEASED_PANEL,
      "Release recorded.",
      COMPLETE,
      "This is already released. There's nothing left to sign.",
    ],
    why: [DENIED, UNDONE],
    afterRefresh: true,
    covers: ({ page: { pr } }, over) => over.kind === "hint" && over.n > pr.n,
  },
  /** The gate has refused to start a release for this decision, and explainHold doesn't say who can sign. */
  "#432 fault 18": {
    in: ["panel"],
    lines: ["A person with a key can release it.", "Review and release", ...OVERRULES],
    why: [REFUSED],
    afterRefresh: true,
    covers: () => true,
  },
} satisfies Record<string, Exception>;
export type KnownFault = keyof typeof KNOWN_FAULTS;

/** Whether `over` makes this line false for this reason through a known fault. A good Refresh ends most of them. */
function isKnown(c: Context, over: Fact | Refusal, why: string): boolean {
  const { page } = c;
  const refreshed = page.goodRefresh && page.pr.read >= over.read;
  return Object.entries<Exception>(KNOWN_FAULTS).some(
    ([name, fault]) =>
      !(name === c.fixed?.fault && c.place === c.fixed.place && c.said === c.fixed.said) &&
      (!refreshed || fault.afterRefresh) &&
      fault.in.includes(c.place) &&
      fault.lines.includes(c.line) &&
      fault.why.includes(why) &&
      (over.kind === "refusal" || fault.covers(c, over)),
  );
}

/** "You've signed" and "Approval recorded": false once the signature no longer waits for anyone. */
function signatureWaits(c: Context): Reason {
  const facts = known(c);
  const over = waitsForRelease(c);
  if (over) {
    return over;
  }
  const shown = c.page.hint && signs(c.page.hint) ? c.page.hint : null;
  const signatures = facts.filter((fact) => signs(fact) && !ended(fact));
  const signed = newest(signatures);
  if (!signed) {
    return NEVER;
  }
  // A release that a known fault lets the line outlive: what came before it adds nothing.
  const named = facts.filter((fact) => fact.kind !== "request" && fact.released && isKnown(c, fact, RELEASED));
  // A line may be as new as the last answer that showed the signature.
  const line = Math.max(...signatures.map((fact) => fact.read));
  for (const fact of facts) {
    // Who can sign says nothing any more once the page has a deny that it doesn't know.
    const again = canSign(fact) && !newDeny(c.page.pr, fact);
    const deny = newDeny(fact, signed) && !outlived(c, fact);
    const what = ends(c, fact, signed) ? ENDED : deny ? DENIED : again ? AGAIN : null;
    // The line stays when the page can't tell which answer is newer (web-ui.md, Release
    // panel: only a read that began after the line ends it). A deny is never taken back,
    // so an answer with one more is always the newer one.
    const newer =
      fact.asOf > signed.asOf && (deny || signed === shown || c.place === "dialog" || fact.asked >= line);
    if (newer && what && !named.some((one) => one.asOf > fact.asOf) && !isKnown(c, fact, what)) {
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
    (refused && !since && !isKnown(c, refused, REFUSED) ? told(refused, REFUSED) : null)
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
const refusal = (c: Context): Refusal | undefined =>
  c.refusals.find((one) => one.request === c.dialog!.request.id && !isKnown(c, one, REFUSED));

/** The key button of the confirmation. */
function offersKey(c: Context): Reason {
  const { request } = c.dialog!;
  const { pr } = c.page;
  const waits = waitsForRelease(c);
  const signed = signedFact(c);
  const deny = known(c).find((fact) => newDeny(fact, request) && !isKnown(c, fact, DENIED));
  const refused = refusal(c);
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

/** As `waitsForRelease`, but for a newer decision, for which the page has these very words (web-ui.md, Release panel). */
function stillOpen(c: Context): Reason {
  const released = releasedFact(c);
  const moved = movedFacts(c).find((fact) => fact.n === c.page.pr.n);
  return released ? told(released, RELEASED) : moved ? told(moved, MOVED) : null;
}

/** What an attempt left behind: a newer fact about the pull request beats it. */
function aboutAttempt(c: Context, signed = signedFact(c)): Reason {
  const released = releasedFact(c);
  const n = c.attempt?.n ?? about(c);
  const decided = heard(c).find((fact) => fact.n > n && !isKnown(c, fact, MOVED));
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

/**
 * What getPR, and explainHold beside it, said about denies. Either can be the newer
 * one: a deny is never taken back, so the one that knows more of them is.
 */
function denies({ pr, hint }: PageRead): { stopped: boolean; overruled: boolean; counts: number[] } {
  const newer = hint && hint.denies.length > pr.denies.length ? hint : null;
  // explainHold is about the decision; getPR also knows the denies on a newer commit.
  const page = pr.current && newer ? null : pr;
  return {
    stopped: Boolean(page?.stopped || newer?.denied),
    overruled: newer ? newer.overruled : pr.overruled,
    counts: [...(page?.stopped ? [page.denies.length] : []), ...(newer?.denied ? [newer.denies.length] : [])],
  };
}

/** How many people have denied it: the answer that knows most of them is the newest. */
function deniedBy(c: Context, people: number): Reason {
  const released = c.page.pr.current ? releasedFact(c) : null;
  const more = heard(c).find((fact) => fact.denies.length > people && !isKnown(c, fact, MORE));
  return released
    ? told(released, RELEASED)
    : more
      ? told(more, MORE)
      : unless(denies(c.page).counts.includes(people), `the page has been told of ${c.page.pr.denies.length} (step ${c.page.pr.step})`);
}

/** "Releasing it overrules…": that it can still be released, too. */
const overruling = (c: Context, people: number): Reason => deniedBy(c, people) ?? canStart(c);

/**
 * "Released…" and "Passed its checks": a denied pull request never reads as either (web-ui.md,
 * Denied pull requests). Both come before a newer commit in the order of the panel's states.
 */
function letThrough(c: Context, shown: boolean): Reason {
  const { undone } = release(c);
  const denied = sinceThen(c).find(
    (fact) =>
      fact.kind !== "request" && fact.denied && fact.asOf > c.page.pr.asOf && !outlived(c, fact) && !isKnown(c, fact, DENIED),
  );
  return !shown
    ? NEVER
    : undone && undone.kind === "request" && !isKnown(c, undone, LOST)
      ? told(undone, LOST)
      : denied
        ? told(denied, DENIED)
        : null;
}

/** "Release recorded." and "Release complete": a newer deny, unless the line names one. */
function deniedSince(c: Context, recorded: Fact[]): Fact | undefined {
  return sinceThen(c).find(
    (fact) =>
      fact.kind !== "request" &&
      fact.denied &&
      recorded.every((one) => fact.asked >= one.read || newDeny(fact, one)) &&
      !outlived(c, fact) &&
      !isKnown(c, fact, DENIED),
  );
}

const sameCount = (value: string | undefined, count: number, what: string): Reason =>
  unless(Number(value) === count, `the page has been told that ${what} is ${count}`);

const lists = (c: Context) => c.dialog!.request.denies.length;
/** The reader's signature as far as it can be on this request, which may not show it yet. */
function signedHere(c: Context): Fact | null {
  const { request } = c.dialog!;
  const signed = signs(request) ? request : signedFact(c);
  return signed && !(signed !== request && (ended(request) || newDeny(signed, request))) ? signed : null;
}
/** Whether more people must sign after the reader; null when they signed another request instead. */
function agreeing(c: Context): boolean | null {
  const { request } = c.dialog!;
  const signed = signedHere(c);
  return !signed && signedFact(c) ? null : request.needed - request.signers.length > (signed ? 0 : 1);
}
const blocked = (c: Context) => c.dialog!.request;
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
          : unless(c.page.hint && canSign(c.page.hint), NEVER) ??
            // Behind the confirmation the panel is told when the attempt is over.
            unless(c.dialog || c.page.hint!.read > c.doubt, "an attempt has failed since that was read"))
      );
    },
  },
  { text: "You've signed. Waiting for someone else.", in: "both", falseWhen: signatureWaits },
  {
    text: "A person with a key can release it.",
    in: "panel",
    falseWhen: (c) => canStart(c) ?? unless(c.page.hint && c.page.hint.viewer === null, NEVER),
  },
  {
    text: "Couldn't check who can release it. Use Refresh.",
    in: "panel",
    // It is also what the page says beside an explainHold about another decision.
    falseWhen: (c) =>
      stillOpen(c) ??
      (c.page.hint && !(c.page.hint.viewer === "can_sign" && c.page.hint.read <= c.doubt)
        ? told(c.page.hint, "explainHold answered")
        : null),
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
  { text: "Checks are still running.", in: "panel", falseWhen: checksRun },
  {
    text: "It can't be released until its checks finish.",
    in: "panel",
    falseWhen: (c) => checksRun(c) ?? unless(denies(c.page).stopped, NEVER),
  },
  {
    text: "Passed its checks. Nothing to release.",
    in: "panel",
    falseWhen: (c) => letThrough(c, c.page.pr.approved && !denies(c.page).stopped),
  },
  {
    text: "Released for this commit.",
    in: "panel",
    falseWhen: (c) => letThrough(c, isReleased(c.page) && !denies(c.page).overruled),
  },
  {
    text: "Released for this commit, overruling a deny.",
    in: "panel",
    falseWhen: (c) => letThrough(c, isReleased(c.page) && denies(c.page).overruled),
  },
  {
    text: "GitHub hasn't been updated yet.",
    in: "panel",
    // Only getPR says what GitHub has.
    falseWhen: ({ page }) => unless(!page.pr.settled, told(page.pr, "GitHub has been updated")),
  },
  { text: "Released with a key.", in: "panel", falseWhen: (c) => letThrough(c, isReleased(c.page)) },
  {
    text: "Released: a person released this decision with a key (by alice at {time}).",
    in: "panel",
    falseWhen: (c) => letThrough(c, releasedByReader(c.page, false)),
  },
  {
    text: "Released: a person released this decision with a key and overruled a deny (by alice at {time}).",
    in: "panel",
    falseWhen: (c) => letThrough(c, releasedByReader(c.page, true)),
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
    falseWhen: (c) => {
      const refused = lastRefusal(c, c.started);
      const waits =
        refused && newest(known(c).filter((fact) => fact.asked >= refused.read && releasable(fact) && !isKnown(c, fact, RELEASABLE)));
      return !refused ? NEVER : waits && !waitsForRelease(c) ? told(waits, RELEASABLE) : null;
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
    in: "both",
    falseWhen: (c) => unless(known(c).some((fact) => fact.kind !== "request" && fact.denied), NEVER),
  },
  {
    text: "The pull request has changed since.",
    in: "both",
    falseWhen: (c) =>
      unless(
        movedFact(c) ||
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
      unless(
        releasedFact(c) ||
          isKnown(c, blocked(c), UNDONE) ||
          sinceThen(c).some((fact) => fact.kind === "hint" && fact.denied && isKnown(c, fact, UNDONE)),
        UNDONE,
      ),
  },
  {
    text: "Someone denied this pull request, so this can't be signed any more.",
    in: "dialog",
    falseWhen: (c) => unless(known(c).some((fact) => newDeny(fact, blocked(c))), NEVER),
  },
  {
    text: "This pull request changed, so this can't be signed any more.",
    in: "dialog",
    falseWhen: (c) => unless(c.page.pr.n !== blocked(c).n || !c.page.pr.current, NEVER),
  },
  {
    text: "This pull request changed or was denied, so this can't be signed any more.",
    in: "both",
    falseWhen: (c) => {
      const replaced = newest(known(c).filter((fact) => fact.kind === "request" && fact.status === "superseded"));
      const over = replaced && c.place === "panel" && c.page.hint && (c.page.hint.asked >= replaced.read || newDeny(c.page.hint, replaced)) ? c.page.hint : null;
      return over?.viewer ? told(over, "the reader can sign or has signed") : unless(replaced, NEVER);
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
      unless(agreeing(c) !== false || isKnown(c, c.dialog!.request, AGAIN), "the page has been told that this signature is the last one needed"),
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

/** The newest answer about decision `from` or a later one, when that one's checks have finished. */
function checksFinished(c: Context, from: number): Reason {
  const now = newest(
    heard(c).filter((fact) => fact.kind !== "request" && fact.n >= from && !isKnown(c, fact, FINISHED)),
  );
  // A newer one can be out of date itself; then there are new checks to wait for again.
  return now && now.kind !== "request" && now.decided && !(now.n > c.page.pr.n && now.kind === "hint" && now.stale)
    ? told(now, FINISHED)
    : null;
}

function checksRun(c: Context): Reason {
  return c.page.pr.decided ? NEVER : checksFinished(c, c.page.pr.n);
}

const isReleased = (page: PageRead): boolean =>
  (page.pr.released || denies(page).overruled) && !denies(page).stopped;

function releasedByReader(page: PageRead, deny: boolean): boolean {
  const summary = page.hint?.summary ?? "";
  return (
    isReleased(page) &&
    summary.includes(`(by ${PERSON_ID} at `) &&
    summary.includes("overruled") === deny
  );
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
