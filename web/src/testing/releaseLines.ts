/**
 * Every sentence that the release panel and the key confirmation can show in the
 * random walks (releaseWalk.tsx), and what makes each one false. A sentence that
 * isn't here fails the walk, so a new line on either adds a row. `{…}` stands for
 * a value that the walk checks too.
 */
import { PERSON_ID } from "./gate";
import {
  shortCommit,
  type Fact,
  type HintFact,
  type PRFact,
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
  /** The page loaded itself again because a start was refused. */
  afterRefusal: boolean;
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
  page: PageRead;
  dialog: { request: RequestFact; openedOn: PageRead } | null;
  /** The request of the confirmation that closed last, until a read of the page says who can sign. */
  closed: RequestFact | null;
  attempt: Attempt | null;
  /** The last read that wasn't dropped. */
  last: Record<"page" | "request", "ok" | "failed" | "chain_invalid">;
  /** An attempt failed or the confirmation closed then, so the page may doubt an older hint. */
  doubt: number;
  /** The decision that the reader last tried to release. */
  started: number | null;
  waiting: { start: boolean; key: boolean; approve: number | null; lookup: boolean };
  /** The sentence that is being checked. */
  line: string;
  /** The known fault that counts as fixed, in the test that proves that it is still there. */
  fixed: KnownFault | null;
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

const told = (fact: Fact, what: string): string => `the page has been told that ${what} (step ${fact.step})`;
const unless = (true_: unknown, otherwise: string): Reason => (true_ ? null : otherwise);

function newest<T extends Fact>(facts: T[]): T | null {
  return facts.reduce<T | null>(
    (best, fact) => (best && (best.asOf > fact.asOf || (best.asOf === fact.asOf && best.read > fact.read)) ? best : fact),
    null,
  );
}

/** What counts for this line. The panel behind an open confirmation knows only the page's own reads. */
function known(c: Context): Fact[] {
  const n = c.place === "dialog" ? c.dialog!.request.n : c.page.pr.n;
  return c.facts.filter((fact) => fact.n === n && !(c.place === "panel" && c.dialog && fact.kind === "request"));
}

/**
 * The answer that says it was released, unless a newer one says that a deny undid
 * that. The page takes this from getPR and the request, and from explainHold only
 * with a deny that getPR didn't have yet.
 */
function releasedFact(c: Context): Fact | null {
  const facts = known(c);
  const released = newest(
    facts.filter((fact) =>
      fact.kind === "pr" ? fact.released : fact.kind === "request" ? fact.complete : fact.ahead && fact.overruled,
    ),
  );
  // A request that had released it and no longer does; unless another one that overrules more denies has.
  const lost = (fact: RequestFact): boolean =>
    !fact.complete &&
    facts.some((one) => one.kind === "request" && one.id === fact.id && one.complete) &&
    !newDeny(released!, fact);
  const undone = facts.some(
    (fact) => released && fact.asOf > released.asOf && (fact.kind === "request" ? lost(fact) : fact.denied),
  );
  return undone ? null : released;
}

const movedFact = (c: Context) => known(c).find((fact) => fact.kind === "pr" && !fact.current) ?? null;

const signs = (fact: Fact): boolean =>
  fact.kind === "hint" ? fact.viewer === "already_signed" : fact.kind === "request" && fact.signers.includes(PERSON_ID);
const ended = (fact: Fact): boolean =>
  fact.kind === "request" && (fact.status === "expired" || fact.status === "superseded");
const canSign = (fact: Fact): boolean =>
  !signs(fact) && (fact.kind === "hint" ? fact.viewer === "can_sign" : fact.kind === "request" && fact.status === "open");
/** A deny that the request, or the hint about it, doesn't know: that request is over. */
const newDeny = (fact: Fact, than: Fact): boolean =>
  fact.kind !== "request" && fact.denies.some((id) => !than.denies.includes(id));

/**
 * True when explainHold, knowing this deny, says that the decision passes: a release
 * overrules it, or had counted before and this deny is too few to undo that.
 */
const outlived = (c: Context, deny: Fact): boolean =>
  deny.kind !== "request" &&
  known(c).some(
    (fact) => fact.kind === "hint" && fact.passes && deny.denies.every((id) => fact.denies.includes(id)),
  );

/** The end of a request undoes a signature on it, not one on the request that replaced it. */
const ends = (request: Fact, signed: Fact): boolean =>
  ended(request) && signs(request) && !newDeny(signed, request);

/** The newest answer that says the reader has signed, when nothing read since undoes it. */
function signedFact(c: Context): Fact | null {
  const facts = known(c).filter((fact) => !(fact.kind === "hint" && fact.reason));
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
const NEVER = "the page has never been told so";
const UNDONE = "nothing that the page has been told says so now";

interface Exception {
  in: Array<Context["place"]>;
  /** The only sentences that it is about, and the only reason why they are false. */
  lines: string[];
  why: string;
  /** Whether `over`, the answer that makes the sentence false, is this fault and no other. */
  covers(c: Context, over: Fact): boolean;
}

/** The line about an attempt that sent no signature, or whose signature was refused. */
const NOTHING_HAPPENED = [
  "Nothing was signed.",
  "The key prompt was cancelled or timed out. Try again when you're ready.",
  "Nothing was released. You're not allowed to release this.",
];

/** An older answer to the page showed the signature; the latest says nothing about the reader. */
const forgotten = ({ page }: Context, over: Fact): boolean =>
  over.kind === "hint" && over.read < page.pr.read && !page.hint?.viewer;

/** The request of the open confirmation, or of the one just closed. */
const subject = (c: Context): RequestFact | null => c.dialog?.request ?? c.closed;

/**
 * Faults that the page still has: https://github.com/bulkhead-labs/merge-checkers/issues/406
 * and https://github.com/bulkhead-labs/merge-checkers/issues/432, by the numbers there.
 * Whoever fixes one removes it here. s419_random_steps.test.tsx has the steps that
 * lead to each, and fails once they no longer do.
 */
export const KNOWN_FAULTS = {
  /** The request reads as replaced or expired; the page's own read of that moment failed or is older. */
  "#406 request ended": {
    in: ["panel"],
    lines: ["You've signed. Waiting for someone else.", "Open the request", "Approval recorded — waiting for {count} more people."],
    why: ENDED,
    covers: (c, over) => !c.dialog && (c.page.pr.asOf <= over.asOf || c.page.hint === null),
  },
  /** Someone denied it, and explainHold doesn't say who can sign now: it failed, or it already knows of a newer commit. */
  "#406 denied": {
    in: ["panel"],
    lines: [
      "You've signed. Waiting for someone else.",
      "Approval recorded — waiting for {count} more people.",
      "Release recorded.",
    ],
    why: DENIED,
    covers: (c) => !c.dialog && !c.page.hint?.viewer,
  },
  /**
   * An answer to the page showed the signature, but its own state no longer does: the
   * latest read says nothing about the reader and this decision, or shows the release.
   */
  "#432 fault 1": {
    in: ["dialog"],
    lines: ["Release with your key", "{count} of {needed} people have signed.", "{count} of {needed} people have signed: {people}"],
    why: SIGNED,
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
    why: AGAIN,
    covers: (c, over) => {
      const request = subject(c);
      return over.kind === "hint" && request !== null && signs(request) && !ended(request);
    },
  },
  /** The start was refused because it was released, and the reload that followed or a later read found a deny. */
  "#432 fault 3": {
    in: ["panel"],
    lines: ["This decision is no longer releasable; the state was refreshed."],
    why: AGAIN,
    covers: (c) => c.page.hint!.denied,
  },
  /** Only the look-up of the reason for a refusal showed the deny. */
  "#432 fault 4": {
    in: ["dialog"],
    lines: ["Release with your key"],
    why: DENIED,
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
    why: AGAIN,
    covers: (c, over) =>
      over.kind === "request" && over.id === subject(c)?.id && c.page.hint !== null && signs(c.page.hint),
  },
  /**
   * A deny undid the release, and only the request reads so yet: replaced, and no
   * longer complete. The dialog trusts the page's own older read, which shows the release.
   */
  "#432 fault 6": {
    in: ["dialog"],
    lines: ["This is already released. There's nothing left to sign."],
    why: UNDONE,
    covers: ({ page: { pr } }, over) =>
      over.kind === "request" &&
      over.status === "superseded" &&
      !over.complete &&
      pr.released &&
      pr.current &&
      pr.n === over.n &&
      pr.asOf < over.asOf,
  },
  /** The page's own read shows the release, and also a newer commit that is denied, which hides it. */
  "#432 fault 7": {
    in: ["panel"],
    lines: NOTHING_HAPPENED,
    why: RELEASED,
    covers: ({ page: { pr } }, over) => over === pr && !pr.current && pr.stopped && !pr.denied,
  },
  /** As fault 1, for the lines about an attempt: explainHold failed, or gives no hint while the release is recorded. */
  "#432 fault 8": {
    in: ["panel", "dialog"],
    lines: [
      ...NOTHING_HAPPENED,
      "Your signature was sent. Waiting for the gate's answer.",
      "We couldn't confirm that your signature arrived.",
      "We couldn't load the latest state. Close this and use Refresh before you try again.",
      "This request expired before enough people signed it.",
    ],
    why: SIGNED,
    covers: forgotten,
  },
} satisfies Record<string, Exception>;
export type KnownFault = keyof typeof KNOWN_FAULTS;

/** Whether `over` makes this line false for this reason through a known fault. A good Refresh ends them all. */
function isKnown(c: Context, over: Fact, why: string): boolean {
  const { page } = c;
  if (page.goodRefresh && !page.afterRefusal && page.pr.read >= over.read) {
    return false;
  }
  return Object.entries<Exception>(KNOWN_FAULTS).some(
    ([name, fault]) =>
      name !== c.fixed && fault.in.includes(c.place) && fault.lines.includes(c.line) && fault.why === why && fault.covers(c, over),
  );
}

/** "You've signed" and "Approval recorded": false once the signature no longer waits for anyone. */
function signatureWaits(c: Context): Reason {
  const facts = known(c);
  const released = releasedFact(c);
  const moved = movedFact(c);
  if (released || moved) {
    return released ? told(released, RELEASED) : told(moved!, MOVED);
  }
  const shown = c.page.hint && signs(c.page.hint) ? c.page.hint : null;
  const signatures = facts.filter((fact) => signs(fact) && !ended(fact));
  const signed = newest(signatures);
  if (!signed) {
    return NEVER;
  }
  // A line may be as new as the last answer that showed the signature.
  const line = Math.max(...signatures.map((fact) => fact.read));
  for (const fact of facts) {
    // It stays when the page can't tell which answer is newer.
    const newer = fact.asOf > signed.asOf && (signed === shown || c.place === "dialog" || fact.asked >= line);
    const what =
      ends(fact, signed)
        ? ENDED
        : newDeny(fact, signed) && !outlived(c, fact)
          ? DENIED
          : canSign(fact)
            ? AGAIN
            : null;
    if (newer && what && !isKnown(c, fact, what)) {
      return told(fact, what);
    }
  }
  return null;
}

/** "You can release it.", and that a decision still waits for a release. */
function waitsForRelease(c: Context): Reason {
  const released = releasedFact(c);
  const moved = movedFact(c);
  return released ? told(released, RELEASED) : moved ? told(moved, MOVED) : null;
}

/** The key button of the confirmation. */
function offersKey(c: Context): Reason {
  const { request } = c.dialog!;
  const { pr } = c.page;
  const waits = waitsForRelease(c);
  const signed = signedFact(c);
  const deny = known(c).find((fact) => newDeny(fact, request) && !isKnown(c, fact, DENIED));
  return (
    waits ??
    (pr.n !== request.n
      ? told(pr, "there is a new decision")
      : ended(request)
        ? told(request, `the request is ${request.status}`)
        : signed && !isKnown(c, signed, SIGNED)
          ? told(signed, SIGNED)
          : deny
            ? told(deny, "there is a deny that the request doesn't list")
            : c.attempt?.unconfirmed
              ? "an answer was lost and the request hasn't been read since"
              : null)
  );
}

/** What an attempt left behind: a newer fact about the pull request beats it. */
function aboutAttempt(
  c: Context,
  released = releasedFact(c),
  // A signature doesn't matter any more once the pull request has moved on.
  signed = movedFact(c) ? null : signedFact(c),
): Reason {
  if (released && !isKnown(c, released, RELEASED)) {
    return told(released, RELEASED);
  }
  if (signed && !isKnown(c, signed, SIGNED)) {
    return told(signed, SIGNED);
  }
  return c.attempt && c.attempt.n !== c.page.pr.n ? told(c.page.pr, "there is a new decision") : null;
}

/** An answer that isn't known. Behind a newer commit that is denied, the release of the old one doesn't tell it. */
const aboutAnswer = (c: Context, signed?: Fact | null): Reason =>
  aboutAttempt(c, c.page.pr.current || !c.page.pr.stopped ? releasedFact(c) : null, signed);

/** "Nothing was signed" and "Nothing was released". */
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

function deniedBy(c: Context, people: number): Reason {
  const { pr } = c.page;
  const released = pr.current ? releasedFact(c) : null;
  return released
    ? told(released, RELEASED)
    : unless(denies(c.page).counts.includes(people), `the page has been told of ${pr.denies.length} (step ${pr.step})`);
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
        waitsForRelease(c) ??
        (signed ? told(signed, SIGNED) : unless(c.page.hint && canSign(c.page.hint), NEVER))
      );
    },
  },
  { text: "You've signed. Waiting for someone else.", in: "both", falseWhen: signatureWaits },
  {
    text: "A person with a key can release it.",
    in: "panel",
    falseWhen: (c) => waitsForRelease(c) ?? unless(c.page.hint && c.page.hint.viewer === null, NEVER),
  },
  {
    text: "Couldn't check who can release it. Use Refresh.",
    in: "panel",
    falseWhen: (c) =>
      waitsForRelease(c) ??
      (c.page.hint && c.page.hint.read > c.doubt ? told(c.page.hint, "explainHold answered") : null),
  },
  { text: "Denied by a person.", in: "panel", falseWhen: (c) => deniedBy(c, 1) },
  { text: "Denied by {count} people.", in: "panel", falseWhen: (c, { count }) => deniedBy(c, Number(count)) },
  { text: "Releasing it overrules the deny.", in: "panel", falseWhen: (c) => deniedBy(c, 1) },
  { text: "Releasing it overrules the denies.", in: "panel", falseWhen: (c) => deniedBy(c, 2) },
  {
    text: "There's a newer commit, base or policy. Wait for the new checks.",
    in: "panel",
    falseWhen: ({ page }) => unless(!page.pr.current, NEVER),
  },
  { text: "Checks are still running.", in: "panel", falseWhen: ({ page }) => unless(!page.pr.decided, NEVER) },
  {
    text: "It can't be released until its checks finish.",
    in: "panel",
    falseWhen: ({ page }) => unless(!page.pr.decided && denies(page).stopped, NEVER),
  },
  {
    text: "Passed its checks. Nothing to release.",
    in: "panel",
    falseWhen: ({ page }) => unless(page.pr.approved && !denies(page).stopped, NEVER),
  },
  {
    text: "Released for this commit.",
    in: "panel",
    falseWhen: ({ page }) => unless(page.pr.released && !page.pr.overruled, NEVER),
  },
  {
    text: "Released for this commit, overruling a deny.",
    in: "panel",
    falseWhen: ({ page }) => unless(denies(page).overruled && !denies(page).stopped, NEVER),
  },
  {
    text: "GitHub hasn't been updated yet.",
    in: "panel",
    falseWhen: ({ page }) => unless(!page.pr.settled, told(page.pr, "GitHub has been updated")),
  },
  { text: "Released with a key.", in: "panel", falseWhen: ({ page }) => unless(page.pr.released || denies(page).overruled, NEVER) },
  {
    text: "Released: a person released this decision with a key (by alice at {time}).",
    in: "panel",
    falseWhen: ({ page }) => releasedByReader(page, false),
  },
  {
    text: "Released: a person released this decision with a key and overruled a deny (by alice at {time}).",
    in: "panel",
    falseWhen: ({ page }) => releasedByReader(page, true),
  },
  { text: "Review and release", in: "panel", falseWhen: waitsForRelease },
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
      const over = known(c).find(
        (fact) =>
          fact.kind !== "request" &&
          fact.denied &&
          recorded.every((one) => fact.asked >= one.read) &&
          !outlived(c, fact) &&
          !isKnown(c, fact, DENIED),
      );
      return recorded.length === 0 ? NEVER : over ? told(over, DENIED) : null;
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
      aboutAnswer(c) ?? unless(c.waiting.approve === c.page.pr.n, "the gate has answered, or the answer was lost"),
  },
  { text: "This pull request changed while the release was starting. Read what changed, then try again.", in: "panel",
    falseWhen: (c) => unless(c.facts.some((fact) => fact.kind === "pr" && (!fact.current || fact.n > 0)), NEVER) },
  {
    text: "This decision is no longer releasable; the state was refreshed.",
    in: "panel",
    // It is about the decision that the reader chose, not a newer one on the page by now.
    falseWhen: (c) => {
      const { hint, pr } = c.page;
      return pr.n === c.started && hint && canSign(hint) && !isKnown(c, hint, AGAIN) ? told(hint, AGAIN) : null;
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
    falseWhen: (c) => (c.place === "panel" ? aboutAnswer(c) : unless(c.attempt?.failed, NEVER)),
  },
  {
    text: "This release request changed.",
    in: "both",
    // The reader's own signature elsewhere is one such change.
    falseWhen: (c) => (c.place === "panel" ? aboutAnswer(c, null) : null),
  },
  { text: "problem conflict", in: "both", stands: ATTEMPT },
  { text: "problem invalid_state", in: "both", stands: ATTEMPT },
  { text: "problem internal", in: "panel", stands: ATTEMPT },
  { text: "network request failed: failed to fetch", in: "panel", stands: ATTEMPT },
  {
    text: "We couldn't load the latest state. Close this and use Refresh before you try again.",
    in: "dialog",
    falseWhen: (c) => {
      const since = c.facts.find(
        (fact) => fact.kind === "request" && fact.id === c.dialog!.request.id && fact.read > (c.attempt?.failed ?? 0),
      );
      const { pr } = c.page;
      const about = pr.current && pr.n === c.dialog!.request.n;
      const released = about ? releasedFact(c) : null;
      const signed = about ? signedFact(c) : null;
      return since
        ? told(since, "what the request is now")
        : released
          ? told(released, RELEASED)
          : signed && !isKnown(c, signed, SIGNED)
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
      const signed = c.place === "panel" ? signedFact(c) : null;
      return released
        ? told(released, RELEASED)
        : signed && !isKnown(c, signed, SIGNED)
          ? told(signed, SIGNED)
          : unless(expired, NEVER);
    },
  },
  {
    text: "Release complete: {count} of {needed} people approved this exact action.",
    in: "both",
    falseWhen: (c, { count, needed }) =>
      unless(
        (c.place === "dialog" ? [blocked(c)] : c.facts).some(
          (fact) =>
            fact.kind === "request" && fact.complete && fact.signers.length === Number(count) && fact.needed === Number(needed),
        ),
        NEVER,
      ),
  },
  {
    text: "Someone has denied the pull request since.",
    in: "both",
    falseWhen: (c) => unless(known(c).some((fact) => fact.kind !== "request" && fact.denied), NEVER),
  },
  {
    text: "The pull request has changed since.",
    in: "both",
    falseWhen: (c) => unless(movedFact(c) || known(c).some(ended) || (c.dialog && c.page.pr.n !== blocked(c).n), NEVER),
  },
  {
    text: "This is already released. There's nothing left to sign.",
    // The panel says "Released…" itself as soon as the page has read it.
    in: "dialog",
    falseWhen: (c) => unless(releasedFact(c) || isKnown(c, blocked(c), UNDONE), UNDONE),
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
      const over = replaced && c.place === "panel" && c.page.hint && c.page.hint.asked >= replaced.read ? c.page.hint : null;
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

function releasedByReader(page: PageRead, deny: boolean): Reason {
  const summary = page.hint?.summary ?? "";
  return unless(
    (page.pr.released || denies(page).overruled) &&
      summary.includes(`(by ${PERSON_ID} at `) &&
      summary.includes("overruled") === deny,
    NEVER,
  );
}

function signedCount(c: Context, count: number, people: string[]): Reason {
  const { request } = c.dialog!;
  const { signers } = request;
  const signed = signedHere(c);
  return signed && !signs(request) && !isKnown(c, signed, SIGNED)
    ? told(signed, "the reader has signed too")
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
