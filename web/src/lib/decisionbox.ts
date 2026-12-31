import type { ExplainHold, PRDetail } from "../api/client";
import { isDenyLine, REASON_HIDDEN, releaseSigners, type DenyLine } from "./denywords";
import { formatWhen } from "./keystate";
import type { MatchedContent } from "./prcontent";
import { personName, prCause } from "./prwords";
import {
  canDeny,
  checksState,
  currentHint,
  decisionDenyState,
  denyNotRead,
  hasSignedPage,
  isBehind,
  isCurrent,
  isDenied,
  isPast,
  isUndone,
  noReleaseNow,
  pageDenies,
  readerHint,
  showsReleased,
  startWasRefused,
  waitingFor,
  type DenyItem,
  type Known,
} from "./releasefacts";
import type { ReleaseLine } from "./releasewords";
import { textHasHiddenCharacters } from "./text";

/**
 * What the pull request page says about the decision, in the state banner and in the
 * decision box. Both read `Known`, so they can't disagree.
 */

/** A piece of a sentence. Plain text can have `code` in backticks. */
export type Word = string | { untrusted: string } | { link: "/keys"; text: string };
export type Sentence = Word[];

/** The sentence as plain text. */
export function plain(sentence: Sentence): string {
  return sentence
    .map((word) => (typeof word === "string" ? word : "untrusted" in word ? word.untrusted : word.text))
    .join("");
}

export type DecisionStateName =
  | "none"
  /** There is a newer decision than the one the reader was reading. */
  | "changed"
  /** The gate recorded the reader's deny, and no answer that the page read names it yet. */
  | "deny_recorded"
  /** It needs a release, and the gate takes none for this decision now. */
  | "blocked"
  | "released"
  /** A deny undid the release, and no answer names it yet. */
  | "undone"
  | "approved"
  | "deciding"
  /** There is a newer result than getPR's, and a check still has no verdict. */
  | "behind"
  /** The checks have finished, but getPR is from before that. */
  | "finished"
  /** One check already holds it and another has no verdict yet, so nobody can release it. */
  | "waiting"
  | "stale"
  | "invalid"
  | "can_sign"
  | "already_signed"
  | "key_waiting"
  | "key_type_refused"
  | "not_on_release_list"
  | "worked_on_pr"
  | "authors_unknown"
  | "unknown";

export interface DecisionState {
  state: DecisionStateName;
  /** What the button for a release opens: the key confirmation, or the page to share. */
  opens: "dialog" | "page" | null;
}

/**
 * The state of the decision on screen by what the page has been told; first match wins.
 * A deny doesn't change the names of the states, only which one matches: a denied pull
 * request is never "approved" or "released".
 */
export function decisionState(known: Known): DecisionState {
  const { detail, newer } = known;
  const decision = detail?.decision;
  const nothing = (state: DecisionStateName): DecisionState => ({ state, opens: null });
  if (newer) {
    return nothing("changed");
  }
  if (detail && denyNotRead(known)) {
    return nothing("deny_recorded");
  }
  if (!detail || !decision) {
    return nothing("none");
  }
  if (noReleaseNow(known)) {
    return nothing(detail.current ? "blocked" : "stale");
  }
  if (isUndone(known)) {
    return nothing("undone");
  }
  const released = showsReleased(known);
  if (!detail.current && !(released && isCurrent(known))) {
    return nothing("stale");
  }
  if (released) {
    return nothing("released");
  }
  if (!isDenied(known) && decision.status === "approved") {
    return nothing("approved");
  }
  const checks = checksState(known);
  if (checks !== "recorded") {
    return nothing(checks === "checking" ? "deciding" : checks);
  }
  if (!decision.complete || !decision.valid) {
    return nothing("invalid");
  }
  const viewer = readerHint(known)?.viewer;
  if (viewer === "already_signed" || ((!viewer || viewer === "can_sign") && hasSignedPage(known))) {
    return { state: "already_signed", opens: "page" };
  }
  switch (viewer) {
    case "can_sign":
      return { state: viewer, opens: "dialog" };
    case "key_waiting":
    case "key_type_refused":
    case "not_on_release_list":
    case "worked_on_pr":
      return { state: viewer, opens: "page" };
    case "authors_unknown":
      return nothing(viewer);
    default:
      // The gate has just refused to start one, and nothing says yet that it would now.
      return { state: "unknown", opens: startWasRefused(known) ? null : "dialog" };
  }
}

const NEEDS_RELEASE: ReadonlySet<DecisionStateName> = new Set([
  "waiting",
  "can_sign",
  "already_signed",
  "key_waiting",
  "key_type_refused",
  "not_on_release_list",
  "worked_on_pr",
  "authors_unknown",
  "unknown",
]);

/**
 * The states with a Deny button, when the reader can deny. In the others the gate would take
 * one too, but there is something newer to read first, or nothing to read yet.
 */
const DENIABLE: ReadonlySet<DecisionStateName> = new Set([
  "approved",
  "released",
  "waiting",
  "invalid",
  "can_sign",
  "already_signed",
  "key_type_refused",
  "worked_on_pr",
  "authors_unknown",
  "unknown",
]);

/** What the page adds to what it was told: its own lines, and what it can't trust. */
export interface BoxView {
  names?: Record<string, string> | null;
  /** The last thing that a dialog, or a late answer, said about the last attempt. */
  line?: AttemptLine | null;
  /** The decision changed since the reader opened the page or asked to see the new one. */
  changed?: boolean;
  /** A read or the live feed says that the event log failed its check. */
  badLog?: boolean;
}

/** One slot holds the line of the last attempt, to release or to deny. */
export type AttemptLine = ReleaseLine | DenyLine;

export interface BoxButton {
  label: string;
  variant: "primary" | "secondary";
  /** "dialog" and "page" start a release; "deny" a deny; "reload" reads the whole page again. */
  does: "dialog" | "page" | "deny" | "reload";
}

export interface BoxNote {
  strong?: string;
  text: string;
}

export interface DecisionBox {
  state: DecisionStateName | "log" | "unconfirmed" | "sent" | "recorded" | "outdated";
  title: string;
  text: Sentence[];
  buttons: BoxButton[];
  /** Beside the state: about an attempt, or about what the checks could say. */
  notes: BoxNote[];
}

const REFRESH: BoxButton = { label: "Refresh", variant: "secondary", does: "reload" };
const WAIT_FOR_CHECKS = "It can't be released until its checks finish.";
const LOST_ANSWER = "We can't tell if that went through";

/** The states before anyone can decide: their title and sentence. */
const BEFORE: Partial<Record<DecisionStateName, [title: string, text: string]>> = {
  changed: [
    "This changed while you were reading",
    "There's a new commit, base or set of rules. Read it before you decide.",
  ],
  none: ["Not checked yet", "The gate hasn't checked this pull request yet."],
  blocked: [
    "This can't be released now",
    "There's a newer commit, base or policy, or the gate is checking this one again. Wait for the new result.",
  ],
  stale: [
    "A newer version is waiting",
    "There's a newer commit, base or set of rules. Wait for the new checks.",
  ],
  deny_recorded: ["Your deny is recorded", "Use Refresh to see what it changed."],
  undone: ["Denied", "Someone denied this, so the release doesn't count. Use Refresh to read the deny."],
  behind: [
    "There's a newer result",
    "This page was read before the newest result. Use Refresh to see it.",
  ],
  finished: ["The checks have finished", "The checks have finished. Use Refresh to see the result."],
  deciding: ["Checking now", "Usually takes a minute. There's nothing to decide yet."],
};

/** Why the reader can't release it themselves. */
const VIEWER: Partial<Record<DecisionStateName, [title: string, text: Sentence]>> = {
  worked_on_pr: [
    "You can't release your own work",
    ["You worked on this pull request. Someone else on the release list has to release it."],
  ],
  not_on_release_list: ["You can't release yet", ["Ask an admin to add you on People."]],
  key_waiting: [
    "Your key is still waiting",
    ["New keys wait before they can be used here. See ", { link: "/keys", text: "My keys" }, "."],
  ],
  key_type_refused: ["Your key can't release here", ["The rules don't accept your type of key."]],
  authors_unknown: ["Nobody can release this", ["The gate can't tell who worked on it. Push a new commit."]],
};

/** Everything the decision box says and offers. */
export function decisionBox(known: Known, view: BoxView = {}): DecisionBox {
  const { line = null, changed = false, badLog = false } = view;
  if (badLog) {
    return {
      state: "log",
      title: "Don't release anything",
      text: [["The activity log failed its check: it has been damaged or changed. Tell whoever runs this server."]],
      buttons: [],
      notes: line ? lineAsNote(line, false) : [],
    };
  }
  const state = changed ? { state: "changed" as const, opens: null } : decisionState(known);
  // A release that counted before the reader's deny says nothing about the pull request now.
  const placed = line && (state.state !== "deny_recorded" || isDenyLine(line)) ? lineBox(line) : null;
  if (placed) {
    return placed;
  }
  const { button, ...said } = stateBox(known, state, view.names ?? null);
  const box = { ...said, ...withDeny(known, state.state, said.text, button) };
  const signs = button?.does === "dialog";
  return { ...box, notes: [...(line ? lineAsNote(line, signs) : []), ...checkNotes(known, state.state)] };
}

/** The Deny button beside the state's own, and what it adds to the text. */
function withDeny(
  known: Known,
  state: DecisionStateName,
  text: Sentence[],
  button: BoxButton | null,
): Pick<DecisionBox, "text" | "buttons"> {
  if (!DENIABLE.has(state) || !canDeny(known)) {
    return { text, buttons: button ? [button] : [] };
  }
  // The stronger button is the one that an AI check would press.
  const objected = known.detail?.decision?.verdicts.some(({ kind, run }) => kind === "deny" && run?.provider);
  return {
    text: state === "approved" || state === "released" ? [...text, ["You can still deny it."]] : text,
    buttons: [
      ...(button ? [objected ? { ...button, variant: "secondary" as const } : button] : []),
      { label: "Deny", variant: objected ? "primary" : "secondary", does: "deny" },
    ],
  };
}

/** The lines that take the place of the state and its buttons, so nobody signs twice. */
function lineBox(line: AttemptLine): DecisionBox | null {
  const said = (state: DecisionBox["state"], title: string, text: string, button: BoxButton | null = null) => ({
    state,
    title,
    text: text ? [[text]] : [],
    buttons: button ? [button] : [],
    notes: [],
  });
  switch (line.state) {
    case "unconfirmed":
      return said(
        "unconfirmed",
        LOST_ANSWER,
        isDenyLine(line)
          ? "Your key signed the deny, but we lost the answer. Use Refresh to see if it is here."
          : "Your key signed, but we lost the answer. Check the state shown here before you try again.",
        REFRESH,
      );
    case "sent":
      return said("sent", "Waiting for the gate", line.text);
    case "recorded":
      return line.complete
        ? said("recorded", "Release recorded", line.text === "Release recorded." ? "" : line.text)
        : said("recorded", "Your signature is recorded", line.text);
    case "stale":
      return said("outdated", "This can't be signed any more", line.text, REFRESH);
    default:
      return null;
  }
}

/** A line under the state. A failure isn't here: the page shows it as an error. */
function lineAsNote(line: AttemptLine, canTryAgain: boolean): BoxNote[] {
  switch (line.state) {
    case "cancelled":
      return [
        {
          strong: "Nothing was signed.",
          text: `The key prompt was closed or timed out.${canTryAgain ? " Try again when you're ready." : ""}`,
        },
      ];
    case "unconfirmed":
      return [{ strong: `${LOST_ANSWER}.`, text: `Your key signed${isDenyLine(line) ? " the deny" : ""}, but we lost the answer.` }];
    case "failed":
      return [];
    default:
      return [{ text: line.text }];
  }
}

function stateBox(
  known: Known,
  { state, opens }: DecisionState,
  names: Record<string, string> | null,
): Pick<DecisionBox, "state" | "title" | "text"> & { button: BoxButton | null } {
  const decision = known.detail?.decision;
  const denied = isDenied(known);
  const before = BEFORE[state];
  if (before) {
    const waits = denied && (state === "none" || state === "deciding" || state === "stale");
    const reload = !waitsForGate(state);
    return {
      state,
      title: denied && state !== "deny_recorded" ? "Denied" : before[0],
      text: [[before[1]], ...(state === "behind" ? stillWaiting(known) : []), ...(waits ? [[WAIT_FOR_CHECKS]] : [])],
      button: !reload ? null : state === "changed" ? { ...REFRESH, label: "Show the new version", variant: "primary" } : REFRESH,
    };
  }
  if (state === "approved") {
    return { state, title: "Passed", text: [["The gate lets it merge."]], button: null };
  }
  if (state === "released") {
    // An older getPR can't tell what GitHub shows by now.
    const pending = decision?.settlement?.conclusion !== "success" && !isBehind(known);
    return {
      state,
      title: "Released",
      text: [signedBy(known, names), ...(pending ? [["GitHub hasn't been updated yet."]] : [])],
      button: null,
    };
  }
  if (state === "invalid") {
    return { state, title: "This can't be released", text: [["The gate couldn't work out a result for it."]], button: null };
  }
  if (state === "waiting") {
    return {
      state,
      title: denied ? "Denied" : "Waiting for the other checks",
      text: stillWaiting(known),
      button: null,
    };
  }
  const button: BoxButton | null =
    opens === null
      ? null
      : opens === "dialog"
        ? { label: denied ? "Overrule and release" : "Release", variant: "primary", does: opens }
        : {
            label: state === "already_signed" ? "Open the request" : "Open a request for someone else",
            variant: "secondary",
            does: opens,
          };
  const viewer = VIEWER[state];
  if (viewer) {
    const text = (state === "key_waiting" && waitsUntil(known)) || viewer[1];
    return { state, title: viewer[0], text: [text], button };
  }
  const hint = readerHint(known);
  const needed = peopleNeeded(hint);
  if (state === "already_signed") {
    const [title, text] =
      needed === 2
        ? ["1 of 2 people released this", "You've signed. One more person on the release list has to."]
        : ["You've signed", needed && needed > 1 ? `It needs ${needed} people on the release list.` : "Waiting for someone else."];
    return { state, title, text: [[text]], button };
  }
  if (state === "can_sign") {
    return { state, button, ...(denied ? overruleWords(known, needed, names) : releaseWords(needed)) };
  }
  return hint
    ? { state, title: "Needs a person", text: [["A person with a key can release it."]], button }
    : { state, title: "Couldn't check who can release it", text: [["Use Refresh."]], button };
}

/** The states before anyone can decide where a Refresh shows nothing that the page doesn't have. */
function waitsForGate(state: DecisionStateName): boolean {
  return state === "none" || state === "blocked" || state === "stale" || state === "deciding";
}

/** When the reader's key can be used, once getPR says that it is waiting too. */
function waitsUntil(known: Known): Sentence | null {
  const { state, key_usable_at: at } = known.detail?.viewer_deny ?? {};
  const minute = 60_000;
  const time = new Date(Math.ceil(Date.parse(at ?? "") / minute) * minute);
  // Rounded up: at the minute before, the key can still be waiting.
  return state === "key_waiting" && Number.isFinite(time.getTime())
    ? [
        `New keys wait before they can be used here. Yours can be used from ${formatWhen(time.toISOString())}. See `,
        { link: "/keys", text: "My keys" },
        ".",
      ]
    : null;
}

/** What a release waits for. Names the checks without a verdict, when an answer named them. */
function stillWaiting(known: Known): Sentence[] {
  const names = waitingFor(known).map((check) => `\`${check}\``);
  const last = names.pop();
  return [
    [
      last === undefined
        ? "Still waiting for at least one check."
        : `Still waiting for ${names.length > 0 ? `${names.join(", ")} and ` : ""}${last}.`,
    ],
    ["A release has to wait until every check finishes."],
  ];
}

function peopleNeeded(hint: ExplainHold | null): number | null {
  const needed = hint?.release.required_approvals;
  return typeof needed === "number" && needed > 0 ? needed : null;
}

function releaseWords(needed: number | null): Pick<DecisionBox, "title" | "text"> {
  return {
    title: "Your decision",
    text: [
      [
        needed === null
          ? "You can release it."
          : needed === 1
            ? "One person needs to release it. You can."
            : `${needed} people need to release it. You can be one of them.`,
      ],
    ],
  };
}

/** How many reasons the box and the banner quote. The cards below have them all. */
const QUOTES = 3;

/** One line for each deny, and a warning when a reason isn't what it looks like. */
function quotes(denies: readonly DenyItem[], line: (deny: DenyItem) => Sentence): Sentence[] {
  const shown = denies.slice(0, QUOTES);
  return [
    ...shown.map(line),
    ...(shown.some((deny) => textHasHiddenCharacters(deny.reason)) ? [[REASON_HIDDEN]] : []),
  ];
}

function overruleWords(
  known: Known,
  needed: number | null,
  names: Record<string, string> | null,
): Pick<DecisionBox, "title" | "text"> {
  const { items } = pageDenies(known);
  const many = needed !== null && needed > 1;
  const detail = known.detail!;
  const earlier = items.length > 0 && items.every((deny) => isEarlier(deny, detail));
  if (!earlier) {
    const what = items.length > 1 ? "the denies" : "the deny";
    return {
      title: "Denied",
      text: [
        [
          many
            ? `It takes ${needed} people to overrule ${what} and release it. You can be one of them.`
            : `You can overrule ${what} and release it.`,
        ],
      ],
    };
  }
  return {
    title: "Denied before, so a person decides",
    text: [
      ...quotes(items, (deny) => [
        { untrusted: personName(deny.person_id, names) },
        " denied an earlier version: “",
        { untrusted: deny.reason },
        "”",
      ]),
      ...checksOnThisOne(detail),
      ...(many ? [[`It takes ${needed} people to release it.`]] : []),
    ],
  };
}

/**
 * What the checks said about this commit. Never from `status`: "approved" only means that
 * enough of the required checks passed, and others can have objected or been unsure.
 */
function checksOnThisOne({ decision }: PRDetail): Sentence[] {
  const { verdicts } = decision!;
  return verdicts.length === 0
    ? []
    : [[verdicts.every(({ kind }) => kind === "pass") ? "Every check passes on this one." : "Not every check passes on this one."]];
}

/** True for a deny that was made on another commit of this pull request. */
function isEarlier(deny: DenyItem, { number, decision }: PRDetail): boolean {
  return deny.pr === number && Boolean(deny.head_sha) && deny.head_sha !== decision!.head_sha;
}

/** "alice, bob and carol". */
function nameList(people: readonly string[]): Sentence {
  return people.flatMap((name, index): Sentence => [
    ...(index === 0 ? [] : [index === people.length - 1 ? " and " : ", "]),
    { untrusted: name },
  ]);
}

/** Who released it, only when explainHold said so about this decision and every name is known. */
function releasers(known: Known, names: Record<string, string> | null): { people: string[]; at: string } | null {
  const signers = releaseSigners(currentHint(known)?.summary);
  if (!signers || !names || !signers.ids.every((id) => Object.prototype.hasOwnProperty.call(names, id) && names[id])) {
    return null;
  }
  return { people: signers.ids.map((id) => names[id]!), at: signers.at };
}

function signedBy(known: Known, names: Record<string, string> | null): Sentence {
  const by = releasers(known, names);
  return by
    ? ["Signed by ", ...nameList(by.people), `${by.people.length > 1 ? ", the last" : ""} at ${formatWhen(by.at)}.`]
    : ["Signed with a key."];
}

/** What the AI checks could and couldn't say, beside a decision that a person can read. */
function checkNotes(known: Known, state: DecisionStateName): BoxNote[] {
  const decision = known.detail?.decision;
  const decided = state === "approved" || state === "released" || NEEDS_RELEASE.has(state);
  if (!decision || !decided) {
    return [];
  }
  const { verdicts, recorded_seq: recorded, complete } = decision;
  const isAI = ({ run }: (typeof verdicts)[number]) => Boolean(run?.provider);
  const stuck = verdicts.filter((verdict) => verdict.kind === "error" && isAI(verdict));
  if (stuck.length > 0) {
    const only = verdicts.every((verdict) => verdict.kind === "pass" || stuck.includes(verdict));
    const holds = only && NEEDS_RELEASE.has(state) && !isDenied(known);
    return [
      {
        strong: "The AI review couldn't finish.",
        text: `${holds ? "So this is held. " : ""}Read the change yourself before you decide.`,
      },
    ];
  }
  // A run that failed without naming its model may have been an AI check's.
  const none =
    recorded !== null &&
    complete &&
    verdicts.length > 0 &&
    verdicts.every((verdict) => verdict.run && !isAI(verdict) && verdict.kind !== "error");
  return none
    ? [{ strong: "No AI opinion.", text: "No AI check looked at this change. An admin can add one in Rules." }]
    : [];
}

export type BannerTone = "held" | "denied" | "good" | "released" | "neutral" | "bad";

export interface StateBanner {
  tone: BannerTone;
  title: Sentence;
  text: Sentence[];
}

/**
 * The banners over the page: the state, and beside it the denies that are too few to stop
 * it. They never say who can release it; the box does.
 */
export function stateBanners(known: Known, content: MatchedContent | null, view: BoxView = {}): StateBanner[] {
  const names = view.names ?? null;
  const state = view.changed ? "changed" : decisionState(known).state;
  const main = mainBanner(known, state, content, names, view.badLog ?? false);
  const few = view.badLog ? null : fewDenies(known, state, names);
  return few ? [main, few] : [main];
}

function mainBanner(
  known: Known,
  state: DecisionStateName,
  content: MatchedContent | null,
  names: Record<string, string> | null,
  badLog: boolean,
): StateBanner {
  const denies = pageDenies(known);
  if (isDenied(known) && denies.people > 0 && state !== "deny_recorded") {
    const settled = known.detail?.decision?.settlement?.conclusion === "success";
    const old = settled && decisionDenyState(known) === "stops" && !isPast(known);
    return {
      tone: "denied",
      title:
        denies.people === 1
          ? ["Denied by ", { untrusted: personName(denies.items[0]!.person_id, names) }]
          : [`Denied by ${denies.people} people`],
      text: [
        ...quotes(denies.items, (deny) => ["“", { untrusted: deny.reason }, "”"]),
        [
          "The gate won't let it merge. After a new push it is checked again, and still needs a person to release it.",
          ...(old ? [" GitHub hasn't been updated yet, so it may still show as passed."] : []),
        ],
      ],
    };
  }
  if (badLog) {
    return { tone: "bad", title: [decisionBox(known, { badLog }).title], text: [] };
  }
  if (state === "released") {
    return releasedBanner(known, names);
  }
  if (NEEDS_RELEASE.has(state)) {
    const cause = content && prCause(known.detail!, content);
    return {
      tone: "held",
      title: [cause ? `Held: ${cause}` : "Held"],
      text:
        cause === "it edits a workflow"
          ? [["Workflow files can run code with your secrets, so your rules ask a person."]]
          : [],
    };
  }
  return {
    tone: state === "approved" ? "good" : state === "undone" || state === "deny_recorded" ? "denied" : "neutral",
    title: [stateBox(known, { state, opens: null }, names).title],
    text: [],
  };
}

function releasedBanner(known: Known, names: Record<string, string> | null): StateBanner {
  const by = releasers(known, names);
  const branch = known.detail?.decision?.base_ref;
  const overruled = decisionDenyState(known) === "overruled";
  return {
    tone: "released",
    title: by ? ["Released by ", ...nameList(by.people)] : ["Released"],
    text: [
      [
        ...(overruled ? ["This overruled the earlier deny. "] : []),
        "The gate lets it merge",
        ...(branch ? [" into ", { untrusted: branch }] : []),
        ". A new push is checked again.",
      ],
    ],
  };
}

/** The denies that count towards stopping it and are too few to, or null. */
function fewDenies(
  known: Known,
  state: DecisionStateName,
  names: Record<string, string> | null,
): StateBanner | null {
  const { items, needed } = pageDenies(known);
  // A release covers one commit and a deny covers them all, so on a newer version every deny
  // stands again, also the ones that a release of the decision on screen overruled.
  const newer = known.newer !== null || noReleaseNow(known) || !isCurrent(known);
  const open = items.filter((deny) => newer || !deny.overruled);
  const people = new Set(open.map((deny) => deny.person_id)).size;
  const { repo, number } = known.detail!;
  // Until an answer names the reader's own deny, nothing says how many it takes with that one.
  if (isDenied(known) || denyNotRead(known) || people === 0 || people >= needed) {
    return null;
  }
  const more = needed - people;
  const until = NEEDS_RELEASE.has(state)
    ? " Until then it stays held."
    : state === "approved" || state === "released"
      ? " Until then the gate still lets it merge."
      : "";
  return {
    tone: "denied",
    title: [`${people} of ${needed} denies`],
    text: [
      ...quotes(open, (deny) => [
        { untrusted: personName(deny.person_id, names) },
        ...(deny.pr === number ? [" denied this: “"] : [" denied this commit on ", { untrusted: repo }, ` #${deny.pr}: “`]),
        { untrusted: deny.reason },
        "”",
      ]),
      [`${more === 1 ? "One more person has" : `${more} more people have`} to deny it.${until}`],
    ],
  };
}
