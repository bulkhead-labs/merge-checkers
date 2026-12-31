/**
 * Checks that a screen states nothing as fact from a read that failed or has
 * not answered. It drives the real App through FakeGate and looks only at the
 * text a person can see: it knows paths, answers, sentences and one button
 * name, never layout. The rows are in readFactRows.ts.
 */
import { buttonNamed, byTestId, click, findAll, visibleText } from "./miniDom";
import { FakeGate, type PendingRequest } from "./gate";
import { LIVE_UNHEALTHY_MESSAGE } from "../components/LiveStatus";
import { TEST_IDS } from "../testids";

/** A good answer that is a problem document, such as 404 for "no policy yet". */
export class ProblemAnswer {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {}
}

export interface ReadFacts {
  /** The good answer. */
  answer: unknown;
  /** Sentences that are true only if this read's last answer succeeded. */
  needs: string[];
  /**
   * What may be on the page while this read is unknown: a listed sentence that
   * is true without it, or a whole line of a row that was already loaded.
   * Anything else that outlives this read is a problem, so a sentence that
   * depends on several reads can't be listed under only one of them.
   */
  stands?: string[];
  /** Why no case lists a sentence, although a failure is announced. */
  noNeeds?: string;
  /**
   * The button that asks again, "Refresh" by default, or why Refresh doesn't. `after`: the
   * one failure after which it does.
   */
  refresh?: string | { none: string; after?: string };
  /** Why that button is gone once this read has failed. */
  noRetry?: string;
  /** Why the event-log warning may outlast a good answer after chain_invalid. */
  warningStays?: string;
  /** Why a failure may go unannounced: a design doc line or an issue. */
  quiet?: string;
}

export interface ReadFactsCase {
  name: string;
  /** Every GET the page makes, by pathname, or by full URL to tell two apart. */
  reads: Record<string, ReadFacts>;
  /**
   * A dialog to open whenever the page has settled without it: the button, and
   * the good answer to what it asks for. Its lines are held to the same rules.
   */
  opens?: { button: string; answer: unknown };
}

export interface ReadFactsRow {
  screen: string;
  path: string;
  /** The TEST_IDS name of the id that is on the page once it has loaded. */
  screenId: keyof typeof TEST_IDS;
  cases: ReadFactsCase[];
}

const FAILURES: ReadonlyArray<{ name: string; fail(request: PendingRequest): Promise<void> }> = [
  { name: "500", fail: (request) => request.problem(500, "internal") },
  { name: "403", fail: (request) => request.problem(403, "forbidden") },
  { name: "no answer", fail: (request) => request.drop() },
  { name: "500 chain_invalid", fail: (request) => request.problem(500, "chain_invalid") },
];

const LOADING = /loading|checking|connecting/i;
const ERROR =
  /\berror\b|\b(?:can|could|did)(?:n?['’]t| not)\b|\bnot loaded\b|\bfailed\b|updates are off|problem (?:internal|forbidden|chain_invalid)/i;

/** An old value the page itself calls old, as web-ui.md allows. */
const LAST_KNOWN = /\(last known: [^)]*\)/g;

const GOOD_LOAD = "good load";

/** Lines that call something empty, healthy, usable or done; each must be in a `needs`. */
const CLAIM =
  /^(?:No |Nothing |Healthy|Usable now|\d+ of \d+ done|This is the whole log|It['’]s only you)/;

function lines(gate: FakeGate, options?: { buttons?: boolean }): string[] {
  return visibleText(gate.page, options).split("\n");
}

/** The page's lines, and the same without its buttons. */
interface PageLines {
  all: Set<string>;
  text: Set<string>;
}

const pathname = (url: string) => url.split("?")[0]!;

function readKey(facts: ReadFactsCase, url: string): string | null {
  return [url, pathname(url)].find((key) => key in facts.reads) ?? null;
}

/**
 * Answers every read well until the page asks for nothing more. The held read
 * stays open. A request the case does not list is a problem that names it.
 */
async function settle(
  gate: FakeGate,
  facts: ReadFactsCase,
  held: string | null,
  report: (problem: string) => void,
): Promise<void> {
  for (let step = 0; step < 200; step++) {
    const next = gate.pending.find((request) => readKey(facts, request.path) !== held || held === null);
    if (!next) {
      if (facts.opens && (await openDialog(gate, facts.opens, report))) {
        continue;
      }
      return;
    }
    const key = next.method === "GET" ? readKey(facts, next.path) : null;
    if (key === null) {
      report(`asks for ${next.method} ${next.path}, which the case doesn't list`);
      await next.drop();
      continue;
    }
    const { answer } = facts.reads[key]!;
    await (answer instanceof ProblemAnswer
      ? next.problem(answer.status, answer.code)
      : next.json(answer));
  }
  report("never stops asking for more");
}

/** Presses the button of a dialog that isn't open; false when there is none to press. */
async function openDialog(
  gate: FakeGate,
  { button, answer }: NonNullable<ReadFactsCase["opens"]>,
  report: (problem: string) => void,
): Promise<boolean> {
  const isOpen = () => findAll(gate.page, (el) => el.tagName === "DIALOG" && el.open).length > 0;
  const pressed = buttonNamed(gate.page, button);
  if (isOpen() || !pressed) {
    return false;
  }
  await gate.act(() => click(pressed));
  for (const post of gate.pending.filter((request) => request.method === "POST")) {
    await post.json(answer, 201);
  }
  if (!isOpen()) {
    report(`"${button}" opens no dialog`);
    return false;
  }
  return true;
}

const waitingFor = (gate: FakeGate, facts: ReadFactsCase, key: string) =>
  gate.pending.filter((request) => request.method === "GET" && readKey(facts, request.path) === key);

/** Every way one case of this screen breaks the rule; an empty list means it keeps it. */
export async function readFactProblems(row: ReadFactsRow, facts: ReadFactsCase): Promise<string[]> {
  const problems = new Set<string>();
  const prefix = `${row.screen} (${row.path}), case "${facts.name}"`;
  const good = await goodPage(row, facts, (problem) => problems.add(`${prefix}: ${problem}`));
  for (const key of Object.keys(facts.reads)) {
    await readProblems(row, facts, key, good, (problem) =>
      problems.add(`${prefix}, GET ${key}, ${problem}`),
    );
  }
  return [...problems];
}

/** The page with every read answered well: what the failing states are held against. */
async function goodPage(
  row: ReadFactsRow,
  facts: ReadFactsCase,
  report: (problem: string) => void,
): Promise<PageLines> {
  return withGate(row, async (gate) => {
    await settle(gate, facts, null, report);
    if (!byTestId(gate.page, TEST_IDS[row.screenId])) {
      report(`the loaded page has no "${TEST_IDS[row.screenId]}"`);
    }
    const shown = lines(gate);
    const needs = Object.values(facts.reads).flatMap((read) => read.needs);
    for (const line of shown) {
      if (CLAIM.test(line) && !needs.some((sentence) => line.includes(sentence))) {
        report(`says "${line}", which no read's needs lists`);
      }
    }
    for (const [key, read] of Object.entries(facts.reads)) {
      const elsewhere = row.cases.some((other) => (other.reads[key]?.needs.length ?? 0) > 0);
      if (read.needs.length === 0 && !elsewhere && !read.quiet && !read.noNeeds) {
        report(`GET ${key} lists no sentence that needs it, in any case`);
      }
    }
    return { all: new Set(shown), text: new Set(lines(gate, { buttons: false })) };
  });
}

async function readProblems(
  row: ReadFactsRow,
  facts: ReadFactsCase,
  key: string,
  good: PageLines,
  report: (problem: string) => void,
): Promise<void> {
  const read = facts.reads[key]!;
  const refresh = read.refresh ?? "Refresh";
  const buttonName = typeof refresh === "string" ? refresh : "Refresh";
  const unlisted = () => undefined; // goodPage reported these already.
  // A sentence for another case's answer is no truer when this read failed.
  const claims = new Set(row.cases.flatMap((other) => other.reads[key]?.needs ?? []));
  const elsewhere = row.cases
    .flatMap((other) => Object.values(other.reads).flatMap((one) => one.needs))
    .filter((sentence) => !claims.has(sentence));
  const listed = new Set([...claims, ...elsewhere]);
  const before: PageLines = await withGate(row, async (gate) => {
    await settle(gate, facts, key, unlisted);
    return { all: new Set(lines(gate)), text: new Set(lines(gate, { buttons: false })) };
  });
  // The row already says why nothing on the page depends on this read.
  const apart = claims.size === 0 && Boolean(read.quiet ?? read.noNeeds);
  // Another read's sentence may need this one too, and so may a line that waits
  // for this answer: each is a problem until the row says that it may stand.
  const doubtful = [
    ...new Set(elsewhere.filter((one) => !apart || ![...before.all].some((line) => line.includes(one)))),
  ];
  const waits = [...good.text].filter(
    (line) => !before.text.has(line) && ![...listed].some((sentence) => line.includes(sentence)),
  );
  const stands = new Set(read.stands);
  const stood = new Set<string>();
  const told = new Set<string>();

  /** No sentence may stand, and the page must say it is loading or went wrong. */
  const checkUnknown = (gate: FakeGate, state: string, words: RegExp[], wanted: string) => {
    const shown = lines(gate).map((line) => line.replace(LAST_KNOWN, ""));
    for (const sentence of claims) {
      if (shown.some((line) => line.includes(sentence))) {
        report(`${state}: says "${sentence}"`);
      }
    }
    const text = lines(gate, { buttons: false });
    const left = [
      ...doubtful.filter((sentence) => shown.some((line) => line.includes(sentence))),
      ...waits.filter((line) => text.includes(line)),
    ];
    for (const line of left) {
      if (stands.has(line)) {
        stood.add(line);
      } else if (!told.has(line)) {
        told.add(line); // Once is enough to name the screen, read and sentence.
        report(`${state}: says "${line}", which this read has in neither needs nor stands`);
      }
    }
    // A button is an offer, not an announcement: "Refreshing…" says nothing
    // about what the page still shows.
    const fresh = text.filter((line) => !good.all.has(line));
    if (!read.quiet && !fresh.some((line) => words.some((word) => word.test(line)))) {
      report(`${state}: shows no ${wanted}`);
    }
  };
  const checkKnown = (gate: FakeGate, state: string) => {
    const shown = lines(gate);
    if (read.warningStays && shown.some((line) => line.includes(LIVE_UNHEALTHY_MESSAGE))) {
      return;
    }
    for (const sentence of read.needs) {
      if (!shown.some((line) => line.includes(sentence))) {
        report(`${state}: doesn't say "${sentence}"`);
      }
    }
  };
  /** Chooses the button; true when the page then asks for this read again. */
  const ask = async (gate: FakeGate, state: string): Promise<boolean> => {
    const asks = typeof refresh === "string" || (refresh.after !== undefined && state.startsWith(`${refresh.after} on`));
    const button = buttonNamed(gate.page, buttonName);
    if (!button) {
      if (asks && !(read.noRetry && state !== GOOD_LOAD)) {
        report(`${state}: has no "${buttonName}" button`);
      }
      return false;
    }
    if (read.noRetry && state !== GOOD_LOAD) {
      report(`${state}: has a "${buttonName}" button, but the case says there is none`);
      return false;
    }
    await gate.act(() => click(button));
    await settle(gate, facts, key, unlisted);
    const asked = waitingFor(gate, facts, key).length > 0;
    if (asked !== asks) {
      report(`${state}: "${buttonName}" ${asked ? "asks again, but the case says it doesn't" : "doesn't ask again"}`);
    }
    return asked && asks;
  };
  const answerAll = (gate: FakeGate) => settle(gate, facts, null, unlisted);

  for (const failure of FAILURES) {
    const fail = async (gate: FakeGate) => {
      // Only the requests open now: a retry the page starts itself stays open.
      for (const request of waitingFor(gate, facts, key)) {
        await failure.fail(request);
      }
      await settle(gate, facts, key, unlisted);
    };

    await withGate(row, async (gate) => {
      await settle(gate, facts, key, unlisted);
      if (waitingFor(gate, facts, key).length === 0) {
        report("is never asked");
        return;
      }
      checkUnknown(gate, "no answer yet", [LOADING, /not loaded/i], "loading text");
      await fail(gate);
      const state = `${failure.name} on first load`;
      checkUnknown(gate, state, [ERROR], "error");
      if (await ask(gate, state)) {
        checkUnknown(gate, `${state}, ${buttonName} running`, [LOADING, ERROR], "loading text or error");
        await answerAll(gate);
        checkKnown(gate, `${state}, then a good ${buttonName}`);
      }
    });

    await withGate(row, async (gate) => {
      await answerAll(gate);
      checkKnown(gate, GOOD_LOAD);
      if (!(await ask(gate, GOOD_LOAD))) {
        return;
      }
      await fail(gate);
      const state = `${failure.name} on ${buttonName} after a good load`;
      checkUnknown(gate, state, [ERROR], "error");
      if (await ask(gate, state)) {
        checkUnknown(gate, `${state}, ${buttonName} running again`, [LOADING, ERROR], "loading text or error");
        await answerAll(gate);
        checkKnown(gate, `${state}, then a good ${buttonName}`);
      }
    });
  }
  for (const text of stands) {
    if (!stood.has(text)) {
      report(`stands lists "${text}", which never outlives this read; remove it`);
    }
  }
}

async function withGate<T>(row: ReadFactsRow, run: (gate: FakeGate) => Promise<T>): Promise<T> {
  const gate = new FakeGate();
  gate.holdPeople = true;
  gate.holdEvents = true;
  try {
    await gate.open(row.path);
    return await run(gate);
  } finally {
    await gate.close();
  }
}

/**
 * Signed-in routes and screens without a row, from the source itself, so a new
 * screen can't be forgotten: every route kind that isPublicRoute doesn't name,
 * and every screen id. createOrg is the one screen shown signed out.
 */
export function missingRows(
  routesSource: string,
  screenSources: string[],
  rows: Record<string, Pick<ReadFactsRow, "screenId">>,
): string[] {
  const add =
    "has no read-facts row. Add one to web/src/testing/readFactRows.ts: its path, the good " +
    "answer for each GET, and the sentences that need each read.";
  const kinds = /type AppRoute =[\s\S]*?};\n/.exec(routesSource)?.[0] ?? "";
  const open = /function isPublicRoute\b[\s\S]*?\n}/.exec(routesSource)?.[0] ?? "";
  const routes = [...kinds.matchAll(/kind: "([^"]+)"/g)]
    .map((match) => match[1]!)
    .filter((kind) => kind !== "not-found" && !open.includes(`"${kind}"`));
  const screens = new Set(
    screenSources.flatMap((source) =>
      [...source.matchAll(/screenTestId\(\s*TEST_IDS\.(\w+)/g)].map((match) => match[1]!),
    ),
  );
  if (routes.length === 0 || screens.size === 0) {
    return ["Found no signed-in routes or no screen ids in the source; fix how missingRows reads it."];
  }
  const covered = new Set<string>(Object.values(rows).map((row) => row.screenId));
  return [
    ...routes.filter((kind) => !(kind in rows)).map((kind) => `Route "${kind}" ${add}`),
    ...[...screens]
      .filter((id) => id !== "createOrg" && !covered.has(id))
      .map((id) => `Screen "${id}" ${add}`),
  ];
}
