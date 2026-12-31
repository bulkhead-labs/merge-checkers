/**
 * S-457: a pull request that one check held before the others finished, through the real
 * App. Nobody can release it yet, and the page has to say so whatever it could read.
 */
import { byTestId, click, findAll, visibleText } from "./testing/miniDom";
import { FakeGate } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ExplainHold, PRDetail } from "./api/client";
import { TEST_IDS } from "./testids";
import { BOB, CONTENT, DETAIL, EXPLAIN, HEAD, ROWS_NOW } from "./testing/readFactRows";
import { hintFact, prFact, type Fact, type PRFact } from "./testing/releaseModel";
import { wholePageProblem } from "./testing/wholePage";

const PR = "/prs/acme/app/7";
const said = (check: string, kind: "deny" | "pass") => ({ check, kind, at: 1, seq: 3, run: null });
const RULE = said("ci-workflow-edits", "deny");
const detailOf = (change: Partial<NonNullable<PRDetail["decision"]>>): PRDetail => ({
  ...DETAIL,
  decision: { ...DETAIL.decision!, ...change },
});
const EARLY = detailOf({ complete: false, verdicts: [RULE] });
const DONE = detailOf({ complete: true, verdicts: [RULE, said("first-check", "pass")] });
const WAITS: ExplainHold = {
  ...EXPLAIN,
  viewer: undefined,
  requires_person: false,
  release: { ...EXPLAIN.release, allowed: false },
  reasons: [{ check_id: "ci-workflow-edits", verdict: "deny", weight: 1 }],
  pending_checks: ["first-check"],
};

const box = (waiting: string) =>
  `Waiting for the other checks\nStill waiting for ${waiting}.\nA release has to wait until every check finishes.`;
const NAMED = box("first-check");
const UNNAMED = box("at least one check");
const BEHIND =
  "There's a newer result\nThis page was read before the newest result. Use Refresh to see it.\nStill waiting for first-check.\nA release has to wait until every check finishes.";
const RELEASE = "Your decision\nOne person needs to release it. You can.\nYou'll need your release key.";
const FINISHED = "The checks have finished\nThe checks have finished. Use Refresh to see the result.";
const BAD = "Don't release anything\nThe activity log failed its check: it has been damaged or changed. Tell whoever runs this server.";
const NOTE = "Couldn't refresh. This may be out of date. Use Refresh.";

let gate: FakeGate;
beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: ROWS_NOW });
  gate = new FakeGate();
});
afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const byId = (id: string) => byTestId(gate.page, id);
const textOf = (id: string) => (byId(id) ? visibleText(byId(id)!, { buttons: false }) : null);
const panel = () => textOf(TEST_IDS.releasePanel);
const buttons = () => findAll(byId(TEST_IDS.releasePanel)!, (el) => el.tagName === "BUTTON").map((el) => el.textContent);
const event = () => gate.event("verdict.recorded", (ms) => vi.advanceTimersByTimeAsync(ms));

/** Answers one read of the page. A string is the code of a failure. */
async function answer(detail: PRDetail | string, explain: ExplainHold | string, content = CONTENT): Promise<void> {
  for (const [path, value] of [[PR, detail], [`${PR}/explain`, explain]] as const) {
    await (typeof value === "string" ? gate.request(path).problem(500, value) : gate.request(path).json(value));
  }
  for (const read of gate.waiting(`${PR}/content`)) {
    await read.json(content);
  }
}
async function open(detail: PRDetail | string, explain: ExplainHold | string, content = CONTENT): Promise<void> {
  await gate.open(PR);
  await answer(detail, explain, content);
}

it("S-457-1 the last verdict brings the Release button, without a Refresh", async () => {
  await open(EARLY, WAITS);
  expect(panel()).toBe(NAMED);
  expect(textOf(TEST_IDS.prSummary)).toBe("Held");
  expect(buttons()).toEqual([]);
  await event();
  await answer(DONE, EXPLAIN);
  expect(panel()).toBe(RELEASE);
  expect(buttons()).toEqual(["Release"]);
});

const DENIED: PRDetail["denies"] = {
  state: "stops",
  needed: 1,
  people: 1,
  items: [{ deny_id: "dny_" + "a".repeat(32), person_id: BOB, reason: "Not now.", at: "2026-12-28T09:00:00Z", pr: 7, head_sha: HEAD, overruled: false }],
};
const DECIDING = detailOf({ status: "deciding", recorded_seq: null, complete: false, passes: null, reasons: null, verdicts: [] });
const PASSES = { check_id: "first-check", verdict: "pass" as const, weight: 1 };
/** Every check has a verdict, and the reader can release it. */
const ALL_IN: ExplainHold = { ...EXPLAIN, reasons: [...WAITS.reasons, PASSES], pending_checks: [] };
/** Two of three checks have a verdict. */
const TWO_OF_THREE: ExplainHold = { ...WAITS, reasons: ALL_IN.reasons, pending_checks: ["slow-check"] };
const RELEASED: ExplainHold = { ...ALL_IN, viewer: undefined, passes: true, requires_person: false, release: WAITS.release };
/** The checks are still running, and one has passed. */
const RUNNING: ExplainHold = { ...WAITS, outcome: "deciding", reasons: [PASSES], pending_checks: ["ci-workflow-edits"] };
const ERROR = detailOf({
  complete: false,
  reasons: [{ code: "check_error", subject: "ci-workflow-edits" }],
  verdicts: [{ ...RULE, kind: "error" }],
});
const BOTH_DENIED = (complete: boolean): PRDetail => ({ ...detailOf({ ...(complete ? DONE : EARLY).decision, denies: DENIED }), denies: DENIED });
const INVALID = detailOf({ complete: false, valid: false, verdicts: [RULE] });
const WAITING = "a check has no verdict yet; valid; does not pass";
const NOT_LOADED = "a newer result isn't loaded";
const NEWER = "There are newer results than the ones here. Use Refresh to see them.";

/** Every word on the page, also in the sections that are closed. */
const whole = () => gate.page.textContent!;
const decisionState = () =>
  findAll(gate.page, (el) => el.tagName === "DT" && el.textContent === "Decision state")[0]!.parentNode!.textContent!.replace("Decision state", "");
const state = () => byId(TEST_IDS.releasePanel)!.getAttribute("data-state");

type Read = [PRDetail | string, ExplainHold | string];
/** Opens the page with the first read and lets an event bring the others; what is then wrong with the page. */
async function readAll(reads: Read[]): Promise<string | null> {
  const facts: Fact[] = [];
  let pr: PRFact | null = null;
  for (const [step, [detail, explain]] of reads.entries()) {
    const when = { asOf: step, asked: step, read: step, step };
    if (step === 0) {
      await open(detail, explain);
    } else {
      await event();
      await answer(detail, explain);
    }
    if (typeof detail !== "string") {
      facts.push((pr = prFact(detail, when)));
    }
    if (typeof explain !== "string") {
      facts.push(hintFact(explain, when));
    }
  }
  return wholePageProblem(gate.page, facts, pr!);
}

describe("S-457-2 the whole page, whatever it could read", () => {
  it.each<[string, string, string, Read[]]>([
    ["both answered", "waiting", WAITING, [[EARLY, WAITS]]],
    ["a check failed", "waiting", WAITING, [[ERROR, { ...WAITS, reasons: [{ ...WAITS.reasons[0]!, verdict: "error" }] }]]],
    ["explainHold failed", "waiting", WAITING, [[EARLY, "internal"]]],
    ["a later read failed", "waiting", WAITING, [[EARLY, WAITS], ["internal", "internal"]]],
    ["denied", "waiting", "a check has no verdict yet; valid; denied by a person", [[BOTH_DENIED(false), { ...WAITS, denies: DENIED }]]],
    ["out of date: a newer commit", "stale", WAITING, [[{ ...EARLY, current: false }, "internal"]]],
    ["B2: only explainHold has the early hold", "behind", NOT_LOADED, [[DECIDING, WAITS]]],
    ["the same, and then getPR fails", "behind", NOT_LOADED, [[DECIDING, "internal"], ["internal", WAITS]]],
    ["the same, denied", "behind", NOT_LOADED, [[{ ...detailOf({ ...DECIDING.decision, denies: DENIED }), denies: DENIED }, { ...WAITS, denies: DENIED }]]],
    ["explainHold has a pass that getPR misses", "behind", NOT_LOADED, [[EARLY, TWO_OF_THREE]]],
    ["explainHold already shows every verdict", "finished", NOT_LOADED, [[EARLY, ALL_IN]]],
    ["the same, denied", "finished", NOT_LOADED, [[BOTH_DENIED(false), { ...ALL_IN, denies: DENIED }]]],
    ["the same, and then an older answer", "finished", NOT_LOADED, [[EARLY, ALL_IN], [EARLY, WAITS]]],
    ["only explainHold has the result, and every verdict", "finished", NOT_LOADED, [[DECIDING, ALL_IN]]],
    ["explainHold already shows the release", "released", NOT_LOADED, [[EARLY, RELEASED]]],
    ["the same, and getPR has no result", "released", NOT_LOADED, [[DECIDING, RELEASED]]],
    ["the checks run, and one passed since getPR", "deciding", "Deciding", [[DECIDING, RUNNING]]],
    ["the first load", "deciding", "Deciding", [[DECIDING, { ...RUNNING, reasons: [], pending_checks: ["ci-workflow-edits", "first-check"] }]]],
    ["the last verdict arrives", "can_sign", "complete; valid; does not pass", [[EARLY, WAITS], [DONE, ALL_IN]]],
    ["getPR catches up", "can_sign", "complete; valid; does not pass", [[DECIDING, WAITS], [EARLY, ALL_IN], [DONE, ALL_IN]]],
  ])("%s", async (_name, box, words, reads) => {
    expect(await readAll(reads)).toBeNull();
    expect(state()).toBe(box);
    expect(decisionState()).toBe(words);
    // Beside a getPR that has all that is known, nothing says that there is more.
    expect(whole().includes(NEWER)).toBe(words === NOT_LOADED || reads[0]![1] === RUNNING);
  });

  it("only explainHold has the early hold: it says what still runs, and has Refresh", async () => {
    await open(DECIDING, WAITS);
    expect(panel()).toBe(BEHIND);
    expect(textOf(TEST_IDS.prSummary)).toBe("There's a newer result");
    expect(buttons()).toEqual(["Refresh"]);
    await gate.act(() => click(byId(TEST_IDS.releaseReloadButton)));
    await answer(EARLY, WAITS);
    expect(panel()).toBe(NAMED);
    expect(textOf(TEST_IDS.prSummary)).toBe("Held");
  });

  it("released, and getPR is from before: it doesn't say what GitHub shows", async () => {
    await open(EARLY, RELEASED);
    expect(panel()).toBe("Released\nSigned with a key.");
  });

  it("output of a check whose verdict isn't loaded isn't called another decision's", async () => {
    const run = { check: "first-check", run_id: "run_1", output: "{}", truncated: false, findings: [], findings_truncated: false };
    const content = { ...CONTENT, runs: [run] } as unknown as typeof CONTENT;
    await open(EARLY, ALL_IN, content);
    expect(whole()).toContain("first-check also left output, but its result isn't loaded. Use Refresh.");
    expect(whole()).toContain("This check's verdict isn't loaded. Use Refresh.");
    expect(whole()).not.toContain("another decision");
  });

  it("the recorded reasons don't read as today's", async () => {
    const reasons = [{ code: "waiting_for_verdict", subject: "first-check" }];
    expect(await readAll([[detailOf({ ...DONE.decision, reasons }), ALL_IN]])).toBeNull();
    expect(whole()).toContain("Decision reasons, as recorded");
  });

  it("a decision that isn't valid: it says so, and nothing about its checks", async () => {
    // The gate answers `complete: false` for one, also when every check has a verdict.
    await open(INVALID, "internal");
    expect(state()).toBe("invalid");
    expect(decisionState()).toBe("invalid; does not pass");
    expect(whole()).not.toMatch(/incomplete/i);
  });
});

describe("S-457-5 what the page says when it can't read everything", () => {
  it("loading: no box until both answers are in", async () => {
    await gate.open(PR);
    await gate.request(PR).json(EARLY);
    expect(byId(TEST_IDS.releasePanel)).toBeNull();
    expect(byId(TEST_IDS.prDetailLoading)).not.toBeNull();
  });

  it("failed: explainHold didn't answer, so it names no check and offers nothing", async () => {
    await open(EARLY, "internal");
    expect(panel()).toBe(UNNAMED);
    expect(buttons()).toEqual([]);
  });

  it("failed refresh: the box stays and says that it may be old", async () => {
    await open(EARLY, WAITS);
    await event();
    await answer("internal", "internal");
    expect(panel()).toBe(NAMED);
    expect(textOf(TEST_IDS.staleNote)).toBe(NOTE);
    // Only explainHold fails: what it named before is still without a verdict.
    await event();
    await answer(EARLY, "internal");
    expect(panel()).toBe(NAMED);
    expect(buttons()).toEqual([]);
  });

  it.each([
    ["getPR", "chain_invalid", WAITS],
    ["explainHold", EARLY, "chain_invalid"],
  ] as const)("bad log, from %s: nothing to release", async (_name, detail, explain) => {
    await open(EARLY, WAITS);
    await event();
    await answer(detail, explain);
    expect(panel()).toBe(BAD);
    expect(buttons()).toEqual([]);
  });

  it("out of date: getPR is older than explainHold, and an older answer takes nothing back", async () => {
    await open(EARLY, EXPLAIN);
    expect(panel()).toBe(FINISHED);
    expect(buttons()).toEqual(["Refresh"]);
    await event();
    await answer(EARLY, WAITS);
    expect(panel()).toBe(FINISHED);
    await gate.act(() => click(byId(TEST_IDS.releaseReloadButton)));
    await answer(DONE, EXPLAIN);
    expect(panel()).toBe(RELEASE);
  });
});
