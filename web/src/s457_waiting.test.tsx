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
async function answer(detail: PRDetail | string, explain: ExplainHold | string): Promise<void> {
  for (const [path, value] of [[PR, detail], [`${PR}/explain`, explain]] as const) {
    await (typeof value === "string" ? gate.request(path).problem(500, value) : gate.request(path).json(value));
  }
  for (const read of gate.waiting(`${PR}/content`)) {
    await read.json(CONTENT);
  }
}
async function open(detail: PRDetail | string, explain: ExplainHold | string): Promise<void> {
  await gate.open(PR);
  await answer(detail, explain);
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
const RELEASED: ExplainHold = {
  ...WAITS,
  passes: true,
  pending_checks: [],
  reasons: [...WAITS.reasons, { check_id: "first-check", verdict: "pass", weight: 1 }],
};
const WAITING = "a check has no verdict yet; valid; does not pass";

/** Every word on the page, also in the sections that are closed. */
const whole = () => gate.page.textContent;
const decisionState = () =>
  findAll(gate.page, (el) => el.tagName === "DT" && el.textContent === "Decision state")[0]!.parentNode!.textContent!.replace("Decision state", "");
const state = () => byId(TEST_IDS.releasePanel)!.getAttribute("data-state");

describe("S-457-2 the whole page, whatever it could read", () => {
  const CALLS_IT = /incomplete|not complete|releasable|(can't|cannot|can) (be released|release this)/i;

  it.each<[string, string, string, [PRDetail | string, ExplainHold | string][]]>([
    ["both answered", "waiting", WAITING, [[EARLY, WAITS]]],
    ["a check failed", "waiting", WAITING, [[detailOf({ complete: false, reasons: [{ code: "check_error", subject: "ci-workflow-edits" }], verdicts: [{ ...RULE, kind: "error" }] }), WAITS]]],
    ["explainHold failed", "waiting", WAITING, [[EARLY, "internal"]]],
    ["a later read failed", "waiting", WAITING, [[EARLY, WAITS], ["internal", "internal"]]],
    ["denied", "waiting", "a check has no verdict yet; valid; denied by a person", [[{ ...detailOf({ complete: false, verdicts: [RULE], denies: DENIED }), denies: DENIED }, { ...WAITS, denies: DENIED }]]],
    ["only explainHold has the result", "waiting", "a check has no verdict yet", [[DECIDING, WAITS]]],
    ["out of date: a newer commit", "stale", WAITING, [[{ ...EARLY, current: false }, "internal"]]],
    ["explainHold already shows every verdict", "finished", "complete; valid; does not pass", [[EARLY, EXPLAIN]]],
    ["the same, and then an older answer", "finished", "complete; valid; does not pass", [[EARLY, EXPLAIN], [EARLY, WAITS]]],
    ["only explainHold has the result, and every verdict", "finished", "complete", [[DECIDING, EXPLAIN]]],
    ["explainHold already shows the release", "released", "complete; valid; passes", [[EARLY, RELEASED]]],
  ])("%s", async (_name, box, words, answers) => {
    const [first, ...later] = answers;
    await open(...first!);
    for (const next of later) {
      await event();
      await answer(...next);
    }
    expect(state()).toBe(box);
    expect(decisionState()).toBe(words);
    expect(whole()).not.toMatch(CALLS_IT);
  });

  it("a decision that isn't valid: it says so, and nothing about its checks", async () => {
    // The gate answers `complete: false` for one, also when every check has a verdict.
    await open(detailOf({ complete: false, valid: false, verdicts: [RULE] }), "internal");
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
