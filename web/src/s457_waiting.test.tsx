/**
 * S-457: a pull request that one check held before the others finished, through the real
 * App. Nobody can release it yet, and the page has to say so whatever it could read.
 */
import { byTestId, click, findAll, visibleText } from "./testing/miniDom";
import { FakeGate } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ExplainHold, PRDetail } from "./api/client";
import { TEST_IDS } from "./testids";
import { CONTENT, DETAIL, EXPLAIN, ROWS_NOW } from "./testing/readFactRows";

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
