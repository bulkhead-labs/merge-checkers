/**
 * S-365-2, 3 and 5: the redesigned pull request page through the real App. The words of
 * each state are in lib/decisionbox.test.ts; here are the order of the page, what is never
 * behind a closed section, and what stands on it when a read or a start fails.
 */
import { byTestId, click, descendants, findAll, visibleText } from "./testing/miniDom";
import { FakeGate, PERSON_ID } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DenyView, ExplainHold, PRContent, PRDetail } from "./api/client";
import { TEST_IDS } from "./testids";
import {
  BOB,
  CONTENT,
  DECISION,
  DENIED,
  DENY,
  DETAIL,
  EXPLAIN,
  HELD_PR,
  OVERRULING,
  ROWS_NOW,
} from "./testing/readFactRows";

const PR = "/prs/acme/app/7";
const PEOPLE = {
  items: [
    { person_id: PERSON_ID, github_login: "alice", roles: ["admin"] },
    { person_id: BOB, github_login: "ben", roles: ["member"] },
  ],
};
const NEXT = "e".repeat(64);
const NEXT_HEAD = "9".repeat(40);
const RELEASE_BOX = "Your decision\nOne person needs to release it. You can.\nYou'll need your release key.";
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

const event = (type = "decision.recorded") => gate.event(type, (ms) => vi.advanceTimersByTimeAsync(ms));
const byId = (id: string) => byTestId(gate.page, id);
const textOf = (id: string) => (byId(id) ? visibleText(byId(id)!, { buttons: false }) : null);
const box = () => textOf(TEST_IDS.releasePanel);
const banner = () => textOf(TEST_IDS.prSummary);
const start = () => byId(TEST_IDS.releaseStartButton);
const reload = () => byId(TEST_IDS.releaseReloadButton);
const pressed = (id: string) => gate.act(() => click(byId(id)));

type Decision = NonNullable<PRDetail["decision"]>;
const detailOf = (denies: DenyView, decision: Partial<Decision> = {}): PRDetail => ({
  ...DETAIL,
  denies,
  decision: { ...DETAIL.decision!, denies, ...decision },
});
const hint = (denies: DenyView, change: Partial<ExplainHold> = {}): ExplainHold => ({ ...EXPLAIN, denies, ...change });

async function answer(
  detail: PRDetail = DETAIL,
  explain: ExplainHold | null = hint(detail.decision?.denies ?? detail.denies),
  content: PRContent = CONTENT,
): Promise<void> {
  await gate.request(PR).json(detail);
  await (explain ? gate.request(`${PR}/explain`).json(explain) : gate.request(`${PR}/explain`).problem(500, "internal"));
  for (const read of gate.waiting(`${PR}/content`)) {
    await read.json(content);
  }
}
async function open(...answers: Parameters<typeof answer>): Promise<void> {
  gate.holdPeople = true;
  await gate.open(PR);
  await answer(...answers);
  await gate.request("/people").json(PEOPLE);
}
async function again(...answers: Parameters<typeof answer>): Promise<void> {
  await gate.close();
  gate = new FakeGate();
  await open(...answers);
}

const verdict = (check: string, kind: string, change: object = {}) => ({
  check,
  kind,
  seq: 3,
  run: { run_id: `run-${check}`, provider: "", model: "", error: "", attempts: 1, output_digest: "o", cost_micros: 0, tokens_in: 0, tokens_out: 0, latency_ms: 0, ...change },
});
const run = (check: string, findings: object[] = []) => ({
  run_id: `run-${check}`,
  check,
  output: `output of ${check}`,
  truncated: false,
  findings,
  findings_truncated: false,
});
const withChecks = (...verdicts: object[]) => detailOf(DETAIL.denies, { verdicts } as Partial<Decision>);
const withRuns = (...runs: object[]) => ({ ...CONTENT, runs }) as unknown as PRContent;

describe("S-365-5 the page", () => {
  it("puts the state first, then the box, what the checks found and the change", async () => {
    await open(detailOf(DENIED));
    const order = descendants(byId(TEST_IDS.prDetail)!);
    const at = (id: string) => order.indexOf(byId(id)!);
    const places = [
      TEST_IDS.prSummary,
      TEST_IDS.releasePanel,
      TEST_IDS.prHeldReasons,
      TEST_IDS.prPassingChecks,
      "pr-technical-details",
    ].map(at);
    expect(places.every((place) => place >= 0)).toBe(true);
    expect(places).toEqual([...places].sort((a, b) => a - b));
    const headings = findAll(byId(TEST_IDS.prDetail)!, (el) => el.tagName === "H3").map((el) => el.textContent);
    expect(headings.slice(0, 8)).toEqual([
      "Denied by ben",
      "Denied",
      "What held it",
      "What changed",
      "Author's description",
      "Passed checks",
      "History",
      "Checks and verdicts",
    ]);
  });

  it("keeps passed checks and the history closed, with what is in them on the outside", async () => {
    const finding = { check: "first-check", kind: "model", path: "a.go", line: 2, message: "Only a note." };
    await open(
      { ...withChecks(verdict("first-check", "pass", { provider: "p", model: "m" })), history: [HELD_PR.decision] as never },
      undefined,
      withRuns(run("first-check", [finding])),
    );
    expect(gate.text).toContain("Passed checks (1, with 1 finding)");
    expect(gate.text).toContain("History (1)");
    expect(visibleText(gate.page)).not.toContain("Only a note.");
    expect(textOf(TEST_IDS.prHeldReasons)).toBe("What the checks found\nNo check objected.");
  });

  it("shows why a check couldn't finish, and output from another decision, without opening anything", async () => {
    const error = "provider: 503 <b>busy</b>\u202e";
    await open(
      withChecks(verdict("first-check", "error", { provider: "p", model: "m", error })),
      undefined,
      withRuns(run("first-check"), run("old-check")),
    );
    const found = textOf(TEST_IDS.prHeldReasons)!;
    expect(found).toContain(`It reported: ${error}`);
    expect(found).toContain("This error has hidden or direction-changing characters.");
    expect(found).toContain(
      "old-check also left output, but this decision has no result from it. The output may be from another decision. It is in Technical details.",
    );
    // Text, isolated from the sentence around it, and never markup.
    const section = byId(TEST_IDS.prHeldReasons)!;
    expect(findAll(section, (el) => el.tagName === "B")).toEqual([]);
    expect(findAll(section, (el) => el.tagName === "BDI").map((el) => el.textContent)).toContain(error);
    expect(box()).toContain("The AI review couldn't finish. So this is held. Read the change yourself before you decide.");
    // It never says that nobody can: a person can still release it.
    expect(start()?.textContent).toBe("Release");
  });

  it("cuts a long error and says where the rest is", async () => {
    const error = "x".repeat(400);
    await open(withChecks(verdict("first-check", "error", { provider: "p", model: "m", error })));
    expect(textOf(TEST_IDS.prHeldReasons)).toContain(`It reported: ${"x".repeat(300)}… The rest is in Technical details.`);
    expect(byId("pr-technical-details")!.textContent).toContain(error);
  });

  it("a reason stays text in the banner, the box and the cards", async () => {
    const reason = "<img src=x onerror=alert(1)> \u202e `code`";
    const earlier: DenyView = { ...DENIED, items: [{ ...DENIED.items[0]!, reason, head_sha: "7".repeat(40) }] };
    await open(detailOf(earlier), hint(earlier));
    for (const id of [TEST_IDS.prSummary, TEST_IDS.releasePanel, TEST_IDS.prDenies]) {
      const place = byId(id)!;
      expect(findAll(place, (el) => el.tagName === "IMG" || el.tagName === "CODE"), id).toEqual([]);
      expect(findAll(place, (el) => el.tagName === "BDI").map((el) => el.textContent), id).toContain(reason);
      expect(textOf(id), id).toContain("The reason for a deny has hidden or direction-changing characters.");
    }
  });
});

describe("S-365-5 what a check said is never more than the page knows", () => {
  const rule = (kind: string) => verdict("ci-workflow-edits", kind);
  const ai = (kind: string) => verdict("first-check", kind, { provider: "p", model: "m" });
  const PASSED = { status: "approved", passes: true, reasons: [{ code: "pass_threshold" }] };
  const held = (code: string) => ({ status: "held", passes: false, reasons: [{ code }] });
  const below: DenyView = { ...DENIED, state: "below", needed: 2 };
  const FOUND = "What the checks found";
  const HELD = "What held it";
  const BOTH = "What people and checks said";

  it.each<[string, object[], object, DenyView, string]>([
    ["an advisory objection on a passed one", [rule("pass"), ai("deny")], PASSED, DETAIL.denies, FOUND],
    ["a check that wasn't sure on a passed one", [rule("pass"), ai("grey")], PASSED, DETAIL.denies, FOUND],
    ["the only objection of a held one", [rule("deny"), ai("pass")], held("deny_threshold"), DETAIL.denies, HELD],
    ["two objections, of which one can be advisory", [rule("deny"), ai("deny")], held("deny_threshold"), DETAIL.denies, FOUND],
    ["an objection under the threshold", [rule("pass"), ai("deny")], held("needs_person"), DETAIL.denies, HELD],
    ["a check that couldn't finish", [rule("pass"), ai("error")], held("check_error"), DETAIL.denies, HELD],
    ["a deny, and every check passes", [rule("pass")], PASSED, DENIED, HELD],
    ["a deny, and an advisory objection", [rule("pass"), ai("deny")], PASSED, DENIED, BOTH],
    ["too few denies on a passed one", [rule("pass")], PASSED, below, BOTH],
  ])("%s", async (_name, verdicts, decision, denies, title) => {
    await open(detailOf(denies, { ...decision, verdicts } as Partial<Decision>), null);
    expect(textOf(TEST_IDS.prHeldReasons)!.split("\n")[0]).toBe(title);
    // What didn't pass is on the page either way, above the closed sections.
    const didNotPass = verdicts.some((item) => (item as { kind: string }).kind !== "pass");
    expect(textOf(TEST_IDS.prHeldReasons)!.includes("No check objected.")).toBe(!didNotPass);
  });

  it("doesn't say that no check objected while they run", async () => {
    await open(detailOf(DETAIL.denies, { status: "deciding", recorded_seq: null, complete: false, passes: null }), null);
    expect(textOf(TEST_IDS.prHeldReasons)).toBe(`${FOUND}\nNo check has objected so far.`);
  });
});

describe("S-365-5 reads-pr: a pull request that can't be read again", () => {
  it("keeps the old page, says it may be old, and still lets the gate decide", async () => {
    await open();
    expect(box()).toBe(RELEASE_BOX);
    await event();
    await gate.request(PR).problem(500, "internal");
    await gate.request(`${PR}/explain`).json(EXPLAIN);
    expect(textOf(TEST_IDS.staleNote)).toBe(NOTE);
    expect(box()).toBe(RELEASE_BOX);
    expect(banner()).toBe("Held");
    await event();
    await answer();
    expect(byId(TEST_IDS.staleNote)).toBeNull();
  });

  it("shows only the error when the first read fails: no state, no box, no claim", async () => {
    await gate.open(PR);
    await gate.request(PR).problem(500, "internal");
    expect(byId(TEST_IDS.errorBanner)).not.toBeNull();
    expect(byId(TEST_IDS.prSummary)).toBeNull();
    expect(byId(TEST_IDS.releasePanel)).toBeNull();
  });
});

describe("S-365-5 box-changed: a push while the page is open", () => {
  const pushed = detailOf(DETAIL.denies, { decision_id: NEXT, head_sha: NEXT_HEAD });
  const newHint = hint(DETAIL.denies, { decision_id: NEXT });
  const newContent = { ...CONTENT, head: NEXT_HEAD, title: "Add another workflow" };

  it("offers no release until the reader has asked for the new version", async () => {
    await open();
    await event("decision.opened");
    await answer(pushed, newHint, newContent);
    expect(box()).toBe(
      "This changed while you were reading\nThere's a new commit, base or set of rules. Read it before you decide.",
    );
    expect(banner()).toBe("This changed while you were reading");
    expect(start()).toBeNull();
    expect(reload()?.textContent).toBe("Show the new version");
    // Another event isn't the reader's word for it.
    await event();
    await answer(pushed, newHint, newContent);
    expect(start()).toBeNull();

    await pressed(TEST_IDS.releaseReloadButton);
    await answer(pushed, newHint, newContent);
    expect(box()).toBe(RELEASE_BOX);
    expect(start()?.textContent).toBe("Release");
  });
});

describe("S-365-5 start-refused: a release that can't start", () => {
  it("says so in the box, opens nothing, and lets the reader try again", async () => {
    await open();
    await pressed(TEST_IDS.releaseStartButton);
    expect(start()?.textContent).toBe("Starting release…");
    await gate.request("/release-requests", "POST").problem(500, "internal");
    expect(byId(TEST_IDS.keyConfirmation)).toBeNull();
    expect(box()).toContain("problem internal");
    expect(start()?.textContent).toBe("Release");
  });

  it("offers no second try once the gate has said no, until something says that it would", async () => {
    await open();
    await pressed(TEST_IDS.releaseStartButton);
    await gate.request("/release-requests", "POST").problem(409, "invalid_state");
    await answer(DETAIL, null);
    expect(box()).toContain("Couldn't check who can release it\nUse Refresh.");
    expect(box()).toContain("The release couldn't start. Read what changed, then try again.");
    expect(start()).toBeNull();
    await event();
    await answer();
    expect(start()?.textContent).toBe("Release");
  });
});

describe("S-365-5 box-log: an event log that failed its check", () => {
  const BAD = "Don't release anything\nThe activity log failed its check: it has been damaged or changed. Tell whoever runs this server.";

  it.each([PR, `${PR}/explain`])("from %s: no button, until a good Refresh", async (at) => {
    await open();
    await event();
    for (const path of [PR, `${PR}/explain`]) {
      await (path === at ? gate.request(path).problem(500, "chain_invalid") : gate.request(path).json(path === PR ? DETAIL : EXPLAIN));
    }
    expect(box()).toBe(BAD);
    expect(banner()).toBe("Don't release anything");
    expect(start()).toBeNull();
    expect(reload()).toBeNull();
    await event();
    await answer();
    expect(box()).toBe(RELEASE_BOX);
  });

  it("from the live feed: a good Refresh reads the log again and connects again", async () => {
    await open();
    await gate.feedError("chain_invalid");
    expect(box()).toBe(BAD);
    await gate.act(() => click(findAll(gate.page, (el) => el.tagName === "BUTTON" && el.textContent === "Refresh")[0]!));
    await answer();
    await gate.act(() => vi.advanceTimersByTimeAsync(1_000).then(() => undefined));
    expect(box()).toBe(RELEASE_BOX);
  });
});

it("S-365-2 a clean push after a deny still needs a person, and releasing says it overrules", async () => {
  // The deny was on the commit before; every check passes on this one.
  const earlier: DenyView = { ...DENIED, items: [{ ...DENIED.items[0]!, head_sha: "7".repeat(40) }] };
  const { verdicts } = withChecks(verdict("ci-workflow-edits", "pass"), verdict("first-check", "pass", { provider: "p", model: "m" })).decision!;
  await open(detailOf(earlier, { status: "approved", passes: false, verdicts }), hint(earlier, { outcome: "approved" }));
  expect(banner()).toBe(
    "Denied by ben\n“It logs the token.”\nThe gate won't let it merge. After a new push it is checked again, and still needs a person to release it.",
  );
  expect(box()).toBe(
    "Denied before, so a person decides\nben denied an earlier version: “It logs the token.”\nEvery check passes on this one.\nYou'll need your release key.",
  );
  expect(gate.text).not.toContain("The gate lets it merge");
  expect(start()?.textContent).toBe("Overrule and release");

  await pressed(TEST_IDS.releaseStartButton);
  expect(gate.request("/release-requests", "POST").body).toEqual({ decision_id: DECISION });
  await gate.request("/release-requests", "POST").json(OVERRULING, 201);
  const said = textOf(TEST_IDS.keyConfirmation)!.split("\n");
  expect(said[0]).toBe("Release “Add workflow” and overrule the deny?");
  expect(said).toContain("Both decisions stay in the activity log.");
  expect(said).toContain("ben denied it at 2026-12-27 09:30 UTC: “It logs the token.”");
  expect(byId(TEST_IDS.keyConfirmationConfirm)?.textContent).toBe("Overrule with your key");
  // What the key signs names the deny.
  expect(OVERRULING.action.overrules).toBe(DENY.deny_id);
});

it("S-365-3 one deny of two shows who and why, and is not called denied", async () => {
  const below: DenyView = { ...DENIED, state: "below", needed: 2 };
  const few = "1 of 2 denies\nben denied this: “It logs the token.”\nOne more person has to deny it.";
  const cases: Array<[string, Partial<Decision>, string, string | null]> = [
    ["held", { status: "held", passes: false }, `Held\n${few} Until then it stays held.`, "Release"],
    ["passed", { status: "approved", passes: true }, `Passed\n${few} Until then the gate still lets it merge.`, null],
    [
      "released",
      { status: "held", passes: true },
      `Released\nThe gate lets it merge into main. A new push is checked again.\n${few} Until then the gate still lets it merge.`,
      null,
    ],
  ];
  for (const [name, decision, wanted, button] of cases) {
    await again(detailOf(below, decision), name === "held" ? hint(below) : null);
    expect(banner(), name).toBe(wanted);
    expect(start()?.textContent ?? null, name).toBe(button);
    expect(box(), name).not.toMatch(/denied/i);
    expect(textOf(TEST_IDS.prDenies), name).toContain("ben denied this at 2026-12-27 09:30 UTC");
    const badges = findAll(byId(TEST_IDS.prDetail)!, (el) => el.getAttribute("class")?.includes("status-badge-label") ?? false);
    expect(badges[0]!.textContent, name).not.toBe("denied");
  }
});
