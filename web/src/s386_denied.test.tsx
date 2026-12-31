/**
 * S-386-9 and S-386-5: what the screens say about a denied pull request, through
 * the real App. The row numbers are those of the table in section 4 of the #386
 * plan; the rows that aren't on a screen are tested on the server. Failed reads
 * are in s386_refresh.test.tsx.
 */
import { byTestId, click, findAll, visibleText } from "./testing/miniDom";
import { FakeGate, PERSON_ID } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  DenyView,
  ExplainHold,
  PRDetail,
  PRSummary,
  ReleaseRequest,
} from "./api/client";
import { isDenied, knownFrom, pageDenies } from "./lib/releasefacts";
import { activityRows } from "./lib/activity";
import { classifyRow } from "./lib/prlist";
import { TEST_IDS } from "./testids";
import {
  BOB,
  CONTENT,
  DECISION,
  DENIED,
  DENY,
  DETAIL,
  EXPLAIN,
  HEAD,
  HELD_PR,
  OVERRULING,
  RELEASE,
  RELEASE_REQUEST,
  ROWS_NOW,
} from "./testing/readFactRows";
import { prSummary } from "./testing/prSummary";

const PR = "/prs/acme/app/7";
const REQUEST = `/release-requests/${RELEASE}`;
const PEOPLE = {
  items: [
    { person_id: PERSON_ID, github_login: "alice", roles: ["admin"] },
    { person_id: BOB, github_login: "ben", roles: ["member"] },
  ],
};
const WHEN = "2026-12-27 09:30 UTC";

type State = DenyView["state"];
type Status = "held" | "approved" | "deciding";
const STATES: State[] = ["none", "below", "stops", "overruled"];

const NONE: DenyView = { state: "none", needed: 0, people: 0, items: [] };
const VIEWS: Record<State, DenyView> = {
  none: NONE,
  below: { ...DENIED, state: "below", needed: 2 },
  stops: DENIED,
  overruled: { ...DENIED, state: "overruled", items: [{ ...DENIED.items[0]!, overruled: true }] },
};
const SECOND = { ...DENY, deny_id: "f".repeat(64), person_id: PERSON_ID, reason: "It is untested." };
const TWO_DENIES: DenyView = {
  ...DENIED,
  people: 2,
  items: [...DENIED.items, { ...SECOND, head_sha: HEAD, overruled: false }],
};

/** An older decision of the same pull request. */
const OLDER = "0".repeat(64);
type DecisionChange = Partial<NonNullable<PRDetail["decision"]>>;

function detailOf(denies: DenyView, change: DecisionChange = {}): PRDetail {
  const decision = { ...DETAIL.decision!, ...change, denies };
  return {
    ...DETAIL,
    denies,
    decision,
    history: [
      { ...HELD_PR.decision, status: decision.status, deny_state: denies.state },
      { ...HELD_PR.decision, decision_id: OLDER },
    ],
  };
}
const statusOf = (status: Status): DecisionChange =>
  status === "deciding"
    ? { status, passes: null, recorded_seq: null, complete: false }
    : { status, passes: status === "approved" };
/** Released: the record passes too, unless it hasn't caught up yet. */
const RELEASED: DecisionChange = { status: "held", passes: true };

function deniedBy(state: State): PRSummary["denied_by"] {
  if (state === "none") {
    return null;
  }
  return {
    people: [BOB],
    needed: state === "below" ? 2 : 1,
    reason: DENY.reason,
  };
}

function rowOf(state: State, change: Partial<PRSummary["decision"]> = {}, passes: boolean | null = false): PRSummary {
  return prSummary({
    ...HELD_PR,
    passes,
    decision: { ...HELD_PR.decision, deny_state: state, ...change },
    denied_by: deniedBy(state),
  });
}

const hint = (denies: DenyView, change: Partial<ExplainHold> = {}): ExplainHold => ({
  ...EXPLAIN,
  denies,
  ...change,
});

let gate: FakeGate;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: ROWS_NOW });
  gate = new FakeGate();
  gate.holdPeople = true;
});
afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const event = (type = "deny.recorded") => gate.event(type, (ms) => vi.advanceTimersByTimeAsync(ms));
const byId = (id: string) => byTestId(gate.page, id);
const textOf = (id: string) => (byId(id) ? visibleText(byId(id)!, { buttons: false }) : null);
const badge = () => findAll(gate.page, (el) => el.getAttribute("class")?.includes("status-badge-label") ?? false)[0]!.textContent;
const panel = () => byId(TEST_IDS.releasePanel)!;
/** What the decision box says, without the line that always follows its Release button. */
const panelText = () =>
  visibleText(panel(), { buttons: false }).replace("\nYou'll need your release key.", "");
const button = () => byId(TEST_IDS.releaseStartButton);
const dialog = () => byId(TEST_IDS.keyConfirmation);
const said = () => (dialog() ? visibleText(dialog()!, { buttons: false }).split("\n") : []);

async function answerPage(detail: PRDetail, explain: ExplainHold | null = hint(detail.denies)): Promise<void> {
  await gate.request(PR).json(detail);
  await (explain ? gate.request(`${PR}/explain`).json(explain) : gate.request(`${PR}/explain`).problem(500, "internal"));
  for (const read of gate.waiting(`${PR}/content`)) {
    await read.json(CONTENT);
  }
  for (const read of gate.waiting("/people")) {
    await read.json(PEOPLE);
  }
}
async function openPage(detail: PRDetail, explain?: ExplainHold | null): Promise<void> {
  await gate.close();
  gate = new FakeGate();
  gate.holdPeople = true;
  await gate.open(PR);
  await answerPage(detail, explain);
}
async function openDialog(detail: PRDetail, request: ReleaseRequest): Promise<void> {
  await openPage(detail);
  await gate.act(() => click(button()));
  await gate.request("/release-requests", "POST").json(request, 201);
  expect(dialog()?.open).toBe(true);
}
async function openList(items: PRSummary[]): Promise<void> {
  await gate.close();
  gate = new FakeGate();
  gate.holdPeople = true;
  await gate.open("/prs");
  for (let round = 0; round < 6; round++) {
    if (gate.pending.length === 0) {
      break;
    }
    for (const read of [...gate.pending]) {
      if (read.path.startsWith("/prs")) {
        await read.json({ items, next_cursor: null });
      } else if (read.path === "/people") {
        await read.json(PEOPLE);
      } else {
        await read.problem(404, "not_found");
      }
    }
  }
}
async function openRequest(request: ReleaseRequest): Promise<void> {
  await gate.close();
  gate = new FakeGate();
  gate.holdPeople = true;
  await gate.open(REQUEST);
  await gate.request(REQUEST).json(request);
  await gate.request("/people").json(PEOPLE);
}

describe("S-386-9 the lists look at the deny first", () => {
  const DENIED_TEXT = `Denied by ben: “${DENY.reason}”`;
  const LISTED: Array<[string, PRSummary, { badge: string; reason: string; button: boolean }]> = [
    ["held, none", rowOf("none"), { badge: "Held", reason: "Check ci-workflow-edits found a problem.", button: true }],
    ["held, below", rowOf("below"), { badge: "Held", reason: "Check ci-workflow-edits found a problem. 1 of 2 denies, by ben.", button: true }],
    ["held, stops", rowOf("stops"), { badge: "Denied", reason: DENIED_TEXT, button: false }],
    ["released, then stops", rowOf("stops", {}, true), { badge: "Denied", reason: DENIED_TEXT, button: false }],
    ["overruled", rowOf("overruled", {}, true), { badge: "Released", reason: "Released with a key, overruling a deny.", button: false }],
    ["overruled, not recorded yet", rowOf("overruled", {}, false), { badge: "Released", reason: "Released with a key, overruling a deny.", button: false }],
    ["passed, none", rowOf("none", { status: "approved" }, true), { badge: "Passed", reason: "Passed, but not every check did. Check ci-workflow-edits found a problem.", button: false }],
    ["passed, below", rowOf("below", { status: "approved" }, true), { badge: "Passed", reason: "Passed, but not every check did. Check ci-workflow-edits found a problem. 1 of 2 denies, by ben.", button: false }],
    ["passed, stops", rowOf("stops", { status: "approved" }, true), { badge: "Denied", reason: DENIED_TEXT, button: false }],
    ["checking, stops", rowOf("stops", { status: "deciding", recorded_seq: null, complete: false }, null), { badge: "Denied", reason: DENIED_TEXT, button: false }],
    ["incomplete, stops", rowOf("stops", { complete: false }), { badge: "Denied", reason: DENIED_TEXT, button: false }],
  ];

  it.each(LISTED)("S-386-9 rows 1, 2 and 3: %s", async (_name, item, wanted) => {
    await openList([item]);
    expect(badge()).toBe(wanted.badge);
    expect(textOf(TEST_IDS.prRowReason)).toBe(wanted.reason);
    expect(gate.text.includes("Review")).toBe(wanted.button);
  });

  it.each([
    ["none", true],
    ["below", true],
    ["stops", false],
    ["overruled", true],
  ] as const)("S-386-9 a held row that passes, %s, is released: %s", (state, released) => {
    expect(classifyRow(rowOf(state, {}, true)).badge === "released").toBe(released);
  });

  it("S-386-9 a denied row leaves Home, and a held row under a deny shows its hint", async () => {
    for (const item of [rowOf("stops"), rowOf("stops", { status: "approved" }, true)]) {
      await gate.close();
      gate = new FakeGate();
      await gate.open("/");
      for (const read of [...gate.pending]) {
        const answer =
          read.path.startsWith("/prs")
            ? { items: [item], next_cursor: null }
            : read.path.split("?")[0] === "/proposals"
              ? { items: [], next_cursor: null }
              : read.path.split("?")[0] === "/keys"
                ? { items: [], next_cursor: null }
                : null;
        await (answer ? read.json(answer) : read.problem(404, "not_found"));
      }
      const needs = textOf(TEST_IDS.overviewNeeds)!;
      expect(needs).toContain("Nothing needs you.");
      expect(needs).not.toContain("Denied");
      expect(gate.waiting(`${PR}/explain`)).toHaveLength(0);
    }

    await gate.close();
    gate = new FakeGate();
    gate.holdPeople = true;
    await gate.open("/");
    for (const read of [...gate.pending]) {
      const answer =
        read.path.startsWith("/prs")
          ? { items: [rowOf("below")], next_cursor: null }
          : read.path.split("?")[0] === "/proposals"
            ? { items: [], next_cursor: null }
            : read.path.split("?")[0] === "/keys"
              ? { items: [], next_cursor: null }
              : read.path === "/people"
                ? PEOPLE
                : null;
      await (answer ? read.json(answer) : read.problem(404, "not_found"));
    }
    await gate.request(`${PR}/explain`).json(hint({ ...DENIED, state: "below", needed: 2 }, { viewer: "already_signed" }));
    const needs = textOf(TEST_IDS.overviewNeeds)!;
    expect(needs).toContain("1 pull request needs a decision");
    expect(needs).toContain("1 of 2 denies, by ben.");
    expect(needs).toContain("You've signed.");
  });
});

describe("S-386-9 the pull request page looks at the deny first", () => {
  interface Wanted {
    badge: string;
    banner: string;
    box: string;
    button: "Release" | "Overrule and release" | null;
  }
  const GATE = "The gate won't let it merge. After a new push it is checked again, and still needs a person to release it.";
  const BY_BEN = `Denied by ben\n“${DENY.reason}”\n${GATE}`;
  const OVERRULE = "Denied\nYou can overrule the deny and release it.";
  const WAITS = "It can't be released until its checks finish.";
  const NEWER = "There's a newer commit, base or set of rules. Wait for the new checks.";
  /** Beside the state, when one of the two denies that it takes is there. */
  const few = (until: string) =>
    `\n1 of 2 denies\nben denied this: “${DENY.reason}”\nOne more person has to deny it.${until}`;
  const HELD: Wanted = {
    badge: "held",
    banner: "Held",
    box: "Your decision\nOne person needs to release it. You can.",
    button: "Release",
  };
  const PASSED: Wanted = { badge: "approved", banner: "Passed", box: "Passed\nThe gate lets it merge.", button: null };
  const RUNNING: Wanted = {
    badge: "deciding",
    banner: "Checking now",
    box: "Checking now\nUsually takes a minute. There's nothing to decide yet.",
    button: null,
  };
  const DENIED_ONE: Wanted = { badge: "denied", banner: BY_BEN, box: OVERRULE, button: "Overrule and release" };
  const denied = (box: string, banner = BY_BEN): Wanted => ({ badge: "denied", banner, box, button: null });
  const OVERRULED: Wanted = {
    badge: "released",
    banner: "Released\nThis overruled the earlier deny. The gate lets it merge into main. A new push is checked again.",
    box: "Released\nSigned with a key.\nGitHub hasn't been updated yet.",
    button: null,
  };
  const PAGES: Array<[string, PRDetail, Wanted]> = [
    ["held, none", detailOf(NONE, statusOf("held")), HELD],
    ["held, below", detailOf(VIEWS.below, statusOf("held")), { ...HELD, banner: `Held${few(" Until then it stays held.")}` }],
    ["held, stops", detailOf(DENIED, statusOf("held")), DENIED_ONE],
    ["passed, none", detailOf(NONE, statusOf("approved")), PASSED],
    [
      "passed, below",
      detailOf(VIEWS.below, statusOf("approved")),
      { ...PASSED, banner: `Passed${few(" Until then the gate still lets it merge.")}` },
    ],
    ["passed, stops", detailOf(DENIED, statusOf("approved")), DENIED_ONE],
    ["released, then stops", detailOf(DENIED, RELEASED), DENIED_ONE],
    ["overruled", detailOf(VIEWS.overruled, RELEASED), OVERRULED],
    ["overruled, not recorded yet", detailOf(VIEWS.overruled, statusOf("held")), OVERRULED],
    ["checking, none", detailOf(NONE, statusOf("deciding")), RUNNING],
    ["checking, below", detailOf(VIEWS.below, statusOf("deciding")), { ...RUNNING, banner: `Checking now${few("")}` }],
    [
      "checking, stops",
      detailOf(DENIED, statusOf("deciding")),
      denied(`Denied\nUsually takes a minute. There's nothing to decide yet.\n${WAITS}`),
    ],
    [
      "no decision, stops",
      { ...DETAIL, denies: DENIED, decision: null },
      denied(`Denied\nThe gate hasn't checked this pull request yet.\n${WAITS}`),
    ],
    [
      "not current, stops",
      { ...detailOf(DENIED, statusOf("approved")), current: false },
      denied(`Denied\n${NEWER}\n${WAITS}`),
    ],
    [
      "a new commit of a denied pull request, whose decision was released",
      { ...detailOf(VIEWS.overruled, RELEASED), denies: DENIED, current: false },
      denied(`Denied\n${NEWER}\n${WAITS}`),
    ],
    [
      "not valid, stops",
      detailOf(DENIED, { complete: false, valid: false }),
      denied("This can't be released\nThe gate couldn't work out a result for it."),
    ],
    [
      "two people, stops",
      detailOf(TWO_DENIES, statusOf("held")),
      {
        badge: "denied",
        banner: `Denied by 2 people\n“${DENY.reason}”\n“${SECOND.reason}”\n${GATE}`,
        box: "Denied\nYou can overrule the denies and release it.",
        button: "Overrule and release",
      },
    ],
  ];

  it.each(PAGES)("S-386-9 rows 5, 6 and 10: %s", async (_name, detail, wanted) => {
    const outcome = detail.decision?.status as ExplainHold["outcome"];
    const explain = detail.decision ? hint(detail.decision.denies, { outcome }) : null;
    await openPage(detail, explain);
    expect(badge()).toBe(wanted.badge);
    expect(textOf(TEST_IDS.prSummary)).toBe(wanted.banner);
    expect(panelText()).toBe(wanted.box);
    expect(button()?.textContent ?? null).toBe(wanted.button);
    expect(panel().getAttribute("data-deny")).toBe(
      [detail.denies.state, detail.decision?.denies.state].includes("stops") ? "stops" : detail.denies.state,
    );
    if (wanted.badge === "denied") {
      expect(gate.text).not.toMatch(/The gate lets it merge|Signed (by|with)/);
    }
  });

  it.each([
    ["already_signed", "You've signed\nWaiting for someone else."],
    ["key_waiting", "Your key is still waiting\nNew keys wait before they can be used here. See My keys."],
    ["key_type_refused", "Your key can't release here\nThe rules don't accept your type of key."],
    ["not_on_release_list", "You can't release yet\nAsk an admin to add you on People."],
    [
      "worked_on_pr",
      "You can't release your own work\nYou worked on this pull request. Someone else on the release list has to release it.",
    ],
  ] as const)("S-386-9 row 10 says the deny above why %s can't sign", async (viewer, text) => {
    await openPage(detailOf(DENIED), hint(DENIED, { viewer }));
    expect(textOf(TEST_IDS.prSummary)).toBe(BY_BEN);
    expect(panelText()).toBe(text);
  });

  it("S-386-9 row 10 offers no release when the authors are unknown", async () => {
    await openPage(detailOf(DENIED), hint(DENIED, { viewer: "authors_unknown" }));
    expect(textOf(TEST_IDS.prSummary)).toBe(BY_BEN);
    expect(panelText()).toBe("Nobody can release this\nThe gate can't tell who worked on it. Push a new commit.");
    expect(button()).toBeNull();
  });

  it("S-386-9 row 10 says who released it, and that it overruled a deny", async () => {
    await openPage(
      detailOf(VIEWS.overruled, RELEASED),
      hint(VIEWS.overruled, {
        summary: `Released: a person released this decision with a key and overruled a deny (by ${PERSON_ID} at 2026-12-27T10:00:00Z).`,
      }),
    );
    expect(panelText()).toContain("Signed by alice at 2026-12-27 10:00 UTC.");
    expect(textOf(TEST_IDS.prSummary)).toBe(
      "Released by alice\nThis overruled the earlier deny. The gate lets it merge into main. A new push is checked again.",
    );
  });

  it.each(STATES)("S-386-9 row 7, the deny cards: %s", async (state) => {
    await openPage(detailOf(VIEWS[state], statusOf("approved")));
    const cards = textOf(TEST_IDS.prDenies);
    // The checks' own line is true whatever people decided, and comes last.
    expect(textOf(TEST_IDS.prHeldReasons)!.split("\n").at(-1)).toBe("No check objected.");
    if (state === "none") {
      expect(cards).toBeNull();
      return;
    }
    expect(cards).toContain(`ben denied this at ${WHEN}`);
    expect(cards).toContain(DENY.reason);
    // The banner says how many are missing.
    expect(textOf(TEST_IDS.prSummary)!.includes("1 of 2 denies")).toBe(state === "below");
    expect(cards!.includes("Overruled by a release.")).toBe(state === "overruled");
    expect(cards!.split("\n").includes("denied")).toBe(state === "stops");
  });

  it("S-386-9 row 7 names the other pull request that a deny came from", async () => {
    const denies = { ...DENIED, items: [{ ...DENIED.items[0]!, pr: 8 }] };
    await openPage({ ...DETAIL, denies, decision: null }, null);
    expect(textOf(TEST_IDS.prDenies)).toContain(`ben denied this commit on app #8 at ${WHEN}`);
    expect(textOf(TEST_IDS.prDenies)).not.toContain("denied this at");
  });

  it("S-386-9 row 7 shows a reason as isolated text, never markup, and flags hidden characters", async () => {
    const reason = "<a href=//evil.example>ok</a> \u202e**now**";
    await openPage(detailOf({ ...DENIED, items: [{ ...DENIED.items[0]!, reason }] }));
    const cards = byId(TEST_IDS.prDenies)!;
    const isolated = findAll(cards, (el) => el.tagName === "BDI").map((el) => el.textContent);
    expect(isolated).toEqual(["ben", reason]);
    expect(findAll(cards, (el) => el.tagName === "A")).toHaveLength(0);
    expect(visibleText(cards)).toContain(
      "The reason for a deny has hidden or direction-changing characters.",
    );
  });

  it.each([
    ["none", "approved", "passes"],
    ["below", "approved", "passes"],
    ["stops", "denied", "denied by a person"],
    ["overruled", "released", "passes"],
  ] as const)("S-386-9 rows 8 and 9, history and decision state: %s", async (state, wanted, judged) => {
    await openPage(detailOf(VIEWS[state], statusOf("approved")));
    const table = findAll(gate.page, (el) => el.tagName === "TABLE")[0]!;
    const labels = findAll(table, (el) => el.getAttribute("class")?.includes("status-badge-label") ?? false);
    expect(labels[0]!.textContent).toBe(wanted);
    const details = byId("pr-technical-details")!;
    expect(details.textContent).toContain(`complete; valid; ${judged}`);
    expect(details.textContent.includes("passes")).toBe(judged === "passes");
  });

  it("S-386-9 a deny the record doesn't have yet still reads as denied", async () => {
    // The record passes and GitHub's check is green until the gate has written the deny.
    await openPage(
      detailOf(DENIED, { ...RELEASED, settlement: { conclusion: "success", check_run_id: 1, seq: 9 } }),
    );
    expect(textOf(TEST_IDS.prSummary)).toBe(
      `${BY_BEN} GitHub hasn't been updated yet, so it may still show as passed.`,
    );
    expect(panelText()).toBe(OVERRULE);
    await gate.act(() => click(button()));
    await gate.request("/release-requests", "POST").json(OVERRULING, 201);
    expect(said().join(" ")).not.toContain("already released");
    expect(byId(TEST_IDS.keyConfirmationConfirm)).not.toBeNull();
  });
});

it("S-386-9 a denied page keeps why the release couldn't start", async () => {
  await openPage(detailOf(DENIED, RELEASED));
  await gate.act(() => click(button()));
  await gate.request("/release-requests", "POST").problem(500, "internal");
  for (const read of gate.waiting(PR)) {
    await read.json(detailOf(DENIED, RELEASED));
  }
  const failure = () => textOf(TEST_IDS.errorBanner);
  expect(failure()).not.toBeNull();
  const said = failure();
  // The record says it passes, but there is still something to release.
  await event();
  await answerPage(detailOf(DENIED, RELEASED));
  expect(failure()).toBe(said);
  await event("release.recorded");
  await answerPage(detailOf(VIEWS.overruled, RELEASED));
  expect(failure()).toBeNull();
});

describe("S-386-9 a missing or old hint never hides the deny", () => {
  const LOST = "Couldn't check who can release it\nUse Refresh.";
  const CAN = "Denied\nYou can overrule the deny and release it.";

  it.each([
    ["failed", null],
    ["about an older decision", hint(DENIED, { decision_id: OLDER })],
    ["from before the deny", hint(NONE, { viewer: "already_signed" })],
  ])("S-386-9 a missing or old hint never hides the deny: %s", async (_name, explain) => {
    await openPage(detailOf(DENIED), explain);
    expect(badge()).toBe("denied");
    expect(textOf(TEST_IDS.prSummary)).toContain(`Denied by ben\n“${DENY.reason}”`);
    expect(panelText()).toBe(LOST);
    expect(button()?.textContent).toBe("Overrule and release");
    expect(textOf(TEST_IDS.prDenies)).toContain(DENY.reason);
    // The next good reread brings the hint back.
    await event();
    await answerPage(detailOf(DENIED));
    expect(panelText()).toBe(CAN);
  });

  it("S-386-9 a hint that fails on a reread goes, and the deny stays", async () => {
    await openPage(detailOf(DENIED));
    await event();
    await answerPage(detailOf(DENIED), null);
    expect(textOf(TEST_IDS.prSummary)).toContain("Denied by ben");
    expect(panelText()).toBe(LOST);
    expect(textOf(TEST_IDS.prDenies)).toContain(DENY.reason);
  });

  it("S-386-9 a deny that only the hint saw counts at once", async () => {
    await openPage(detailOf(NONE, statusOf("approved")), hint(DENIED));
    expect(badge()).toBe("denied");
    expect(textOf(TEST_IDS.prDenies)).toContain(DENY.reason);
    expect(gate.text).not.toContain("The gate lets it merge");
    expect(findAll(gate.page, (el) => el.tagName === "TABLE")[0]!.textContent).toContain("denied");
  });

  it("S-386-9 a hint about an older decision doesn't change the one shown", () => {
    const known = knownFrom(detailOf(NONE), hint(DENIED, { decision_id: OLDER }));
    expect(isDenied(known)).toBe(false);
    expect(pageDenies(known).items).toEqual([]);
  });

  it("S-386-9 a deny that only a newer decision's hint saw counts at once", async () => {
    await openPage(detailOf(NONE, statusOf("approved")), hint(DENIED, { decision_id: "9".repeat(64) }));
    expect(badge()).toBe("denied");
    expect(textOf(TEST_IDS.prDenies)).toContain(DENY.reason);
    expect(panelText()).toBe("Denied\nThere's a new commit, base or set of rules. Read it before you decide.");
    expect(button()).toBeNull();
  });
});

describe("S-386-5 both confirmations say that the release overrules a deny", () => {
  const FIRST = `ben denied it at ${WHEN}: “It logs the token.”`;
  const BOTH: ReleaseRequest = {
    ...OVERRULING,
    action: { ...OVERRULING.action, overrules: `${DENY.deny_id},${SECOND.deny_id}` },
    overrules: [DENY, SECOND],
  };
  const PLAIN = [
    "Release “Add workflow”?",
    "You're letting acme/app #7 merge into main.",
    "The diff was unavailable when this input was recorded.",
    "This covers commit 1111111 only. If the code or the rules change, it is checked again.",
    "It is recorded as alice.",
    "Exactly what your key signs",
  ];

  /** The rows of the exact fields, as [name, value]. */
  function signedRows(): string[][] {
    const table = findAll(
      dialog() ?? gate.page,
      (el) => el.getAttribute("class")?.includes("action-fields") ?? false,
    )[0]!;
    return findAll(table, (el) => el.tagName === "TR")
      .slice(1)
      .map((row) => row.childNodes.map((cell) => cell.textContent));
  }

  it("S-386-9 rows 11 and 12: without a deny the dialog reads as before", async () => {
    await openDialog(detailOf(NONE), RELEASE_REQUEST);
    expect(said()).toEqual(PLAIN);
    expect(byId(TEST_IDS.releaseOverrules)).toBeNull();
    expect(signedRows().map(([name]) => name)).not.toContain("overrules");
  });

  it.each([
    ["one deny", detailOf(DENIED), OVERRULING, "the deny", "1 deny", [FIRST]],
    [
      "two denies",
      detailOf(TWO_DENIES),
      BOTH,
      "2 denies",
      "2 denies",
      [FIRST, `alice denied it at ${WHEN}: “It is untested.”`],
    ],
    ["a deny below the number", detailOf(VIEWS.below), OVERRULING, "the deny", "1 deny", [FIRST]],
  ] as const)("S-386-9 rows 11 and 12: %s", async (_name, detail, request, title, count, points) => {
    await openDialog(detail, request);
    expect(said()).toEqual([
      `Release “Add workflow” and overrule ${title}?`,
      `You're letting acme/app #7 merge into main. This overrules ${count}.`,
      ...points,
      ...PLAIN.slice(2, -1),
      "Both decisions stay in the activity log.",
      PLAIN.at(-1),
    ]);
    const ids = request.action.overrules.split(",");
    expect(signedRows().filter(([name]) => name === "overrules")).toEqual(ids.map((id) => ["overrules", id]));
  });

  it("S-386-5 says it from what is signed, whatever the page read", async () => {
    // The page read the pull request before the deny, the request came after it.
    await openDialog(detailOf(NONE), OVERRULING);
    expect(said()[1]).toContain("This overrules 1 deny.");
    expect(byId(TEST_IDS.keyConfirmationConfirm)).not.toBeNull();
  });

  it("S-386-5 isolates a reason in the dialog and warns about hidden characters", async () => {
    const reason = "fine\u202e <b>x</b>";
    await openDialog(detailOf(DENIED), { ...OVERRULING, overrules: [{ ...DENY, reason }] });
    const list = byId(TEST_IDS.releaseOverrules)!;
    expect(findAll(list, (el) => el.tagName === "BDI").map((el) => el.textContent)).toEqual(["ben", reason]);
    expect(findAll(list, (el) => el.tagName === "B")).toHaveLength(0);
    expect(said()).toContain("The reason for a deny has hidden or direction-changing characters.");
  });

  it.each([
    ["none", RELEASE_REQUEST, null],
    ["one deny", OVERRULING, "It overrules 1 deny:"],
    ["two denies", BOTH, "It overrules 2 denies:"],
  ] as const)("S-386-5 the release page names who denied and why: %s", async (_name, request, line) => {
    await openRequest(request);
    const text = visibleText(gate.page);
    expect(text).toContain("Releasing records this decision as released for one commit only.");
    const rows = signedRows().filter(([name]) => name === "overrules");
    if (line === null) {
      expect(text).not.toMatch(/overrule|den(y|ied)/i);
      expect(rows).toEqual([]);
      return;
    }
    expect(text).toContain(line);
    expect(text).toContain(FIRST);
    const stays = request.overrules.length === 1 ? "deny stays" : "denies stay";
    expect(text).toContain(`A new push needs a new release, because the ${stays}.`);
    expect(rows).toEqual(request.action.overrules.split(",").map((id) => ["overrules", id]));
  });

  it("S-386-9 row 16: the release page says that a deny can have replaced it", async () => {
    await openRequest(OVERRULING);
    expect(byId(TEST_IDS.releaseApproveButton)).not.toBeNull();
    await event();
    await gate.request(REQUEST).json({ ...OVERRULING, status: "superseded" });
    expect(gate.text).toContain("superseded by a newer commit, base, policy or deny.");
    expect(byId(TEST_IDS.releaseApproveButton)).toBeNull();
  });
});

describe("S-386-5 a new deny blocks the open dialog, whichever read sees it first", () => {
  const BLOCKED =
    "Someone denied this pull request, so this can't be signed any more. Close this and read the new deny.";
  const UNKNOWN =
    "This pull request changed or was denied, so this can't be signed any more. Close this and read what changed.";

  async function expectBlocked(text: string): Promise<void> {
    expect(said()).toContain(text);
    expect(byId(TEST_IDS.keyConfirmationConfirm)).toBeNull();
    expect(gate.prompts).toHaveLength(0);
  }
  const requestRead = (request: ReleaseRequest) => gate.request(REQUEST).json(request);

  it.each([
    ["the pull request", detailOf(DENIED), hint(DENIED)],
    ["the hint", detailOf(NONE), hint(DENIED)],
    ["a deny below the number", detailOf(VIEWS.below), hint(VIEWS.below)],
    ["a pull request that passes by its record", detailOf(DENIED, RELEASED), hint(DENIED)],
  ])("S-386-9 row 13, seen by %s", async (_name, detail, explain) => {
    await openDialog(detailOf(NONE), RELEASE_REQUEST);
    await event();
    await answerPage(detail, explain);
    await expectBlocked(BLOCKED);
    // Also once the request says so, and when the request can't be read.
    await requestRead({ ...RELEASE_REQUEST, status: "superseded" });
    await expectBlocked(BLOCKED);
  });

  it("S-386-9 row 14: only the request saw it, so the reason isn't known", async () => {
    await openDialog(detailOf(NONE), RELEASE_REQUEST);
    await event();
    await requestRead({ ...RELEASE_REQUEST, status: "superseded" });
    await expectBlocked(UNKNOWN);
    await answerPage(detailOf(DENIED));
    await expectBlocked(BLOCKED);
  });

  it("S-386-5 blocks when the request can't be read, and on a second deny", async () => {
    await openDialog(detailOf(DENIED), OVERRULING);
    await event();
    await gate.request(REQUEST).drop();
    await answerPage(detailOf(TWO_DENIES));
    await expectBlocked(BLOCKED);
  });

  it("S-386-5 a deny that arrived but isn't drawn yet stops the click", async () => {
    await openDialog(detailOf(NONE), RELEASE_REQUEST);
    await event();
    await requestRead(RELEASE_REQUEST);
    await gate.request(PR).json(detailOf(DENIED));
    const confirm = byId(TEST_IDS.keyConfirmationConfirm)!;
    const { act } = await import("react");
    await act(async () => {
      await gate.request(`${PR}/explain`).json(hint(DENIED));
      click(confirm);
    });
    await expectBlocked(BLOCKED);
  });

  it("S-386-5 closing shows the deny and lets the reader start again with it", async () => {
    await openDialog(detailOf(NONE), RELEASE_REQUEST);
    await event();
    await requestRead({ ...RELEASE_REQUEST, status: "superseded" });
    await answerPage(detailOf(DENIED));
    await gate.act(() => click(byId(TEST_IDS.keyConfirmationClose)));
    expect(panelText()).toBe("Denied\nYou can overrule the deny and release it.");
    await gate.act(() => click(button()));
    expect(gate.request("/release-requests", "POST").body).toEqual({ decision_id: DECISION });
    await gate.request("/release-requests", "POST").json({ ...OVERRULING, release_request_id: `rrq_${"9".repeat(32)}` }, 201);
    expect(said()[1]).toContain("This overrules 1 deny.");
    expect(byId(TEST_IDS.keyConfirmationConfirm)).not.toBeNull();
  });

  it("S-386-9 row 13: it isn't already released when a deny stops it", async () => {
    await openDialog(detailOf(DENIED, RELEASED), OVERRULING);
    expect(said().join(" ")).not.toContain("already released");
    // Another request released it meanwhile, and lists the same deny.
    await event("release.recorded");
    await requestRead(OVERRULING);
    await answerPage(detailOf(VIEWS.overruled, statusOf("held")));
    expect(said()).toContain("This is already released. There's nothing left to sign.");
  });

  it("S-386-5 a release that counted before the deny says both", async () => {
    await openDialog(detailOf(NONE), RELEASE_REQUEST);
    await event("release.recorded");
    await requestRead({
      ...RELEASE_REQUEST,
      status: "released",
      quorum: { required_people: 1, approved_people: 1, satisfied: true },
    });
    await answerPage(detailOf(DENIED, RELEASED));
    expect(said()).toContain(
      "Release complete: 1 of 1 people approved this exact action. Someone has denied the pull request since. Close this and read the new deny.",
    );
    await gate.act(() => click(byId(TEST_IDS.keyConfirmationClose)));
    expect(textOf(TEST_IDS.prSummary)).toContain("Denied by ben");
    expect(panelText()).toContain("You can overrule the deny and release it.");
    expect(button()).not.toBeNull();
  });
});

describe("S-386-9 the rules and the activity", () => {
  const activity = (payload: Record<string, unknown>) =>
    activityRows([
      { seq: 2, at: "", type: "decision.recorded", org: "acme", subject: "d1", payload },
      {
        seq: 1,
        at: "",
        type: "decision.opened",
        org: "acme",
        subject: "d1",
        payload: { pr: 7, key: { repo: "app" } },
      },
    ] as never)[0]!.text;

  it.each([
    ["held", undefined, false, "app #7 was held"],
    ["held", undefined, true, "app #7 was released"],
    ["approved", undefined, true, "app #7 passed"],
    ["approved", "stops", false, "app #7 was stopped by a deny"],
    ["held", "stops", false, "app #7 was stopped by a deny"],
    ["approved", "overruled", true, "app #7 was released, overruling a deny"],
    ["held", "overruled", true, "app #7 was released, overruling a deny"],
    ["approved", "<b>", true, "app #7 passed"],
  ])("S-386-9 row 18: %s, deny %s, passes %s", (outcome, deny, passes, text) => {
    expect(activity({ outcome, passes, ...(deny ? { deny } : {}) })).toBe(text);
  });
});
