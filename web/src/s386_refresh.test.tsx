/**
 * S-386-10: a deny arrives as a live event and the page reads again. When that
 * fails the page keeps what it had and says that it may be old; when the first
 * read fails it says nothing about denies either way.
 */
import { buttonNamed, byTestId, click, visibleText } from "./testing/miniDom";
import { FakeGate, type PendingRequest } from "./testing/gate";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { TEST_IDS } from "./testids";
import {
  CONTENT,
  DENIED,
  DETAIL,
  EXPLAIN,
  HELD_PR,
  RELEASE,
  RELEASE_REQUEST,
  ROWS_NOW,
} from "./testing/readFactRows";
import { prSummary } from "./testing/prSummary";

const PR = "/prs/acme/app/7";
const NOTE = "Couldn't refresh. This may be out of date. Use Refresh.";

const FAILURES: Array<[string, (request: PendingRequest) => Promise<void>]> = [
  ["500", (request) => request.problem(500, "internal")],
  ["403", (request) => request.problem(403, "forbidden")],
  ["no answer", (request) => request.drop()],
  ["chain_invalid", (request) => request.problem(500, "chain_invalid")],
];

const list = (...items: unknown[]) => ({ items, next_cursor: null });
const PASSED_PR = prSummary({
  ...HELD_PR,
  passes: true,
  decision: { ...HELD_PR.decision, status: "approved", verdicts: [{ check: "ci-workflow-edits", kind: "pass" }] },
});
const DENIED_PR = prSummary({
  ...PASSED_PR,
  decision: { ...PASSED_PR.decision, deny_state: "stops" },
  denied_by: { people: ["per_" + "b".repeat(32)], needed: 1, reason: "It logs the token." },
});
const PASSED = { ...DETAIL, decision: { ...DETAIL.decision!, status: "approved" as const, passes: true } };
const DENIED_PAGE = { ...PASSED, denies: DENIED, decision: { ...PASSED.decision, denies: DENIED } };

/** The good answers around the read that carries the deny. */
const BESIDE: Record<string, unknown> = {
  "/proposals": list(),
  "/keys": list(),
  [`${PR}/content`]: CONTENT,
  [`${PR}/explain`]: { ...EXPLAIN, viewer: undefined },
};

interface Screen {
  name: string;
  path: string;
  /** The read that carries the deny state, and its answer before and after the deny. */
  read: string;
  before: unknown;
  after: unknown;
  /** What it says before the deny, and once it knows. */
  old: string;
  fresh: string;
}

const SCREENS: Screen[] = [
  {
    name: "Pull requests",
    path: "/prs",
    read: "/prs",
    before: list(PASSED_PR),
    after: list(DENIED_PR),
    old: "Every check passed.",
    fresh: "Denied by Unknown person (per_bbbb…): “It logs the token.”",
  },
  {
    name: "Home",
    path: "/",
    read: "/prs",
    before: list(HELD_PR),
    after: list(DENIED_PR),
    old: "Check ci-workflow-edits found a problem.",
    fresh: "Nothing needs you.",
  },
  {
    name: "the PR page",
    path: PR,
    read: PR,
    before: PASSED,
    after: DENIED_PAGE,
    old: "The gate lets it merge.",
    fresh: "It logs the token.",
  },
  {
    name: "the release page",
    path: `/release-requests/${RELEASE}`,
    read: `/release-requests/${RELEASE}`,
    before: RELEASE_REQUEST,
    after: { ...RELEASE_REQUEST, status: "superseded" },
    old: "This covers",
    fresh: "superseded by a newer commit, base, policy or deny",
  },
];
SCREENS.at(-1)!.old = "Sign release with your key";

let gate: FakeGate;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: ROWS_NOW });
  gate = new FakeGate();
});
afterEach(async () => {
  await gate.close();
  vi.useRealTimers();
});

const event = (type = "deny.recorded") => gate.event(type, (ms) => vi.advanceTimersByTimeAsync(ms));
const refresh = () => gate.act(() => click(buttonNamed(gate.page, "Refresh")));
const text = () => visibleText(gate.page);
const note = () => byTestId(gate.page, TEST_IDS.staleNote)?.textContent ?? null;
const pathOf = (request: PendingRequest) => request.path.split("?")[0]!;
const carries = (screen: Screen) => (request: PendingRequest) => pathOf(request) === screen.read;

/** Answers every open read: the one with the deny by `answer`, the others well. */
async function settle(screen: Screen, answer: (request: PendingRequest) => Promise<void>): Promise<void> {
  for (let round = 0; round < 10 && gate.pending.length > 0; round += 1) {
    for (const request of [...gate.pending]) {
      const beside = BESIDE[pathOf(request)];
      await (carries(screen)(request)
        ? answer(request)
        : beside
          ? request.json(beside)
          : request.problem(404, "not_found"));
    }
  }
  expect(gate.pending).toEqual([]);
}
const good = (value: unknown) => (request: PendingRequest) => request.json(value);

const CELLS = SCREENS.flatMap((screen) =>
  FAILURES.map(([failure, fail]) => ({ screen, name: screen.name, failure, fail })),
);

describe("S-386-10 a failed refetch keeps the old state and says it may be out of date", () => {
  it.each(CELLS)("$name, $failure", async ({ screen, failure, fail }) => {
    await gate.open(screen.path);
    await settle(screen, good(screen.before));
    expect(text()).toContain(screen.old);
    expect(note()).toBeNull();

    await event();
    await settle(screen, fail);
    // The pull request page lets nobody trust a decision whose log failed its check.
    const bad = screen.path === PR && failure === "chain_invalid";
    expect(text()).toContain(bad ? "Don't release anything" : screen.old);
    expect(text().includes(screen.old)).toBe(!bad);
    expect(note()).toBe(NOTE);

    // A second failure doesn't take it away; the next good read does.
    await event();
    await settle(screen, fail);
    expect(note()).toBe(NOTE);
    await event();
    await settle(screen, good(screen.after));
    expect(text()).toContain(screen.fresh);
    expect(text()).not.toContain(screen.old);
    expect(note()).toBeNull();
  });

  it.each(CELLS)("$name, $failure, then a good Refresh", async ({ screen, fail }) => {
    await gate.open(screen.path);
    await settle(screen, good(screen.before));
    await event();
    await settle(screen, fail);
    expect(note()).toBe(NOTE);
    await refresh();
    await settle(screen, good(screen.after));
    expect(text()).toContain(screen.fresh);
    expect(note()).toBeNull();
  });
});

describe("S-386-10 a first load that fails shows no deny claim either way", () => {
  it.each(CELLS)("$name, $failure", async ({ screen, fail }) => {
    await gate.open(screen.path);
    expect(text()).not.toMatch(/denied|deny|Passed its checks|Nothing needs/i);
    await settle(screen, fail);
    expect(text()).not.toMatch(/denied|deny|Passed its checks|Nothing needs|No check objected/i);
    // There is nothing old on the page, so nothing can be out of date.
    expect(note()).toBeNull();
  });
});

describe("S-386-10 a failed Refresh over old rows", () => {
  it.each(CELLS.filter(({ screen }) => screen.read === "/prs"))(
    "$name, $failure: the rows stay, marked",
    async ({ screen, fail }) => {
      await gate.open(screen.path);
      await settle(screen, good(screen.before));
      await refresh();
      await settle(screen, fail);
      expect(text()).toContain(screen.old);
      expect(note()).toBe(NOTE);
      expect(byTestId(gate.page, TEST_IDS.errorBanner)).not.toBeNull();
    },
  );

  it("a reread that fails under Load more runs again", async () => {
    const screen = SCREENS[0]!;
    await gate.open("/prs");
    await settle(screen, good({ items: [PASSED_PR], next_cursor: "more" }));
    await event();
    const reread = gate.pending.find(
      (request) => request.path === "/prs" && !request.path.includes("cursor"),
    )!;
    await gate.act(() => click(byTestId(gate.page, TEST_IDS.prsLoadMoreButton)));
    await reread.problem(500, "internal");
    await gate.request("/prs?cursor=more").json(list());
    await gate.request("/prs?status=needs_release&cursor=more").json(list());
    // Load more read other rows, so the rows from before the deny are read once more.
    await settle(screen, good(list(DENIED_PR)));
    expect(text()).toContain(screen.fresh);
  });
});

describe("S-386-10 deny.recorded refetches every page that shows a deny", () => {
  it.each(SCREENS)("$name", async (screen) => {
    await gate.open(screen.path);
    await settle(screen, good(screen.before));
    expect(gate.pending).toEqual([]);
    await event("person.unrelated");
    if (screen.path !== "/") {
      expect(gate.pending.filter(carries(screen))).toHaveLength(0);
    }
    await settle(screen, good(screen.before));
    await event();
    expect(gate.pending.filter(carries(screen))).toHaveLength(1);
    await settle(screen, good(screen.after));
    expect(text()).toContain(screen.fresh);
  });
});

it("S-386-10 the PR page isn't out of date when only what goes with it failed", async () => {
  const screen = SCREENS.find(({ path }) => path === PR)!;
  await gate.open(PR);
  await settle(screen, good(PASSED));
  await event();
  await gate.request(PR).json(DENIED_PAGE);
  await gate.request(`${PR}/explain`).problem(500, "internal");
  expect(text()).toContain(screen.fresh);
  expect(note()).toBeNull();
});
