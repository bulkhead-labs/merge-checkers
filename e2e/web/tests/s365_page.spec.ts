import { expect, test } from "playwright/test";
import type { Page } from "playwright";

import { expectScreenFits } from "./support/overflow";
import { appOrigin, preflightUI } from "./support/ui";

// Every answer is played here, so nothing is signed and no state has to be brought about.
test.setTimeout(170_000);

const ALICE = "per_" + "a".repeat(32);
const BOB = "per_" + "b".repeat(32);
const REQUEST = `rrq_${"a".repeat(32)}`;
const DECISION = "d".repeat(64);
const HEAD = "1".repeat(40);
const EARLIER = "7".repeat(40);
const BASE = "2".repeat(40);
const INPUT = "f".repeat(64);
const POLICY = "c".repeat(64);
const PATH = "/prs/acme/app/7";
const REASON = "It sends the deploy token to the build log. Please mask it first.";
const SIZES = [
  [1280, 720],
  [390, 844],
] as const;

type Fields = Record<string, unknown>;

/** What the gate says; everything else about the pull request stays the same. */
interface Gate {
  /** Changes of getPR, of its decision and of explainHold. */
  detail?: Fields;
  decision?: Fields;
  explain?: Fields;
  required?: number;
  denies?: { state: string; needed: number; people: number; items: Fields[] };
  runs?: Fields[];
  /** This read fails with this code. */
  fails?: { read: string; code: string };
}

const NO_DENIES = { state: "none", needed: 0, people: 0, items: [] };
const deny = (change: Fields = {}) => ({
  deny_id: "e".repeat(64),
  pr: 7,
  head_sha: HEAD,
  person_id: BOB,
  reason: REASON,
  at: "2026-12-27T09:30:00Z",
  overruled: false,
  ...change,
});
const denies = (state: string, needed: number, ...items: Fields[]) => ({
  state,
  needed,
  people: items.length,
  items,
});

const verdict = (check: string, kind: string, provider: string, error = "") => ({
  check,
  kind,
  at: 100,
  seq: 16,
  run: {
    run_id: `run-${check}`,
    attempts: 1,
    outcome: kind,
    error,
    provider,
    model: provider && "model-1",
    output_digest: "o".repeat(64),
    cost_micros: 12,
    tokens_in: 3,
    tokens_out: 4,
    latency_ms: 56,
  },
});
const RULE = verdict("ci-workflow-edits", "deny", "");
const run = (check: string, findings: Fields[]) => ({
  check,
  run_id: `run-${check}`,
  output: "{}",
  truncated: false,
  findings_truncated: false,
  findings: findings.map((finding) => ({ check, side: "", status: "", normalized: "", protected: "", ...finding })),
});
const RULE_RUN = run("ci-workflow-edits", [
  {
    kind: "protected-path",
    side: "new",
    status: "modified",
    path: ".github/workflows/ci.yml",
    protected: ".github/workflows",
    line: 0,
    message: "path matches protected path",
  },
]);
const AI_RUN = run("first-check", [
  { kind: "model", path: ".github/workflows/ci.yml", line: 2, message: "This step prints a secret." },
]);

const DIFF = [
  "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml",
  "--- a/.github/workflows/ci.yml",
  "+++ b/.github/workflows/ci.yml",
  "@@ -1,3 +1,4 @@",
  " name: CI",
  "+run: echo $TOKEN",
  " on: [push]",
  " jobs: {}",
  "",
].join("\n");

function answerTo(path: string, gate: Gate): unknown {
  const summary = {
    decision_id: DECISION,
    head_sha: HEAD,
    base_sha: BASE,
    base_ref: "main",
    policy_hash: POLICY,
    class: "ordinary",
    status: "held",
    complete: true,
    valid: true,
    opened_seq: 1,
    recorded_seq: 2,
  };
  const known = gate.denies ?? NO_DENIES;
  switch (path) {
    case "/v1/session":
      return {
        org: "acme",
        person: { person_id: ALICE, github_login: "alice", github_id: 42, roles: ["admin"] },
        expires_at: "2099-01-01T00:00:00Z",
      };
    case "/v1/people":
      return {
        items: [
          { person_id: ALICE, github_login: "alice", roles: ["admin"] },
          { person_id: BOB, github_login: "bob", roles: ["member"] },
        ],
      };
    case `/v1${PATH}`:
      return {
        owner: "acme",
        repo: "app",
        number: 7,
        snapshot: null,
        input: { input_hash: INPUT, readable: true, reasons: [] },
        current: true,
        denies: known,
        decision: {
          ...summary,
          repo: "app",
          number: 7,
          input_hash: INPUT,
          snapshot_seq: 1,
          passes: false,
          reasons: [{ code: "deny_threshold" }],
          verdicts: [RULE],
          settlement: null,
          denies: known,
          ...gate.decision,
        },
        history: [{ ...summary, deny_state: known.state, verdicts: [{ check: "ci-workflow-edits", kind: "deny" }] }],
        history_truncated: false,
        ...gate.detail,
      };
    case `/v1${PATH}/content`:
      return {
        owner: "acme",
        repo: "app",
        number: 7,
        input_hash: INPUT,
        head: HEAD,
        base: BASE,
        title: "Print the deploy token while testing",
        body: "For the new pipeline.",
        title_truncated: false,
        body_truncated: false,
        diff: { state: "ok", text: DIFF, truncated: false },
        runs: gate.runs ?? [RULE_RUN],
      };
    case `/v1${PATH}/explain`:
      return {
        repo: "app",
        number: 7,
        decision_id: DECISION,
        outcome: "held",
        held: true,
        passes: false,
        reasons: [],
        pending_checks: [],
        requires_person: true,
        summary: "Held.",
        release: {
          allowed: true,
          required_approvals: gate.required ?? 1,
          initiator_rule: "initiators_excluded",
        },
        viewer: "can_sign",
        denies: known,
        ...gate.explain,
      };
    default:
      return undefined;
  }
}

const problem = (status: number, code: string) => ({
  status,
  contentType: "application/problem+json",
  json: { type: "about:blank", title: code, status, code },
});

/** Opens the page. `tell` lets its live feed open, which makes it read again. */
async function openPR(page: Page, first: Gate): Promise<{ now: Gate; tell(): void }> {
  await page.unrouteAll({ behavior: "ignoreErrors" });
  let tell = () => undefined as void;
  const told = new Promise<void>((resolve) => {
    tell = resolve;
  });
  const played = { now: first, tell };
  await page.route(
    (url) => url.pathname.startsWith("/v1/"),
    async (route) => {
      const { pathname } = new URL(route.request().url());
      if (pathname === "/v1/events") {
        if (!route.request().headers()["accept"]?.includes("text/event-stream")) {
          return route.fulfill({ json: { events: [], head: 5, next_after: 5 } });
        }
        await told; // Waits, so nothing on the page changes by itself.
        return route.fulfill({ contentType: "text/event-stream", body: ": hello\n\n" });
      }
      if (route.request().method() === "POST") {
        return route.fulfill(problem(409, "invalid_state"));
      }
      const { fails } = played.now;
      if (fails && pathname === `/v1${fails.read}`) {
        return route.fulfill(problem(500, fails.code));
      }
      const json = answerTo(pathname, played.now);
      return route.fulfill(json === undefined ? problem(404, "not_found") : { json });
    },
  );
  await page.goto(appOrigin() + PATH, { waitUntil: "domcontentloaded" });
  await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
  return played;
}

interface State {
  name: string;
  gate: Gate;
  banner: string;
  box: string[];
  /** The heading over the cards. */
  found?: string;
  button: string | null;
}

const PASSED = { status: "approved", passes: true, reasons: [{ code: "pass_threshold" }], verdicts: [verdict("first-check", "pass", "openai-compatible")] };
const RELEASED_BY = `Released: a person released this decision with a key (by ${BOB} at 2026-12-27T10:00:00Z).`;
const NO_RELEASE = { viewer: undefined, release: { allowed: false, required_approvals: 1, initiator_rule: "initiators_excluded" } };
const SHARE = "Open a request for someone else";

/** One check already holds it, and another still runs. */
const EARLY: Gate = {
  decision: { complete: false },
  explain: {
    ...NO_RELEASE,
    requires_person: false,
    reasons: [{ check_id: "ci-workflow-edits", verdict: "deny", weight: 1 }],
    pending_checks: ["first-check"],
  },
};

/** The states of the approved mockup that a read alone can bring about, and those beside them. */
const STATES: State[] = [
  {
    name: "checking",
    gate: { decision: { status: "deciding", recorded_seq: null, complete: false, passes: null, verdicts: [] }, explain: { ...NO_RELEASE, outcome: "deciding", requires_person: false } },
    banner: "Checking now",
    box: ["Checking now", "There's nothing to decide yet."],
    button: null,
  },
  {
    name: "S-457-2 held, and a check still runs",
    gate: EARLY,
    banner: "Held: it edits a workflow",
    box: [
      "Waiting for the other checks",
      "Still waiting for first-check.",
      "A release has to wait until every check finishes.",
    ],
    button: null,
  },
  {
    name: "passed",
    gate: { decision: PASSED, explain: { ...NO_RELEASE, outcome: "approved", passes: true, requires_person: false } },
    banner: "Passed",
    box: ["Passed", "The gate lets it merge."],
    button: null,
  },
  {
    name: "released",
    gate: {
      decision: { passes: true, settlement: { conclusion: "success", check_run_id: 1, seq: 9 } },
      explain: { ...NO_RELEASE, passes: true, requires_person: false, summary: RELEASED_BY },
    },
    banner: "Released by bob",
    box: ["Released", "Signed by bob at 2026-12-27 10:00 UTC."],
    button: null,
  },
  {
    name: "one of two signed",
    gate: { required: 2, explain: { viewer: "already_signed" } },
    banner: "Held: it edits a workflow",
    box: ["1 of 2 people released this", "You've signed. One more person on the release list has to."],
    button: "Open the request",
  },
  {
    name: "your decision, and no AI opinion",
    gate: {},
    banner: "Held: it edits a workflow",
    box: ["Your decision", "One person needs to release it. You can.", "No AI opinion."],
    button: "Release",
  },
  {
    name: "your own work",
    gate: { explain: { viewer: "worked_on_pr" } },
    banner: "Held: it edits a workflow",
    box: ["You can't release your own work"],
    button: SHARE,
  },
  {
    name: "not on the list",
    gate: { explain: { viewer: "not_on_release_list" } },
    banner: "Held: it edits a workflow",
    box: ["You can't release yet", "Ask an admin to add you on People."],
    button: SHARE,
  },
  {
    name: "key waiting",
    gate: { explain: { viewer: "key_waiting" } },
    banner: "Held: it edits a workflow",
    box: ["Your key is still waiting", "See My keys."],
    button: SHARE,
  },
  {
    name: "denied on this commit",
    gate: { denies: denies("stops", 1, deny()) },
    banner: "Denied by bob",
    box: ["Denied", "You can overrule the deny and release it."],
    button: "Overrule and release",
  },
  {
    name: "denied before a clean push",
    gate: {
      denies: denies("stops", 1, deny({ head_sha: EARLIER })),
      decision: { ...PASSED, passes: false },
      explain: { outcome: "approved" },
    },
    banner: "Denied by bob",
    box: ["Denied before, so a person decides", "bob denied an earlier version:", "Every check passes on this one."],
    button: "Overrule and release",
  },
  {
    // The objection of an advisory check holds nothing, so "approved" doesn't mean that every check passed.
    name: "denied before a push that an advisory check objects to",
    gate: {
      denies: denies("stops", 1, deny({ head_sha: EARLIER })),
      decision: {
        ...PASSED,
        passes: false,
        verdicts: [verdict("ci-workflow-edits", "pass", ""), verdict("first-check", "deny", "openai-compatible")],
      },
      explain: { outcome: "approved" },
      runs: [AI_RUN],
    },
    banner: "Denied by bob",
    box: ["Denied before, so a person decides", "bob denied an earlier version:", "Not every check passes on this one."],
    button: "Overrule and release",
  },
  {
    name: "passed, and a check wasn't sure",
    gate: {
      decision: { ...PASSED, verdicts: [verdict("ci-workflow-edits", "pass", ""), verdict("first-check", "grey", "openai-compatible")] },
      explain: { ...NO_RELEASE, outcome: "approved", passes: true, requires_person: false },
      runs: [AI_RUN],
    },
    banner: "Passed",
    box: ["Passed", "The gate lets it merge."],
    found: "What the checks found",
    button: null,
  },
  {
    name: "two checks object, and either can be advisory",
    gate: {
      decision: { verdicts: [RULE, verdict("first-check", "deny", "openai-compatible")] },
      runs: [RULE_RUN, AI_RUN],
    },
    banner: "Held",
    box: ["Your decision"],
    found: "What the checks found",
    button: "Release",
  },
  {
    name: "one deny of two",
    gate: { denies: denies("below", 2, deny()) },
    banner: "1 of 2 denies",
    box: ["Your decision"],
    button: "Release",
  },
  {
    name: "the AI review couldn't finish",
    gate: {
      decision: { reasons: [{ code: "check_error", subject: "first-check" }], verdicts: [verdict("first-check", "error", "openai-compatible", "model: no answer in 60 s")] },
      runs: [],
    },
    banner: "Held",
    box: ["Your decision", "The AI review couldn't finish.", "So this is held."],
    button: "Release",
  },
  {
    name: "a newer version waits",
    gate: { detail: { current: false }, explain: NO_RELEASE },
    banner: "A newer version is waiting",
    box: ["A newer version is waiting", "Wait for the new checks."],
    button: null,
  },
  {
    name: "nobody knows who can release it",
    gate: { fails: { read: `${PATH}/explain`, code: "internal" } },
    banner: "Held: it edits a workflow",
    box: ["Couldn't check who can release it", "Use Refresh."],
    button: "Release",
  },
];

test("S-365-5 every state of the pull request page by keyboard, on a phone and in both themes", async ({
  browser,
}) => {
  await preflightUI();
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    const banner = page.getByTestId("pr-summary");
    const box = page.getByTestId("release-panel");
    const start = page.getByTestId("release-start-button");
    const reload = page.getByTestId("release-reload-button");
    const fits = (state: string) =>
      expectScreenFits(page, { screen: `pull request, ${state}`, loaded: box });

    for (const { name, gate, banner: over, box: says, found, button } of STATES) {
      await test.step(name, async () => {
        await openPR(page, gate);
        await expect(banner).toContainText(over);
        for (const text of says) {
          await expect(box).toContainText(text);
        }
        if (found) {
          await expect(page.locator("#pr-held-title")).toHaveText(found);
          await expect(banner).toHaveText(over);
        }
        if (gate === EARLY) {
          // The whole page, closed sections too.
          await expect(page.getByTestId("pr-detail")).toContainText("a check has no verdict yet; valid; does not pass");
          await expect(page.getByTestId("pr-detail")).not.toContainText(/incomplete|releasable|can't be released/i);
        }
        const buttons = box.getByRole("button");
        await expect(buttons).toHaveText(button === null ? [] : [button]);
        // Nothing may say that the reader can deny it: there is no Deny button yet.
        await expect(page.getByTestId("pr-detail")).not.toContainText(/you can (still )?deny/i);
        for (const [width, height] of SIZES) {
          await page.setViewportSize({ width, height });
          for (const colorScheme of ["light", "dark"] as const) {
            await page.emulateMedia({ colorScheme });
            await fits(`${name}, ${width}x${height} ${colorScheme}`);
            await expect(box.getByRole("heading")).toBeInViewport({ ratio: 1 });
            if (button !== null) {
              await expect(buttons).toBeInViewport({ ratio: 1 });
            }
          }
        }
      });
    }

    await test.step("Tab goes from Refresh to the decision, then to what the checks found", async () => {
      await openPR(page, {
        decision: { verdicts: [RULE, verdict("first-check", "deny", "openai-compatible")] },
        runs: [RULE_RUN, AI_RUN],
      });
      await page.getByRole("button", { name: "Refresh" }).focus();
      await page.keyboard.press("Tab");
      await expect(start).toBeFocused();
      await page.keyboard.press("Tab");
      await expect(page.getByTestId("pr-held-reasons").getByRole("link").first()).toBeFocused();
    });

    await test.step("closed sections open by keyboard and fit", async () => {
      await page.setViewportSize({ width: 390, height: 844 });
      const closed = page.getByTestId("pr-detail").locator(".pr-detail-main details:not([open]) > summary");
      while ((await closed.count()) > 0) {
        const left = await closed.count();
        await closed.first().focus();
        await page.keyboard.press("Enter");
        await expect(closed).toHaveCount(left - 1);
      }
      await fits("every section open, 390x844");
    });

    await test.step("S-457-1 the last check finishes: the release, without a press", async () => {
      const gate = await openPR(page, EARLY);
      await expect(box).toContainText("Still waiting for first-check.");
      gate.now = { decision: { verdicts: [RULE, verdict("first-check", "pass", "openai-compatible")] } };
      gate.tell();
      await expect(start).toHaveText("Release", { timeout: 15_000 });
      await expect(box).not.toContainText("Still waiting");
    });

    await test.step("a push while the page is open: the new version, then the decision", async () => {
      const gate = await openPR(page, {});
      await expect(start).toBeVisible();
      const next = { decision_id: "9".repeat(64) };
      gate.now = { decision: { ...next, head_sha: "9".repeat(40) }, explain: next };
      gate.tell();
      await expect(box).toContainText("This changed while you were reading", { timeout: 15_000 });
      await expect(start).toHaveCount(0);
      await expect(reload).toHaveText("Show the new version");
      await fits("changed, 390x844");
      await reload.focus();
      await page.keyboard.press("Enter");
      await expect(start).toHaveText("Release", { timeout: 15_000 });
      await expect(page.locator("#pr-detail-title")).toBeFocused();
    });

    await test.step("an event log that failed its check: nothing to press", async () => {
      const gate = await openPR(page, {});
      await expect(start).toBeVisible();
      gate.now = { fails: { read: `${PATH}/explain`, code: "chain_invalid" } };
      gate.tell();
      await expect(box).toContainText("Don't release anything", { timeout: 15_000 });
      await expect(box.getByRole("button")).toHaveCount(0);
      await expect(banner).toHaveText("Don't release anything");
      await fits("event log failed, 390x844");
    });

    await test.step("the gate says no to a start: it says so and offers no second try", async () => {
      const gate = await openPR(page, {});
      await expect(start).toBeVisible();
      gate.now = { fails: { read: `${PATH}/explain`, code: "internal" } };
      await start.focus();
      await page.keyboard.press("Enter");
      await expect(box.getByRole("alert")).toContainText("The release couldn't start.", { timeout: 15_000 });
      await expect(page.locator("#pr-detail-title")).toBeFocused();
      await expect(start).toHaveCount(0);
      await expect(page.getByTestId("key-confirmation")).toHaveCount(0);
      await fits("start refused, 390x844");
    });
  } finally {
    await context.close();
  }
});
