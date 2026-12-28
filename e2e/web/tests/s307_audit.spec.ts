import { expect, test } from "playwright/test";
import type { Locator, Page, Route } from "playwright";

import { pushPR } from "./support/control";
import { expectScreenFits } from "./support/overflow";
import { setUpGate } from "./support/people";
import {
  appOrigin,
  approveReleaseSuccess,
  newHuman,
  preflightUI,
  startRelease,
} from "./support/ui";

test.setTimeout(170_000);

const VIEWPORTS = [
  { name: "1280x720", width: 1280, height: 720 },
  { name: "390x844", width: 390, height: 844 },
] as const;

interface TestEvent {
  v: number;
  org: string;
  seq: number;
  at: string;
  type: string;
  actor: string;
  subject: string;
  writer: string;
  payload: Record<string, unknown>;
  prev_hash: string;
  hash: string;
}

function testEvent(
  seq: number,
  type: string,
  payload: Record<string, unknown> = {},
  overrides: Partial<TestEvent> = {},
): TestEvent {
  return {
    v: 1,
    org: "local",
    seq,
    at: new Date(Date.UTC(2026, 11, 28, 12, 0, 0) + seq * 1000)
      .toISOString()
      .replace(".000Z", "Z"),
    type,
    actor: "app",
    subject: "subj",
    writer: "mc_app",
    payload,
    prev_hash: "a".repeat(64),
    hash: seq.toString(16).padStart(64, "0"),
    ...overrides,
  };
}

function longEvents(): TestEvent[] {
  const events: TestEvent[] = [];
  for (let seq = 1; seq <= 150; seq += 1) {
    events.push(
      seq === 150
        ? testEvent(seq, "policy.version", { note: "x".repeat(9000) })
        : testEvent(seq, "policy.version", {}),
    );
  }
  return events;
}

interface RouteState {
  events: TestEvent[];
  head: number;
  failStatus?: number;
  failCode?: string;
}

function eventsRoute(state: RouteState): {
  matches: (url: URL) => boolean;
  handler: (route: Route) => Promise<void>;
  count: () => number;
} {
  let requests = 0;
  const matches = (url: URL) => url.pathname === "/v1/events";
  const handler = async (route: Route): Promise<void> => {
    requests += 1;
    if (state.failStatus !== undefined) {
      await route.fulfill({
        status: state.failStatus,
        contentType: "application/problem+json",
        body: JSON.stringify({
          type: "about:blank",
          title: "problem internal",
          status: state.failStatus,
          code: state.failCode ?? "internal",
        }),
      });
      return;
    }
    const url = new URL(route.request().url());
    const after = Number(url.searchParams.get("after") ?? "0");
    const limit = Number(url.searchParams.get("limit") ?? "100");
    if (after === 0 && limit === 1) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          events: [],
          next_after: 0,
          head: state.head,
          more: state.head > 1,
        }),
      });
      return;
    }
    const sorted = [...state.events].sort((a, b) => a.seq - b.seq);
    const pageEvents = sorted.filter((event) => event.seq > after).slice(0, limit);
    const last = pageEvents.length > 0 ? pageEvents[pageEvents.length - 1]!.seq : after;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        events: pageEvents,
        next_after: last,
        head: state.head,
        more: last < state.head,
      }),
    });
  };
  return { matches, handler, count: () => requests };
}

async function expectFitsBothThemes(page: Page, label: string, loaded: Locator): Promise<void> {
  for (const colorScheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme });
    for (const vp of VIEWPORTS) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await expectScreenFits(page, {
        screen: `${label} ${colorScheme} (${vp.name})`,
        loaded,
      });
    }
  }
  await page.emulateMedia({ colorScheme: null });
  await page.setViewportSize({ width: 1280, height: 800 });
}

interface FocusInfo {
  testid: string | null;
  tag: string;
  text: string;
  summary: boolean;
  rawSeq: string | null;
  outline: boolean;
  inside: boolean;
}

async function focusInfo(page: Page): Promise<FocusInfo> {
  return page.evaluate(() => {
    const el = document.activeElement as HTMLElement | null;
    if (!el || el === document.body) {
      return {
        testid: null,
        tag: "body",
        text: "",
        summary: false,
        rawSeq: null,
        outline: false,
        inside: false,
      };
    }
    const style = getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    const outline =
      style.outlineStyle !== "none" &&
      style.outlineStyle !== "hidden" &&
      parseFloat(style.outlineWidth) > 0;
    const inside =
      rect.width > 0 &&
      rect.height > 0 &&
      rect.left >= -2 &&
      rect.right <= window.innerWidth + 2 &&
      rect.top >= -2 &&
      rect.bottom <= window.innerHeight + 2;
    const row = el.closest('[data-testid="audit-row"]');
    return {
      testid: el.getAttribute("data-testid"),
      tag: el.tagName.toLowerCase(),
      text: (el.textContent ?? "").trim(),
      summary: el.tagName === "SUMMARY",
      rawSeq: row?.querySelector(".audit-seq")?.textContent ?? null,
      outline,
      inside,
    };
  });
}

async function pressTab(page: Page, shift = false): Promise<FocusInfo> {
  await page.keyboard.press(shift ? "Shift+Tab" : "Tab");
  const info = await focusInfo(page);
  expect(
    info.outline,
    `focus outline on ${info.tag} ${info.testid ?? ""} "${info.text.slice(0, 40)}"`,
  ).toBe(true);
  expect(
    info.inside,
    `focus inside window on ${info.tag} ${info.testid ?? ""} "${info.text.slice(0, 40)}"`,
  ).toBe(true);
  return info;
}

async function tabUntil(
  page: Page,
  match: (info: FocusInfo) => boolean,
  options: { shift?: boolean; max?: number } = {},
): Promise<FocusInfo> {
  const max = options.max ?? 400;
  for (let index = 0; index < max; index += 1) {
    const info = await pressTab(page, options.shift ?? false);
    if (match(info)) {
      return info;
    }
  }
  throw new Error("tabUntil did not find the target focus stop");
}

async function expectSignerSettled(page: Page): Promise<void> {
  await expect
    .poll(
      async () =>
        page.evaluate(async () => {
          const response = await fetch("/v1/events?after=0&limit=100", {
            headers: { Accept: "application/json" },
          });
          if (!response.ok) {
            return false;
          }
          const body = (await response.json()) as {
            events?: Array<{ type?: string }>;
          };
          return (body.events ?? []).some((event) => event.type === "signer.settled");
        }),
      { timeout: 30_000 },
    )
    .toBe(true);
}

test("S-307-2e S-307-3 S-307-4 Audit in words, keyboard and screen fit", async ({ browser }) => {
  await preflightUI();
  const alice = await newHuman(browser);
  try {
    const page = alice.page;
    await page.setViewportSize({ width: 1280, height: 720 });
    await setUpGate(alice, "alice");

    let prSeq = 0;
    await test.step("S-307-2e a held PR and a release read as sentences with raw JSON", async () => {
      const pr = await pushPR({
        branch: "s307-held",
        files: { ".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n" },
        title: "Held PR for Audit",
        author: "carol",
      });
      await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("holds-table")).toContainText(`#${pr.pr}`, {
        timeout: 20_000,
      });
      await page.goto(appOrigin() + `/prs/local/app/${pr.pr}`, {
        waitUntil: "domcontentloaded",
      });
      await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
      await startRelease(alice, pr, 1, 0);
      await approveReleaseSuccess(alice, 1);
      await expectSignerSettled(page);

      await page.goto(appOrigin() + "/audit", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("audit")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("audit-refresh-button").click();
      const audit = page.getByTestId("audit");
      const expected = [
        "Keys for this gate were set up for the address localhost",
        "The gate recorded the GitHub id of repository app",
        "New rules took effect",
        "alice proposed a rules change",
        "alice approved a rules change",
        "A change took effect: a rules change",
        "alice was added",
        "alice linked GitHub",
        "alice created a key",
        "alice signed in",
        "alice used a key to sign in",
        "The gate recorded which files app #1 changes",
        "The gate recorded the content of app #1 for its checks",
        "The gate opened a decision on app #1, with 1 check",
        "Check ci-workflow-edits ran on app #1 and objected",
        "The result of check ci-workflow-edits on app #1 was recorded: it objected",
        "app #1 was held",
        "A release of app #1 was requested",
        "alice used a key to sign a release of app #1",
        "alice signed a release of app #1",
        "app #1 was released",
        "The signer reported success to GitHub for app #1",
      ];
      for (const sentence of expected) {
        await expect(audit, sentence).toContainText(sentence, { timeout: 15_000 });
      }
      await expect(page.getByTestId("audit-unknown-event")).toHaveCount(0);

      const holdEvent = await page.evaluate(async () => {
        const response = await fetch("/v1/events?after=0&limit=100", {
          headers: { Accept: "application/json" },
        });
        const body = (await response.json()) as {
          events?: Array<{
            seq: number;
            type: string;
            hash: string;
            payload?: { outcome?: string; passes?: boolean };
          }>;
        };
        const found = (body.events ?? []).find(
          (event) =>
            event.type === "decision.recorded" &&
            event.payload?.outcome === "held" &&
            event.payload?.passes === false,
        );
        return found ? { seq: found.seq, type: found.type, hash: found.hash } : null;
      });
      expect(holdEvent, "held decision.recorded event").not.toBeNull();
      prSeq = holdEvent!.seq;
      const row = page
        .getByTestId("audit-row")
        .filter({ has: page.locator(".audit-seq", { hasText: new RegExp(`^#${prSeq}$`) }) });
      await expect(row).toHaveCount(1, { timeout: 15_000 });
      const raw = row.getByTestId("audit-raw-json");
      await expect(raw).toBeVisible();
      expect(await raw.evaluate((el) => (el as HTMLDetailsElement).open)).toBe(false);
      await raw.locator("summary").click();
      await expect(raw).toHaveAttribute("open", "");
      await expect(raw).toContainText(`"type": "${holdEvent!.type}"`);
      await expect(raw).toContainText(`"hash": "${holdEvent!.hash}"`);

      await expectFitsBothThemes(page, "real audit log", audit);
    });

    await test.step("S-307-4 the long log, open long raw JSON, unknown, empty and error states fit", async () => {
      // Long log with one oversized event.
      {
        const route = eventsRoute({ events: longEvents(), head: 150 });
        await page.route(route.matches, route.handler);
        try {
          await page.goto(appOrigin() + "/audit", { waitUntil: "domcontentloaded" });
          await expect(page.getByTestId("audit")).toBeVisible({ timeout: 15_000 });
          await expect(page.getByTestId("audit-row")).toHaveCount(100, { timeout: 15_000 });
          await expectFitsBothThemes(page, "audit long log", page.getByTestId("audit"));

          const firstRaw = page.getByTestId("audit-row").first().getByTestId("audit-raw-json");
          await firstRaw.locator("summary").click();
          await expect(firstRaw).toHaveAttribute("open", "");
          await firstRaw.getByRole("button", { name: "Show all" }).click();
          await expect(firstRaw.getByRole("button", { name: "Show all" })).toHaveCount(0);
          await expect
            .poll(async () => (await firstRaw.locator("pre.audit-json").innerText()).length)
            .toBeGreaterThan(8000);
          await expectFitsBothThemes(
            page,
            "audit open long raw JSON",
            page.getByTestId("audit"),
          );
        } finally {
          await page.unroute(route.matches, route.handler);
        }
      }

      // Unknown type.
      {
        const route = eventsRoute({
          events: [
            testEvent(2, "policy.version", {}),
            testEvent(1, "future.widget", { name: "example" }),
          ],
          head: 2,
        });
        await page.route(route.matches, route.handler);
        try {
          await page.goto(appOrigin() + "/audit", { waitUntil: "domcontentloaded" });
          await expect(page.getByTestId("audit-unknown-event")).toBeVisible({
            timeout: 15_000,
          });
          await expect(page.getByTestId("audit-unknown-event")).toContainText(
            "This page doesn't know this event type:",
          );
          await expect(
            page.getByTestId("audit-unknown-event").locator("code"),
          ).toHaveText("future.widget");
          await expectFitsBothThemes(page, "audit unknown type", page.getByTestId("audit"));
        } finally {
          await page.unroute(route.matches, route.handler);
        }
      }

      // Empty state.
      {
        const route = eventsRoute({ events: [], head: 0 });
        await page.route(route.matches, route.handler);
        try {
          await page.goto(appOrigin() + "/audit", { waitUntil: "domcontentloaded" });
          await expect(page.getByTestId("audit-empty")).toContainText(
            "Nothing has been recorded yet. Choose Refresh after a pull request or a change arrives.",
            { timeout: 15_000 },
          );
          await expectFitsBothThemes(page, "audit empty", page.getByTestId("audit"));
        } finally {
          await page.unroute(route.matches, route.handler);
        }
      }

      // Error state.
      {
        const route = eventsRoute({ events: [], head: 0, failStatus: 500, failCode: "internal" });
        await page.route(route.matches, route.handler);
        try {
          await page.goto(appOrigin() + "/audit", { waitUntil: "domcontentloaded" });
          const banner = page.getByTestId("error-banner");
          await expect(banner).toContainText(
            "The gate had an error. Choose Refresh to try again.",
            { timeout: 15_000 },
          );
          await expectFitsBothThemes(page, "audit error", banner);
        } finally {
          await page.unroute(route.matches, route.handler);
        }
      }

      // chain_invalid error state.
      {
        const route = eventsRoute({ events: [], head: 0, failStatus: 500, failCode: "chain_invalid" });
        await page.route(route.matches, route.handler);
        try {
          await page.goto(appOrigin() + "/audit", { waitUntil: "domcontentloaded" });
          const alert = page.getByTestId("audit-chain-status");
          await expect(alert).toContainText("The gate's event log failed its check.", {
            timeout: 15_000,
          });
          await expectFitsBothThemes(page, "audit chain_invalid", alert);
        } finally {
          await page.unroute(route.matches, route.handler);
        }
      }

      // A failed Load older keeps the loaded rows and fits with the error above them.
      {
        const state: RouteState = { events: longEvents(), head: 150 };
        const route = eventsRoute(state);
        await page.route(route.matches, route.handler);
        try {
          await page.goto(appOrigin() + "/audit", { waitUntil: "domcontentloaded" });
          await expect(page.getByTestId("audit-row")).toHaveCount(100, { timeout: 15_000 });
          state.failStatus = 500;
          state.failCode = "internal";
          await page.getByTestId("audit-load-older-button").click();
          const banner = page.getByTestId("error-banner");
          await expect(banner).toContainText("The gate had an error. Choose Load older to try again.", {
            timeout: 15_000,
          });
          await expect(page.getByTestId("audit-row")).toHaveCount(100);
          await expectFitsBothThemes(
            page,
            "audit error above loaded rows",
            page.getByTestId("audit"),
          );
        } finally {
          await page.unroute(route.matches, route.handler);
        }
      }
    });

    await test.step("S-307-3 keyboard only: Refresh, Raw JSON, Show all, Check for new events and Load older", async () => {
      await page.setViewportSize({ width: 1280, height: 720 });
      const route = eventsRoute({ events: longEvents(), head: 150 });
      await page.route(route.matches, route.handler);
      try {
        await page.goto(appOrigin() + "/audit", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("audit")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId("audit-row")).toHaveCount(100, { timeout: 15_000 });

        let info = await tabUntil(page, (item) => item.testid === "audit-refresh-button");
        expect(info.testid).toBe("audit-refresh-button");
        const beforeRefresh = route.count();
        await page.keyboard.press("Enter");
        await expect.poll(() => route.count(), { timeout: 10_000 }).toBeGreaterThan(beforeRefresh);
        await expect(page.getByTestId("audit-refresh-button")).not.toHaveAttribute(
          "aria-disabled",
          "true",
          { timeout: 10_000 },
        );
        info = await focusInfo(page);
        expect(info.testid).toBe("audit-refresh-button");
        expect(info.outline).toBe(true);
        expect(info.inside).toBe(true);

        info = await pressTab(page);
        expect(info.summary).toBe(true);
        expect(info.rawSeq).toBe("#150");
        await page.keyboard.press("Enter");
        const firstRaw = page.getByTestId("audit-row").first().getByTestId("audit-raw-json");
        await expect(firstRaw).toHaveAttribute("open", "");
        await expect(firstRaw.locator("pre.audit-json")).toContainText("truncated for display");

        info = await pressTab(page);
        expect(info.text).toBe("Show all");
        await page.keyboard.press("Space");
        await expect(firstRaw.getByRole("button", { name: "Show all" })).toHaveCount(0);
        await expect
          .poll(async () => (await firstRaw.locator("pre.audit-json").innerText()).length)
          .toBeGreaterThan(8192);
        info = await focusInfo(page);
        expect(info.summary).toBe(true);
        expect(info.rawSeq).toBe("#150");
        expect(info.outline).toBe(true);
        expect(info.inside).toBe(true);

        info = await tabUntil(page, (item) => item.testid === "audit-load-newer-button");
        const beforeNewer = route.count();
        await page.keyboard.press("Enter");
        await expect.poll(() => route.count(), { timeout: 10_000 }).toBeGreaterThan(beforeNewer);
        await expect(page.getByTestId("audit-load-newer-button")).not.toHaveAttribute(
          "aria-disabled",
          "true",
          { timeout: 10_000 },
        );
        info = await focusInfo(page);
        expect(info.testid).toBe("audit-load-newer-button");
        expect(info.outline).toBe(true);
        expect(info.inside).toBe(true);

        info = await pressTab(page, true);
        expect(info.testid).toBe("audit-load-older-button");
        await page.keyboard.press("Enter");
        await expect(page.getByTestId("audit-load-older-button")).toHaveCount(0, {
          timeout: 10_000,
        });
        const start = page.getByText("That's the start of the log.", { exact: true });
        await expect(start).toBeVisible({ timeout: 10_000 });
        info = await focusInfo(page);
        expect(info.text).toBe("That's the start of the log.");
        expect(info.outline).toBe(true);
        expect(info.inside).toBe(true);
        await expect(page.getByTestId("audit-row")).toHaveCount(150, { timeout: 10_000 });
      } finally {
        await page.unroute(route.matches, route.handler);
      }
      await page.setViewportSize({ width: 1280, height: 800 });
    });
  } finally {
    await alice.close();
  }
});
