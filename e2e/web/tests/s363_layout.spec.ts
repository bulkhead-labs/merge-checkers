import { expect, test } from "playwright/test";
import type { Page } from "playwright";

import { createProposal, pushPR } from "./support/control";
import { expectScreenFits } from "./support/overflow";
import { setUpGate } from "./support/people";
import {
  appOrigin,
  expectNavInView,
  newHuman,
  openHeldPR,
  openTechnicalDetails,
  signInOnPath,
  signOut,
  startRelease,
} from "./support/ui";

test.setTimeout(170_000);

/** Name, path, screen test id and page heading of every menu and account link. */
const ITEMS = [
  ["Home", "/", "overview", "Home"],
  ["Pull requests", "/holds", "holds", "Pull requests"],
  ["Rules", "/policy", "policy", "Rules"],
  ["People", "/people", "people", "People"],
  ["Status", "/posture", "posture", "Status"],
  ["Activity log", "/audit", "audit", "Activity log"],
  ["My keys", "/keys", "keys", "My keys"],
  ["Setup", "/setup", "setup", "Set up your gate"],
] as const;

/** As long as GitHub allows. */
const LONG_LOGIN = "a-very-long-github-login-of-39-letters-";

async function expectOn(page: Page, path: string, screen: string, current: string): Promise<void> {
  await expect(page.getByTestId(screen)).toBeVisible({ timeout: 15_000 });
  expect(new URL(page.url()).pathname).toBe(path);
  await expect(page.locator('.app-rail [aria-current="page"]')).toHaveText(current);
}

/** Tabs through the shell from the top of the page; every stop must be in view with a focus ring. */
async function tabThroughShell(page: Page): Promise<string[]> {
  const stops: string[] = [];
  for (let i = 0; i < 20; i++) {
    await page.keyboard.press("Tab");
    const stop = await page.evaluate(() => {
      const el = document.activeElement;
      if (!(el instanceof HTMLElement) || !el.closest(".app-rail")) {
        return null;
      }
      const rect = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      return {
        name: (el.textContent ?? "").trim(),
        ring: style.outlineStyle === "solid" && parseFloat(style.outlineWidth) >= 2,
        inView:
          rect.width > 0 &&
          rect.left >= 0 &&
          rect.top >= 0 &&
          rect.right <= window.innerWidth &&
          rect.bottom <= window.innerHeight,
        whole: el.scrollWidth <= el.clientWidth,
      };
    });
    if (!stop) {
      break;
    }
    expect(stop, stop.name).toMatchObject({ ring: true, inView: true, whole: true });
    stops.push(stop.name);
  }
  return stops;
}

test("S-363-1 the shared layout on the real stack", async ({ browser }) => {
  const alice = await newHuman(browser);
  try {
    const page = alice.page;
    await page.setViewportSize({ width: 1280, height: 800 });
    await setUpGate(alice, "alice");

    await test.step("S-363-1 every item opens its page and is marked as the current one", async () => {
      await page.goto(appOrigin() + "/", { waitUntil: "domcontentloaded" });
      for (const [name, path, screen, heading] of ITEMS) {
        await page.locator(".app-rail").getByRole("link", { name, exact: true }).click();
        await expectOn(page, path, screen, name);
        await expect(page.getByRole("heading", { level: 2, name: heading, exact: true })).toBeVisible();
        await expect(page.getByTestId("app-nav").getByRole("link")).toHaveText(
          ITEMS.slice(0, 6).map(([item]) => item),
        );
      }
      await expect(page.getByRole("group", { name: "Gate" }).getByRole("link")).toHaveText([
        "Status",
        "Activity log",
      ]);
    });

    await test.step("S-363-2 ids and hashes are closed, and one click or Enter away", async () => {
      for (const [path, value] of [
        ["/policy", page.getByTestId("policy-hash")],
        ["/policy/edit", page.getByTestId("policy-edit-base-hash")],
        ["/posture", page.getByTestId("posture-policy-version")],
        ["/keys", page.locator(".key-technical")],
      ] as const) {
        await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("technical-details")).toBeVisible({ timeout: 15_000 });
        await expect(value, `${path} starts closed`).toBeHidden();
        await openTechnicalDetails(page);
        await expect(value, `${path} opens`).toBeVisible();
      }
      await page.goto(appOrigin() + "/policy", { waitUntil: "domcontentloaded" });
      const summary = page.getByTestId("technical-details").locator("summary");
      await expect(summary).toBeVisible({ timeout: 15_000 });
      await summary.focus();
      await expect(page.getByTestId("policy-hash")).toBeHidden();
      await page.keyboard.press("Enter");
      await expect(page.getByTestId("policy-hash")).toBeVisible();
    });

    const pr = await pushPR({
      branch: "s363-layout",
      files: { ".github/workflows/ci.yml": "name: s363\non: [push]\njobs: {}\n" },
      title: "Edit the workflow",
      author: "carol",
    });
    const change = await createProposal({ type: "policy.change", change_delay_seconds: 5 });

    await test.step("S-363-3 every page opens from its address, and from an approve_url", async () => {
      await openHeldPR(alice, pr);
      const release = await startRelease(alice, pr, 1, 0);
      for (const [name, path, screen] of [
        ...ITEMS,
        ["Pull requests", "/prs", "prs"],
        ["Pull requests", `/prs/local/app/${pr.pr}`, "pr-detail"],
        ["Pull requests", release.path, "release-request"],
        ["Rules", "/policy/edit", "policy-edit"],
        ["Rules", change.approve_url, "proposal"],
      ] as const) {
        await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
        await expectOn(page, path, screen, name);
      }
      await signOut(alice);
      await signInOnPath(alice, "/posture", "alice");
      await expectOn(page, "/posture", "posture", "Status");
    });

    await test.step("S-363-4 a keyboard reaches everything at both widths and in both themes", async () => {
      await page.route("**/v1/session", async (route) => {
        if (route.request().method() !== "GET") {
          await route.fallback();
          return;
        }
        const response = await route.fetch();
        const session = await response.json();
        session.person.github_login = LONG_LOGIN;
        await route.fulfill({ response, json: session });
      });
      for (const [width, height] of [
        [390, 844],
        [1280, 720],
      ] as const) {
        await page.setViewportSize({ width, height });
        for (const colorScheme of ["light", "dark"] as const) {
          await page.emulateMedia({ colorScheme });
          await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
          await expect(page.getByTestId("holds")).toBeVisible({ timeout: 15_000 });
          await expect(page.getByTestId("signed-in-user")).toHaveText(LONG_LOGIN);
          expect(await tabThroughShell(page), `${width} ${colorScheme}`).toEqual([
            ...ITEMS.map(([name]) => name),
            "Sign out",
          ]);
          await expectScreenFits(page, {
            screen: `layout ${width}x${height} ${colorScheme}`,
            loaded: page.getByTestId("holds"),
          });
          if (width === 390) {
            await expectNavInView(page);
          }
        }
      }
    });
  } finally {
    await alice.close();
  }
});
