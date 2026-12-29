import { test, expect } from "playwright/test";
import type { Page } from "playwright";

import { getBootstrapInvite } from "./support/control";
import { expectScreenFits } from "./support/overflow";
import { appOrigin, newHuman } from "./support/ui";

test.setTimeout(120_000);

const LOST =
  "GitHub sign-in came back, but this browser no longer has your setup code or invite. That doesn't mean it has expired. Open the same link again to continue. If this keeps happening, let this site keep cookies and site data, or try another browser.";
const STORAGE_BLOCKED =
  "This browser isn't letting this site save data, so GitHub sign-in can't finish. Allow cookies and site data for this site, then open your link again.";

/** Opens a setup link without ever putting it in an error. */
async function openSetupLink(page: Page, url: string): Promise<void> {
  try {
    await page.goto(url, { waitUntil: "domcontentloaded" });
  } catch {
    throw new Error("setup page failed to load");
  }
  await expect(page.getByTestId("create-org-confirm")).toBeVisible({ timeout: 15_000 });
}

/** Counts visits to GitHub's sign-in page. */
function countGitHubVisits(page: Page): () => number {
  let visits = 0;
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/login/oauth/authorize") {
      visits++;
    }
  });
  return () => visits;
}

// One stack prints one setup code, and none of these failures may use it up:
// the same code finishes setup at the end.
test("S-357-1 S-357-2 S-357-3 a browser that can't keep the setup code says so", async ({
  browser,
}) => {
  const human = await newHuman(browser);
  try {
    const setupURL = (await getBootstrapInvite()).invite_url;

    await test.step("S-357-3 storage is blocked", async () => {
      const context = await browser.newContext();
      try {
        const page = await context.newPage();
        const visits = countGitHubVisits(page);
        await page.addInitScript(() => {
          Object.defineProperty(window, "sessionStorage", {
            get() {
              throw new DOMException("Access is denied for this document.", "SecurityError");
            },
          });
        });
        await openSetupLink(page, setupURL);
        await page.getByTestId("enroll-github-button").click();
        const error = page.getByTestId("create-org-error");
        await expect(error).toHaveText(STORAGE_BLOCKED, { timeout: 15_000 });
        await expectScreenFits(page, { screen: "setup with storage blocked", loaded: error });
        expect(visits()).toBe(0);
      } finally {
        await context.close();
      }
    });

    await test.step("S-357-2 the link was opened at another address", async () => {
      const context = await browser.newContext();
      try {
        const page = await context.newPage();
        const visits = countGitHubVisits(page);
        const other = new URL(setupURL);
        other.hostname = "127.0.0.1";
        await openSetupLink(page, other.toString());
        await page.getByTestId("enroll-github-button").click();
        const error = page.getByTestId("create-org-error");
        await expect(error).toHaveText(
          `This page is open at ${other.origin}, but this gate signs in at ${appOrigin()}. Open your link again with ${appOrigin()} at the start.`,
          { timeout: 15_000 },
        );
        await expectScreenFits(page, { screen: "setup at another address", loaded: error });
        expect(visits()).toBe(0);

        // The same code goes on to GitHub from the right address.
        await openSetupLink(page, setupURL);
        await page.getByTestId("enroll-github-button").click();
        await expect(page.locator('button[name="login"][value="alice"]')).toBeVisible({
          timeout: 15_000,
        });
      } finally {
        await context.close();
      }
    });

    await test.step("S-357-1 the code is gone on return from GitHub", async () => {
      const page = human.page;
      await openSetupLink(page, setupURL);
      await page.getByTestId("enroll-github-button").click();
      const alice = page.locator('button[name="login"][value="alice"]');
      await expect(alice).toBeVisible({ timeout: 15_000 });
      const wipe = await page.addInitScript(() => sessionStorage.clear());
      await alice.click();
      const lost = page.getByTestId("enroll-invalid");
      await expect(lost).toHaveText(LOST, { timeout: 15_000 });
      await expectScreenFits(page, { screen: "setup code lost", loaded: lost });
      const url = new URL(page.url());
      expect(url.pathname).toBe("/enroll");
      expect(url.search === "" && url.hash === "", "clean address").toBe(true);
      await wipe.dispose();

      await openSetupLink(page, setupURL);
      await page.getByTestId("enroll-github-button").click();
      await alice.click({ timeout: 15_000 });
      await page.getByTestId("enroll-create-key-button").click({ timeout: 15_000 });
      await expect(page.getByTestId("enroll-success")).toBeVisible({ timeout: 15_000 });
    });
  } finally {
    await human.close();
  }
});
