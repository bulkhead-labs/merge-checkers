import { test, expect } from "playwright/test";
import type { Page } from "playwright";

import { expireInvite } from "./support/control";
import { expectScreenFits } from "./support/overflow";
import {
  addPerson,
  openInvite,
  openPeople,
  personRow,
  setUpGate,
  signChange,
  takeInviteLink,
} from "./support/people";
import { newHuman } from "./support/ui";

test.setTimeout(150_000);

const LOST =
  "GitHub sign-in came back, but this browser no longer has your setup code or invite. That doesn't mean it has expired. Open the same link again to continue. If this keeps happening, let this site keep cookies and site data, or try another browser.";
const NO_INVITE =
  "There's no invite open in this tab. Open your invite link again. If that link was refused, ask an admin for a new one.";
const REFUSED = "This link has expired, was already used or isn't valid. Ask an admin for a new link.";

/** The address is /enroll with nothing after it; a failure never prints the rest. */
async function expectCleanEnrollAddress(page: Page): Promise<void> {
  const url = new URL(page.url());
  expect(url.pathname).toBe("/enroll");
  expect(url.search === "" && url.hash === "", "clean address").toBe(true);
}

test("S-357-4 S-357-5 S-357-7 expired, lost and replaced invites each say what happened", async ({
  browser,
}) => {
  const alice = await newHuman(browser);
  const bob = await newHuman(browser);
  const carol = await newHuman(browser);
  try {
    await setUpGate(alice, "alice");

    await test.step("S-357-4 the invite runs out while carol is on GitHub", async () => {
      const page = carol.page;
      await openInvite(page, await addPerson(alice.page, "carol"));
      const picker = page.locator('button[name="login"][value="carol"]');
      await expect(picker).toBeVisible({ timeout: 15_000 });
      await expireInvite("carol");
      await picker.click();
      const message = page.getByTestId("enroll-invalid");
      await expect(message).toHaveText(REFUSED, { timeout: 15_000 });
      await expectCleanEnrollAddress(page);
      await page.reload({ waitUntil: "domcontentloaded" });
      await expect(message).toHaveText(NO_INVITE, { timeout: 15_000 });
      await expectScreenFits(page, { screen: "no invite in this tab", loaded: message });
    });

    let link = "";
    await test.step("S-357-7 bob opens a new invite while the expired one still finishes", async () => {
      const page = bob.page;
      await openInvite(page, await addPerson(alice.page, "bob"));
      const picker = page.locator('button[name="login"][value="bob"]');
      await expect(picker).toBeVisible({ timeout: 15_000 });
      await expireInvite("bob");

      let release!: () => void;
      const released = new Promise<void>((resolve) => {
        release = resolve;
      });
      const finishURL = "**/v1/enroll/github/finish";
      const finishing = page.waitForRequest(finishURL, { timeout: 15_000 });
      await page.route(finishURL, async (route) => {
        await released;
        await route.continue().catch(() => undefined); // the page may have cancelled it
      });
      try {
        await picker.click();
        const finish = await finishing;
        await expect(page.getByText("Linking your GitHub account…")).toBeVisible();

        await openPeople(alice.page);
        await personRow(alice.page, "bob").getByTestId("people-new-invite-link").click();
        await signChange(alice.page);
        link = await takeInviteLink(alice.page);

        // Only the fragment differs from the address on screen: no page load.
        await page.evaluate(() => Object.assign(window, { sameDocument: true }));
        try {
          await page.goto(link, { waitUntil: "domcontentloaded" });
        } catch {
          throw new Error("the new invite link failed to open");
        }
        const next = page.getByTestId("enroll-github-button");
        await expect(next).toBeEnabled({ timeout: 15_000 });
        expect(await page.evaluate(() => "sameDocument" in window)).toBe(true);

        release();
        await finish.response().catch(() => null);
        await page.unrouteAll({ behavior: "wait" });
        // Long enough for an answer to reach the screen.
        await page.waitForTimeout(500);
        await expect(page.getByTestId("enroll-invalid")).toHaveCount(0);
        await expect(next).toBeEnabled();
      } finally {
        release();
        await page.unrouteAll({ behavior: "wait" });
      }
    });

    await test.step("S-357-5 bob's browser loses a good invite", async () => {
      const page = bob.page;
      await page.getByTestId("enroll-github-button").click();
      const picker = page.locator('button[name="login"][value="bob"]');
      await expect(picker).toBeVisible({ timeout: 15_000 });
      const wipe = await page.addInitScript(() => sessionStorage.clear());
      await picker.click();
      await expect(page.getByTestId("enroll-invalid")).toHaveText(LOST, { timeout: 15_000 });
      await expectCleanEnrollAddress(page);
      await wipe.dispose();

      await openInvite(page, link);
      await picker.click({ timeout: 15_000 });
      await page.getByTestId("enroll-create-key-button").click({ timeout: 15_000 });
      await expect(page.getByTestId("enroll-success")).toBeVisible({ timeout: 15_000 });
    });
  } finally {
    await alice.close();
    await bob.close();
    await carol.close();
  }
});
