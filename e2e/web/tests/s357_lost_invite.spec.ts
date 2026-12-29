import { test, expect } from "playwright/test";
import type { Page } from "playwright";

import { expireInvite } from "./support/control";
import { expectScreenFits } from "./support/overflow";
import { addPerson, openInvite, setUpGate } from "./support/people";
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

test("S-357-4 S-357-5 an invite that expired and an invite the browser lost read differently", async ({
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

    await test.step("S-357-5 bob's browser loses a good invite", async () => {
      const page = bob.page;
      const link = await addPerson(alice.page, "bob");
      await openInvite(page, link);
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
