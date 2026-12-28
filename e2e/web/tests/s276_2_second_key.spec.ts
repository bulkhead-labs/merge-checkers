import { test, expect } from "playwright/test";

import { setUpGate, signChange, takeInviteLink } from "./support/people";
import { appOrigin, enrollKey, newHuman, signIn } from "./support/ui";

test.setTimeout(120_000);

// S-276-2: a second key from My keys, on a second authenticator.
test("S-276-2 add a second key from My keys and sign in with it", async ({ browser }) => {
  const alice = await newHuman(browser);
  const spare = await newHuman(browser);
  try {
    const page = alice.page;
    await setUpGate(alice, "alice");
    await page.goto(appOrigin() + "/keys", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("keys-table")).toBeVisible({ timeout: 15_000 });

    // S-276-3 in the browser: the only key asks first, and Escape keeps it.
    await expect(page.locator(".keys-screen")).toContainText("Keep at least two keys");
    await page.getByTestId("keys-revoke-button").click();
    const question = page.getByTestId("revoke-key-dialog");
    await expect(question).toContainText("your last usable key");
    await expect(question).toContainText("Not enough other admins have a usable key");
    await expect(question).toContainText("Add another key first");
    await expect(question).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(question).toHaveCount(0);
    expect(new URL(page.url()).pathname).toBe("/keys");

    await page.getByTestId("keys-add-button").click();
    await expect(page.getByTestId("proposal-people-sentence")).toContainText(
      "Lets alice (You) add a key",
      { timeout: 15_000 },
    );
    await signChange(page);
    const link = await takeInviteLink(page);
    await enrollKey(spare, link, "alice", "Hardware or device key");
    await signIn(spare, "alice");

    await page.goto(appOrigin() + "/keys", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("keys-revoke-button")).toHaveCount(2, { timeout: 15_000 });
    // With another usable key it goes straight to the change.
    await expect(page.locator(".keys-screen")).not.toContainText("Keep at least two keys");
    await page.getByTestId("keys-revoke-button").first().click();
    await expect(page.getByTestId("proposal-people-sentence")).toContainText(
      "Revokes a key of alice (You)",
      { timeout: 15_000 },
    );
    await expect(page.getByTestId("proposal-last-key-warning")).toHaveCount(0);
  } finally {
    await alice.close();
    await spare.close();
  }
});
