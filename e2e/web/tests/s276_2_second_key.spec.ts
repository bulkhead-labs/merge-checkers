import { test, expect } from "playwright/test";

import { setUpGate } from "./support/people";
import { appOrigin, newHuman } from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(120_000);

// S-276-2: a second key from My keys, on a second authenticator (S-369-1 signs in with it).
test("S-276-2 a second key from My keys ends the last-key warnings", async ({ browser }) => {
  const alice = await newHuman(browser);
  try {
    const page = alice.page;
    await setUpGate(alice, "alice");
    await expectScreenFits(page, {
      screen: "applied starter proposal",
      loaded: page.getByTestId("proposal"),
    });
    await page.goto(appOrigin() + "/keys", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("keys-table")).toBeVisible({ timeout: 15_000 });
    await expectScreenFits(page, {
      screen: "keys",
      loaded: page.getByTestId("keys-table"),
    });

    // S-276-3 in the browser: the only key asks first, and Escape keeps it.
    await expect(page.locator(".keys-screen")).toContainText("Keep at least two keys");
    await page.getByTestId("keys-revoke-button").click();
    const question = page.getByTestId("revoke-key-dialog");
    await expect(question).toContainText("your last usable key");
    await expect(question).toContainText("Not enough other admins have a usable key");
    await expect(question).toContainText("Add another key first");
    await expect(question).toBeVisible();
    await expectScreenFits(page, {
      screen: "last key dialog",
      loaded: question,
    });
    await page.keyboard.press("Escape");
    await expect(question).toHaveCount(0);
    expect(new URL(page.url()).pathname).toBe("/keys");

    await page.getByTestId("keys-add-button").click();
    await page.getByTestId("key-confirmation-confirm").click();
    await expect(page.getByTestId("add-key-dialog")).toBeVisible({ timeout: 15_000 });
    await alice.takeAnotherKey();
    await page.getByTestId("add-key-create").click();
    await expect(page.getByTestId("add-key-status")).toHaveText("Your new key was added.", {
      timeout: 15_000,
    });

    await page.goto(appOrigin() + "/keys", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("keys-revoke-button")).toHaveCount(2, { timeout: 15_000 });
    await expectScreenFits(page, {
      screen: "keys with two keys",
      loaded: page.getByTestId("keys-table"),
    });
    // With another usable key it goes straight to the change.
    await expect(page.locator(".keys-screen")).not.toContainText("Keep at least two keys");
    await page.getByTestId("keys-revoke-button").first().click();
    await expect(page.locator("#proposal-title")).toHaveText("Remove one of your keys", {
      timeout: 15_000,
    });
    await expect(page.getByTestId("proposal-people-sentence")).toContainText(
      "It stops working for good.",
    );
    await expect(page.getByTestId("proposal-last-key-warning")).toHaveCount(0);
    await expectScreenFits(page, {
      screen: "revoke key proposal",
      loaded: page.getByTestId("proposal-people-sentence"),
    });
  } finally {
    await alice.close();
  }
});
