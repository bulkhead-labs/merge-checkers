import { expect, test } from "playwright/test";

import { setUpGate } from "./support/people";
import { appOrigin, newHuman, signIn, signOut } from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(120_000);

// S-369-1: the only admin adds a key on My keys. Safari's engine wants a click
// of its own for each of the two key prompts.
test("S-369-1 add a key on My keys and sign in with it", async ({ browser }) => {
  const alice = await newHuman(browser);
  try {
    const page = alice.page;
    await setUpGate(alice, "alice");
    await page.goto(appOrigin() + "/keys", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("keys-revoke-button")).toHaveCount(1, { timeout: 15_000 });
    await page.getByTestId("keys-add-button").click();

    const confirm = page.getByTestId("key-confirmation");
    await expect(confirm).toContainText("First, confirm it's you", { timeout: 15_000 });
    await expect(confirm).toContainText(
      "Your signature also approves this request. Yours is the only approval still missing.",
    );
    await expectScreenFits(page, { screen: "add key, step 1", loaded: confirm });
    await page.getByTestId("key-confirmation-confirm").click();

    const create = page.getByTestId("add-key-dialog");
    await expect(create).toContainText("Now add your new key", { timeout: 15_000 });
    await expectScreenFits(page, { screen: "add key, step 2", loaded: create });
    await test.step("the key they already have isn't added again", async () => {
      await page.getByTestId("add-key-create").click();
      await expect(create).toContainText(
        "No key was added this time. This key is already on your account. Use a different one.",
      );
    });
    await alice.takeAnotherKey();
    await page.getByTestId("add-key-create").click();

    await expect(page.getByTestId("add-key-status")).toHaveText("Your new key was added.", {
      timeout: 15_000,
    });
    await expect(create).toHaveCount(0);
    expect(new URL(page.url()).pathname).toBe("/keys");
    await expect(page.getByTestId("keys-revoke-button")).toHaveCount(2);
    await expectScreenFits(page, { screen: "a key was added", loaded: page.getByTestId("keys") });

    // Only the new key is left in this browser.
    await signOut(alice);
    await signIn(alice, "alice");
    await page.goto(appOrigin() + "/keys", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("keys-revoke-button")).toHaveCount(2, { timeout: 15_000 });
    await expect(page.getByTestId("keys")).not.toContainText("Keep at least two keys");
  } finally {
    await alice.close();
  }
});
