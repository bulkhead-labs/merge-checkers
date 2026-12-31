import { expect, test } from "playwright/test";

import { createProposal } from "./support/control";
import { addPerson, setUpGate, signChange } from "./support/people";
import { appOrigin, approveProposal, enrollKey, newHuman, signIn } from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(150_000);

// S-369-3: a member asks, an admin approves, and the member goes on. New keys wait a day.
test("S-369-3 a member adds a key after an admin approved it", async ({ browser }) => {
  const alice = await newHuman(browser);
  const bob = await newHuman(browser);
  try {
    await setUpGate(alice, "alice");
    const link = await addPerson(alice.page, "bob");
    await enrollKey(bob, link, "bob", "Hardware or device key");
    await approveProposal(
      alice,
      await createProposal({ type: "policy.change", enrollment_delay_seconds: 86_400 }),
    );

    await signIn(bob, "bob");
    const page = bob.page;
    const panel = page.getByTestId("add-key-request");
    const add = page.getByTestId("keys-add-button");
    await page.goto(appOrigin() + "/keys", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("keys")).toContainText(
      "a new key can't release or approve until 24 hours after you add it.",
      { timeout: 15_000 },
    );
    await add.click();
    await expect(panel).toContainText("Your request needs approval first.", { timeout: 15_000 });
    await expect(panel).toContainText("0 of 1 admins have approved it.");
    await expect(panel).not.toContainText("you can sign it there too");
    await expect(page.getByTestId("key-confirmation")).toHaveCount(0);
    await expectScreenFits(page, { screen: "request waits", loaded: panel });
    const path = await page.getByTestId("add-key-request-link").getAttribute("href");
    expect(path).toMatch(/^\/proposals\/prp_[0-9a-f]{32}$/);

    await test.step("a reload forgets the panel, and asking again shows the same request", async () => {
      await page.reload({ waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("keys-table")).toBeVisible({ timeout: 15_000 });
      await expect(panel).toHaveCount(0);
      await add.click();
      await expect(page.getByTestId("add-key-request-link")).toHaveAttribute("href", path!, {
        timeout: 15_000,
      });
    });

    await alice.page.goto(appOrigin() + path!, { waitUntil: "domcontentloaded" });
    await signChange(alice.page);
    // The admin's page can't know that bob goes on without a link.
    await expect(alice.page.getByTestId("proposal")).toContainText(
      "If this approval hasn't been used yet, it gives one invite link.",
    );

    await page.getByTestId("keys-refresh-button").click();
    await expect(panel).toContainText("Your request was approved.", { timeout: 15_000 });
    await add.click();
    const confirm = page.getByTestId("key-confirmation");
    await expect(confirm).toContainText("First, confirm it's you", { timeout: 15_000 });
    await expect(confirm).not.toContainText("also approves this request");
    await page.getByTestId("key-confirmation-confirm").click();
    const create = page.getByTestId("add-key-dialog");
    await expect(create).toContainText("until 24 hours after you add it", { timeout: 15_000 });

    await test.step("S-369-4 the gate adds the key, its answer is lost, and the page finds the key", async () => {
      let handled = 0;
      await page.route("**/v1/keys/add/finish", async (route) => {
        handled = (await route.fetch()).status();
        await route.abort();
      });
      await bob.takeAnotherKey();
      await page.getByTestId("add-key-create").click();
      await expect(page.getByTestId("add-key-status")).toContainText(
        /^Your new key was added\. It can't release or approve before \d{4}-\d\d-\d\d \d\d:\d\d UTC, because your rules make new keys wait\.$/,
        { timeout: 15_000 },
      );
      expect(handled).toBe(201);
      await page.unrouteAll({ behavior: "wait" });
    });
    await expect(create).toHaveCount(0);
    await expect(page.getByTestId("keys")).toContainText("Not yet usable until");
    await expect(page.getByTestId("keys-revoke-button")).toHaveCount(2);
  } finally {
    await alice.close();
    await bob.close();
  }
});
