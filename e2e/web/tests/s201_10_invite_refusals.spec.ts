import { test, expect } from "playwright/test";

import { expireInvite } from "./support/control";
import {
  addPerson,
  openInvite,
  openPeople,
  personRow,
  setUpGate,
  signChange,
  takeInviteLink,
} from "./support/people";
import { enrollKey, newHuman } from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(150_000);

// S-201-10: the wrong GitHub account, a used link and an expired link are each
// refused, and each has a way on.
test("S-201-10 invite links refuse the wrong account, reuse and age", async ({ browser }) => {
  const alice = await newHuman(browser);
  const bob = await newHuman(browser);
  const carol = await newHuman(browser);
  try {
    await setUpGate(alice, "alice");
    await expectScreenFits(alice.page, {
      screen: "applied starter proposal",
      loaded: alice.page.getByTestId("proposal"),
    });
    const bobLink = await addPerson(alice.page, "bob");
    await expectScreenFits(alice.page, {
      screen: "applied person add",
      loaded: alice.page.getByTestId("proposal"),
    });

    // One browser: carol's account first, then the picker again and bob.
    const page = bob.page;
    await openInvite(page, bobLink);
    await page.locator('button[name="login"][value="carol"]').click();
    const refusal = page.getByTestId("error-banner");
    await expect(refusal).toBeVisible({ timeout: 15_000 });
    await expect(refusal).not.toContainText("bob");
    await expect(page.getByTestId("enroll-create-key-button")).toHaveCount(0);
    await page.getByTestId("enroll-github-button").click();
    await page.waitForURL(/[?&]prompt=select_account(&|$)/, { timeout: 15_000 });
    await page.locator('button[name="login"][value="bob"]').click();
    await page.getByTestId("enroll-create-key-button").click();
    await expect(page.getByTestId("enroll-success")).toBeVisible({ timeout: 15_000 });

    // The same link again, in another browser.
    await openInvite(carol.page, bobLink);
    const invalid = carol.page.getByTestId("enroll-invalid");
    await expect(invalid).toContainText("expired, was already used", { timeout: 15_000 });

    // A link that ran out, and the way to a new one.
    const oldLink = await addPerson(alice.page, "carol");
    await expireInvite("carol");
    await openInvite(carol.page, oldLink);
    await expect(invalid).toContainText("Ask an admin for a new link", { timeout: 15_000 });

    await openPeople(alice.page);
    await expectScreenFits(alice.page, {
      screen: "people",
      loaded: alice.page.getByTestId("people-table"),
    });
    const row = personRow(alice.page, "carol");
    await expect(row).toContainText("No open invite link", { timeout: 15_000 });
    await row.getByTestId("people-get-invite-link").click();
    await alice.page.getByTestId("proposal-invite-create-button").click();
    await expect(alice.page.getByTestId("error-banner")).toContainText(
      "No invite link was made: the gate said that this change can't give one.",
      { timeout: 15_000 },
    );
    await expect(alice.page.getByTestId("proposal")).toContainText(
      "An admin can suggest one on People: New invite link is there for somebody with no open link",
    );
    await expectScreenFits(alice.page, {
      screen: "proposal invite error",
      loaded: alice.page.getByTestId("error-banner"),
    });
    await openPeople(alice.page);
    await row.getByTestId("people-new-invite-link").click();
    await expect(alice.page.locator("#proposal-title")).toHaveText("Let carol add a key", {
      timeout: 15_000,
    });
    await expectScreenFits(alice.page, {
      screen: "new invite proposal",
      loaded: alice.page.getByTestId("proposal-people-sentence"),
    });
    await signChange(alice.page);
    await expectScreenFits(alice.page, {
      screen: "applied new invite proposal",
      loaded: alice.page.getByTestId("proposal"),
    });
    const newLink = await takeInviteLink(alice.page);
    await enrollKey(carol, newLink, "carol", "Hardware or device key");
    await openPeople(alice.page);
    await expect(row).toContainText("Active", { timeout: 15_000 });
    await expectScreenFits(alice.page, {
      screen: "people after enrolling carol",
      loaded: alice.page.getByTestId("people-table"),
    });
  } finally {
    await alice.close();
    await bob.close();
    await carol.close();
  }
});
