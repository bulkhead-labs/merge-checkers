import { expect, test } from "playwright/test";
import type { Page } from "playwright";

import { createProposal } from "./support/control";
import { expectScreenFits } from "./support/overflow";
import { setUpGate, signChange, takeInviteLink } from "./support/people";
import { rejectOnScreen, startReject } from "./support/reject";
import { appOrigin, enrollKey, newHuman, signIn } from "./support/ui";

test.setTimeout(170_000);

/** Fingerprint of the rules in force. */
async function rulesHash(page: Page): Promise<string> {
  const response = await page.request.get(`${appOrigin()}/v1/policy`);
  expect(response.status()).toBe(200);
  return ((await response.json()) as { policy_hash: string }).policy_hash;
}

// S-379-1 to S-379-5, one step or more each. Safari's engine wants a click of its own for the key prompt, so it runs this too.
test("S-379-1 reject suggested changes from their page", async ({ browser }) => {
  const alice = await newHuman(browser);
  const bob = await newHuman(browser);
  const { page } = alice;
  const open = (who: Page, path: string) => who.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
  const dialog = page.getByTestId("key-confirmation");
  const reject = page.getByTestId("proposal-reject-button");
  try {
    await setUpGate(alice, "alice");

    await test.step("S-379-1 S-379-5 a rule change that waits for approval", async () => {
      const before = await rulesHash(page);
      const change = await createProposal({ type: "policy.change", allow_initiators: true });
      await open(page, change.approve_url);
      await rejectOnScreen(alice, "alice");
      expect(await rulesHash(page)).toBe(before);
      await open(page, "/policy");
      await expect(page.getByTestId("policy-proposal-rejected-by")).toContainText("by alice, ", { timeout: 15_000 });
      await expectScreenFits(page, { screen: "rules with a rejected change", loaded: page.getByTestId("policy-proposals-table") });
    });

    await test.step("S-379-3 the removal of the reader's own key has no Reject, and says why", async () => {
      await open(page, "/keys");
      await page.getByTestId("keys-revoke-button").click();
      await page.getByTestId("revoke-key-confirm").click();
      await expect(page.getByTestId("proposal-reject-blocked")).toHaveText(
        "This removes your own key, and nobody can reject the removal of their own key.",
        { timeout: 15_000 },
      );
      await expect(reject).toHaveCount(0);
      await expect(page.getByTestId("proposal-approve-button")).toBeEnabled();
    });

    await test.step("bob becomes an admin who counts", async () => {
      const add = await createProposal({ type: "person.add", github_login: "bob", roles: ["admin"] });
      await open(page, add.approve_url);
      await signChange(page);
      const link = await takeInviteLink(page);
      await enrollKey(bob, link, "bob", "Hardware or device key");
      await signIn(bob, "bob");
      const { items } = (await (await page.request.get(`${appOrigin()}/v1/people`)).json()) as {
        items: { person_id: string }[];
      };
      const list = await createProposal({
        type: "policy.change",
        governance_admins: items.map(({ person_id }) => person_id),
        change_delay_seconds: 3600,
      });
      await open(page, list.approve_url);
      await signChange(page);
    });

    await test.step("S-379-4 bob rejects it while alice's dialog is open", async () => {
      const change = await createProposal({ type: "person.add", github_login: "carol", roles: ["member"] });
      await open(page, change.approve_url);
      await startReject(alice);
      await open(bob.page, change.approve_url);
      await rejectOnScreen(bob, "bob");
      await expect(dialog).toContainText("Rejected. bob rejected this change on", { timeout: 15_000 });
      await expect(page.getByTestId("key-confirmation-confirm")).toHaveCount(0);
      await page.getByTestId("key-confirmation-close").click();
      await expect(reject).toHaveCount(0);
    });

    await test.step("S-379-2 an approved change that still waits for its time", async () => {
      const before = await rulesHash(page);
      const change = await createProposal({ type: "policy.change", allow_initiators: true });
      await open(page, change.approve_url);
      await page.getByTestId("proposal-approve-button").click();
      await page.getByTestId("key-confirmation-confirm").click();
      const state = page.getByTestId("proposal-state");
      await expect(state).toHaveAttribute("data-state", "approved", { timeout: 15_000 });
      await expect(state).toContainText("Approved, not in effect yet");
      await rejectOnScreen(alice, "alice");
      expect(await rulesHash(page)).toBe(before);
    });
  } finally {
    await alice.close();
    await bob.close();
  }
});
