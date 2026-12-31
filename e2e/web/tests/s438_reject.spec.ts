import { expect, test } from "playwright/test";

import { createProposal, getBootstrapInvite } from "./support/control";
import { rejectProposal } from "./support/reject";
import {
  appOrigin,
  approveProposal,
  enrollKey,
  newHuman,
  preflightUI,
  signIn,
} from "./support/ui";

test.setTimeout(170_000);

test("S-377-1 a rejected change closes and can be suggested again", async ({ browser }) => {
  await preflightUI();
  const alice = await newHuman(browser);
  const { page } = alice;
  try {
    const boot = await getBootstrapInvite();
    await enrollKey(alice, boot.invite_url, "alice", "Hardware or device key");
    await signIn(alice, "alice");

    const suggestion = { type: "person.add", github_login: "bob", roles: ["member"] } as const;
    const first = await createProposal({ ...suggestion, roles: [...suggestion.roles] });
    await page.goto(appOrigin() + first.approve_url, { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("proposal-approve-button")).toBeVisible({ timeout: 15_000 });

    // The open page shows it without a reload.
    await rejectProposal(alice, first.proposal_id);
    await expect(page.getByText("alice rejected this change on")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("proposal")).toContainText(
      "It was not applied and the rules stay the same.",
    );
    await expect(page.getByTestId("proposal-approve-button")).toHaveCount(0);

    const second = await createProposal({ ...suggestion, roles: [...suggestion.roles] });
    expect(second.proposal_id).not.toBe(first.proposal_id);
    await approveProposal(alice, second);
  } finally {
    await alice.close();
  }
});
