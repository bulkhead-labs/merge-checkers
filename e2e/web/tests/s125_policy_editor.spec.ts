import { expect, test } from "playwright/test";

import { createProposal, getBootstrapInvite } from "./support/control";
import {
  appOrigin,
  approveProposal,
  enrollKey,
  newHuman,
  openTechnicalDetails,
  preflightUI,
  signIn,
} from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(150_000);

// S-125-4 / S-202-10: the real browser policy editor roundtrip: verified
// /policy view -> Edit -> client validation -> submit policy.change -> land on
// the existing proposal approval page -> approve with a fresh
// virtual-authenticator assertion -> updated /policy view with the new hash
// and edited repos. The base policy keeps allow_initiators false (the default)
// so the starter's own approval proves the new quorum rule in the browser.
test("S-125-4 policy editor to proposal approval roundtrip in the browser", async ({
  browser,
}) => {
  await preflightUI();
  const alice = await newHuman(browser);
  try {
    const page = alice.page;
    const boot = await getBootstrapInvite();
    await enrollKey(alice, boot.invite_url, "alice", "Hardware or device key");
    await signIn(alice, "alice");

    // Install a base policy with allow_initiators false and no delay: the
    // browser-created session proposal is still approved by alice because the
    // starter counts towards admin_quorum.
    const baseProposal = await createProposal({
      type: "policy.change",
      repos: ["local/app"],
      approvers_logins: ["alice"],
      required: 1,
      allow_synced_passkeys: false,
      allow_initiators: false,
      aaguids: [],
      enrollment_delay_seconds: 0,
      change_delay_seconds: 0,
    });
    expect(baseProposal.action.action).toBe("policy.change");
    const baseHash = baseProposal.action.policy_hash;
    if (!baseHash) {
      throw new Error("base policy proposal has no policy_hash");
    }
    expect(baseHash).toMatch(/^[0-9a-f]{64}$/);
    await approveProposal(alice, baseProposal);

    await page.goto(appOrigin() + "/policy", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("policy")).toBeVisible({ timeout: 15_000 });
    await openTechnicalDetails(page);
    await expect(page.getByTestId("policy-hash")).toBeVisible();
    await expect(page.getByTestId("policy-hash")).toContainText(baseHash);
    await expect(page.getByTestId("policy-repos")).toContainText("local/app");
    await expectScreenFits(page, {
      screen: "policy",
      loaded: page.getByTestId("policy"),
    });

    await page.getByTestId("policy-edit-link").click();
    await expect(page.getByTestId("policy-edit")).toBeVisible({ timeout: 15_000 });
    expect(new URL(page.url()).pathname).toBe("/policy/edit");
    await openTechnicalDetails(page);
    await expect(page.getByTestId("policy-edit-base-hash")).toBeVisible();
    await expect(page.getByTestId("policy-edit-base-hash")).toContainText(baseHash);
    await expect(page.getByTestId("policy-edit-submit-button")).toBeDisabled();
    await expectScreenFits(page, {
      screen: "policy edit",
      loaded: page.getByTestId("policy-edit"),
    });

    // Client validation blocks an invalid repo without sending a proposal.
    const reposField = page.getByTestId("policy-edit-repos-text");
    await reposField.fill("local/app\nbrokenrepo");
    await page.getByTestId("policy-edit-submit-button").click();
    const summary = page.getByTestId("policy-edit-error-summary");
    await expect(summary).toBeVisible({ timeout: 15_000 });
    await expect(summary).toContainText("Fix 1 validation issue before submitting");
    await expect(summary).toContainText("must be owner/name");
    expect(new URL(page.url()).pathname).toBe("/policy/edit");
    await expect(page.getByTestId("policy-edit-stale")).toHaveCount(0);

    // Fix the repo list and submit the policy.change proposal.
    await reposField.fill("local/app\nlocal/staging");
    await expect(page.getByTestId("policy-edit-error-summary")).toHaveCount(0);
    await expect(page.getByTestId("policy-edit-submit-button")).toBeEnabled();
    await page.getByTestId("policy-edit-submit-button").click();

    await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
    const proposalPathname = new URL(page.url()).pathname;
    expect(proposalPathname).toMatch(/^\/proposals\/prp_[0-9a-f]{32}$/);
    const proposalID = proposalPathname.slice("/proposals/".length);
    await expect(page.getByTestId("proposal")).toContainText("policy.change");
    await expect(page.getByTestId("proposal-digest")).toContainText(/^[A-Za-z0-9_-]{43}$/);
    await expectScreenFits(page, {
      screen: "proposal from policy editor",
      loaded: page.getByTestId("proposal-approve-button"),
    });
    await page.getByTestId("proposal-approve-button").click();
    await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.getByTestId("proposal-quorum")).toContainText("satisfied");
    await expect(page.getByTestId("proposal-approve-button")).toHaveCount(0);
    await expectScreenFits(page, {
      screen: "applied proposal",
      loaded: page.getByTestId("proposal"),
    });

    // The updated policy view shows the new hash and the edited repositories.
    await page.goto(appOrigin() + "/policy", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("policy")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("policy-repos")).toContainText("local/staging");
    await openTechnicalDetails(page);
    const updatedHash = (await page.getByTestId("policy-hash").innerText()).trim();
    expect(updatedHash).toMatch(/^[0-9a-f]{64}$/);
    expect(updatedHash).not.toBe(baseHash);
    await expect(page.getByTestId("policy-proposals-table")).toBeVisible({ timeout: 15_000 });
    await expect(
      page.getByTestId("policy-proposals-table").locator(`a[href="/proposals/${proposalID}"]`),
    ).toHaveCount(1);
    await expectScreenFits(page, {
      screen: "policy after edit",
      loaded: page.getByTestId("policy-proposals-table"),
    });
  } finally {
    await alice.close();
  }
});
