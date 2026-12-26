import { test, expect } from "playwright/test";

import { createProposal, getBootstrapInvite } from "./support/control";
import {
  appOrigin,
  enrollKey,
  newHuman,
  preflightUI,
  signIn,
} from "./support/ui";

test.setTimeout(120_000);

// S-195-15: a loosening policy change shows its diff and red callout on the
// approval screen, keeps Approve enabled (no default waiting period), and
// applies at once when quorum is met.
test("S-195-15 policy diff loosening shows callout and applies at once", async ({
  browser,
}) => {
  await preflightUI();
  const alice = await newHuman(browser);
  try {
    const boot = await getBootstrapInvite();
    await enrollKey(alice, boot.invite_url, "alice", "Hardware or device key");
    await signIn(alice, "alice");

    const proposal = await createProposal({
      type: "policy.change",
      approvers_logins: ["alice"],
      required: 1,
      allow_synced_passkeys: true,
      aaguids: [],
      enrollment_delay_seconds: 0,
    });
    expect(proposal.action.action).toBe("policy.change");
    expect(proposal.effect.kind).toBe("loosening");
    expect(proposal.effect.waits).toBe(false);
    expect(proposal.effect.delay_seconds).toBe(0);
    expect(proposal.policy_diff?.changes.length ?? 0).toBeGreaterThan(0);
    expect(
      proposal.policy_diff!.changes.some(
        (change) =>
          change.path === "release.allow_synced_passkeys" &&
          change.effect === "loosening",
      ),
    ).toBe(true);

    const page = alice.page;
    await page.goto(appOrigin() + proposal.approve_url, {
      waitUntil: "domcontentloaded",
    });
    await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("proposal-diff")).toBeVisible();
    await expect(page.getByTestId("proposal-changes")).toContainText(
      "May loosen the gate",
    );
    await expect(page.getByTestId("proposal-changes")).toContainText(
      "release.allow_synced_passkeys",
    );
    await expect(page.getByTestId("proposal-effect")).toContainText(
      "May loosen the gate:",
    );
    await expect(page.getByTestId("proposal-effect")).toContainText(
      "Applies as soon as enough admins approve.",
    );
    const callout = page.getByTestId("proposal-loosening-callout");
    await expect(callout).toBeVisible();
    await expect(callout).toContainText("May loosen the gate:");

    // Riskiness never disables Approve and no extra acknowledgement exists.
    const approve = page.getByTestId("proposal-approve-button");
    await expect(approve).toBeEnabled();
    await expect(page.getByTestId("proposal-approve-blocked")).toHaveCount(0);
    await expect(page.getByTestId("proposal-retry-button")).toHaveCount(0);
    await approve.click();
    await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.getByTestId("proposal-quorum")).toContainText("satisfied");
  } finally {
    await alice.close();
  }
});
