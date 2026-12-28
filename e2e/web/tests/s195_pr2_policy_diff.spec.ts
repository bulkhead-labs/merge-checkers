import { test, expect } from "playwright/test";

import { createProposal, getBootstrapInvite } from "./support/control";
import {
  appOrigin,
  approveProposal,
  enrollKey,
  newHuman,
  preflightUI,
  signIn,
} from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(120_000);

// S-195-15: a loosening policy change shows its diff and red callout on the
// approval screen, keeps Approve enabled (no default waiting period), and
// applies at once when quorum is met. New installs already allow synced
// passkeys, so the test first signs a hardware-only policy and then loosens it.
test("S-195-15 policy diff loosening shows callout and applies at once", async ({
  browser,
}) => {
  await preflightUI();
  const alice = await newHuman(browser);
  try {
    const boot = await getBootstrapInvite();
    await enrollKey(alice, boot.invite_url, "alice", "Hardware or device key");
    await signIn(alice, "alice");

    const hardwareOnly = await createProposal({
      type: "policy.change",
      allow_synced_passkeys: false,
    });
    expect(hardwareOnly.effect.kind).toBe("tightening");
    expect(
      hardwareOnly.policy_diff!.changes.some(
        (change) =>
          change.path === "release.allow_synced_passkeys" &&
          change.effect === "tightening",
      ),
    ).toBe(true);
    await approveProposal(alice, hardwareOnly);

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
    await expectScreenFits(page, {
      screen: "loosening proposal",
      loaded: page.getByTestId("proposal-diff"),
    });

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
    await expectScreenFits(page, {
      screen: "applied loosening proposal",
      loaded: page.getByTestId("proposal"),
    });

    // A padded proposal drops changes past the 200-change cap. Any dropped
    // change must require and show the full old/new policies before Approve,
    // and an added rule check's class weight is visible, even while the
    // proposal itself is tightening/neutral rather than loosening.
    const padded = await createProposal({
      type: "policy.change",
      pad_advisory_checks: 70,
    });
    expect(padded.action.action).toBe("policy.change");
    expect(padded.policy_diff?.changes.length ?? 0).toBeLessThanOrEqual(200);
    expect(padded.policy_diff?.total_changes ?? 0).toBeGreaterThan(200);
    const omitted = padded.policy_diff?.omitted;
    expect(
      (omitted?.loosening ?? 0) + (omitted?.tightening ?? 0) + (omitted?.neutral ?? 0),
    ).toBeGreaterThan(0);
    expect(
      padded.policy_diff!.changes.some(
        (change) =>
          change.path === "checks.pad-000.class_weights.privileged" &&
          change.after === "977",
      ),
    ).toBe(true);

    let failPolicy = true;
    await page.route("**/v1/proposals/*/policy", async (route) => {
      if (failPolicy) {
        await route.abort();
      } else {
        await route.continue();
      }
    });
    try {
      await page.goto(appOrigin() + padded.approve_url, {
        waitUntil: "domcontentloaded",
      });
      await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("proposal-full-text")).toBeVisible();
      await expect(page.getByTestId("proposal-approve-blocked")).toBeVisible();
      const blockedApprove = page.getByTestId("proposal-approve-button");
      await expect(blockedApprove).toBeDisabled();
      await expect(page.getByTestId("proposal-retry-button")).toBeVisible();
      await expectScreenFits(page, {
        screen: "padded proposal with full text",
        loaded: page.getByTestId("proposal-full-text"),
      });

      failPolicy = false;
      await page.getByTestId("proposal-retry-button").click();
      await expect(page.getByTestId("proposal-approve-button")).toBeEnabled({
        timeout: 15_000,
      });
      await expect(page.getByTestId("proposal-retry-button")).toHaveCount(0);
      await expect(page.getByText("Full base policy (old)")).toBeVisible();
      await expect(page.getByText("Full proposed policy (new)")).toBeVisible();
      await expect(page.getByTestId("proposal-changes")).toContainText(
        "checks.pad-000.class_weights.privileged",
      );
      await expect(page.getByTestId("proposal-changes")).toContainText("977");
      await expectScreenFits(page, {
        screen: "padded proposal after retry",
        loaded: page.getByTestId("proposal-approve-button"),
      });
    } finally {
      await page.unroute("**/v1/proposals/*/policy");
    }
  } finally {
    await alice.close();
  }
});
