import { test, expect } from "playwright/test";

import {
  createProposal,
  getBootstrapInvite,
} from "./support/control";
import {
  approveProposal,
  createEnrollmentInvite,
  enrollKey,
  newHuman,
  preflightUI,
  signIn,
} from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(180_000);

// T1: with a hardware-only policy, an invite refuses a synced passkey with the
// "This key type isn't accepted" state, and the same invite then accepts a
// hardware key.
test("S-259-T1 key type refused then same invite accepts a hardware key", async ({
  browser,
}) => {
  await preflightUI();
  const hardware = await newHuman(browser);
  const passkey = await newHuman(browser, {
    backupEligible: true,
    backupState: true,
  });
  const secondHardware = await newHuman(browser);
  try {
    const boot = await getBootstrapInvite();
    await enrollKey(hardware, boot.invite_url, "alice", "Hardware or device key");
    await signIn(hardware, "alice");

    const hardwareOnly = await createProposal({
      type: "policy.change",
      repos: ["local/app"],
      approvers_logins: ["alice"],
      required: 1,
      allow_synced_passkeys: false,
      aaguids: [],
      enrollment_delay_seconds: 0,
    });
    await approveProposal(hardware, hardwareOnly);
    await expectScreenFits(hardware.page, {
      screen: "applied hardware-only policy",
      loaded: hardware.page.getByTestId("proposal"),
    });

    const enrollProposal = await createProposal({
      type: "key.enroll",
      person_login: "alice",
    });
    await approveProposal(hardware, enrollProposal);
    const inviteURL = await createEnrollmentInvite(hardware, enrollProposal);
    await expectScreenFits(hardware.page, {
      screen: "key enroll invite panel",
      loaded: hardware.page.getByTestId("proposal-invite-panel"),
    });

    // Synced passkey refused; the invite stays usable.
    const syncedPage = passkey.page;
    await syncedPage.goto(inviteURL, { waitUntil: "domcontentloaded" });
    await expect(syncedPage.getByTestId("enroll-github-button")).toBeVisible({
      timeout: 15_000,
    });
    await syncedPage.getByTestId("enroll-github-button").click();
    await syncedPage.locator('button[name="login"][value="alice"]').click();
    const syncedCreate = syncedPage.getByTestId("enroll-create-key-button");
    await expect(syncedCreate).toBeVisible({ timeout: 15_000 });
    await syncedCreate.click();
    await expect(syncedPage.getByText("This key type isn't accepted")).toBeVisible({
      timeout: 15_000,
    });
    await expect(syncedPage.getByTestId("enroll-invalid")).toHaveCount(0);
    await expect(syncedPage.getByText(/doesn't allow synced passkeys/i)).toBeVisible();
    await expect(syncedPage.getByTestId("enroll-success")).toHaveCount(0);

    // The same invite works with a hardware key in another browser.
    const hwPage = secondHardware.page;
    await hwPage.goto(inviteURL, { waitUntil: "domcontentloaded" });
    await expect(hwPage.getByTestId("enroll-github-button")).toBeVisible({
      timeout: 15_000,
    });
    await hwPage.getByTestId("enroll-github-button").click();
    await hwPage.locator('button[name="login"][value="alice"]').click();
    const hwCreate = hwPage.getByTestId("enroll-create-key-button");
    await expect(hwCreate).toBeVisible({ timeout: 15_000 });
    await hwCreate.click();
    const success = hwPage.getByTestId("enroll-success");
    await expect(success).toBeVisible({ timeout: 15_000 });
    await expect(success).toContainText("Hardware or device key");
  } finally {
    await passkey.close();
    await secondHardware.close();
    await hardware.close();
  }
});
