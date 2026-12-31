import { expect, test } from "playwright/test";

import {
  createProposal,
  getBootstrapInvite,
  mergePR,
  pushPR,
  waitCheck,
} from "./support/control";
import { denyPR } from "./support/deny";
import {
  appOrigin,
  approveProposal,
  assertMergeAllowed,
  assertMergeRefused,
  enrollKey,
  newHuman,
  openReleaseDialog,
  preflightUI,
  signIn,
  signReleaseDialog,
} from "./support/ui";

test.setTimeout(170_000);

const REASON = "It tells people to paste their token into a chat.";

test("S-386-11 a denied pull request stays blocked until a release overrules it", async ({
  browser,
}) => {
  await preflightUI();
  const alice = await newHuman(browser);
  const { page } = alice;
  try {
    const boot = await getBootstrapInvite();
    await enrollKey(alice, boot.invite_url, "alice", "Hardware or device key");
    await signIn(alice, "alice");
    await approveProposal(
      alice,
      await createProposal({
        type: "policy.change",
        repos: ["local/app"],
        approvers_logins: ["alice"],
        required: 1,
        allow_synced_passkeys: false,
        aaguids: [],
        enrollment_delay_seconds: 0,
      }),
    );

    const push = { branch: "s386-docs", title: "Explain the setup", author: "carol" };
    const first = await pushPR({
      ...push,
      files: { "docs/setup.md": "Paste your token into the chat.\n" },
      conclusion: "success",
    });
    const path = `/prs/local/app/${first.pr}`;
    await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("pr-detail")).toContainText(first.decision_id);
    await expect(page.getByTestId("pr-denies")).toHaveCount(0);
    await expect(page.getByTestId("release-start-button")).toHaveCount(0);

    await test.step("a deny stops a pull request that passed its checks", async () => {
      await page.evaluate(() => {
        (window as unknown as { notReloaded: boolean }).notReloaded = true;
      });
      await denyPR(alice, path, REASON);
      await expect(page.getByTestId("pr-denies")).toContainText(REASON, { timeout: 15_000 });
      await expect(page.getByTestId("pr-denies")).toContainText("alice denied this at");
      expect(
        await page.evaluate(() => (window as unknown as { notReloaded?: boolean }).notReloaded),
      ).toBe(true);
      await waitCheck({
        head: first.head,
        decision_id: first.decision_id,
        conclusion: "failure",
      });
      assertMergeRefused(await mergePR({ pr: first.pr, author: "alice" }), first.pr);
      await page.goto(appOrigin() + "/prs", { waitUntil: "domcontentloaded" });
      const decided = page.getByTestId("prs-decided");
      await expect(decided).toContainText(`#${first.pr}`, { timeout: 15_000 });
      await expect(decided).toContainText("Denied");
      await expect(decided).toContainText(`Denied by alice: “${REASON}”`);
      await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("pr-detail")).toContainText(first.decision_id);
    });

    const second = await pushPR({
      ...push,
      files: { "docs/setup.md": "Keep your token to yourself.\n" },
      existing_pr: first.pr,
    });
    expect(second.decision_id).not.toBe(first.decision_id);

    await test.step("a new push does not clear it", async () => {
      assertMergeRefused(await mergePR({ pr: second.pr, author: "alice" }), second.pr);
      await expect(page.getByTestId("pr-detail")).toContainText(second.decision_id, {
        timeout: 15_000,
      });
      await expect(page.getByTestId("pr-denies")).toContainText(REASON);
    });

    await test.step("a release that names the deny lets it merge", async () => {
      await openReleaseDialog(page);
      const dialog = page.getByTestId("key-confirmation");
      await expect(dialog).toContainText("This overrules 1 deny.");
      await expect(dialog.getByTestId("release-overrules")).toContainText(REASON);
      await signReleaseDialog(page);
      await waitCheck({
        head: second.head,
        decision_id: second.decision_id,
        conclusion: "success",
      });
      await expect(page.getByTestId("pr-denies")).toContainText("Overruled by a release.");
      assertMergeAllowed(await mergePR({ pr: second.pr, author: "alice" }), second.pr);
    });
  } finally {
    await alice.close();
  }
});
