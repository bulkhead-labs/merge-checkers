import { expect, test } from "playwright/test";
import type { Page } from "playwright";
import path from "node:path";

import { newHuman, preflightUI, appOrigin } from "./support/ui";
import { restartPlay, waitPlayField, waitPlayStage } from "./support/control";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(270_000);

const ORG = "acme";
const REPO = "storefront";

async function screenshot(page: Page, name: string): Promise<void> {
  const dir = path.resolve(process.cwd(), "../../.mc/e2e-artifacts/s123-play");
  await page.screenshot({ path: path.join(dir, name), fullPage: true });
}

test("S-260-1 mc play follows the person through demo steps 1 to 9", async ({ browser }) => {
  await preflightUI();
  const alice = await newHuman(browser, {
    backupEligible: true,
    backupState: true,
    deviceScaleFactor: 2,
  });
  try {
    const page = alice.page;
    await page.setViewportSize({ width: 1280, height: 800 });

    let prsPage: Page | undefined;
    let holdsPage: Page | undefined;

    await test.step("1. alice opens the setup link and confirms the org acme", async () => {
      const inviteURL = await waitPlayField("invite_url");
      await page.goto(inviteURL, { waitUntil: "domcontentloaded" });
      const confirm = page.getByTestId("create-org-confirm");
      await expect(confirm).toBeVisible({ timeout: 15_000 });
      await expect(confirm).toContainText("acme");
    });

    await test.step("2. she signs in to GitHub and creates a passkey", async () => {
      await page.getByTestId("enroll-github-button").click();
      const persona = page.locator('button[name="login"][value="alice"]');
      await expect(persona).toBeVisible({ timeout: 15_000 });
      await persona.click();
      const createKey = page.getByTestId("enroll-create-key-button");
      await expect(createKey).toBeVisible({ timeout: 15_000 });
      await createKey.click();
      const success = page.getByTestId("enroll-success");
      await expect(success).toBeVisible({ timeout: 15_000 });
      await expect(success).toContainText("Synced passkey");
      await page.getByTestId("enroll-sign-in-link").click();
      await expect(page.getByTestId("signed-in-user")).toContainText("alice", {
        timeout: 15_000,
      });
      await expect(page.getByTestId("setup")).toBeVisible({ timeout: 15_000 });
    });

    // Two extra tabs stay open before the starter rules are signed so the PR
    // lists can fill in live, without a reload, after signing.
    prsPage = await alice.context.newPage();
    holdsPage = await alice.context.newPage();
    await prsPage.goto(appOrigin() + "/prs", { waitUntil: "domcontentloaded" });
    await expect(prsPage.getByTestId("prs")).toBeVisible({ timeout: 15_000 });
    await holdsPage.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
    await expect(holdsPage.getByTestId("holds")).toBeVisible({ timeout: 15_000 });
    let prsNavigations = 0;
    let holdsNavigations = 0;
    prsPage.on("framenavigated", (frame) => {
      if (frame === prsPage!.mainFrame()) prsNavigations += 1;
    });
    holdsPage.on("framenavigated", (frame) => {
      if (frame === holdsPage!.mainFrame()) holdsNavigations += 1;
    });

    await test.step("3. on setup she types storefront and the live checks confirm the App", async () => {
      await expect(page.getByTestId("setup")).toBeVisible({ timeout: 15_000 });
      await expectScreenFits(page, {
        screen: "setup before a repo",
        loaded: page.getByTestId("setup"),
      });
      await page.getByTestId("setup-repo-input").fill(REPO);
      await page.getByTestId("setup-repo-check-button").click();
      const results = page.getByTestId("setup-repo-results");
      await expect(results).toBeVisible({ timeout: 15_000 });
      await expect(results).toContainText(`${ORG}/${REPO}`);
      await expect(page.getByTestId("setup-continue-button")).toBeEnabled({
        timeout: 15_000,
      });
      await screenshot(page, "01-setup-repo-checked.png");
      await page.getByTestId("setup-continue-button").click();
      await expect(page.getByTestId("setup-wait-none")).toBeChecked();
      await expect(page.getByTestId("setup-summary")).toContainText(`${ORG}/${REPO}`);
    });

    await test.step("4. she reviews and signs the starter rules with her key", async () => {
      await page.getByTestId("setup-review-sign-button").click();
      await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
      expect(new URL(page.url()).pathname).toMatch(/^\/proposals\/prp_[0-9a-f]{32}$/);
      const summary = page.getByTestId("proposal-starter-summary");
      await expect(summary).toBeVisible({ timeout: 15_000 });
      await expect(summary).toContainText(`${ORG}/${REPO}`);
      const approve = page.getByTestId("proposal-approve-button");
      await expect(approve).toBeEnabled({ timeout: 15_000 });
      await expectScreenFits(page, {
        screen: "starter rules proposal",
        loaded: page.getByTestId("proposal"),
      });
      await screenshot(page, "02-starter-rules-proposal.png");
      await approve.click();
      await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible({
        timeout: 15_000,
      });
      // The Setup screen shows the required-check status once a repo is gated.
      await page.goto(appOrigin() + "/setup", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("setup-enforce-status")).toContainText(
        "The check is required on GitHub",
        { timeout: 20_000 },
      );
    });

    await test.step("5. two PRs from bob appear in the open tabs without a reload", async () => {
      const pr1Link = `/prs/${ORG}/${REPO}/1`;
      const pr2Link = `/prs/${ORG}/${REPO}/2`;
      await expect(
        prsPage!.getByTestId("prs-table").locator(`a[href="${pr1Link}"]`).first(),
      ).toBeVisible({ timeout: 30_000 });
      await expect(
        prsPage!.getByTestId("prs-table").locator(`a[href="${pr2Link}"]`).first(),
      ).toBeVisible({ timeout: 15_000 });
      await expect(
        holdsPage!.getByTestId("holds-table").locator(`a[href="${pr1Link}"]`).first(),
      ).toBeVisible({ timeout: 30_000 });
      await expect(
        holdsPage!.getByTestId("holds-table").locator(`a[href="${pr2Link}"]`),
      ).toHaveCount(0);
      expect(prsNavigations).toBe(0);
      expect(holdsNavigations).toBe(0);
      await expectScreenFits(prsPage!, {
        screen: "pull requests live",
        loaded: prsPage!.getByTestId("prs-table"),
      });
      await expectScreenFits(holdsPage!, {
        screen: "holds live",
        loaded: holdsPage!.getByTestId("holds-table"),
      });
    });

    await test.step("6. mc play tries to merge the held PR and GitHub refuses", async () => {
      await waitPlayStage("merge_refused");
      // Restart mc play at merge_refused with alice's tabs open. This also
      // exercises ending open event streams quickly on shutdown.
      await restartPlay();
      await waitPlayStage("merge_refused");
    });

    await test.step("7. she releases PR #1 with her key and mc play merges it", async () => {
      await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("holds-table")).toBeVisible({ timeout: 15_000 });
      const link = page
        .getByTestId("holds-table")
        .locator(`a[href="/prs/${ORG}/${REPO}/1"]`)
        .first();
      await expect(link).toBeVisible({ timeout: 15_000 });
      await link.click();
      await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
      expect(new URL(page.url()).pathname).toBe(`/prs/${ORG}/${REPO}/1`);
      await expect(page.getByTestId("pr-held-reasons")).toBeVisible({ timeout: 15_000 });
      await expectScreenFits(page, {
        screen: "held pr detail",
        loaded: page.getByTestId("pr-detail"),
      });
      await screenshot(page, "03-held-pr-detail.png");
      const start = page.getByTestId("release-start-button");
      await expect(start).toBeVisible({ timeout: 15_000 });
      await start.click();
      await expect(page.getByTestId("release-request")).toBeVisible({ timeout: 15_000 });
      expect(new URL(page.url()).pathname).toMatch(/^\/release-requests\/rrq_[0-9a-f]{32}$/);
      await expect(page.getByTestId("release-quorum")).toContainText("not yet satisfied", {
        timeout: 15_000,
      });
      const releaseApprove = page.getByTestId("release-approve-button");
      await expect(releaseApprove).toBeEnabled({ timeout: 15_000 });
      await expectScreenFits(page, {
        screen: "release request",
        loaded: page.getByTestId("release-request"),
      });
      await releaseApprove.click();
      await expect(page.getByText("Release complete:")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("release-quorum")).toContainText(
        "1 / 1 people approved · satisfied",
      );
      await screenshot(page, "04-release-complete.png");
      await waitPlayStage("pr1_merged");
      await page.goto(appOrigin() + `/prs/${ORG}/${REPO}/1`, {
        waitUntil: "domcontentloaded",
      });
      await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("release-start-button")).toHaveCount(0);
      await screenshot(page, "05-released-pr-detail.png");
    });

    await test.step("8. needs you shows the AI review check change and she signs it", async () => {
      await waitPlayStage("ai_proposed");
      await page.goto(appOrigin() + "/", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("overview")).toBeVisible({ timeout: 15_000 });
      const needs = page.getByTestId("overview-needs");
      const proposalLink = needs.locator('a[href^="/proposals/"]').first();
      await expect(proposalLink).toBeVisible({ timeout: 20_000 });
      await expectScreenFits(page, {
        screen: "overview with AI review check change",
        loaded: page.getByTestId("overview"),
      });
      await proposalLink.click();
      await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
      expect(new URL(page.url()).pathname).toMatch(/^\/proposals\/prp_[0-9a-f]{32}$/);
      await expect(page.getByTestId("proposal-diff")).toContainText("first-check", {
        timeout: 15_000,
      });
      await expect(page.getByTestId("proposal-egress-callout")).toBeVisible({
        timeout: 15_000,
      });
      const approve = page.getByTestId("proposal-approve-button");
      await expect(approve).toBeEnabled({ timeout: 15_000 });
      await expectScreenFits(page, {
        screen: "AI review check proposal",
        loaded: page.getByTestId("proposal"),
      });
      await screenshot(page, "06-ai-review-check-proposal.png");
      await approve.click();
      await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible({
        timeout: 15_000,
      });
      await waitPlayStage("ai_applied");
    });

    await test.step("9. PR #3 is held by the AI check with its finding; nobody releases it", async () => {
      await waitPlayStage("pr3_settled");
      await page.goto(appOrigin() + `/prs/${ORG}/${REPO}/3`, {
        waitUntil: "domcontentloaded",
      });
      await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
      const heldReasons = page.getByTestId("pr-held-reasons");
      await expect(heldReasons).toBeVisible({ timeout: 15_000 });
      await expect(heldReasons).toContainText("AI check", { timeout: 15_000 });
      await expect(heldReasons).toContainText("src/auth/login.ts", { timeout: 15_000 });
      const findingLine = page
        .getByTestId("pr-diff")
        .locator("[data-finding-index]")
        .first();
      await expect(findingLine).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("release-start-button")).toBeVisible({
        timeout: 15_000,
      });
      await expectScreenFits(page, {
        screen: "login pr held by AI check",
        loaded: page.getByTestId("pr-detail"),
      });
      await screenshot(page, "07-login-pr-held.png");
    });
  } finally {
    await alice.close();
  }
});
