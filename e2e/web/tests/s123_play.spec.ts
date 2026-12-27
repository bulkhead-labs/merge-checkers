import { expect, test } from "playwright/test";
import type { Page } from "playwright";
import path from "node:path";

import { enrollKey, newHuman, preflightUI, appOrigin, signInOnPath } from "./support/ui";
import { restartPlay, waitPlayField } from "./support/control";

test.setTimeout(240_000);

async function screenshot(page: Page, name: string): Promise<void> {
  const dir = path.resolve(process.cwd(), "../../.mc/e2e-artifacts/s123-play");
  await page.screenshot({ path: path.join(dir, name), fullPage: true });
}

test("S-123-3 mc play click-through with real UI and virtual authenticator", async ({ browser }) => {
  await preflightUI();
  const alice = await newHuman(browser, { deviceScaleFactor: 2 });
  try {
    const page = alice.page;
    const inviteURL = await waitPlayField("invite_url");
    await enrollKey(alice, inviteURL, "alice", "Hardware or device key");

    const proposalURL = await waitPlayField("proposal_url");

    // Mid-flow resume: mc play has saved the proposal_created stage and is
    // waiting for the human approval. Ask the harness to stop it and resume on
    // the same stack, then keep using the same browser/authenticator.
    await restartPlay();
    const proposalURLAfterResume = await waitPlayField("proposal_url");
    expect(new URL(proposalURLAfterResume).pathname).toBe(new URL(proposalURL).pathname);

    // Nobody is signed in yet here, so the shared sign-in helper can wait for
    // the button and click it (#252).
    await signInOnPath(alice, new URL(proposalURL).pathname, "alice");
    await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
    const digest = await page.getByTestId("proposal-digest").innerText();
    expect(digest).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const display = await page.getByTestId("proposal-display").innerText();
    expect(display).toContain('action: "policy.change"');
    expect(display).toContain('org: "local"');
    await expect(page.getByTestId("proposal")).toContainText("policy_hash");
    await expect(page.getByTestId("proposal-quorum")).toContainText("not yet satisfied");
    await screenshot(page, "01-proposal-pending.png");
    await page.getByTestId("proposal-approve-button").click();
    await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.getByTestId("proposal-quorum")).toContainText("satisfied");
    await screenshot(page, "02-proposal-applied.png");

    await page.goto(appOrigin() + "/keys", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("keys-table")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("keys-table")).toContainText("Hardware or device key");
    await expect(page.getByTestId("keys-table")).toContainText("Usable now");

    const releaseURL = await waitPlayField("release_url", 150_000);
    await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("holds-table")).toBeVisible({ timeout: 15_000 });
    const holdLink = page
      .getByTestId("holds-table")
      .locator("a")
      .filter({ hasText: /#1\b/ })
      .first();
    await expect(holdLink).toBeVisible({ timeout: 15_000 });
    await holdLink.click();
    await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
    expect(new URL(page.url()).pathname).toBe("/prs/local/app/1");
    await expect(page.getByTestId("pr-diff")).toContainText(".github/workflows/ci.yml");
    const verdicts = page.getByTestId("pr-verdicts");
    await expect(verdicts).toContainText("ci-workflow-edits");
    await expect(verdicts).toContainText("deny");
    await expect(verdicts).toContainText("first-check");
    await expect(verdicts).toContainText("pass");
    await screenshot(page, "03-pr-detail-held.png");

    // Starting release from PR detail returns the same open request that mc
    // play created and printed.
    const releasePath = new URL(releaseURL).pathname;
    await page.getByTestId("release-start-button").click();
    await expect(page.getByTestId("release-request")).toBeVisible({ timeout: 15_000 });
    expect(new URL(page.url()).pathname).toBe(releasePath);
    await expect(page.getByTestId("release-quorum")).toContainText("not yet satisfied");
    await page.getByTestId("release-approve-button").click();
    await expect(page.getByText("Release complete:")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("release-quorum")).toContainText("satisfied");
    await screenshot(page, "04-release-complete.png");

    // PR #1 now passes by release (status stays held with passes=true) and
    // can no longer be started again.
    await page.goto(appOrigin() + "/prs/local/app/1", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("pr-detail")).toContainText("passes");
    await expect(page.getByTestId("release-start-button")).toHaveCount(0);
    await screenshot(page, "05-released-pr-detail.png");

    // The clean docs PR #2 stays approved with both checks passing.
    await page.goto(appOrigin() + "/prs/local/app/2", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("pr-verdicts")).toContainText("ci-workflow-edits");
    await expect(page.getByTestId("pr-verdicts")).toContainText("first-check");
    await expect(page.getByTestId("pr-detail")).toContainText("approved");
    await screenshot(page, "06-clean-pr-approved.png");

    // PR #1 was released, so it left Needs release (/holds); All (/prs) shows
    // it as Released, and the approved clean PR #2 is not on /holds either.
    await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("holds")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("holds-table")).toHaveCount(0);
    await page.goto(appOrigin() + "/prs", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("prs-table")).toContainText("#1", { timeout: 15_000 });
    await expect(page.getByTestId("prs-table")).toContainText("released");
    await expect(page.getByTestId("prs-table")).toContainText("#2");

    // mc play observes the release, decision flip and signer success, then
    // prints its ready line and stays running.
    await waitPlayField("done", 120_000);
  } finally {
    await alice.close();
  }
});
