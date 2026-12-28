import { test, expect } from "playwright/test";

import { getBootstrapInvite } from "./support/control";
import {
  newHuman,
  preflightUI,
} from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(180_000);

// S-259-10: wrong code, wrong GitHub account then the right one, reload at
// each step, a clean address bar for every fragment (N5), and 24 hours in
// words on the approval page and after applying.
test("S-259-10 setup errors, reloads and the 24-hour choice", async ({ browser }) => {
  await preflightUI();
  const alice = await newHuman(browser);
  try {
    const page = alice.page;
    const boot = await getBootstrapInvite();
    const setupURL = new URL(boot.invite_url);

    // Wrong code (fixed dummy): N6 copy tells the first admin to rerun the
    // server command, not to ask an admin.
    await page.goto(setupURL.origin + "/create-organization", {
      waitUntil: "domcontentloaded",
    });
    await page.getByTestId("create-org-code-input").fill("AAAA-BBBB-CCCC-DDDD-EEEE");
    await page.getByTestId("create-org-code-submit").click();
    const error = page.getByTestId("create-org-error");
    await expect(error).toBeVisible({ timeout: 15_000 });
    await expect(error).toContainText("That code isn't valid");
    await expect(error).toContainText("mc init keys");
    expect(new URL(page.url()).hash).toBe("");
    expect(new URL(page.url()).search).toBe("");

    // Malformed link fragments are stripped (N5) and never stay in the bar.
    await page.goto(setupURL.origin + "/create-organization#code=short", {
      waitUntil: "domcontentloaded",
    });
    await expect(page).toHaveURL(setupURL.origin + "/create-organization", {
      timeout: 15_000,
    });
    await expect(page.getByTestId("create-org-error")).toContainText(
      "This setup link is incomplete",
    );
    await page.goto(setupURL.origin + "/create-organization#token=short", {
      waitUntil: "domcontentloaded",
    });
    await expect(page).toHaveURL(setupURL.origin + "/create-organization", {
      timeout: 15_000,
    });
    await expect(page.getByTestId("create-org-error")).toContainText(
      "This setup link is incomplete",
    );

    // Valid link fills the code, confirms the org, and cleans the bar at once.
    await page.goto(setupURL.toString(), { waitUntil: "domcontentloaded" });
    const confirm = page.getByTestId("create-org-confirm");
    await expect(confirm).toBeVisible({ timeout: 15_000 });
    await expect(confirm).toContainText("This gate will protect");
    await expect(confirm).toContainText("local");
    await expect(page).toHaveURL(setupURL.origin + "/create-organization");
    expect(new URL(page.url()).hash).toBe("");

    // Reload on the confirm step keeps the code (sessionStorage) and the page.
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(confirm).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("enroll-github-button")).toBeVisible();
    expect(new URL(page.url()).hash).toBe("");

    // Wrong GitHub account (bob) is refused without naming the expected login;
    // the code stays usable.
    await page.getByTestId("enroll-github-button").click();
    await page.locator('button[name="login"][value="bob"]').click();
    const wrongError = page.getByTestId("create-org-error");
    await expect(wrongError).toBeVisible({ timeout: 15_000 });
    await expect(wrongError).toContainText(
      "This setup code was made for a different GitHub account",
    );
    await expect(wrongError).not.toContainText("alice");
    expect(new URL(page.url()).pathname).toBe("/create-organization");
    expect(new URL(page.url()).search).toBe("");
    expect(new URL(page.url()).hash).toBe("");

    // Reload at the wrong-account step still shows the GitHub step.
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("enroll-github-button")).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.getByTestId("create-org-error")).toHaveCount(0);

    // Switch accounts on GitHub (ghfake remembers bob in its browser cookie
    // until that cookie is cleared or the picker is forced), then try again as
    // alice. Reload on the key step: redeem succeeds first with the stored
    // code and the GitHub-done marker.
    await page.context().clearCookies();
    await page.getByTestId("enroll-github-button").click();
    await page.locator('button[name="login"][value="alice"]').click();
    const createKey = page.getByTestId("enroll-create-key-button");
    await expect(createKey).toBeVisible({ timeout: 15_000 });
    expect(new URL(page.url()).pathname).toBe("/create-organization");
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(createKey).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("enroll-github-button")).toHaveCount(0);

    await createKey.click();
    await expect(page.getByTestId("enroll-success")).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("enroll-sign-in-link").click();
    await expect(page.getByTestId("signed-in-user")).toContainText("alice", {
      timeout: 15_000,
    });
    await expect(page.getByTestId("setup")).toBeVisible({ timeout: 15_000 });
    expect(new URL(page.url()).pathname).toBe("/setup");
    await expectScreenFits(page, {
      screen: "setup before a repo",
      loaded: page.getByTestId("setup"),
    });

    // Step 4: connect the repo, choose 24 hours, keep working alone off.
    await page.getByTestId("setup-repo-input").fill("app");
    await page.getByTestId("setup-repo-check-button").click();
    await expect(page.getByTestId("setup-repo-results")).toBeVisible({
      timeout: 15_000,
    });
    await expectScreenFits(page, {
      screen: "setup with a repo listed",
      loaded: page.getByTestId("setup-repo-results"),
    });
    await expect(page.getByTestId("setup-continue-button")).toBeEnabled({
      timeout: 15_000,
    });
    await page.getByTestId("setup-continue-button").click();
    await page.getByTestId("setup-wait-24h").check();
    await expect(page.getByTestId("setup-own-prs")).not.toBeChecked();
    const summary = page.getByTestId("setup-summary");
    await expect(summary).toContainText("24 hours");
    await expect(summary).toContainText("I work alone: off");
    await page.getByTestId("setup-review-sign-button").click();

    await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
    const approvalSummary = page.getByTestId("proposal-starter-summary");
    await expect(approvalSummary).toBeVisible({ timeout: 15_000 });
    await expect(approvalSummary).toContainText("24 hours");
    await expect(approvalSummary).toContainText("I work alone: off");
    await expectScreenFits(page, {
      screen: "setup starter proposal",
      loaded: page.getByTestId("proposal-approve-button"),
    });
    await page.getByTestId("proposal-approve-button").click();
    await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible({
      timeout: 15_000,
    });
    // 24 hours is still in words after applying.
    await expect(approvalSummary).toContainText("24 hours");
    await expectScreenFits(page, {
      screen: "applied setup starter proposal",
      loaded: page.getByTestId("proposal"),
    });
    const next = page.getByRole("link", { name: "Next: require the check on GitHub" });
    await expect(next).toBeVisible({ timeout: 15_000 });
    await next.click();
    await expect(page.getByTestId("setup")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("setup-enforce-status")).toContainText(
      /Not enforcing yet|The check is required on GitHub/,
      { timeout: 15_000 },
    );
    await expectScreenFits(page, {
      screen: "setup after applying",
      loaded: page.getByTestId("setup"),
    });
    await page.goto(setupURL.origin + "/policy", { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("policy")).toContainText("24 hours", {
      timeout: 15_000,
    });
    await expectScreenFits(page, {
      screen: "policy",
      loaded: page.getByTestId("policy"),
    });
  } finally {
    await alice.close();
  }
});
