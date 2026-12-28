import { test, expect } from "playwright/test";

import {
  createRuleset,
  getBootstrapInvite,
  mergePR,
  pushPR,
  waitCheck,
} from "./support/control";
import {
  approveReleaseSuccess,
  assertMergeAllowed,
  newHuman,
  openHeldPR,
  preflightUI,
  startRelease,
} from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(180_000);

// S-259-9: fresh stack (no ruleset) to a released PR entirely in the browser,
// without ever opening the policy editor.
test("S-259-9 fresh stack setup to a released PR without opening the policy editor", async ({
  browser,
}) => {
  await preflightUI();
  const alice = await newHuman(browser, {
    backupEligible: true,
    backupState: true,
  });
  const visited: string[] = [];
  alice.page.on("framenavigated", (frame) => {
    if (frame === alice.page.mainFrame()) {
      visited.push(frame.url());
    }
  });
  try {
    const page = alice.page;
    const boot = await getBootstrapInvite();
    const parsed = new URL(boot.invite_url);
    const code = parsed.hash.replace(/^#code=/, "");

    // Open / on an unclaimed gate, type the setup code, confirm the org.
    await page.goto(parsed.origin + "/", { waitUntil: "domcontentloaded" });
    const codeInput = page.getByTestId("create-org-code-input");
    await expect(codeInput).toBeVisible({ timeout: 15_000 });
    await codeInput.fill(code);
    await page.getByTestId("create-org-code-submit").click();
    const confirm = page.getByTestId("create-org-confirm");
    await expect(confirm).toBeVisible({ timeout: 15_000 });
    await expect(confirm).toContainText("This gate will protect");
    await expect(confirm).toContainText("local");

    // GitHub as alice, then a synced passkey as the first key.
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
    expect(new URL(page.url()).pathname).toBe("/setup");
    await expectScreenFits(page, {
      screen: "setup before a repo",
      loaded: page.getByTestId("setup"),
    });

    // Step 4: connect the repo, keep No wait and working alone off, sign.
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
    await expect(page.getByTestId("setup-wait-none")).toBeChecked();
    await expect(page.getByTestId("setup-own-prs")).not.toBeChecked();
    await expect(page.getByTestId("setup-summary")).toContainText("local/app");
    await page.getByTestId("setup-review-sign-button").click();

    await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
    expect(new URL(page.url()).pathname).toMatch(/^\/proposals\/prp_[0-9a-f]{32}$/);
    const approvalSummary = page.getByTestId("proposal-starter-summary");
    await expect(approvalSummary).toBeVisible({ timeout: 15_000 });
    await expect(approvalSummary).toContainText("No wait");
    await page.getByTestId("proposal-approve-button").click();
    await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible({
      timeout: 15_000,
    });
    await page.getByRole("link", { name: "Next: require the check on GitHub" }).click();
    await expect(page.getByTestId("setup")).toBeVisible({ timeout: 15_000 });

    // Step 5: amber until the ruleset exists, then required and pinned.
    const enforceStatus = page.getByTestId("setup-enforce-status");
    await expect(enforceStatus).toContainText(
      "Not enforcing yet: holds warn but don't block",
      { timeout: 15_000 },
    );
    await expect(page.getByTestId("setup-enforce-command")).toHaveValue(
      "mc enforce --org local local/app",
    );
    await createRuleset();
    await page.getByTestId("setup-enforce-check-button").click();
    await expect(enforceStatus).toContainText("The check is required on GitHub", {
      timeout: 15_000,
    });
    await expect(page.getByTestId("setup-steps").locator('li[data-state="done"]')).toHaveCount(5, {
      timeout: 15_000,
    });

    // A workflow PR is held, released with alice's key, then merges.
    const pr = await pushPR({
      branch: "s259-9-ci",
      files: { ".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n" },
      title: "workflow change after setup",
      author: "carol",
    });
    await openHeldPR(alice, pr);
    await startRelease(alice, pr, 1, 0);
    await approveReleaseSuccess(alice, 1);
    await waitCheck({
      head: pr.head,
      decision_id: pr.decision_id,
      conclusion: "success",
    });
    const merged = await mergePR({ pr: pr.pr, author: "alice" });
    assertMergeAllowed(merged, pr.pr);

    expect(visited.length).toBeGreaterThan(0);
    expect(visited.every((url) => !url.includes("/policy/edit"))).toBe(true);
    expect(new URL(page.url()).pathname).not.toBe("/policy/edit");
  } finally {
    await alice.close();
  }
});
