import { expect as baseExpect, test } from "playwright/test";
import type { Page } from "playwright";
import path from "node:path";

import { newHuman, preflightUI, appOrigin, enrollKey, signIn } from "./support/ui";
import { addPerson, openPeople, personRow, signChange } from "./support/people";
import { restartPlay, waitPlayField, waitPlayStage } from "./support/control";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(270_000);
// Every wait below ends when its condition is true. These bounds only stop a
// hung run, so they do not depend on how fast the machine is.
const WAIT = 60_000;
test.use({ actionTimeout: WAIT, navigationTimeout: WAIT });
const expect = baseExpect.configure({ timeout: WAIT });

const ORG = "acme";
const REPO = "storefront";

// MC_E2E_RELEASE_SHIFT_MS shifts the moment of both release clicks (PR #1 and
// PR #4) to exercise the stream refresh timing. Test code only.
const RELEASE_SHIFT_MS = (() => {
  const raw = process.env.MC_E2E_RELEASE_SHIFT_MS ?? "0";
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 0 || value > 999) {
    throw new Error("MC_E2E_RELEASE_SHIFT_MS must be an integer from 0 to 999");
  }
  return value;
})();

async function screenshot(page: Page, name: string): Promise<void> {
  const dir = path.resolve(process.cwd(), "../../.mc/e2e-artifacts/s123-play");
  await page.screenshot({ path: path.join(dir, name), fullPage: true });
}

// startAndSignRelease drives the release clicks for one held PR on a human's
// page: start the release, wait for the request and quorum, then approve it.
async function startAndSignRelease(page: Page): Promise<void> {
  const start = page.getByTestId("release-start-button");
  await expect(start).toBeVisible();
  await start.click();
  await expect(page.getByTestId("release-request")).toBeVisible();
  expect(new URL(page.url()).pathname).toMatch(/^\/release-requests\/rrq_[0-9a-f]{32}$/);
  await expect(page.getByTestId("release-quorum")).toContainText("not yet satisfied");
  const releaseApprove = page.getByTestId("release-approve-button");
  await expect(releaseApprove).toBeEnabled();
  await expectScreenFits(page, {
    screen: "release request",
    loaded: page.getByTestId("release-request"),
  });
  if (RELEASE_SHIFT_MS > 0) {
    await page.waitForTimeout(RELEASE_SHIFT_MS);
  }
  await releaseApprove.click();
  await expect(page.getByText("Release complete:")).toBeVisible();
  await expect(page.getByTestId("release-quorum")).toContainText(
    "1 / 1 people approved · satisfied",
  );
}

test("S-260-1 mc play follows the person through demo steps 1 to 12", async ({ browser }) => {
  await preflightUI();
  const alice = await newHuman(browser, {
    backupEligible: true,
    backupState: true,
    deviceScaleFactor: 2,
  });
  let carol: Awaited<ReturnType<typeof newHuman>> | undefined;
  try {
    const page = alice.page;
    await page.setViewportSize({ width: 1280, height: 800 });

    let prsPage: Page | undefined;
    let holdsPage: Page | undefined;

    await test.step("1. alice opens the setup link and confirms the org acme", async () => {
      const inviteURL = await waitPlayField("invite_url");
      await page.goto(inviteURL, { waitUntil: "domcontentloaded" });
      const confirm = page.getByTestId("create-org-confirm");
      await expect(confirm).toBeVisible();
      await expect(confirm).toContainText("acme");
    });

    await test.step("2. she signs in to GitHub and creates a passkey", async () => {
      await page.getByTestId("enroll-github-button").click();
      const persona = page.locator('button[name="login"][value="alice"]');
      await expect(persona).toBeVisible();
      await persona.click();
      const createKey = page.getByTestId("enroll-create-key-button");
      await expect(createKey).toBeVisible();
      await createKey.click();
      const success = page.getByTestId("enroll-success");
      await expect(success).toBeVisible();
      await expect(success).toContainText("Synced passkey");
      await page.getByTestId("enroll-sign-in-link").click();
      await expect(page.getByTestId("signed-in-user")).toContainText("alice");
      await expect(page.getByTestId("setup")).toBeVisible();
    });

    // Two extra tabs stay open before the starter rules are signed so the PR
    // lists can fill in live, without a reload, after signing.
    prsPage = await alice.context.newPage();
    holdsPage = await alice.context.newPage();
    await prsPage.goto(appOrigin() + "/prs", { waitUntil: "domcontentloaded" });
    await expect(prsPage.getByTestId("prs")).toBeVisible();
    await holdsPage.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
    await expect(holdsPage.getByTestId("holds")).toBeVisible();
    let prsNavigations = 0;
    let holdsNavigations = 0;
    prsPage.on("framenavigated", (frame) => {
      if (frame === prsPage!.mainFrame()) prsNavigations += 1;
    });
    holdsPage.on("framenavigated", (frame) => {
      if (frame === holdsPage!.mainFrame()) holdsNavigations += 1;
    });

    await test.step("3. on setup she types storefront and the live checks confirm the App", async () => {
      await expect(page.getByTestId("setup")).toBeVisible();
      await expectScreenFits(page, {
        screen: "setup before a repo",
        loaded: page.getByTestId("setup"),
      });
      await page.getByTestId("setup-repo-input").fill(REPO);
      await page.getByTestId("setup-repo-check-button").click();
      const results = page.getByTestId("setup-repo-results");
      await expect(results).toBeVisible();
      await expect(results).toContainText(`${ORG}/${REPO}`);
      await expect(page.getByTestId("setup-continue-button")).toBeEnabled();
      await screenshot(page, "01-setup-repo-checked.png");
      await page.getByTestId("setup-continue-button").click();
      await expect(page.getByTestId("setup-wait-none")).toBeChecked();
      await expect(page.getByTestId("setup-summary")).toContainText(`${ORG}/${REPO}`);
    });

    await test.step("4. she reviews and signs the starter rules with her key", async () => {
      await page.getByTestId("setup-review-sign-button").click();
      await expect(page.getByTestId("proposal")).toBeVisible();
      expect(new URL(page.url()).pathname).toMatch(/^\/proposals\/prp_[0-9a-f]{32}$/);
      const summary = page.getByTestId("proposal-starter-summary");
      await expect(summary).toBeVisible();
      await expect(summary).toContainText(`${ORG}/${REPO}`);
      const approve = page.getByTestId("proposal-approve-button");
      await expect(approve).toBeEnabled();
      await expectScreenFits(page, {
        screen: "starter rules proposal",
        loaded: page.getByTestId("proposal"),
      });
      await screenshot(page, "02-starter-rules-proposal.png");
      await approve.click();
      await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible();
      // The Setup screen shows the required-check status once a repo is gated.
      await page.goto(appOrigin() + "/setup", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("setup-enforce-status")).toContainText(
        "The check is required on GitHub",
      );
    });

    await test.step("5. two PRs from bob appear in the open tabs without a reload", async () => {
      const pr1Link = `/prs/${ORG}/${REPO}/1`;
      const pr2Link = `/prs/${ORG}/${REPO}/2`;
      await expect(
        prsPage!.getByTestId("prs-table").locator(`a[href="${pr1Link}"]`).first(),
      ).toBeVisible();
      await expect(
        prsPage!.getByTestId("prs-table").locator(`a[href="${pr2Link}"]`).first(),
      ).toBeVisible();
      await expect(
        holdsPage!.getByTestId("holds-table").locator(`a[href="${pr1Link}"]`).first(),
      ).toBeVisible();
      // Both PRs are judged by now, so PR #2 would be on Holds if it were held.
      await waitPlayStage("prs_settled");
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
      await expect(page.getByTestId("holds-table")).toBeVisible();
      const link = page
        .getByTestId("holds-table")
        .locator(`a[href="/prs/${ORG}/${REPO}/1"]`)
        .first();
      await expect(link).toBeVisible();
      await link.click();
      await expect(page.getByTestId("pr-detail")).toBeVisible();
      expect(new URL(page.url()).pathname).toBe(`/prs/${ORG}/${REPO}/1`);
      await expect(page.getByTestId("pr-held-reasons")).toBeVisible();
      await expectScreenFits(page, {
        screen: "held pr detail",
        loaded: page.getByTestId("pr-detail"),
      });
      await screenshot(page, "03-held-pr-detail.png");
      await startAndSignRelease(page);
      await screenshot(page, "04-release-complete.png");
      await waitPlayStage("pr1_merged");
      await page.goto(appOrigin() + `/prs/${ORG}/${REPO}/1`, {
        waitUntil: "domcontentloaded",
      });
      await expect(page.getByTestId("pr-detail")).toBeVisible();
      await expect(page.getByTestId("release-start-button")).toHaveCount(0);
      await screenshot(page, "05-released-pr-detail.png");
    });

    await test.step("8. needs you shows the AI review check change and she signs it", async () => {
      await waitPlayStage("ai_proposed");
      await page.goto(appOrigin() + "/", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("overview")).toBeVisible();
      const needs = page.getByTestId("overview-needs");
      const proposalLink = needs.locator('a[href^="/proposals/"]').first();
      await expect(proposalLink).toBeVisible();
      await expectScreenFits(page, {
        screen: "overview with AI review check change",
        loaded: page.getByTestId("overview"),
      });
      await proposalLink.click();
      await expect(page.getByTestId("proposal")).toBeVisible();
      expect(new URL(page.url()).pathname).toMatch(/^\/proposals\/prp_[0-9a-f]{32}$/);
      await expect(page.getByTestId("proposal-diff")).toContainText("first-check");
      await expect(page.getByTestId("proposal-egress-callout")).toBeVisible();
      const approve = page.getByTestId("proposal-approve-button");
      await expect(approve).toBeEnabled();
      await expectScreenFits(page, {
        screen: "AI review check proposal",
        loaded: page.getByTestId("proposal"),
      });
      await screenshot(page, "06-ai-review-check-proposal.png");
      await approve.click();
      await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible();
      await waitPlayStage("ai_applied");
    });

    await test.step("9. PR #3 is held by the AI check with its finding; nobody releases it", async () => {
      await waitPlayStage("pr3_settled");
      await page.goto(appOrigin() + `/prs/${ORG}/${REPO}/3`, {
        waitUntil: "domcontentloaded",
      });
      await expect(page.getByTestId("pr-detail")).toBeVisible();
      const heldReasons = page.getByTestId("pr-held-reasons");
      await expect(heldReasons).toBeVisible();
      await expect(heldReasons).toContainText("AI check");
      await expect(heldReasons).toContainText("src/auth/login.ts");
      const findingLine = page
        .getByTestId("pr-diff")
        .locator("[data-finding-index]")
        .first();
      await expect(findingLine).toBeVisible();
      await expect(page.getByTestId("release-start-button")).toBeVisible();
      await expectScreenFits(page, {
        screen: "login pr held by AI check",
        loaded: page.getByTestId("pr-detail"),
      });
      await screenshot(page, "07-login-pr-held.png");
    });

    await test.step("10. alice adds carol, carol enrolls with a hardware key, and alice allows her to release", async () => {
      const link = await addPerson(page, "carol");
      carol = await newHuman(browser, { deviceScaleFactor: 2 });
      await carol.page.setViewportSize({ width: 1280, height: 800 });
      await enrollKey(carol, link, "carol", "Hardware or device key");
      await signIn(carol, "carol");
      // Restart mc play after carol enrolls and before she is allowed, with
      // both people's tabs open. The resumed run reports carol's status.
      await restartPlay();
      await openPeople(page);
      const row = personRow(page, "carol");
      await expect(row).toContainText("Active");
      await row.getByTestId("people-allow-button").click();
      await signChange(page);
      await waitPlayStage("carol_ready");
      await screenshot(page, "08-people-carol-allowed.png");
    });

    await test.step("11. mc play opens PR #4 and carol releases it", async () => {
      await waitPlayStage("pr4_settled");
      const carolPage = carol!.page;
      await carolPage.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
      const table = carolPage.getByTestId("holds-table");
      await expect(table).toBeVisible();
      const link = table.locator(`a[href="/prs/${ORG}/${REPO}/4"]`).first();
      await expect(link).toBeVisible();
      await link.click();
      await expect(carolPage.getByTestId("pr-detail")).toBeVisible();
      expect(new URL(carolPage.url()).pathname).toBe(`/prs/${ORG}/${REPO}/4`);
      await expect(carolPage.getByTestId("pr-held-reasons")).toBeVisible();
      await expectScreenFits(carolPage, {
        screen: "held PR #4 detail",
        loaded: carolPage.getByTestId("pr-detail"),
      });
      await screenshot(carolPage, "09-pr4-held.png");
      await startAndSignRelease(carolPage);
      await screenshot(carolPage, "10-pr4-released.png");
      await waitPlayStage("pr4_merged");
    });

    await test.step("12. audit shows carol releasing PR #4 and posture shows no problems", async () => {
      await page.goto(appOrigin() + "/audit", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("audit")).toBeVisible();
      const rows = page.getByTestId("audit-row");
      await expect(rows.first()).toBeVisible();
      const older = page.getByTestId("audit-load-older-button");
      for (let i = 0; i < 50; i += 1) {
        if ((await older.count()) === 0) {
          break;
        }
        const before = await rows.count();
        await older.click();
        // The screen removes the button once the first page is showing, so
        // read it and the rows in one evaluation instead of looking the
        // button up again after it can be gone. A load is done when the
        // button disappears or comes back enabled with more rows.
        await expect
          .poll(
            async () => {
              const state = await older.evaluateAll((buttons) =>
                buttons.length === 0
                  ? "gone"
                  : buttons[0]?.getAttribute("aria-disabled") === "true"
                    ? "busy"
                    : "idle",
              );
              if (state === "gone") {
                return true;
              }
              return state === "idle" && (await rows.count()) > before;
            },
            { timeout: WAIT },
          )
          .toBe(true);
      }
      await expect(page.getByTestId("audit-load-older-button")).toHaveCount(0);
      const chain = page.getByTestId("audit-chain-status");
      await expect(chain).toHaveAttribute("role", "status");
      await expect(chain).toContainText("The gate checked");
      await expect(page.getByTestId("audit-unknown-event")).toHaveCount(0);
      const rowCount = await rows.count();
      let found = false;
      for (let i = 0; i < rowCount; i += 1) {
        const text = await rows.nth(i).innerText();
        if (text.includes("carol") && text.includes("storefront #4")) {
          found = true;
          break;
        }
      }
      expect(found, "an audit row names carol and storefront #4").toBe(true);
      await screenshot(page, "11-audit.png");

      await page.goto(appOrigin() + "/posture", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("posture-policy-version")).toBeVisible();
      const repoCard = page.getByTestId("posture-repo").first();
      await expect(repoCard).toContainText(`${ORG}/${REPO}`);
      const status = page.getByTestId("posture-repo-status").first();
      await expect(status).not.toContainText("Checking GitHub…");
      await expect(status).toContainText(
        "The check is required on GitHub and pinned to this App.",
      );
      await expect(repoCard.locator(".posture-row")).toHaveCount(0);
      await expectScreenFits(page, {
        screen: "posture with no problems",
        loaded: page.getByTestId("posture"),
      });
      await screenshot(page, "12-posture.png");
    });
  } finally {
    if (carol) {
      await carol.close();
    }
    await alice.close();
  }
});
