import { expect, test } from "playwright/test";
import type { Locator, Route } from "playwright";

import {
  createProposal,
  createRuleset,
  pushPR,
  type PRInfo,
  type ProposalResponse,
} from "./support/control";
import { expectScreenFits } from "./support/overflow";
import { setUpGate } from "./support/people";
import {
  appOrigin,
  approveReleaseSuccess,
  newHuman,
  openTechnicalDetails,
  signIn,
  signOut,
  startRelease,
} from "./support/ui";

test.setTimeout(180_000);

const VIEWPORTS = [
  { name: "1280x720", width: 1280, height: 720 },
  { name: "390x844", width: 390, height: 844 },
] as const;

const LONG_TITLE =
  "Held PR for Overview with a long title that wraps past two lines at narrow widths " +
  "and keeps going so the row clamp and every neighbour in Needs you have to cope with it " +
  "without pushing the page sideways or cutting off other content";

async function expectOverviewFitsAtBothWidths(
  page: import("playwright").Page,
  label: string,
): Promise<void> {
  for (const vp of VIEWPORTS) {
    await page.setViewportSize({ width: vp.width, height: vp.height });
    await expectScreenFits(page, {
      screen: `${label} (${vp.name})`,
      loaded: page.getByTestId("overview"),
    });
  }
  await page.setViewportSize({ width: 1280, height: 800 });
}

function problem500(): { status: number; contentType: string; body: string } {
  return {
    status: 500,
    contentType: "application/problem+json",
    body: JSON.stringify({
      type: "about:blank",
      title: "problem internal",
      status: 500,
      code: "internal",
    }),
  };
}

async function openOverview(page: import("playwright").Page): Promise<void> {
  await page.getByTestId("app-nav").getByRole("link", { name: "Home" }).click();
  await expect(page.getByTestId("overview")).toBeVisible({ timeout: 15_000 });
  expect(new URL(page.url()).pathname).toBe("/");
}

async function expectFitsInBothThemes(
  page: import("playwright").Page,
  label: string,
  loaded: Locator,
): Promise<void> {
  for (const colorScheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme });
    for (const vp of VIEWPORTS) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await expectScreenFits(page, {
        screen: `${label} ${colorScheme} (${vp.name})`,
        loaded,
      });
    }
  }
  await page.emulateMedia({ colorScheme: null });
  await page.setViewportSize({ width: 1280, height: 800 });
}

test("S-259-11g Overview on the real stack", async ({ browser }) => {
  const alice = await newHuman(browser);
  try {
    const page = alice.page;
    await page.setViewportSize({ width: 1280, height: 800 });
    await setUpGate(alice, "alice");

    await test.step("1. a fresh gate shows 4 of 5, Not enforcing yet and Nothing needs you", async () => {
      await openOverview(page);
      const setup = page.getByTestId("overview-setup");
      await expect(setup).toContainText("4 of 5 done", { timeout: 15_000 });
      await expect(setup).toContainText("Not enforcing yet: holds warn but don't block", {
        timeout: 15_000,
      });
      await expect(page.getByTestId("overview-needs")).toContainText(
        "Nothing needs you. New holds and changes appear here.",
      );
      await expectOverviewFitsAtBothWidths(page, "fresh overview");

      await page.goto(appOrigin() + "/policy", { waitUntil: "domcontentloaded" });
      await openTechnicalDetails(page);
      await expect(page.getByTestId("policy-hash")).toBeVisible({ timeout: 15_000 });
      const policySummary = page.getByTestId("policy-summary");
      await expect(policySummary).toContainText("Workflow edits are held.", { timeout: 15_000 });
      await expect(policySummary).toContainText("1 person is on the release list: alice.", {
        timeout: 15_000,
      });
      await expectFitsInBothThemes(page, "policy summary", page.getByTestId("policy"));

      await page.goto(appOrigin() + "/posture", { waitUntil: "domcontentloaded" });
      await openTechnicalDetails(page);
      await expect(page.getByTestId("posture-policy-version")).toBeVisible({ timeout: 15_000 });
      const freshStatus = page.getByTestId("posture-repo-status").first();
      await expect(freshStatus).toContainText("Not enforcing yet", { timeout: 20_000 });
      await expect(freshStatus).not.toContainText("Checking GitHub…");
      await expectFitsInBothThemes(page, "posture not enforcing", page.getByTestId("posture"));
      await openOverview(page);
    });

    let pr: PRInfo;
    await test.step("2. a held PR appears live with its hint", async () => {
      pr = await pushPR({
        branch: "s277-held",
        files: { ".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n" },
        title: LONG_TITLE,
        author: "carol",
      });
      const needs = page.getByTestId("overview-needs");
      await expect(needs).toContainText("Held PR for Overview", { timeout: 20_000 });
      await expect(needs).toContainText("1 pull request needs a decision");
      await expect(needs).toContainText(
        "Needs 1 person to release it. You can release it.",
        { timeout: 20_000 },
      );
      await expect(
        page.getByTestId("overview-activity").locator(".activity-row").first(),
      ).toBeVisible({ timeout: 15_000 });
      await expectOverviewFitsAtBothWidths(page, "not enforcing yet with rows");
    });

    let proposal: ProposalResponse;
    await test.step("3. a pending change appears and its button opens its proposal page", async () => {
      proposal = await createProposal({
        type: "policy.change",
        repos: ["local/app"],
        approvers_logins: ["alice"],
        required: 1,
        allow_synced_passkeys: false,
        aaguids: [],
        enrollment_delay_seconds: 0,
        change_delay_seconds: 3600,
      });
      const needs = page.getByTestId("overview-needs");
      await expect(needs).toContainText("0 of 1 people approved", { timeout: 20_000 });
      const review = needs.getByRole("link", { name: "Review change" });
      await expect(review).toHaveAttribute("href", proposal.approve_url);
      await review.click();
      await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
      expect(new URL(page.url()).pathname).toBe(proposal.approve_url);
      await openOverview(page);
    });

    await test.step("4. doctor 500 shows Couldn't check; failing /v1/prs keeps the change row and Setup", async () => {
      const doctorMatches = (url: URL) => url.pathname === "/v1/doctor";
      const failDoctor = async (route: Route) => {
        await route.fulfill(problem500());
      };
      await page.route(doctorMatches, failDoctor);
      try {
        await page.getByTestId("overview-check-button").click();
        await expect(page.getByTestId("overview-setup")).toContainText("Couldn't check", {
          timeout: 15_000,
        });
        await expect(page.getByTestId("overview-health")).toContainText("Couldn't check");
        await expect(page.getByTestId("overview-needs")).toContainText("Held PR for Overview");
      } finally {
        await page.unrouteAll({ behavior: "wait" });
      }

      const prsMatches = (url: URL) => url.pathname === "/v1/prs";
      const failPRs = async (route: Route) => {
        await route.fulfill(problem500());
      };
      await page.route(prsMatches, failPRs);
      try {
        await page.getByTestId("overview-refresh-button").click();
        const needs = page.getByTestId("overview-needs");
        await expect(needs).toContainText("The gate had an error.", { timeout: 15_000 });
        await expect(needs).toContainText("0 of 1 people approved");
        await expect(needs).toContainText("Held PR for Overview");
        await expect(page.getByTestId("overview-setup")).toContainText("4 of 5 done", {
          timeout: 20_000,
        });
      } finally {
        await page.unrouteAll({ behavior: "wait" });
      }
      await page.getByTestId("overview-refresh-button").click();
      const needs = page.getByTestId("overview-needs");
      await expect(needs).not.toContainText("The gate had an error.", { timeout: 15_000 });
      await expect(needs).toContainText("Held PR for Overview", { timeout: 15_000 });
    });

    await test.step("5. createRuleset then Refresh: 5 of 5, one closed line, Healthy", async () => {
      await createRuleset();
      const setup = page.getByTestId("overview-setup");
      const details = setup.locator("details.overview-setup");
      const refreshButton = page.getByTestId("overview-refresh-button");
      // Refresh runs doctor again, and Setup opens with "Checking GitHub…"
      // while it runs. Hold that answer so the in-progress state cannot pass
      // for the settled one, then release it and check Setup settles closed
      // at 5 of 5 with Healthy.
      const doctorMatch = (url: URL) => url.pathname === "/v1/doctor";
      let holding = true;
      let releaseDoctors: () => void = () => undefined;
      const doctorsReleased = new Promise<void>((resolve) => {
        releaseDoctors = resolve;
      });
      const holdDoctor = async (route: Route) => {
        if (holding) {
          await doctorsReleased;
        }
        await route.continue();
      };
      await page.route(doctorMatch, holdDoctor);
      await refreshButton.click();
      await expect(details).toHaveJSProperty("open", true, { timeout: 20_000 });
      await expect(setup).toContainText("Checking GitHub…", { timeout: 20_000 });
      holding = false;
      releaseDoctors();
      await expect(details).toHaveJSProperty("open", false, { timeout: 20_000 });
      await expect(details.locator("summary")).toContainText("5 of 5 done");
      await expect(page.getByTestId("overview-health")).toContainText("Healthy");
      await expect(refreshButton).toBeEnabled({ timeout: 20_000 });
      await expectOverviewFitsAtBothWidths(page, "all healthy overview");
      await page.unrouteAll({ behavior: "wait" });

      await page.goto(appOrigin() + "/posture", { waitUntil: "domcontentloaded" });
      await openTechnicalDetails(page);
      await expect(page.getByTestId("posture-policy-version")).toBeVisible({ timeout: 15_000 });
      const postureStatus = page.getByTestId("posture-repo-status").first();
      await expect(postureStatus).toContainText(
        "The check is required on GitHub, but this repo has 1 problem to fix.",
        { timeout: 20_000 },
      );
      await expect(page.getByTestId("posture-repo")).toContainText(
        "Force pushes and branch deletion",
      );
      await expectFitsInBothThemes(page, "posture with a problem", page.getByTestId("posture"));

      await page.goto(appOrigin() + "/policy", { waitUntil: "domcontentloaded" });
      await openTechnicalDetails(page);
      await expect(page.getByTestId("policy-hash")).toBeVisible({ timeout: 15_000 });
      await expectFitsInBothThemes(page, "policy after enforce", page.getByTestId("policy"));
      await openOverview(page);
    });

    await test.step("6. releasing the PR removes it from Needs you and shows it in Recent activity", async () => {
      const titleLink = page
        .getByTestId("overview-needs")
        .locator("a")
        .filter({ hasText: "Held PR for Overview" })
        .first();
      await titleLink.click();
      await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
      await startRelease(alice, pr, 1, 0);
      await approveReleaseSuccess(alice, 1);
      await openOverview(page);
      const needs = page.getByTestId("overview-needs");
      await expect(needs).not.toContainText("Held PR for Overview", { timeout: 15_000 });
      await expect(needs).toContainText("1 change needs approval");
      const activity = page.getByTestId("overview-activity");
      await expect(activity).toContainText("alice signed a release of app #1", {
        timeout: 15_000,
      });
      await expect(activity).toContainText("app #1 was released");
      await expectOverviewFitsAtBothWidths(page, "overview with change and activity rows");
    });

    await test.step("7. sign out and in from /sign-in lands on / with overview", async () => {
      await signOut(alice);
      const signInButton = page.getByTestId("sign-in-button");
      await expect(signInButton).toBeVisible({ timeout: 15_000 });
      await signIn(alice, "alice");
      await expect.poll(() => new URL(page.url()).pathname, { timeout: 15_000 }).toBe("/");
      await expect(page.getByTestId("overview")).toBeVisible({ timeout: 15_000 });
      await expectScreenFits(page, {
        screen: "overview after sign-in",
        loaded: page.getByTestId("overview"),
      });
    });
  } finally {
    await alice.close();
  }
});
