import { expect, test } from "playwright/test";
import type { Page, Route } from "playwright";

import { createProposal, pushPR } from "./support/control";
import { setUpGate } from "./support/people";
import { appOrigin, newHuman } from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(170_000);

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

async function expectHeldThenLoadedThenFailed(
  page: Page,
  path: string,
  matches: (url: URL) => boolean,
  screenId: string,
  loadingId: string,
): Promise<void> {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  let held = 0;
  const holdHandler = async (route: Route) => {
    held += 1;
    await gate;
    await route.continue();
  };
  await page.route(matches, holdHandler);
  try {
    await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
    await expect.poll(() => held, { timeout: 15_000 }).toBeGreaterThan(0);
    await expect(page.getByTestId(loadingId)).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId(screenId)).toHaveCount(0);
    release();
    await expect(page.getByTestId(screenId)).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId(loadingId)).toHaveCount(0);
    await expectScreenFits(page, {
      screen: `${screenId} loaded`,
      loaded: page.getByTestId(screenId),
    });
  } finally {
    release();
    await page.unrouteAll({ behavior: "wait" });
  }

  const failHandler = async (route: Route) => {
    await route.fulfill(problem500());
  };
  await page.route(matches, failHandler);
  try {
    await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("error-banner")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId(screenId)).toHaveCount(0);
    await expect(page.getByTestId(loadingId)).toHaveCount(0);
  } finally {
    await page.unrouteAll({ behavior: "wait" });
  }
}

test("S-304-1 S-304-3 S-304-4 screen test ids appear only once a screen has loaded", async ({
  browser,
}) => {
  const alice = await newHuman(browser);
  try {
    const page = alice.page;
    await page.setViewportSize({ width: 1280, height: 800 });
    await setUpGate(alice, "alice");

    const held = await pushPR({
      branch: "s304-held",
      files: { ".github/workflows/ci.yml": "name: ci-one\non: [push]\njobs: {}\n" },
      title: "Held PR for S-304",
      author: "carol",
    });
    const pendingProposal = await createProposal({
      type: "policy.change",
      repos: ["local/app"],
      approvers_logins: ["alice"],
      required: 1,
      allow_synced_passkeys: false,
      aaguids: [],
      enrollment_delay_seconds: 0,
      change_delay_seconds: 3600,
    });

    await page.goto(appOrigin() + `/prs/local/app/${held.pr}`, {
      waitUntil: "domcontentloaded",
    });
    await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("release-start-button").click();
    await expect(page.getByTestId("release-request")).toBeVisible({ timeout: 15_000 });
    const releasePath = new URL(page.url()).pathname;
    expect(releasePath).toMatch(/^\/release-requests\/rrq_[0-9a-f]{32}$/);

    await test.step("S-304-1 a first load shows only the loading id, then the screen id, and keeps it off on a 500", async () => {
      await expectHeldThenLoadedThenFailed(
        page,
        "/holds",
        (url) => url.pathname === "/v1/prs" && url.searchParams.get("status") === "needs_release",
        "holds",
        "holds-loading",
      );
      await expectHeldThenLoadedThenFailed(
        page,
        releasePath,
        (url) => url.pathname === `/v1${releasePath}`,
        "release-request",
        "release-request-loading",
      );
      await expectHeldThenLoadedThenFailed(
        page,
        pendingProposal.approve_url,
        (url) => url.pathname === `/v1${pendingProposal.approve_url}`,
        "proposal",
        "proposal-loading",
      );
    });

    await test.step("S-304-3 a failed Refresh or live refetch keeps holds, its rows and shows the error", async () => {
      const matchesPRs = (url: URL) => url.pathname === "/v1/prs";
      await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("holds")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("holds-table")).toContainText(`#${held.pr}`, {
        timeout: 15_000,
      });
      await expectScreenFits(page, {
        screen: "holds",
        loaded: page.getByTestId("holds"),
      });

      const failHandler = async (route: Route) => {
        await route.fulfill(problem500());
      };
      await page.route(matchesPRs, failHandler);
      try {
        await page.getByRole("button", { name: "Refresh" }).click();
        await expect(page.getByTestId("error-banner")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId("holds")).toBeVisible();
        await expect(page.getByTestId("holds-table")).toContainText(`#${held.pr}`);
        await expect(page.getByTestId("holds-table")).toContainText("Held PR for S-304");
      } finally {
        await page.unrouteAll({ behavior: "wait" });
      }

      await page.getByRole("button", { name: "Refresh" }).click();
      await expect(page.getByRole("button", { name: "Refresh" })).toBeEnabled({
        timeout: 15_000,
      });
      await expect(page.getByTestId("error-banner")).toHaveCount(0);

      const live = await pushPR({
        branch: "s304-live",
        files: { ".github/workflows/ci.yml": "name: ci-two\non: [push]\njobs: {}\n" },
        title: "Live PR for S-304",
        author: "carol",
      });
      expect(live.pr).toBe(held.pr + 1);
      await expect(page.getByTestId("holds")).toBeVisible();
      await expect(page.getByTestId("holds-table")).toContainText(`#${live.pr}`, {
        timeout: 20_000,
      });
      await expect(page.getByTestId("holds-table")).toContainText("Live PR for S-304");
    });

    await test.step("S-304-4 waiting only for the screen id is enough for one-shot reads", async () => {
      await page.goto(appOrigin() + releasePath, { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("release-request")).toBeVisible({ timeout: 15_000 });
      await expectScreenFits(page, {
        screen: "release request",
        loaded: page.getByTestId("release-request"),
      });
      const releaseRows = await page
        .getByTestId("release-request")
        .locator("table.action-fields tbody tr")
        .allInnerTexts();
      const releaseFields = releaseRows.join("\n");
      expect(releaseFields).toContain("action");
      expect(releaseFields).toContain("release");
      expect(releaseFields).toContain(String(held.pr));
      expect(releaseFields).toContain(held.head);
      expect(releaseFields).toContain(held.decision_id);
      expect(releaseFields).toContain(held.policy_hash);
      const releaseDigest = await page.getByTestId("release-digest").textContent();
      expect(releaseDigest ?? "").toMatch(/^[A-Za-z0-9_-]{43}$/);
      const releaseDisplay = await page.getByTestId("release-display").textContent();
      expect(releaseDisplay ?? "").toContain('action: "release"');
      expect(releaseDisplay ?? "").toContain(`pr: ${held.pr}`);
      const releaseQuorum = (
        (await page.getByTestId("release-quorum").textContent()) ?? ""
      ).replace(/\s+/g, " ");
      expect(releaseQuorum).toContain("0 / 1 people approved");
      expect(releaseQuorum).toContain("not yet satisfied");

      await page.goto(appOrigin() + pendingProposal.approve_url, {
        waitUntil: "domcontentloaded",
      });
      await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
      await expectScreenFits(page, {
        screen: "proposal",
        loaded: page.getByTestId("proposal"),
      });
      const proposalRows = await page
        .getByTestId("proposal")
        .locator("table.action-fields tbody tr")
        .allInnerTexts();
      const proposalFields = proposalRows.join("\n");
      expect(proposalFields).toContain("action");
      expect(proposalFields).toContain("policy.change");
      expect(proposalFields).toContain(pendingProposal.action.org);
      const proposalDigest = await page.getByTestId("proposal-digest").textContent();
      expect(proposalDigest).toBe(pendingProposal.digest);
      const proposalDisplay = await page.getByTestId("proposal-display").textContent();
      expect(proposalDisplay).toBe(pendingProposal.display);
      const proposalQuorum = (
        (await page.getByTestId("proposal-quorum").textContent()) ?? ""
      ).replace(/\s+/g, " ");
      expect(proposalQuorum).toContain(
        `${pendingProposal.quorum.approved_people} / ${pendingProposal.quorum.required_people} people approved`,
      );
      expect(proposalQuorum).toContain(
        pendingProposal.quorum.satisfied ? "satisfied" : "not yet satisfied",
      );
    });
  } finally {
    await alice.close();
  }
});
