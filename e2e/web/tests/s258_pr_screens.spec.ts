import { expect, test } from "playwright/test";
import type { Locator, Page } from "playwright";

import { createProposal, getBootstrapInvite, pushPR, waitCheck } from "./support/control";
import {
  appOrigin,
  approveProposal,
  enrollKey,
  expectNavInView,
  newHuman,
  openReleasePage,
  preflightUI,
  signIn,
} from "./support/ui";
import { expectScreenFits } from "./support/overflow";

test.setTimeout(170_000);

const LONG_WORKFLOW = (() => {
  const lines = ["name: ci-one", "on: [push]", "jobs:"];
  for (let i = 1; i <= 2997; i++) {
    lines.push(`  # filler line ${i}`);
  }
  return lines.join("\n") + "\n";
})();

/**
 * A clipped row still counts as visible to toBeVisible, so this measures the
 * boxes: the last signer row must lie inside the panel body and its own table
 * wrapper, and the footer must stay in the window below the body.
 */
async function expectSignersInPanel(page: Page, label: string): Promise<void> {
  const body = page.getByTestId("sign-panel-body");
  const row = body.locator(".approvals-table tbody tr").last();
  await expect(row, `${label} signer row`).toBeAttached({ timeout: 15_000 });
  const m = await row.evaluate((el) => {
    const box = (node: Element) => {
      const { top, bottom, height } = node.getBoundingClientRect();
      return { top, bottom, height };
    };
    const panelBody = el.closest('[data-testid="sign-panel-body"]')!;
    const wrap = el.closest(".table-wrap")!;
    panelBody.scrollTop += el.getBoundingClientRect().bottom - panelBody.getBoundingClientRect().bottom + 8;
    return {
      row: box(el),
      body: box(panelBody),
      wrap: box(wrap),
      table: box(el.closest("table")!),
      footer: box(panelBody.nextElementSibling!),
      windowHeight: window.innerHeight,
    };
  });
  expect(m.row.height, `${label} row height`).toBeGreaterThan(0);
  expect(m.wrap.height, `${label} table wrapper height`).toBeGreaterThanOrEqual(m.table.height);
  for (const [name, outer] of [["panel body", m.body], ["table wrapper", m.wrap]] as const) {
    expect(m.row.top, `${label} row top in ${name}`).toBeGreaterThanOrEqual(outer.top - 1);
    expect(m.row.bottom, `${label} row bottom in ${name}`).toBeLessThanOrEqual(outer.bottom + 1);
  }
  expect(m.footer.top, `${label} footer below the body`).toBeGreaterThanOrEqual(m.body.bottom - 1);
  expect(m.footer.bottom, `${label} footer in the window`).toBeLessThanOrEqual(m.windowHeight);
}

async function domBefore(page: Page, first: string, second: string): Promise<boolean> {
  return page.evaluate(
    ([a, b]) => {
      const ea = document.querySelector(a as string);
      const eb = document.querySelector(b as string);
      if (!ea || !eb) {
        return false;
      }
      return Boolean(ea.compareDocumentPosition(eb) & Node.DOCUMENT_POSITION_FOLLOWING);
    },
    [first, second],
  );
}

async function focusOrder(page: Page, scope: string): Promise<string[]> {
  return page.evaluate((rootSelector) => {
    const root = document.querySelector(rootSelector) ?? document;
    const nodes = Array.from(
      root.querySelectorAll<HTMLElement>(
        'a[href], button, summary, input, select, textarea, [tabindex]:not([tabindex="-1"])',
      ),
    );
    return nodes.map((node) => {
      const testid = node.getAttribute("data-testid");
      if (testid) {
        return `testid:${testid}`;
      }
      const href = node.getAttribute("href");
      if (href) {
        return `href:${href}`;
      }
      return `${node.tagName.toLowerCase()}:${(node.textContent ?? "").trim().slice(0, 30)}`;
    });
  }, scope);
}

test("S-258-2 S-258-3 S-258-7 S-258-8 S-258-9 S-258-11 PR screens, diff, signing panel and live updates", async ({
  browser,
}) => {
  await preflightUI();
  const alice = await newHuman(browser, { deviceScaleFactor: 2 });
  try {
    const page = alice.page;
    let pr1 = { pr: 0, head: "", decision_id: "", base: "", policy_hash: "" };
    let pr2 = { pr: 0, head: "", decision_id: "", base: "", policy_hash: "" };
    await page.setViewportSize({ width: 1280, height: 720 });
    const boot = await getBootstrapInvite();
    await enrollKey(alice, boot.invite_url, "alice", "Hardware or device key");

    await test.step("policy and two held pull requests", async () => {
      await signIn(alice, "alice");
      const policy = await createProposal({
        type: "policy.change",
        repos: ["local/app"],
        approvers_logins: ["alice"],
        required: 1,
        allow_synced_passkeys: false,
        aaguids: [],
        enrollment_delay_seconds: 0,
      });
      await approveProposal(alice, policy);
      await expectSignersInPanel(page, "applied proposal 1280x720");

      pr1 = await pushPR({
        branch: "s258-long",
        files: { ".github/workflows/ci.yml": LONG_WORKFLOW },
        title: "Workflow edit one",
        author: "carol",
      });
      expect(pr1.pr).toBe(1);
      pr2 = await pushPR({
        branch: "s258-live",
        files: { ".github/workflows/ci.yml": "name: ci-two\non: [push]\njobs: {}\n" },
        title: "Live PR two",
        author: "carol",
      });
      expect(pr2.pr).toBe(2);
    });

    await test.step("S-258-2 a new PR appears live and the page is not reloaded", async () => {
      await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
      const holds = page.getByTestId("holds-table");
      await expect(holds).toContainText("#1", { timeout: 15_000 });
      await expect(holds).toContainText("Workflow edit one");
      await expect(holds).toContainText("held");
      await expect(holds).toContainText("Rule ci-workflow-edits objected.");
      await expect(
        page.locator('[data-testid="holds-table"] a[aria-label="Review and release app #1"]'),
      ).toBeVisible();
      await expect(page.getByTestId("pr-tabs")).toContainText("Needs release");
      await expect(page.getByTestId("pr-tabs")).toContainText("All");

      // A new PR appears without a reload: set a window marker first.
      await page.evaluate(() => {
        (window as unknown as { __mcS258Marker: string }).__mcS258Marker = "still-here";
      });
      const pr3 = await pushPR({
        branch: "s258-new",
        files: { ".github/workflows/ci.yml": "name: ci-three\non: [push]\njobs: {}\n" },
        title: "Live PR three",
        author: "carol",
      });
      expect(pr3.pr).toBe(3);
      await expect(holds).toContainText("#3", { timeout: 20_000 });
      await expect(holds).toContainText("Live PR three", { timeout: 20_000 });
      const marker = await page.evaluate(
        () => (window as unknown as { __mcS258Marker?: string }).__mcS258Marker,
      );
      expect(marker).toBe("still-here");
    });

    await test.step("S-258-7 S-258-3 S-258-9 wide PR page and signing panel", async () => {
      await page.setViewportSize({ width: 1280, height: 720 });
      await page.goto(appOrigin() + "/prs/local/app/1", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
      await expectScreenFits(page, {
        screen: "pr detail",
        loaded: page.getByTestId("pr-detail"),
      });
      await expect(page.locator("#pr-detail-title")).toContainText("Workflow edit one");
      await expect(page.getByTestId("pr-summary")).toHaveText(
        /^Held: it edits a workflow\s*Workflow files can run code with your secrets, so your rules ask a person\.$/,
      );
      await expect(page.getByTestId("release-panel")).toContainText(
        "One person needs to release it. You can.",
      );
      await expect(page.getByTestId("pr-diff")).toContainText("Showing 2,000 of");
      await expect(page.getByTestId("pr-diff")).toContainText("Show all");
      await expect(page.getByTestId("pr-diff")).toContainText("+  # filler line 1");
      const start = page.getByTestId("release-start-button");
      await expect(start).toBeVisible();
      await expect(start).toBeInViewport();
      // S-258-9: tab order is heading (Refresh), the panel, then the evidence.
      const order = await focusOrder(page, ".pr-detail-screen");
      const refreshIndex = order.findIndex((entry) => entry === "button:Refresh");
      const startIndex = order.indexOf("testid:release-start-button");
      const firstLinkIndex = order.findIndex((entry) => entry.startsWith("href:"));
      expect(refreshIndex).toBeGreaterThanOrEqual(0);
      expect(startIndex).toBeGreaterThan(refreshIndex);
      expect(firstLinkIndex).toBeGreaterThan(startIndex);
      expect(await domBefore(page, "#pr-detail-title", '[data-testid="release-panel"]')).toBe(true);
      expect(
        await domBefore(page, '[data-testid="release-panel"]', '[data-testid="pr-held-reasons"]'),
      ).toBe(true);

      const releasePath = await openReleasePage(page);
      const approve = page.getByTestId("release-approve-button");
      await expect(approve).toBeVisible();
      await expect(approve).toBeInViewport();
      await expectScreenFits(page, {
        screen: "open release request",
        loaded: approve,
      });
      await expect(page.getByTestId("release-display")).toContainText('action: "release"');
      await expect(page.getByTestId("release-digest")).toContainText(/^[A-Za-z0-9_-]{43}$/);
      // S-258-9: the exact fields come before the panel button.
      const signOrder = await focusOrder(page, ".release-request-screen");
      const viewPR = signOrder.findIndex((entry) => entry.startsWith("href:/prs/local/app/1"));
      const panelBody = signOrder.indexOf("testid:sign-panel-body");
      const approveIndex = signOrder.indexOf("testid:release-approve-button");
      expect(viewPR).toBeGreaterThanOrEqual(0);
      expect(panelBody).toBeGreaterThan(viewPR);
      expect(approveIndex).toBeGreaterThan(panelBody);
      expect(
        await domBefore(
          page,
          'section[aria-labelledby="release-action-title"]',
          '[data-testid="sign-panel"]',
        ),
      ).toBe(true);

      // S-258-6: a refetch that would sign something else never replaces the text.
      const digest = await page.getByTestId("release-digest").textContent();
      const requestURL = `**/v1${releasePath}`;
      await page.route(requestURL, async (route) => {
        const response = await route.fetch();
        const body = (await response.json()) as Record<string, unknown>;
        await route.fulfill({ response, json: { ...body, digest: "Z".repeat(43) } });
      });
      await pushPR({
        branch: "s258-event",
        files: { ".github/workflows/ci.yml": "name: ci-four\non: [push]\njobs: {}\n" },
        title: "Live PR four",
        author: "carol",
      });
      await expect(page.getByTestId("release-request-changed")).toBeVisible({ timeout: 20_000 });
      await expect(approve).toBeDisabled();
      await expect(page.getByTestId("release-digest")).toHaveText(digest!);
      await page.unrouteAll({ behavior: "wait" });
      await page.getByRole("button", { name: "Refresh" }).click();
      await expect(approve).toBeEnabled({ timeout: 15_000 });
      await expect(page.getByTestId("release-digest")).toHaveText(digest!);

      await approve.click();
      await expect(page.getByText("Release complete:")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("release-quorum")).toContainText(
        "1 / 1 people approved · satisfied",
      );
      await expectSignersInPanel(page, "signed release 1280x720");
      await expectScreenFits(page, {
        screen: "signed release",
        loaded: page.getByTestId("release-request"),
      });
      await page.setViewportSize({ width: 1100, height: 600 });
      await expectSignersInPanel(page, "signed release 1100x600");
      await page.setViewportSize({ width: 390, height: 844 });
      await expectScreenFits(page, {
        screen: "signed release narrow",
        loaded: page.getByTestId("release-request"),
      });
      await page.setViewportSize({ width: 1280, height: 720 });
      await waitCheck({
        head: pr1.head,
        decision_id: pr1.decision_id,
        conclusion: "success",
      });

      // Released PR left Needs release and shows Released in All.
      await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("holds")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("holds-table")).toContainText("#2", { timeout: 15_000 });
      await expect(page.getByTestId("holds-table")).not.toContainText("#1");
      await page.goto(appOrigin() + "/prs", { waitUntil: "domcontentloaded" });
      const prs = page.getByTestId("prs-table");
      await expect(prs).toContainText("#1", { timeout: 15_000 });
      await expect(prs).toContainText("released");
      await expect(prs).toContainText("Released with a key.");
      await expect(
        page.locator('[data-testid="prs-table"] a[aria-label="Review and release app #1"]'),
      ).toHaveCount(0);
      expect(releasePath).toMatch(/^\/release-requests\/rrq_[0-9a-f]{32}$/);
    });

    await test.step("S-258-3 AI finding on its line, copy and closed technical details", async () => {
      const origin = appOrigin();
      const detailResp = await page.request.get(origin + "/v1/prs/local/app/2");
      expect(detailResp.status()).toBe(200);
      const detail = (await detailResp.json()) as {
        decision: {
          decision_id: string;
          head_sha: string;
          base_sha: string;
          verdicts: Array<Record<string, unknown>>;
        };
      };
      const contentResp = await page.request.get(origin + "/v1/prs/local/app/2/content");
      expect(contentResp.status()).toBe(200);
      const content = (await contentResp.json()) as Record<string, unknown> & {
        head: string;
        base: string;
        diff: unknown;
        runs: unknown[];
      };
      const decision = detail.decision;
      const ruleRunId = (
        decision.verdicts.find((verdict) => verdict.check === "ci-workflow-edits")?.run as
          | { run_id: string }
          | null
          | undefined
      )?.run_id;
      expect(ruleRunId).toBeTruthy();
      decision.verdicts.push({
        check: "first-check",
        kind: "deny",
        at: 999,
        seq: 999,
        run: {
          run_id: "a".repeat(64),
          attempts: 1,
          outcome: "deny",
          error: "",
          provider: "openai-compatible",
          model: "open-weight-v1",
          output_digest: "b".repeat(64),
          cost_micros: 1000,
          tokens_in: 10,
          tokens_out: 5,
          latency_ms: 20,
        },
      });
      const knownDiff = [
        "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml",
        "--- a/.github/workflows/ci.yml",
        "+++ b/.github/workflows/ci.yml",
        "@@ -1,3 +1,4 @@",
        " name: CI",
        "+run: evil",
        " on: [push]",
        " jobs: {}",
        "",
      ].join("\n");
      content.head = decision.head_sha;
      content.base = decision.base_sha;
      content.diff = { state: "ok", text: knownDiff, truncated: false };
      content.runs = [
        {
          check: "ci-workflow-edits",
          // Findings count only for the run behind the decision's verdict.
          run_id: ruleRunId!,
          output: "{}",
          truncated: false,
          findings: [
            {
              check: "ci-workflow-edits",
              kind: "protected-path",
              side: "new",
              status: "added",
              path: ".github/workflows/ci.yml",
              normalized: ".github/workflows/ci.yml",
              protected: ".github/workflows",
              line: 0,
              message: "path matches protected path",
            },
          ],
          findings_truncated: false,
        },
        {
          check: "first-check",
          run_id: "a".repeat(64),
          output: "{}",
          truncated: false,
          findings: [
            {
              check: "first-check",
              kind: "model",
              side: "",
              status: "",
              path: ".github/workflows/ci.yml",
              normalized: "",
              protected: "",
              line: 2,
              message: "Model found a risky line",
            },
          ],
          findings_truncated: false,
        },
      ];
      await page.route("**/v1/prs/local/app/2", async (route) => {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify(detail),
        });
      });
      await page.route("**/v1/prs/local/app/2/content", async (route) => {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify(content),
        });
      });
      try {
        await page.goto(origin + "/prs/local/app/2", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId("pr-summary")).toHaveText("Held");
        const sections = [
          "#pr-detail-title",
          '[data-testid="pr-summary"]',
          '[data-testid="release-panel"]',
          '[data-testid="pr-held-reasons"]',
          'section[aria-labelledby="pr-diff-title"]',
          'section[aria-labelledby="pr-description-title"]',
          '[data-testid="pr-passing-checks"]',
          'section[aria-labelledby="pr-history-title"]',
          '[data-testid="pr-technical-details"]',
        ];
        for (let i = 0; i + 1 < sections.length; i++) {
          expect(
            await domBefore(page, sections[i]!, sections[i + 1]!),
            `${sections[i]} before ${sections[i + 1]}`,
          ).toBe(true);
        }
        const held = page.getByTestId("pr-held-reasons");
        // Two checks object, and the page can't know whether one of them is advisory.
        await expect(held).toContainText("What the checks found");
        await expect(held).toContainText("AI check");
        await expect(held).toContainText("Rule check");
        await expect(held).toContainText("Model found a risky line");
        await expect(held).toContainText("path matches protected path");
        await expect(page.getByTestId("pr-detail")).not.toContainText("judged");
        await expect(
          page.locator('[data-testid="pr-held-reasons"] a[href="#finding-1"]'),
        ).toBeVisible();
        await expect(page.locator('#finding-1')).toBeVisible();
        await expect(
          page.locator('[data-testid="pr-held-reasons"] a[href="#finding-0"]'),
        ).toHaveText("Whole file");
        const markerLine = page.locator(".diff-line-finding", { has: page.locator("#finding-1") });
        await expect(markerLine).toContainText("+run: evil");
        const markerBackground = await markerLine.evaluate(
          (el) => getComputedStyle(el).backgroundColor,
        );
        expect(markerBackground).toBe("rgb(245, 247, 248)");
        const descriptionOpen = await page
          .locator('section[aria-labelledby="pr-description-title"] details')
          .evaluate((el) => (el as HTMLDetailsElement).open);
        const technicalOpen = await page
          .getByTestId("pr-technical-details")
          .evaluate((el) => (el as HTMLDetailsElement).open);
        expect(descriptionOpen).toBe(false);
        expect(technicalOpen).toBe(false);
        await expect(page.getByTestId("pr-verdicts")).toContainText("ci-workflow-edits");
        await expect(page.getByTestId("pr-verdicts")).toContainText(".github/workflows/ci.yml");
      } finally {
        await page.unrouteAll({ behavior: "wait" });
      }
    });

    await test.step("S-258-8 narrow layout releases a held PR", async () => {
      await page.setViewportSize({ width: 390, height: 844 });
      await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("holds")).toBeVisible({ timeout: 15_000 });
      await expectScreenFits(page, {
        screen: "holds",
        loaded: page.getByTestId("holds-table"),
      });
      await expectNavInView(page);

      await page.goto(appOrigin() + "/prs/local/app/2", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
      await expectScreenFits(page, {
        screen: "pr detail",
        loaded: page.getByTestId("pr-diff"),
      });
      const start = page.getByTestId("release-start-button");
      await expect(start).toBeVisible();
      await expect(start).toBeInViewport();
      await openReleasePage(page);
      await expectScreenFits(page, {
        screen: "release request",
        loaded: page.getByTestId("release-approve-button"),
      });
      const signOrder = await focusOrder(page, ".release-request-screen");
      const viewPR = signOrder.findIndex((entry) => entry.startsWith("href:/prs/local/app/2"));
      const panelBody = signOrder.indexOf("testid:sign-panel-body");
      const approveIndex = signOrder.indexOf("testid:release-approve-button");
      expect(viewPR).toBeGreaterThanOrEqual(0);
      expect(panelBody).toBeGreaterThan(viewPR);
      expect(approveIndex).toBeGreaterThan(panelBody);
      await expect(page.getByTestId("release-display")).toBeVisible();
      await expect(page.getByTestId("release-digest")).toBeVisible();
      await page.getByTestId("release-approve-button").click();
      await expect(page.getByText("Release complete:")).toBeVisible({ timeout: 15_000 });
      await waitCheck({
        head: pr2.head,
        decision_id: pr2.decision_id,
        conclusion: "success",
      });
    });

    await test.step("S-258-8 no sideways overflow on lists, proposal, Rules, Edit rules and Status", async () => {
      await page.setViewportSize({ width: 390, height: 844 });
      for (const [path, ready] of [
        ["/prs", '[data-testid="prs-table"]'],
        ["/prs/local/app/2", '[data-testid="pr-summary"]'],
        ["/policy", '[data-testid="policy-release"]'],
        ["/policy", '[data-testid="policy-proposals-table"]'],
        ["/policy/edit", '[data-testid="policy-edit-form"]'],
        ["/posture", '[data-testid="posture-gated-repos"]'],
      ] as const) {
        await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
        await expectScreenFits(page, {
          screen: path,
          loaded: page.locator(ready).first(),
        });
      }

      const pending = await createProposal({
        type: "policy.change",
        repos: ["local/app"],
        approvers_logins: ["alice"],
        required: 1,
        allow_synced_passkeys: false,
        aaguids: [],
        enrollment_delay_seconds: 0,
        change_delay_seconds: 5,
      });
      await page.goto(appOrigin() + pending.approve_url, { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("proposal-digest")).toBeVisible({ timeout: 15_000 });
      await expectScreenFits(page, {
        screen: "proposal",
        loaded: page.getByTestId("proposal-approve-button"),
      });
      expect(
        await domBefore(
          page,
          'section[aria-labelledby="proposal-action-title"]',
          '[data-testid="sign-panel"]',
        ),
      ).toBe(true);
      const proposalOrder = await focusOrder(page, ".proposal-screen");
      const viewPolicy = proposalOrder.findIndex((entry) => entry.startsWith("href:/policy"));
      const panelBody = proposalOrder.indexOf("testid:sign-panel-body");
      const approveIndex = proposalOrder.indexOf("testid:proposal-approve-button");
      expect(viewPolicy).toBeGreaterThanOrEqual(0);
      expect(panelBody).toBeGreaterThan(viewPolicy);
      expect(approveIndex).toBeGreaterThan(panelBody);
    });

    await test.step("S-258-11 Edit rules button look, CopyField ring and nav wrap", async () => {
      await page.setViewportSize({ width: 390, height: 844 });
      await page.goto(appOrigin() + "/policy", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("policy")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("policy-release")).toBeVisible({ timeout: 15_000 });
      const editStyle = await page.getByTestId("policy-edit-link").evaluate((el) => {
        const style = getComputedStyle(el);
        const rect = el.getBoundingClientRect();
        return {
          borderWidth: style.borderTopWidth,
          borderStyle: style.borderTopStyle,
          paddingTop: style.paddingTop,
          display: style.display,
          minHeight: rect.height,
        };
      });
      expect(editStyle.borderStyle).toBe("solid");
      expect(parseFloat(editStyle.borderWidth)).toBeGreaterThanOrEqual(1);
      expect(parseFloat(editStyle.paddingTop)).toBeGreaterThan(0);
      expect(["flex", "inline-flex"]).toContain(editStyle.display);
      expect(editStyle.minHeight).toBeGreaterThanOrEqual(36);

      const navStyle = await page.locator('[data-testid="app-nav"]').evaluate((el) => {
        const style = getComputedStyle(el);
        return { flexWrap: style.flexWrap, overflowX: style.overflowX, overflowY: style.overflowY };
      });
      expect(navStyle.flexWrap).toBe("wrap");
      expect(navStyle.overflowX).toBe("visible");
      expect(navStyle.overflowY).toBe("visible");
      const firstNav = page.locator('[data-testid="app-nav"] a').first();
      await firstNav.focus();
      const ring = await firstNav.evaluate((el) => {
        const style = getComputedStyle(el);
        const rect = el.getBoundingClientRect();
        return {
          outlineStyle: style.outlineStyle,
          outlineWidth: style.outlineWidth,
          left: rect.left,
          right: rect.right,
        };
      });
      expect(ring.outlineStyle).toBe("solid");
      expect(parseFloat(ring.outlineWidth)).toBeGreaterThanOrEqual(2);
      expect(ring.left).toBeGreaterThanOrEqual(0);
      expect(ring.right).toBeLessThanOrEqual(390);

      await page.setViewportSize({ width: 1280, height: 800 });
      await page.goto(appOrigin() + "/setup", { waitUntil: "domcontentloaded" });
      const input = page.getByTestId("setup-enforce-command");
      await expect(input).toBeVisible({ timeout: 15_000 });
      await input.click();
      const copyRing = await input.evaluate((el) => {
        const row = el.closest(".copy-field-row") as HTMLElement;
        const rowStyle = getComputedStyle(row);
        return {
          outlineStyle: rowStyle.outlineStyle,
          outlineWidth: rowStyle.outlineWidth,
          rowOverflowX: rowStyle.overflowX,
          rowOverflowY: rowStyle.overflowY,
        };
      });
      expect(copyRing.outlineStyle).toBe("solid");
      expect(parseFloat(copyRing.outlineWidth)).toBeGreaterThanOrEqual(2);
      expect(copyRing.rowOverflowX).not.toBe("hidden");
      expect(copyRing.rowOverflowY).not.toBe("hidden");
    });

    await test.step("S-350-1 removing a route waits for an in-flight handler and answers it once", async () => {
      const probePath = "/__s350_route_probe";
      let started = false;
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      let answered = 0;
      await page.route(`**${probePath}`, async (route) => {
        started = true;
        await gate;
        answered += 1;
        await route.fulfill({ status: 200, contentType: "text/plain", body: "probe-ok" });
      });
      try {
        const probe = page.evaluate(
          (path) =>
            fetch(path).then(async (response) => ({
              status: response.status,
              body: await response.text(),
            })),
          probePath,
        );
        await expect.poll(() => started, { timeout: 15_000 }).toBe(true);
        const unrouting = page.unrouteAll({ behavior: "wait" });
        release();
        await unrouting;
        const result = await probe;
        expect(answered).toBe(1);
        expect(result).toEqual({ status: 200, body: "probe-ok" });
      } finally {
        release();
        await page.unrouteAll({ behavior: "wait" });
      }
    });
  } finally {
    await alice.close();
  }
});
