import { expect, test } from "playwright/test";
import type { Locator, Page, Route } from "playwright";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { createProposal, pushPR, type PRInfo } from "./support/control";
import {
  expectScreenFits,
  findOverflowViolations,
  SHORTENED_ON_PURPOSE,
} from "./support/overflow";
import { setUpGate } from "./support/people";
import {
  appOrigin,
  approveProposal,
  approveReleaseSuccess,
  newHuman,
  openReleaseDialog,
  openTechnicalDetails,
  preflightUI,
  startRelease,
} from "./support/ui";

test.setTimeout(170_000);

const VIEWPORTS = [
  { name: "1280x720", width: 1280, height: 720 },
  { name: "390x844", width: 390, height: 844 },
] as const;

// Every route kind that renders a signed-in screen in web/src/routes.ts has a
// row here, naming the screen test id the sweep waits for. `/` (home) renders
// Overview for a signed-in reader, outside the protected-route list. A new
// protected route or screen fails the guard at the end of this spec until it
// is added.
const SWEEP: Record<string, { screen: string }> = {
  home: { screen: "overview" },
  setup: { screen: "setup" },
  people: { screen: "people" },
  keys: { screen: "keys" },
  prs: { screen: "prs" },
  holds: { screen: "holds" },
  policy: { screen: "policy" },
  "policy-edit": { screen: "policy-edit" },
  posture: { screen: "posture" },
  audit: { screen: "audit" },
  pr: { screen: "pr-detail" },
  "release-request": { screen: "release-request" },
  proposal: { screen: "proposal" },
};

// Public screens that are not signed-in routes.
const PUBLIC_SCREENS = ["create-org"];

const LONG_TITLE =
  "Workflow change with a deliberately very long title " +
  "that keeps wrapping across many lines so the list row and detail heading are clamped ".repeat(6);

const WORKFLOW = (name: string) =>
  `name: ${name}\non: [push]\njobs: {}\n`;

async function failureMessage(run: Promise<void>): Promise<string> {
  try {
    await run;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
  return "";
}

async function injectFault(
  page: Page,
  fault: "sideways" | "clip" | "short" | "collapsed",
): Promise<void> {
  await page.evaluate((kind) => {
    const host = document.querySelector(".app-main") ?? document.body;
    const remove = (id: string) => document.getElementById(id)?.remove();
    remove("s305-wide");
    remove("s305-clipped");
    remove("s305-short");
    remove("s305-collapsed-wrap");
    if (kind === "sideways") {
      const el = document.createElement("div");
      el.id = "s305-wide";
      el.style.cssText = "width:2000px;height:8px";
      host.appendChild(el);
    } else if (kind === "clip") {
      const el = document.createElement("div");
      el.id = "s305-clipped";
      el.style.cssText =
        "width:60px;overflow:hidden;white-space:nowrap;font-size:16px;line-height:20px";
      el.textContent = "clipped text that is much wider than its sixty pixel box";
      host.appendChild(el);
    } else if (kind === "short") {
      const el = document.createElement("div");
      el.id = "s305-short";
      el.style.cssText =
        "width:120px;height:6px;overflow-y:auto;font-size:16px;line-height:20px";
      el.textContent =
        "first line of text that wraps into a second line and then a third line";
      host.appendChild(el);
    } else {
      const wrap = document.createElement("div");
      wrap.id = "s305-collapsed-wrap";
      wrap.style.cssText = "display:flex;width:200px";
      const el = document.createElement("div");
      el.id = "s305-collapsed";
      el.style.cssText = "width:0;overflow:visible";
      el.textContent = "collapsed text";
      wrap.appendChild(el);
      host.appendChild(wrap);
    }
  }, fault);
}

async function removeFaults(page: Page): Promise<void> {
  await page.evaluate(() => {
    for (const id of [
      "s305-wide",
      "s305-clipped",
      "s305-short",
      "s305-collapsed-wrap",
    ]) {
      document.getElementById(id)?.remove();
    }
  });
}

test("S-305-1 S-305-2 S-305-3 S-305-4 the shared screen-fit check catches cut-off content", async ({
  browser,
}) => {
  await preflightUI();
  const alice = await newHuman(browser);
  try {
    const page = alice.page;
    await page.setViewportSize({ width: 1280, height: 720 });

    // ---- Signed-in gate, proposals, release and lists ----------------------
    let starterPolicyPath = "";
    let tightenPath = "";
    let loosenPath = "";
    let personAddPath = "";
    let keyEnrollPath = "";
    let keyRevokePath = "";
    let releasePath = "";
    let openReleasePath = "";
    let pr1: PRInfo;
    let pr2: PRInfo;
    let pr3: PRInfo;

    await test.step("prepare signed-in screens with live data", async () => {
      await setUpGate(alice, "alice");

      // Starter policy applied by setUpGate.
      starterPolicyPath = new URL(page.url()).pathname;
      expect(starterPolicyPath).toMatch(/^\/proposals\/prp_[0-9a-f]{32}$/);

      // Applied tightening policy change (hardware keys only).
      const tighten = await createProposal({
        type: "policy.change",
        allow_synced_passkeys: false,
      });
      expect(tighten.effect.kind).toBe("tightening");
      tightenPath = tighten.approve_url;
      await approveProposal(alice, tighten);

      // Pending loosening policy change with a diff and loosening callout.
      const loosen = await createProposal({
        type: "policy.change",
        allow_synced_passkeys: true,
      });
      expect(loosen.effect.kind).toBe("loosening");
      loosenPath = loosen.approve_url;

      // Applied person.add with the invite panel.
      const personAdd = await createProposal({
        type: "person.add",
        github_login: "bob",
        roles: ["member"],
      });
      personAddPath = personAdd.approve_url;
      await approveProposal(alice, personAdd);
      await expect(page.getByTestId("proposal-invite-create-button")).toBeVisible({
        timeout: 15_000,
      });

      // Pending key.enroll from My keys.
      await page.goto(appOrigin() + "/keys", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("keys-table")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("keys-add-button").click();
      await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
      keyEnrollPath = new URL(page.url()).pathname;
      expect(keyEnrollPath).toMatch(/^\/proposals\/prp_[0-9a-f]{32}$/);

      // Pending key.revoke with the last-key warning, started from People.
      await page.goto(appOrigin() + "/people", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("people-table")).toContainText("alice", {
        timeout: 15_000,
      });
      await page.getByTestId("people-keys-button").first().click();
      await expect(page.getByTestId("people-keys")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("people-revoke-button").first().click();
      await expect(page.getByTestId("revoke-key-dialog")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("revoke-key-confirm").click();
      await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("proposal-last-key-warning")).toBeVisible({
        timeout: 15_000,
      });
      keyRevokePath = new URL(page.url()).pathname;
      expect(keyRevokePath).toMatch(/^\/proposals\/prp_[0-9a-f]{32}$/);

      // A long title (the deliberate clamps) and a second held PR.
      pr1 = await pushPR({
        branch: "s305-long",
        files: { ".github/workflows/ci.yml": WORKFLOW("s305-one") },
        title: LONG_TITLE,
        author: "carol",
      });
      pr2 = await pushPR({
        branch: "s305-second",
        files: { ".github/workflows/ci.yml": WORKFLOW("s305-two") },
        title: "Second held workflow change",
        author: "carol",
      });

      pr3 = await pushPR({
        branch: "s305-third",
        files: { ".github/workflows/ci.yml": WORKFLOW("s305-three") },
        title: `${LONG_TITLE}\u202e`,
        author: "carol",
      });

      // Signed release request for PR1.
      await page.goto(appOrigin() + `/prs/local/app/${pr1.pr}`, {
        waitUntil: "domcontentloaded",
      });
      await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
      const request = await startRelease(alice, pr1, 1, 0);
      releasePath = request.path;
      await approveReleaseSuccess(alice, 1);
      await expect(page.getByText("Release complete:")).toBeVisible({
        timeout: 15_000,
      });

      // An open, unsigned release request for PR2, swept at both viewports.
      await page.goto(appOrigin() + `/prs/local/app/${pr2.pr}`, {
        waitUntil: "domcontentloaded",
      });
      await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
      const openRequest = await startRelease(alice, pr2, 1, 0);
      openReleasePath = openRequest.path;
    });

    // ---- S-305-1: fails on real faults, names element and screen -----------
    await test.step("S-305-1 the check fails on each fault, names it, and passes once removed", async () => {
      for (const vp of VIEWPORTS) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("holds-table")).toContainText(`#${pr2.pr}`, {
          timeout: 15_000,
        });
        await expectScreenFits(page, {
          screen: "holds clean",
          loaded: page.getByTestId("holds"),
        });

        const faults = [
          { fault: "sideways", id: "s305-wide", needles: ["sideways", "[R1]", "div#s305-wide"] },
          { fault: "clip", id: "s305-clipped", needles: ["clips its content horizontally", "[R2]", "div#s305-clipped"] },
          { fault: "short", id: "s305-short", needles: ["needs", "for one line", "[R3]", "div#s305-short"] },
          { fault: "collapsed", id: "s305-collapsed", needles: ["collapsed", "[R4]", "div#s305-collapsed"] },
        ] as const;
        for (const entry of faults) {
          await injectFault(page, entry.fault);
          const message = await failureMessage(
            expectScreenFits(page, {
              screen: `faulty holds ${entry.fault}`,
              loaded: page.getByTestId("holds"),
            }),
          );
          expect(message, `${entry.fault} fault must fail`).not.toBe("");
          expect(message).toContain("faulty holds");
          for (const needle of entry.needles) {
            expect(message, `${entry.fault} message names ${needle}`).toContain(needle);
          }
          await removeFaults(page);
          await expectScreenFits(page, {
            screen: `holds after ${entry.fault}`,
            loaded: page.getByTestId("holds"),
          });
        }
      }

      // Closed text isn't drawn, so it can't be cut off; the same text open can.
      await page.evaluate(() => {
        const box = document.createElement("div");
        box.id = "s305-closed";
        box.style.cssText = "height:40px;overflow:hidden;line-height:20px";
        const details = document.createElement("details");
        const summary = document.createElement("summary");
        summary.textContent = "More";
        const text = document.createElement("p");
        text.style.cssText = "margin:60px 0 0";
        text.textContent = "text below the edge of its box";
        details.append(summary, text);
        box.append(details);
        (document.querySelector(".app-main") ?? document.body).append(box);
      });
      const closedBox = { screen: "holds with a section", loaded: page.getByTestId("holds") };
      await expectScreenFits(page, closedBox);
      await page.locator("#s305-closed details").evaluate((el) => el.setAttribute("open", ""));
      expect(await failureMessage(expectScreenFits(page, closedBox))).toContain(
        "div#s305-closed clips its content vertically",
      );
      await page.locator("#s305-closed").evaluate((el) => el.remove());

      // A screen still loading cannot pass: the check waits for loaded content.
      let releaseHold!: () => void;
      const gate = new Promise<void>((resolve) => {
        releaseHold = resolve;
      });
      const holdHandler = async (route: Route) => {
        await gate;
        await route.abort();
      };
      await page.route("**/v1/prs*", holdHandler);
      try {
        await page.setViewportSize({ width: 1280, height: 720 });
        await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("holds-loading")).toBeVisible({
          timeout: 15_000,
        });
        const message = await failureMessage(
          expectScreenFits(page, {
            screen: "loading holds",
            loaded: page.getByTestId("holds"),
            timeoutMs: 700,
          }),
        );
        expect(message).toContain("loaded before measuring");
        expect(await findOverflowViolations(page, "loading holds")).toEqual([]);
      } finally {
        releaseHold();
        await page.unrouteAll({ behavior: "wait" });
      }
    });

    // ---- S-305-3: the allowlist is one short, proven list ------------------
    await test.step("S-305-3 shortened text passes only through the three-entry allowlist", async () => {
      expect(SHORTENED_ON_PURPOSE).toHaveLength(3);

      // The two-line list clamp on a real long title at 390.
      await page.setViewportSize({ width: 390, height: 844 });
      await page.goto(appOrigin() + "/prs", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("prs-table")).toContainText(`#${pr1.pr}`, {
        timeout: 15_000,
      });
      const rowClamp = await page
        .locator(".pr-row-name")
        .filter({ hasText: "Workflow change with a deliberately" })
        .first()
        .evaluate((el) => ({
          clamp: getComputedStyle(el).getPropertyValue("-webkit-line-clamp").trim(),
          scroll: el.scrollHeight,
          client: el.clientHeight,
        }));
      expect(rowClamp.clamp).toBe("2");
      expect(rowClamp.scroll).toBeGreaterThan(rowClamp.client);
      await expectScreenFits(page, {
        screen: "prs with clamped row title",
        loaded: page.getByTestId("prs"),
      });

      // The three-line detail clamp on a real long title at both widths.
      for (const vp of VIEWPORTS) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        await page.goto(appOrigin() + `/prs/local/app/${pr1.pr}`, {
          waitUntil: "domcontentloaded",
        });
        await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
        const detailClamp = await page
          .locator(".pr-detail-title")
          .first()
          .evaluate((el) => ({
            clamp: getComputedStyle(el).getPropertyValue("-webkit-line-clamp").trim(),
            scroll: el.scrollHeight,
            client: el.clientHeight,
          }));
        expect(detailClamp.clamp).toBe("3");
        expect(detailClamp.scroll).toBeGreaterThan(detailClamp.client);
        await expectScreenFits(page, {
          screen: "pr detail with clamped title",
          loaded: page.getByTestId("pr-detail"),
        });
      }

      // The ellipsis on the signed-in login, cloned with a long login.
      await page.setViewportSize({ width: 390, height: 844 });
      await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("holds")).toBeVisible({ timeout: 15_000 });
      const cloneState = await page.evaluate(() => {
        const original = document.querySelector('[data-testid="signed-in-user"]');
        if (!original) {
          throw new Error("signed-in-user not found");
        }
        const clone = original.cloneNode(true) as HTMLElement;
        clone.id = "s305-ellipsis-clone";
        clone.textContent = "a-very-long-github-login-that-cannot-fit-in-eight-rem";
        original.parentElement?.appendChild(clone);
        const style = getComputedStyle(clone);
        return {
          truncated: clone.scrollWidth > clone.clientWidth,
          ellipsis: style.textOverflow,
          nowrap: style.whiteSpace,
        };
      });
      expect(cloneState.truncated).toBe(true);
      expect(cloneState.ellipsis).toBe("ellipsis");
      expect(cloneState.nowrap).toBe("nowrap");
      await expectScreenFits(page, {
        screen: "holds with a long login",
        loaded: page.getByTestId("holds"),
      });

      // Vertical clipping on the allowlisted element still fails.
      await page.evaluate(() => {
        const clone = document.getElementById("s305-ellipsis-clone");
        if (!clone) throw new Error("clone missing");
        clone.style.height = "6px";
        clone.style.maxHeight = "6px";
        clone.style.lineHeight = "20px";
      });
      const vertical = await failureMessage(
        expectScreenFits(page, {
          screen: "holds with a vertically clipped login",
          loaded: page.getByTestId("holds"),
        }),
      );
      expect(vertical).toContain("span#s305-ellipsis-clone");
      expect(vertical).toContain(".signed-in-user");
      expect(vertical).toContain("clips its content vertically");
      expect(vertical).toContain("[R2]");
      await page.evaluate(() => document.getElementById("s305-ellipsis-clone")?.remove());

      // Any other ellipsis is not allowlisted.
      await page.evaluate(() => {
        const host = document.querySelector(".app-main") ?? document.body;
        const el = document.createElement("div");
        el.id = "s305-ellipsis-other";
        el.style.cssText =
          "width:80px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap";
        el.textContent =
          "this ellipsis was not on the short list and must fail the screen check";
        host.appendChild(el);
      });
      const ellipsis = await failureMessage(
        expectScreenFits(page, {
          screen: "holds with an unlisted ellipsis",
          loaded: page.getByTestId("holds"),
        }),
      );
      expect(ellipsis).toContain("div#s305-ellipsis-other");
      expect(ellipsis).toContain("clips its content horizontally");
      expect(ellipsis).toContain("[R2]");
      await page.evaluate(() =>
        document.getElementById("s305-ellipsis-other")?.remove(),
      );

      // Any other line clamp is not allowlisted either.
      const clampState = await page.evaluate(() => {
        const host = document.querySelector(".app-main") ?? document.body;
        const el = document.createElement("div");
        el.id = "s305-clamp-other";
        el.style.cssText =
          "width:120px;display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden;font-size:16px;line-height:20px";
        el.textContent =
          "this line clamp was not on the short list and must fail the screen check even though it has more than two lines of text to shorten at the end";
        host.appendChild(el);
        const style = getComputedStyle(el);
        return {
          clamp: style.getPropertyValue("-webkit-line-clamp").trim(),
          scroll: el.scrollHeight,
          client: el.clientHeight,
        };
      });
      expect(clampState.clamp).toBe("2");
      expect(clampState.scroll).toBeGreaterThan(clampState.client);
      const clamped = await failureMessage(
        expectScreenFits(page, {
          screen: "holds with an unlisted line clamp",
          loaded: page.getByTestId("holds"),
        }),
      );
      expect(clamped).toContain("div#s305-clamp-other");
      expect(clamped).toContain("clips its content vertically");
      expect(clamped).toContain("[R2]");
      await page.evaluate(() =>
        document.getElementById("s305-clamp-other")?.remove(),
      );
      await expectScreenFits(page, {
        screen: "holds after allowlist checks",
        loaded: page.getByTestId("holds"),
      });
    });

    // ---- S-305-2 and S-305-4: every signed-in screen at both viewports -----
    const swept = new Set<string>();

    await test.step("S-305-2 S-305-4 sweep every signed-in screen at 1280x720 and 390x844", async () => {
      for (const vp of VIEWPORTS) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        const fits = async (
          screen: string,
          loaded: Locator,
          routeKind?: string,
        ): Promise<void> => {
          await expectScreenFits(page, { screen: `${screen} (${vp.name})`, loaded });
          if (routeKind) {
            swept.add(`${vp.name}:${routeKind}`);
          }
        };
        /** The same screen again with its ids and hashes on show. */
        const fitsOpened = async (screen: string): Promise<void> => {
          await openTechnicalDetails(page);
          await fits(`${screen} with technical details open`, page.locator(".technical-details dl").first());
        };

        // Overview: Not enforcing yet, a held PR and pending changes in Needs
        // you, and recent activity.
        await page.goto(appOrigin() + "/", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("overview")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId("overview-setup")).toContainText(
          /Not enforcing yet|The check is required on GitHub/,
          { timeout: 20_000 },
        );
        await expect(page.getByTestId("overview-needs")).toContainText(`#${pr2.pr}`, {
          timeout: 15_000,
        });
        await expect(
          page.getByTestId("overview-activity").locator(".activity-row").first(),
        ).toBeVisible({ timeout: 15_000 });
        await fits("overview", page.getByTestId("overview"), "home");

        // S-305-2: the signed release at 1280x720 is the first check, so
        // undoing the f7c5d5c panel fix fails here naming .table-wrap.
        await page.goto(appOrigin() + releasePath, {
          waitUntil: "domcontentloaded",
        });
        await expect(page.getByText("Release complete:")).toBeVisible({
          timeout: 15_000,
        });
        await fits(
          "signed release",
          page.getByTestId("release-request"),
          "release-request",
        );

        // The open, unsigned release request for PR2.
        await page.goto(appOrigin() + openReleasePath, {
          waitUntil: "domcontentloaded",
        });
        await expect(page.getByTestId("release-approve-button")).toBeVisible({
          timeout: 15_000,
        });
        await fits("open release request", page.getByTestId("release-approve-button"));

        // The key confirmation over a pull request with a long title: as it
        // opens, with the exact text open, then with an error as well.
        await page.goto(appOrigin() + `/prs/local/app/${pr3.pr}`, {
          waitUntil: "domcontentloaded",
        });
        await openReleaseDialog(page);
        const keyButton = page.getByTestId("key-confirmation-confirm");
        const dialogFits = async (state: string) => {
          await fits(`release confirmation, ${state}`, page.getByTestId("key-confirmation"));
          await expect(keyButton).toBeInViewport({ ratio: 1 });
        };
        await dialogFits("as it opens");
        await page.getByTestId("key-confirmation-signs").locator("summary").click();
        await expect(page.getByTestId("key-confirmation-text")).toBeVisible();
        await dialogFits("exact text open");
        await page.route("**/v1/release-requests/*/approve", (route) => route.abort());
        await keyButton.click();
        await expect(page.getByTestId("key-confirmation")).toContainText(
          "We couldn't confirm that your signature arrived.",
          { timeout: 15_000 },
        );
        await dialogFits("lost answer");
        await page.unrouteAll({ behavior: "wait" });
        await page.keyboard.press("Escape");
        await expect(page.getByTestId("key-confirmation")).toHaveCount(0);

        // Pull request page, released.
        await page.goto(appOrigin() + `/prs/local/app/${pr1.pr}`, {
          waitUntil: "domcontentloaded",
        });
        await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId("pr-diff")).toBeVisible({ timeout: 15_000 });
        await fits("released pr detail", page.getByTestId("pr-detail"), "pr");

        // Holds and PRs lists.
        await page.goto(appOrigin() + "/holds", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("holds-table")).toContainText(`#${pr2.pr}`, {
          timeout: 15_000,
        });
        await fits("holds", page.getByTestId("holds-table"), "holds");

        await page.goto(appOrigin() + "/prs", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("prs-table")).toContainText(`#${pr1.pr}`, {
          timeout: 15_000,
        });
        await fits("prs", page.getByTestId("prs-table"), "prs");

        // People: list, keys expanded, add form open.
        await page.goto(appOrigin() + "/people", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("people-table")).toContainText("alice", {
          timeout: 15_000,
        });
        await fits("people", page.getByTestId("people-table"), "people");
        await page.getByTestId("people-keys-button").first().click();
        await expect(page.getByTestId("people-keys")).toBeVisible({ timeout: 15_000 });
        await fits("people with keys open", page.getByTestId("people-keys"));
        await fitsOpened("people");
        await page.getByTestId("people-add-button").click();
        await expect(page.getByTestId("people-form")).toBeVisible({ timeout: 15_000 });
        await fits("people add form", page.getByTestId("people-form"));

        // My keys: list and the last-key revoke dialog. The hint says
        // "Checking the release rules…" until the policy read settles, so
        // wait for that page text instead of an unbounded network wait.
        await page.goto(appOrigin() + "/keys", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("keys-table")).toBeVisible({ timeout: 15_000 });
        const keysHint = page.locator(".keys-screen p.hint").first();
        await expect(keysHint).toBeVisible({ timeout: 15_000 });
        await expect(keysHint).not.toContainText("Checking the release rules…", {
          timeout: 15_000,
        });
        await fits("keys", page.getByTestId("keys-table"), "keys");
        await fitsOpened("keys");
        await page.getByTestId("keys-revoke-button").first().click();
        await expect(page.getByTestId("revoke-key-dialog")).toBeVisible({
          timeout: 15_000,
        });
        await fits("keys revoke dialog", page.getByTestId("revoke-key-dialog"));
        await page.keyboard.press("Escape");
        await expect(page.getByTestId("revoke-key-dialog")).toHaveCount(0);

        // Proposal pages: applied, pending with diff, applied with invite
        // panel, pending key.enroll, pending key.revoke last-key warning.
        await page.goto(appOrigin() + starterPolicyPath, {
          waitUntil: "domcontentloaded",
        });
        await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible({
          timeout: 15_000,
        });
        await expect(page.getByTestId("proposal-diff")).toBeVisible({
          timeout: 15_000,
        });
        await fits("applied starter proposal", page.getByTestId("proposal"), "proposal");

        await page.goto(appOrigin() + tightenPath, {
          waitUntil: "domcontentloaded",
        });
        await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible({
          timeout: 15_000,
        });
        await expect(page.getByTestId("proposal-diff")).toBeVisible({
          timeout: 15_000,
        });
        await fits("applied policy proposal", page.getByTestId("proposal"));

        await page.goto(appOrigin() + loosenPath, {
          waitUntil: "domcontentloaded",
        });
        await expect(page.getByTestId("proposal-diff")).toBeVisible({
          timeout: 15_000,
        });
        await expect(page.getByTestId("proposal-loosening-callout")).toBeVisible({
          timeout: 15_000,
        });
        await fits("pending loosening proposal", page.getByTestId("proposal"));

        await page.goto(appOrigin() + personAddPath, {
          waitUntil: "domcontentloaded",
        });
        await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible({
          timeout: 15_000,
        });
        await expect(page.getByTestId("proposal-invite-create-button")).toBeVisible({
          timeout: 15_000,
        });
        await fits("applied person add proposal", page.getByTestId("proposal"));

        await page.goto(appOrigin() + keyEnrollPath, {
          waitUntil: "domcontentloaded",
        });
        await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId("proposal-people-sentence")).toBeVisible({
          timeout: 15_000,
        });
        await fits("pending key enroll proposal", page.getByTestId("proposal"));

        await page.goto(appOrigin() + keyRevokePath, {
          waitUntil: "domcontentloaded",
        });
        await expect(page.getByTestId("proposal-last-key-warning")).toBeVisible({
          timeout: 15_000,
        });
        await fits("pending key revoke proposal", page.getByTestId("proposal"));

        // Policy, Policy editor (form and error summary), Posture, Audit, Setup.
        await page.goto(appOrigin() + "/policy", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("policy-release")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId("policy-proposals-table")).toBeVisible({
          timeout: 15_000,
        });
        await fits("policy", page.getByTestId("policy"), "policy");
        await fitsOpened("policy");

        await page.goto(appOrigin() + "/policy/edit", {
          waitUntil: "domcontentloaded",
        });
        await expect(page.getByTestId("policy-edit-form")).toBeVisible({
          timeout: 15_000,
        });
        await fits("policy edit", page.getByTestId("policy-edit-form"), "policy-edit");
        await fitsOpened("policy edit");
        await page.getByTestId("policy-edit-repos-text").fill("local/app\nbrokenrepo");
        await page.getByTestId("policy-edit-submit-button").click();
        await expect(page.getByTestId("policy-edit-error-summary")).toBeVisible({
          timeout: 15_000,
        });
        await fits("policy edit error summary", page.getByTestId("policy-edit-error-summary"));

        await page.goto(appOrigin() + "/posture", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("posture-gated-repos")).toBeVisible({
          timeout: 15_000,
        });
        const postureStatus = page.getByTestId("posture-repo-status").first();
        await expect(postureStatus).not.toContainText("Checking GitHub…", { timeout: 20_000 });
        await expect(postureStatus).toContainText(
          /Not enforcing yet|The check is required on GitHub|Couldn't check/,
          { timeout: 20_000 },
        );
        await fits("posture", page.getByTestId("posture"), "posture");
        await fitsOpened("posture");

        await page.goto(appOrigin() + "/audit", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("audit-table")).toBeVisible({ timeout: 15_000 });
        await fits("audit", page.getByTestId("audit-table"), "audit");

        await page.goto(appOrigin() + "/setup", { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("setup-steps")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId("setup-enforce-status")).toContainText(
          /Not enforcing yet|The check is required on GitHub/,
          { timeout: 15_000 },
        );
        await fits("setup", page.getByTestId("setup"), "setup");
      }

      // The applied person.add invite panel once a one-time link is created,
      // checked at both viewports.
      await page.setViewportSize({
        width: VIEWPORTS[0].width,
        height: VIEWPORTS[0].height,
      });
      await page.goto(appOrigin() + personAddPath, { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("proposal-invite-create-button")).toBeVisible({
        timeout: 15_000,
      });
      await page.getByTestId("proposal-invite-create-button").click();
      await expect(page.getByTestId("proposal-invite-panel")).toBeVisible({
        timeout: 15_000,
      });
      for (const vp of VIEWPORTS) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        await expectScreenFits(page, {
          screen: `person add invite panel (${vp.name})`,
          loaded: page.getByTestId("proposal-invite-panel"),
        });
      }
      await page.getByTestId("proposal-invite-dismiss-button").click();
      await expect(page.getByTestId("proposal-invite-panel")).toHaveCount(0);
    });

    // ---- S-305-4: superseded release and held PR detail with sections open --
    await test.step("S-305-4 superseded release and held PR detail at both viewports", async () => {
      const updated = await pushPR({
        branch: "s305-long",
        files: {
          ".github/workflows/ci.yml": WORKFLOW("s305-one"),
          "README.md": "follow-up commit after the release\n",
        },
        title: LONG_TITLE,
        author: "carol",
        existing_pr: pr1.pr,
      });
      expect(updated.pr).toBe(pr1.pr);
      expect(updated.head).not.toBe(pr1.head);

      for (const vp of VIEWPORTS) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        await page.goto(appOrigin() + releasePath, {
          waitUntil: "domcontentloaded",
        });
        await expect(
          page.getByTestId("release-request").locator(".status-badge-superseded"),
        ).toBeVisible({ timeout: 20_000 });
        await expectScreenFits(page, {
          screen: `superseded release (${vp.name})`,
          loaded: page.getByTestId("release-request"),
        });

        await page.goto(appOrigin() + `/prs/local/app/${pr1.pr}`, {
          waitUntil: "domcontentloaded",
        });
        await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId("pr-diff")).toBeVisible({ timeout: 15_000 });
        const description = page.locator(
          'section[aria-labelledby="pr-description-title"] details',
        );
        await description.locator("summary").click();
        await expect(description).toHaveAttribute("open", "");
        const technical = page.getByTestId("pr-technical-details");
        await technical.locator("summary").first().click();
        await expect(technical).toHaveAttribute("open", "");
        await expectScreenFits(page, {
          screen: `held pr detail with sections open (${vp.name})`,
          loaded: page.getByTestId("pr-detail"),
        });
      }
    });

    // ---- S-305-4 missed-screen guard ---------------------------------------
    await test.step("S-305-4 every protected route and screen has a sweep row", async () => {
      const routesSrc = readFileSync(
        new URL("../../../web/src/routes.ts", import.meta.url),
        "utf8",
      );
      const protectedStart = routesSrc.indexOf("export function isProtectedRoute");
      const protectedEnd = routesSrc.indexOf("export function isPublicRoute");
      expect(protectedStart).toBeGreaterThanOrEqual(0);
      expect(protectedEnd).toBeGreaterThan(protectedStart);
      const protectedSrc = routesSrc.slice(protectedStart, protectedEnd);
      const kinds = Array.from(
        protectedSrc.matchAll(/case\s+"([a-z-]+)":/g),
        (match) => match[1]!,
      );
      expect(kinds.length).toBeGreaterThan(0);
      // `/` (home) renders Overview for a signed-in reader, outside the
      // protected-route list.
      expect(routesSrc, "home route kind exists").toContain('{ kind: "home" }');
      const signedInKinds = [...kinds, "home"];

      for (const kind of signedInKinds) {
        expect(
          SWEEP[kind],
          `signed-in route "${kind}" has a row in the S-305 sweep table`,
        ).toBeDefined();
        const expected =
          kind === "pr" ? "pr-detail" : kind === "home" ? "overview" : kind;
        expect(SWEEP[kind]?.screen, `route "${kind}" checks its screen`).toBe(
          expected,
        );
      }
      for (const kind of Object.keys(SWEEP)) {
        expect(signedInKinds, `sweep row "${kind}" is a signed-in route`).toContain(
          kind,
        );
      }
      const expectedSweeps = Object.keys(SWEEP).flatMap((kind) =>
        VIEWPORTS.map((vp) => `${vp.name}:${kind}`),
      );
      expect([...swept].sort()).toEqual(expectedSweeps.sort());

      const testidsSrc = readFileSync(
        new URL("../../../web/src/testids.ts", import.meta.url),
        "utf8",
      );
      const entries = new Map<string, string>();
      for (const match of testidsSrc.matchAll(
        /^\s{2}([A-Za-z0-9_]+):\s*"([^"]+)",$/gm,
      )) {
        entries.set(match[1]!, match[2]!);
      }
      const screensDir = fileURLToPath(
        new URL("../../../web/src/screens/", import.meta.url),
      );
      const sweepScreens = new Set(Object.values(SWEEP).map((row) => row.screen));
      for (const file of readdirSync(screensDir)) {
        if (!file.endsWith(".tsx") || file.endsWith(".test.tsx")) {
          continue;
        }
        const text = readFileSync(join(screensDir, file), "utf8");
        for (const match of text.matchAll(
          /screenTestId\(\s*TEST_IDS\.([A-Za-z0-9_]+)/g,
        )) {
          const key = match[1]!;
          const id = entries.get(key);
          expect(id, `${file}: TEST_IDS.${key} exists`).toBeDefined();
          if (id) {
            expect(
              sweepScreens.has(id) || PUBLIC_SCREENS.includes(id),
              `screen "${id}" in ${file} has a row in the S-305 sweep table`,
            ).toBe(true);
          }
        }
      }
    });
  } finally {
    await alice.close();
  }
});
