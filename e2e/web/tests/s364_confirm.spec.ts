import { expect, test } from "playwright/test";
import type { Page } from "playwright";
import { createHash } from "node:crypto";

import { mergePR, pushPR, waitCheck, type PRInfo } from "./support/control";
import { expectScreenFits } from "./support/overflow";
import { setUpGate } from "./support/people";
import {
  appOrigin,
  assertMergeAllowed,
  newHuman,
  openHeldPR,
  openReleaseDialog,
  signReleaseDialog,
} from "./support/ui";

test.setTimeout(170_000);

const WORKFLOW = ".github/workflows/ci.yml";
const SIGNED_KEYS = [
  "action",
  "base",
  "base_ref",
  "decision",
  "expires",
  "head",
  "nonce",
  "org",
  "policy_hash",
  "pr",
  "repo",
];

interface ApiRequest {
  digest: string;
  display: string;
  status: string;
  action: Record<string, string | number>;
}

async function readRequest(page: Page, path: string): Promise<ApiRequest> {
  const response = await page.request.get(`${appOrigin()}/v1${path}`);
  expect(response.status()).toBe(200);
  return (await response.json()) as ApiRequest;
}

/**
 * SHA-256 over the canonical JSON of the signed fields; the values here are plain
 * text and whole numbers. Without denies `overrules` is empty and isn't signed.
 */
function digestOf(action: ApiRequest["action"]): string {
  const canonical = JSON.stringify(action, SIGNED_KEYS);
  return createHash("sha256").update(canonical).digest("base64url");
}

const challengeOf = (clientDataJSON: string): string =>
  (JSON.parse(Buffer.from(clientDataJSON, "base64url").toString("utf8")) as { challenge: string })
    .challenge;

// The dialog signs exactly what the gate asked for, with a real key against the
// real gate. The states it can be in are unit tests; its keyboard, focus and fit
// are in s364_dialog.spec.ts.
test("S-364-1 S-364-3 S-364-4 a release signed on the pull request page", async ({ browser }) => {
  const alice = await newHuman(browser);
  const violations: string[] = [];
  try {
    const page = alice.page;
    await page.setViewportSize({ width: 1280, height: 720 });
    await setUpGate(alice, "alice");
    await page.exposeFunction("reportCspViolation", (what: string) => violations.push(what));
    await page.addInitScript(() => {
      document.addEventListener("securitypolicyviolation", (event) => {
        (window as unknown as { reportCspViolation(what: string): void }).reportCspViolation(
          `${event.violatedDirective} ${event.blockedURI}`,
        );
      });
    });

    const dialog = page.getByTestId("key-confirmation");
    const digest = page.getByTestId("key-confirmation-digest");
    const push = (branch: string, name: string, existing_pr?: number): Promise<PRInfo> =>
      pushPR({
        branch,
        files: { [WORKFLOW]: `name: ${name}\non: [push]\njobs: {}\n` },
        title: "Edit the workflow",
        author: "carol",
        existing_pr,
      });

    await test.step("S-364-1 the key signs exactly what the separate page shows", async () => {
      const pr = await push("s364-first", "s364-one");
      await openHeldPR(alice, pr);
      const path = await openReleaseDialog(page);
      const asked = await readRequest(page, path);

      expect(Object.keys(asked.action).sort()).toEqual([...SIGNED_KEYS, "overrules"].sort());
      expect(asked.action["overrules"]).toBe("");
      expect(asked.action).toMatchObject({
        action: "release",
        org: "local",
        repo: "app",
        pr: pr.pr,
        head: pr.head,
        base: pr.base,
        base_ref: "main",
        decision: pr.decision_id,
        policy_hash: pr.policy_hash,
      });
      expect(digestOf(asked.action)).toBe(asked.digest);

      await expect(dialog).toContainText(`You're letting local/app #${pr.pr} merge into main.`);
      await expect(dialog).toContainText(`This covers commit ${pr.head.slice(0, 7)} only.`);
      await expect(digest).toBeHidden();
      await page.getByTestId("key-confirmation-signs").locator("summary").click();
      await expect(digest).toHaveText(asked.digest);
      expect(await page.getByTestId("key-confirmation-text").textContent()).toBe(asked.display);

      const other = await alice.context.newPage();
      await other.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
      await expect(other.getByTestId("release-digest")).toHaveText(asked.digest, {
        timeout: 15_000,
      });
      await other.close();

      for (const colorScheme of ["dark", "light"] as const) {
        await page.emulateMedia({ colorScheme });
        for (const [width, height] of [
          [390, 844],
          [1280, 720],
        ] as const) {
          await page.setViewportSize({ width, height });
          await expectScreenFits(page, {
            screen: `real key confirmation ${width}x${height} ${colorScheme}`,
            loaded: dialog,
          });
        }
      }

      const sending = page.waitForRequest(
        (request) => new URL(request.url()).pathname === `/v1${path}/approve`,
      );
      await signReleaseDialog(page);
      const body = (await sending).postDataJSON() as { assertion: { client_data_json: string } };
      expect(challengeOf(body.assertion.client_data_json)).toBe(asked.digest);
      expect(new URL(page.url()).pathname).toBe(`/prs/local/app/${pr.pr}`);
      expect((await readRequest(page, path)).status).toBe("released");

      await waitCheck({ head: pr.head, decision_id: pr.decision_id, conclusion: "success" });
      assertMergeAllowed(await mergePR({ pr: pr.pr, author: "alice" }), pr.pr);
    });

    await test.step("S-364-3 a push while it is open takes the key button away", async () => {
      const before = await push("s364-second", "s364-two");
      await openHeldPR(alice, before);
      const path = await openReleaseDialog(page);
      const asked = await readRequest(page, path);
      await page.getByTestId("key-confirmation-signs").locator("summary").click();
      await expect(digest).toHaveText(asked.digest);
      await expect(page.getByTestId("key-confirmation-confirm")).toBeVisible();

      const after = await push("s364-second", "s364-three", before.pr);
      expect(after.head).not.toBe(before.head);
      await expect(page.getByTestId("key-confirmation-confirm")).toHaveCount(0, {
        timeout: 15_000,
      });
      await expect(dialog).toContainText(
        "This pull request changed, so this can't be signed any more. Close this and read what changed.",
      );
      // What was being signed stays as it was; the new commit never takes its place.
      await expect(digest).toHaveText(asked.digest);
      await expect(dialog).toContainText(`This covers commit ${before.head.slice(0, 7)} only.`);
      await page.getByTestId("key-confirmation-close").click();
      await expect(dialog).toHaveCount(0);
      await expect(page.getByTestId("pr-changed-notice")).toContainText(after.head.slice(0, 7));

      await test.step("S-364-4 a lost answer is read back from the gate", async () => {
        // The new decision may still be on its way to the page.
        await expect(page.getByTestId("pr-detail")).toContainText(after.decision_id, {
          timeout: 15_000,
        });
        const second = await openReleaseDialog(page);
        expect(second).not.toBe(path);
        let reached = 0;
        await page.route(`**/v1${second}/approve`, async (route) => {
          reached = (await route.fetch()).status();
          await route.abort();
        });
        await page.getByTestId("key-confirmation-confirm").click();
        await expect(dialog).toContainText("We couldn't confirm that your signature arrived.", {
          timeout: 15_000,
        });
        await expect(dialog).toContainText(
          "Release complete: 1 of 1 people approved this exact action.",
          { timeout: 15_000 },
        );
        expect(reached).toBe(200);
        await expect(dialog).not.toContainText("Nothing was signed");
        await expect(page.getByTestId("key-confirmation-confirm")).toHaveCount(0);
        await page.getByTestId("key-confirmation-close").click();
        await expect(page.getByTestId("release-panel")).toHaveAttribute("data-state", "released", {
          timeout: 15_000,
        });
        await waitCheck({
          head: after.head,
          decision_id: after.decision_id,
          conclusion: "success",
        });
        assertMergeAllowed(await mergePR({ pr: after.pr, author: "alice" }), after.pr);
      });
    });

    expect(violations).toEqual([]);
  } finally {
    await alice.close();
  }
});
