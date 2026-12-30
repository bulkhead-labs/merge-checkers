import { test, expect } from "playwright/test";
import type { Page } from "playwright";

import { getBootstrapInvite } from "./support/control";
import { appOrigin, preflightUI } from "./support/ui";

test.setTimeout(120_000);

const INVITE_SLOT = "mc.enrollInviteToken";
const CLAIMED = "This gate is already set up.";
// Fixed dummies, never real invites.
const OLD_INVITE = "A".repeat(43);
const NEW_INVITE = "B".repeat(43);
const DUMMY_CODE = "ABCDEFGHJKMNPQRSTVWX";

async function mockSetupStatus(page: Page, status: number, body: unknown): Promise<void> {
  await page.route("**/v1/setup", (route) =>
    route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) }),
  );
}

async function setStoredInvite(page: Page, value: string): Promise<void> {
  await page.goto(appOrigin() + "/create-organization", { waitUntil: "domcontentloaded" });
  // Wait until the screen has rendered and handled the setup answer before
  // writing storage. The mount effect reads a stored code and inspects it, so a
  // write before mount would race that effect; and the fragment changes that
  // follow a call only differ from the address already on screen, so they stay
  // in the same document, which the screen subscribes to only after mount, as a
  // person pasting a link into the address bar would (#358).
  await expect(page.getByText(CLAIMED)).toBeVisible({ timeout: 15_000 });
  await page.evaluate(([key, v]) => sessionStorage.setItem(key!, v!), [INVITE_SLOT, value]);
}

async function storedInviteIs(page: Page, value: string): Promise<boolean> {
  return page.evaluate(([key, v]) => sessionStorage.getItem(key!) === v, [INVITE_SLOT, value]);
}

// S-259-11: a failed setup check stays unknown, and only the invite the server
// refused or that was used ever leaves the tab. The status is mocked because a
// healthy stack never fails it.
test("S-259-11 unknown setup status and stored invites", async ({ browser }) => {
  await preflightUI();
  const origin = appOrigin();
  const boot = await getBootstrapInvite();

  for (const [name, status, body] of [
    ["500", 500, { title: "Internal", status: 500, code: "internal" }],
    ["no answer in the body", 200, null],
  ] as const) {
    await test.step(`status unknown (${name})`, async () => {
      const context = await browser.newContext();
      try {
        const page = await context.newPage();
        await mockSetupStatus(page, status, body);
        const checked = page.waitForResponse("**/v1/setup");
        await page.goto(origin + "/create-organization", { waitUntil: "domcontentloaded" });
        await checked;
        await expect(page.getByTestId("create-org-code-input")).toBeEnabled({ timeout: 15_000 });
        await expect(page.getByText(CLAIMED)).toHaveCount(0);

        // The real code is accepted and kept in the tab.
        await page.goto(boot.invite_url, { waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("create-org-confirm")).toBeVisible({ timeout: 15_000 });

        // A malformed link and a wrong code show their own errors and leave the
        // working code alone.
        const error = page.getByTestId("create-org-error");
        await page.goto(origin + "/create-organization#code=short", {
          waitUntil: "domcontentloaded",
        });
        await expect(error).toContainText("This setup link is incomplete", { timeout: 15_000 });
        await page.getByTestId("create-org-code-input").fill("AAAA-BBBB-CCCC-DDDD-EEEE");
        await page.getByTestId("create-org-code-submit").click();
        await expect(error).toContainText("That code isn't valid", { timeout: 15_000 });
        await expect(page.getByText(CLAIMED)).toHaveCount(0);

        await page.reload({ waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("create-org-confirm")).toBeVisible({ timeout: 15_000 });
      } finally {
        await context.close();
      }
    });
  }

  await test.step("claimed gate: a malformed setup link keeps an ordinary invite", async () => {
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      await mockSetupStatus(page, 200, { setup_required: false });
      await setStoredInvite(page, OLD_INVITE);
      for (const fragment of ["#code=short", "#token=short"]) {
        await page.goto(origin + "/create-organization" + fragment, {
          waitUntil: "domcontentloaded",
        });
        await expect(page).toHaveURL(origin + "/create-organization", { timeout: 15_000 });
        await expect(page.getByText(CLAIMED)).toBeVisible({ timeout: 15_000 });
        expect(await storedInviteIs(page, OLD_INVITE)).toBe(true);
      }
    } finally {
      await context.close();
    }
  });

  await test.step("claimed gate: a used code on the GitHub callback says so", async () => {
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      await mockSetupStatus(page, 200, { setup_required: false });
      await setStoredInvite(page, DUMMY_CODE);
      await page.goto(origin + "/enroll/github/callback?code=dummy&state=dummy", {
        waitUntil: "domcontentloaded",
      });
      await expect(page.getByTestId("create-org")).toContainText(CLAIMED, { timeout: 15_000 });
      await expect(page.getByText("mc init keys")).toHaveCount(0);
      await expect(page.getByTestId("enroll-invalid")).toHaveCount(0);
    } finally {
      await context.close();
    }
  });

  await test.step("a new invite pasted after the GitHub redirect replaces the old one", async () => {
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      await mockSetupStatus(page, 200, { setup_required: false });
      const person = { person_id: "per_" + "a".repeat(32), github_login: "bob" };
      const json = (body: unknown) => ({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(body),
      });
      await page.route("**/v1/enroll/inspect", (route) => {
        const token = (route.request().postDataJSON() as { invite_token: string }).invite_token;
        return route.fulfill(
          json({
            kind: "join",
            org: token === NEW_INVITE ? "newer" : "older",
            expires_at: "2099-01-01T00:00:00Z",
          }),
        );
      });
      await page.route("**/v1/enroll/github/finish", (route) => route.fulfill(json({ person })));
      await page.route("**/v1/enroll/redeem", (route) =>
        route.fulfill(
          json({
            person,
            expires_at: "2099-01-01T00:00:00Z",
            challenge_id: "chl_" + "a".repeat(32),
            options: {
              challenge: "A".repeat(43),
              rp_id: "localhost",
              rp_name: "Merge Checkers",
              user_id: "AQID",
              user_name: "bob",
              user_display_name: "bob",
              timeout_ms: 60000,
              attestation: "none",
              resident_key: "required",
              user_verification: "required",
              exclude_credential_ids: [],
            },
          }),
        ),
      );
      let startedWith = "";
      await page.route("**/v1/enroll/github/start", (route) => {
        startedWith = (route.request().postDataJSON() as { invite_token: string }).invite_token;
        return route.fulfill({ status: 503, contentType: "application/json", body: "{}" });
      });

      await setStoredInvite(page, OLD_INVITE);
      await page.goto(origin + "/enroll/github/callback?code=dummy&state=dummy", {
        waitUntil: "domcontentloaded",
      });
      await expect(page.getByTestId("enroll-create-key-button")).toBeVisible({ timeout: 15_000 });
      await expect(page).toHaveURL(origin + "/enroll");

      // Only the fragment differs, so this stays in the same document, like
      // pasting the link into the address bar.
      await page.goto(origin + "/enroll#token=" + NEW_INVITE);
      await expect(page.getByRole("heading", { name: "Join newer" })).toBeVisible({
        timeout: 15_000,
      });
      await expect(page).toHaveURL(origin + "/enroll");
      expect(await storedInviteIs(page, NEW_INVITE)).toBe(true);
      await page.getByTestId("enroll-github-button").click();
      await expect.poll(() => startedWith === NEW_INVITE).toBe(true);

      // A malformed link shows the invalid state and keeps the stored invite.
      await page.goto(origin + "/enroll#token=short");
      await expect(page.getByTestId("enroll-invalid")).toBeVisible({ timeout: 15_000 });
      await expect(page).toHaveURL(origin + "/enroll");
      expect(await storedInviteIs(page, NEW_INVITE)).toBe(true);
    } finally {
      await context.close();
    }
  });
});
