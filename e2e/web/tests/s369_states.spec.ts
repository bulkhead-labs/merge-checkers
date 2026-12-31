import { expect, test } from "playwright/test";
import type { Locator, Page } from "playwright";

import { expectScreenFits } from "./support/overflow";
import { appOrigin, preflightUI } from "./support/ui";

test.setTimeout(170_000);

const ALICE = "per_" + "a".repeat(32);
const ALICE_PERSON = { person_id: ALICE, github_login: "alice", github_id: 42, roles: ["admin"] };
const REQUEST = "prp_" + "e".repeat(32);
const OPEN_UNTIL = "2099-01-01T00:05:00Z";
const PAST = "2026-12-20T12:00:00Z";
const SIZES = [
  [1280, 720],
  [390, 844],
] as const;

type Status = "applied" | "pending" | "rejected";

/** As begin gives it; only getProposal's answer also has `approvals`. */
const proposal = (status: Status) => ({
  proposal_id: REQUEST,
  action: {
    action: "key.enroll",
    org: "acme",
    base_policy_hash: "c".repeat(64),
    applies_at: 1_798_000_000,
    nonce: "n".repeat(43),
    expires: 4_070_908_800,
    person_id: ALICE,
  },
  digest: "A".repeat(43),
  display: "Let alice add one key to this gate.\nExactly this text is signed.",
  base_policy_hash: "c".repeat(64),
  applies_at: PAST,
  expires_at: "2099-01-01T00:00:00Z",
  created_at: PAST,
  status,
  ...(status === "rejected"
    ? { rejection: { person_id: ALICE, credential_id: "K", signed_at: PAST, seq: 9 } }
    : {}),
  quorum:
    status === "applied"
      ? { required_people: 1, approved_people: 1, satisfied: true }
      : { required_people: 1, approved_people: 0, satisfied: false },
  approve_url: `/proposals/${REQUEST}`,
  effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
});

// The new key's id is the bytes 1, 2, 3 in base64url, as the stand-in makes it.
const key = (credential_id: string, usable_after = PAST) => ({
  credential_id,
  person: { person_id: ALICE, github_login: "alice" },
  algorithm: "ES256",
  aaguid: "0".repeat(32),
  backup_eligible: false,
  sign_count: 1,
  enrolled_at: PAST,
  usable_after,
  status: "active",
  revoked_at: null,
});

interface Options {
  request?: Status;
  /** The request needs the reader's own approval, so the dialog shows its fields. */
  signsRequest?: boolean;
  finish?: "added" | "refused" | "lost";
}

const problem = (status: number, code: string, detail: string) => ({
  type: "about:blank",
  title: "problem",
  status,
  code,
  detail,
});

/** My keys with a gate that is played here. */
async function openKeys(page: Page, options: Options = {}): Promise<void> {
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await page.route(
    (url) => url.pathname.startsWith("/v1/"),
    async (route) => {
      const { pathname } = new URL(route.request().url());
      const answer = (json: unknown, status = 200) =>
        route.fulfill({
          status,
          json,
          contentType: status < 400 ? "application/json" : "application/problem+json",
        });
      switch (pathname) {
        case "/v1/session":
          return answer({
            org: "acme",
            person: ALICE_PERSON,
            expires_at: "2099-01-01T00:00:00Z",
          });
        case "/v1/people":
          return answer({ items: [{ person_id: ALICE, github_login: "alice", roles: ["admin"] }] });
        case "/v1/keys":
          return answer({ items: [key("KeyOne")] });
        case "/v1/keys/add/begin": {
          const status = options.signsRequest ? "pending" : (options.request ?? "applied");
          const record = proposal(status === "rejected" ? "pending" : status);
          return answer({
            proposal: record,
            ...(options.request
              ? {}
              : {
                  confirm: {
                    display: options.signsRequest ? record.display : "Add one key for alice.",
                    expires_at: OPEN_UNTIL,
                    options: {
                      challenge: options.signsRequest ? record.digest : "E".repeat(43),
                      rp_id: "localhost",
                      timeout_ms: 60_000,
                      user_verification: "required",
                      allow_credential_ids: ["S2V5T25l"],
                    },
                  },
                }),
          });
        }
        case "/v1/keys/add/confirm":
          return answer({
            proposal_id: REQUEST,
            expires_at: OPEN_UNTIL,
            options: {
              challenge: "I".repeat(43),
              rp_id: "localhost",
              rp_name: "Merge Checkers",
              user_id: "dXNlcg",
              user_name: "alice",
              user_display_name: "alice",
              timeout_ms: 60_000,
              attestation: "none",
              resident_key: "required",
              user_verification: "required",
              exclude_credential_ids: ["S2V5T25l"],
            },
          });
        case "/v1/keys/add/finish":
          return options.finish === "refused"
            ? answer(
                problem(
                  403,
                  "forbidden",
                  "This key is a synced passkey, and the current policy doesn't allow synced passkeys. Use a hardware or device-bound key, or ask an admin to allow synced passkeys.",
                ),
                403,
              )
            : options.finish === "lost"
              ? answer(problem(500, "internal", "internal"), 500)
              : answer({ person: ALICE_PERSON, credential: key("AQID", "2099-01-02T00:00:00Z") }, 201);
        case `/v1/proposals/${REQUEST}`:
          return answer({ ...proposal(options.request ?? "applied"), approvals: [] });
        default:
          return answer(problem(404, "not_found", "none"), 404);
      }
    },
  );
  await page.goto(appOrigin() + "/keys", { waitUntil: "domcontentloaded" });
  await expect(page.getByTestId("keys-table")).toBeVisible({ timeout: 15_000 });
}

/** Both key prompts wait to be touched; aborting ends them. */
async function stubKeyPrompts(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const state = { get: 0, create: 0, aborted: 0, touchKey: () => undefined as void };
    const bytes = () => new Uint8Array([1, 2, 3]).buffer;
    const prompt = (kind: "get" | "create", signal: AbortSignal | undefined, response: object) =>
      new Promise((resolve, reject) => {
        state[kind] += 1;
        state.touchKey = () => resolve({ type: "public-key", rawId: bytes(), response });
        signal?.addEventListener("abort", () => {
          state.aborted += 1;
          reject(new DOMException("aborted", "AbortError"));
        });
      });
    Object.assign(window, { keyPrompts: state });
    if (typeof PublicKeyCredential === "undefined") {
      Object.assign(window, { PublicKeyCredential: class {} });
    }
    Object.defineProperty(navigator, "credentials", {
      configurable: true,
      value: {
        get: ({ signal }: CredentialRequestOptions) =>
          prompt("get", signal ?? undefined, {
            authenticatorData: bytes(),
            clientDataJSON: bytes(),
            signature: bytes(),
            userHandle: null,
          }),
        create: ({ signal }: CredentialCreationOptions) =>
          prompt("create", signal ?? undefined, {
            attestationObject: bytes(),
            clientDataJSON: bytes(),
            getTransports: () => ["usb"],
          }),
      },
    });
  });
}

type Prompts = { get: number; create: number; aborted: number };
const prompts = (page: Page): Promise<Prompts> =>
  page.evaluate(() => {
    const { get, create, aborted } = (window as unknown as { keyPrompts: Prompts }).keyPrompts;
    return { get, create, aborted };
  });
const touchKey = (page: Page) =>
  page.evaluate(() =>
    (window as unknown as { keyPrompts: { touchKey(): void } }).keyPrompts.touchKey(),
  );

test("S-369-2 every step of adding a key by keyboard, its focus and its fit", async ({ browser }) => {
  await preflightUI();
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    await stubKeyPrompts(page);
    const add = page.getByTestId("keys-add-button");
    const step1 = page.getByTestId("key-confirmation");
    const step2 = page.getByTestId("add-key-dialog");
    const useKey = page.getByTestId("key-confirmation-confirm");
    const create = page.getByTestId("add-key-create");
    const status = page.getByTestId("add-key-status");
    const title = (dialog: Locator) => dialog.getByRole("heading", { level: 2 });
    /** Focuses a button and presses Enter on it. */
    const enter = async (button: Locator) => {
      await button.focus();
      await page.keyboard.press("Enter");
    };
    const toStep2 = async (options: Options = {}) => {
      await openKeys(page, options);
      await enter(add);
      await expect(title(step1)).toBeFocused();
      await enter(useKey);
      await expect(useKey).toHaveText("Waiting for your key…");
      await touchKey(page);
      await expect(title(step2)).toBeFocused();
    };

    await test.step("Enter goes through both steps, and each prompt has its own press", async () => {
      await toStep2();
      await expect(step1).toHaveCount(0);
      await expect(step2).toHaveAccessibleName("Now add your new key");
      expect(await prompts(page)).toEqual({ get: 1, create: 0, aborted: 0 });
      await enter(create);
      await expect(create).toHaveText("Waiting for your new key…");
      // Busy, but never `disabled`: some browsers drop the focus and the keys then.
      await expect(create).toHaveJSProperty("disabled", false);
      await expect(create).toBeFocused();
      await page.keyboard.press("Enter");
      expect(await prompts(page)).toEqual({ get: 1, create: 1, aborted: 0 });
      await touchKey(page);
      await expect(status).toContainText("Your new key was added.");
      await expect(step2).toHaveCount(0);
      await expect(add).toBeFocused();
    });

    await test.step("Escape ends a prompt, says that no key was added and gives the focus back", async () => {
      await openKeys(page);
      await enter(add);
      await expect(title(step1)).toBeFocused();
      await enter(useKey);
      await expect(useKey).toHaveText("Waiting for your key…");
      await page.keyboard.press("Escape");
      await expect(step1).toHaveCount(0);
      await expect(status).toHaveText("No key was added this time. Choose Add another key to go on.");
      await expect(add).toBeFocused();
      expect(await prompts(page)).toEqual({ get: 1, create: 0, aborted: 1 });

      await toStep2();
      await enter(create);
      await expect(create).toHaveText("Waiting for your new key…");
      await page.keyboard.press("Escape");
      await expect(step2).toHaveCount(0);
      await expect(status).toHaveText("No key was added this time. Choose Add another key to go on.");
      await expect(add).toBeFocused();
      expect(await prompts(page)).toEqual({ get: 1, create: 1, aborted: 1 });
    });

    for (const [width, height] of SIZES) {
      for (const colorScheme of ["light", "dark"] as const) {
        await test.step(`it fits at ${width}x${height}, ${colorScheme}`, async () => {
          await page.setViewportSize({ width, height });
          await page.emulateMedia({ colorScheme });
          const fits = (state: string, loaded: Locator) =>
            expectScreenFits(page, {
              screen: `adding a key, ${state}, ${width}x${height} ${colorScheme}`,
              loaded,
            });

          await openKeys(page, { signsRequest: true });
          await add.click();
          await expect(step1).toContainText("Your signature also approves this request.");
          await fits("step 1", step1);
          await page.getByTestId("key-confirmation-signs").locator("summary").click();
          await expect(step1.locator("table")).toBeVisible();
          await fits("step 1 with the exact text", step1);
          await expect(useKey).toBeInViewport({ ratio: 1 });

          await toStep2({ finish: "refused" });
          await fits("step 2", step2);
          await create.click();
          await touchKey(page);
          await expect(step2.getByRole("alert")).toContainText("No key was added this time. This key is a synced passkey");
          await expect(create).toHaveText("Add the new key");
          await fits("a refused key", step2);
          await expect(create).toBeInViewport({ ratio: 1 });

          await toStep2({ finish: "lost" });
          await create.click();
          await touchKey(page);
          await expect(status).toContainText("We couldn't confirm that your new key was added.");
          await fits("a lost answer", status);

          await toStep2();
          await create.click();
          await touchKey(page);
          await expect(status).toContainText("because your rules make new keys wait.");
          await fits("the key was added", status);

          const panel = page.getByTestId("add-key-request");
          await openKeys(page, { request: "pending" });
          await add.click();
          await expect(panel).toContainText("Your request needs approval first.");
          await expect(add).toBeFocused();
          await fits("a request that waits", panel);

          await openKeys(page, { request: "rejected" });
          await add.click();
          await page.getByTestId("keys-refresh-button").click();
          await expect(panel).toContainText("alice rejected this change");
          await fits("a rejected request", panel);
        });
      }
    }
  } finally {
    await context.close();
  }
});
