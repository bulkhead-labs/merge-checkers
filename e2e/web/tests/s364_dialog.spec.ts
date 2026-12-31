import { expect, test } from "playwright/test";
import type { Page } from "playwright";

import { expectScreenFits } from "./support/overflow";
import { appOrigin, preflightUI } from "./support/ui";

test.setTimeout(170_000);

const ALICE = "per_" + "a".repeat(32);
const REQUEST = `rrq_${"a".repeat(32)}`;
const DECISION = "d".repeat(64);
const HEAD = "1".repeat(40);
const BASE = "2".repeat(40);
const INPUT = "f".repeat(64);
const POLICY = "c".repeat(64);
const PATH = "/prs/acme/app/7";
const SIZES = [
  [1280, 720],
  [390, 844],
] as const;

const NO_DENIES = { state: "none", needed: 0, people: 0, items: [] };

const DETAIL = {
  owner: "acme",
  repo: "app",
  number: 7,
  snapshot: null,
  input: { input_hash: INPUT, readable: true, reasons: [] },
  current: true,
  denies: NO_DENIES,
  decision: {
    decision_id: DECISION,
    repo: "app",
    number: 7,
    head_sha: HEAD,
    base_sha: BASE,
    base_ref: "main",
    policy_hash: POLICY,
    class: "ordinary",
    status: "held",
    complete: true,
    valid: true,
    opened_seq: 1,
    recorded_seq: 2,
    input_hash: INPUT,
    snapshot_seq: 1,
    passes: false,
    reasons: [],
    verdicts: [],
    settlement: null,
    denies: NO_DENIES,
  },
  history: [],
  history_truncated: false,
};

const content = (warnings: boolean) => ({
  owner: "acme",
  repo: "app",
  number: 7,
  input_hash: INPUT,
  head: HEAD,
  base: BASE,
  title: warnings ? "Edit CI \u202e" + "with a long title that keeps going ".repeat(6) : "Edit CI",
  body: "",
  title_truncated: false,
  body_truncated: false,
  diff: {
    state: "ok",
    text: "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n+y\n",
    truncated: warnings,
  },
  runs: [],
});

const request = (status: string) => ({
  release_request_id: REQUEST,
  action: {
    action: "release",
    org: "acme",
    repo: "app",
    pr: 7,
    head: HEAD,
    base: BASE,
    base_ref: "main",
    decision: DECISION,
    policy_hash: POLICY,
    nonce: "n".repeat(43),
    expires: 4_070_908_800,
    overrules: "",
  },
  overrules: [],
  digest: "A".repeat(43),
  display: "Release acme/app #7\nExactly this text is signed.",
  approve_url: `/release-requests/${REQUEST}`,
  created_at: "2026-12-26T12:00:00Z",
  expires_at: "2099-01-01T00:00:00Z",
  status,
  approvals: [],
  quorum: { required_people: 1, approved_people: 0, satisfied: false },
});

interface Options {
  /** The content of the pull request has two things to warn about. */
  warnings?: boolean;
  /** Every read of the release request fails, also the one after a signature. */
  unreadable?: boolean;
}

/**
 * A page whose gate is played here, with a key prompt that waits to be touched.
 * Calling the result ends the request's life and lets the page's live feed open,
 * which makes the page read again.
 */
async function openPR(page: Page, options: Options = {}): Promise<() => void> {
  await page.unrouteAll({ behavior: "ignoreErrors" });
  let status = "open";
  let openFeed = () => undefined as void;
  const feedOpens = new Promise<void>((resolve) => {
    openFeed = resolve;
  });
  await page.route(
    (url) => url.pathname.startsWith("/v1/"),
    async (route) => {
      const { pathname } = new URL(route.request().url());
      const post = route.request().method() === "POST";
      const answer = (json: unknown, status = 200) => route.fulfill({ status, json });
      switch (pathname) {
        case "/v1/session":
          return answer({
            org: "acme",
            person: { person_id: ALICE, github_login: "alice", github_id: 42, roles: ["admin"] },
            expires_at: "2099-01-01T00:00:00Z",
          });
        case "/v1/people":
          return answer({
            items: [{ person_id: ALICE, github_login: "alice", roles: ["admin"] }],
          });
        case "/v1/events":
          if (route.request().headers()["accept"]?.includes("text/event-stream")) {
            await feedOpens; // Waits, so nothing on the page changes by itself.
            return route.fulfill({ contentType: "text/event-stream", body: ": hello\n\n" });
          }
          return answer({ events: [], head: 5, next_after: 5 });
        case `/v1${PATH}`:
          return answer(DETAIL);
        case `/v1${PATH}/content`:
          return answer(content(options.warnings ?? false));
        case `/v1${PATH}/explain`:
          return answer({
            repo: "app",
            number: 7,
            decision_id: DECISION,
            outcome: "held",
            held: true,
            passes: false,
            reasons: [],
            pending_checks: [],
            requires_person: true,
            release: {
              allowed: true,
              required_approvals: 1,
              initiator_rule: "initiators_excluded",
              ...(status === "open" ? { approve_url: `/release-requests/${REQUEST}` } : {}),
            },
            summary: "Held.",
            viewer: "can_sign",
            denies: NO_DENIES,
          });
        case "/v1/release-requests":
          expect(post).toBe(true);
          return answer(request(status), 201);
        case `/v1/release-requests/${REQUEST}`:
          return options.unreadable
            ? answer({ type: "about:blank", title: "broken", status: 500, code: "internal" }, 500)
            : answer(request(status));
        case `/v1/release-requests/${REQUEST}/approve`:
          return answer({ type: "about:blank", title: "broken", status: 500, code: "internal" }, 500);
        default:
          return answer({ type: "about:blank", title: "none", status: 404, code: "not_found" }, 404);
      }
    },
  );
  await page.goto(appOrigin() + PATH, { waitUntil: "domcontentloaded" });
  await expect(page.getByTestId("release-start-button")).toHaveText("Release", {
    timeout: 15_000,
  });
  return () => {
    status = "expired";
    openFeed();
  };
}

/** Counts prompts; `touchKey()` answers the open one, and aborting ends it. */
async function stubKeyPrompt(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const state = { prompts: 0, aborted: 0, touchKey: () => undefined as void };
    const bytes = () => new Uint8Array([1, 2, 3]).buffer;
    Object.assign(window, { keyPrompt: state });
    if (typeof PublicKeyCredential === "undefined") {
      Object.assign(window, { PublicKeyCredential: class {} });
    }
    Object.defineProperty(navigator, "credentials", {
      configurable: true,
      value: {
        get: ({ signal }: CredentialRequestOptions) =>
          new Promise((resolve, reject) => {
            state.prompts += 1;
            state.touchKey = () =>
              resolve({
                type: "public-key",
                rawId: bytes(),
                response: {
                  authenticatorData: bytes(),
                  clientDataJSON: bytes(),
                  signature: bytes(),
                  userHandle: null,
                },
              });
            signal?.addEventListener("abort", () => {
              state.aborted += 1;
              reject(new DOMException("aborted", "AbortError"));
            });
          }),
        create: () => Promise.reject(new DOMException("not here", "NotAllowedError")),
      },
    });
  });
}

const keyPrompt = (page: Page) =>
  page.evaluate(() => {
    const { prompts, aborted } = (
      window as unknown as { keyPrompt: { prompts: number; aborted: number } }
    ).keyPrompt;
    return { prompts, aborted };
  });

const touchKey = (page: Page) =>
  page.evaluate(() =>
    (window as unknown as { keyPrompt: { touchKey(): void } }).keyPrompt.touchKey(),
  );

/** The buttons and sections Tab stops at, until one comes round again. */
async function tabStops(page: Page): Promise<string[]> {
  const stops: string[] = [];
  for (let i = 0; i < 12; i++) {
    await page.keyboard.press("Tab");
    const stop = await page.evaluate(() => {
      const el = document.activeElement;
      if (!el || el === document.body || el === document.documentElement) {
        return "browser"; // The browser's own controls are outside the page.
      }
      if (!el.closest("dialog")) {
        return `behind the dialog: ${el.outerHTML.slice(0, 80)}`;
      }
      return el.matches("button, summary") ? (el.textContent ?? "").trim() : "text";
    });
    expect(stop).not.toContain("behind the dialog");
    if (stops.includes(stop) && stop !== "browser" && stop !== "text") {
      break;
    }
    if (stop !== "browser" && stop !== "text") {
      stops.push(stop);
    }
  }
  return stops;
}

test("S-364-6 the key confirmation by keyboard, its focus and its fit", async ({ browser }) => {
  await preflightUI();
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    await stubKeyPrompt(page);
    const dialog = page.getByTestId("key-confirmation");
    const title = dialog.getByRole("heading", { level: 2 });
    const start = page.getByTestId("release-start-button");
    const confirm = page.getByTestId("key-confirmation-confirm");
    const close = page.getByTestId("key-confirmation-close");
    const panel = page.getByTestId("release-panel");

    await test.step("a held Enter opens it and signs nothing", async () => {
      await openPR(page);
      await start.focus();
      await page.keyboard.down("Enter");
      await expect(dialog).toBeVisible();
      await expect(title).toBeFocused();
      await expect(dialog).toHaveAccessibleName("Release “Edit CI”?");
      for (let i = 0; i < 5; i++) {
        await page.keyboard.down("Enter"); // Repeats, as a held key does.
      }
      await page.keyboard.up("Enter");
      expect(await keyPrompt(page)).toEqual({ prompts: 0, aborted: 0 });
      await expect(title).toBeFocused();
    });

    await test.step("Tab goes in order and never to the page behind", async () => {
      expect(await tabStops(page)).toEqual([
        "Exactly what your key signs",
        "Cancel",
        "Release with your key",
      ]);
    });

    await test.step("Escape closes it and gives the focus back", async () => {
      await page.keyboard.press("Escape");
      await expect(dialog).toHaveCount(0);
      await expect(start).toBeFocused();
      await expect(panel).not.toContainText("Nothing was signed.");
      expect(await keyPrompt(page)).toEqual({ prompts: 0, aborted: 0 });
    });

    await test.step("Escape during the prompt ends the prompt too", async () => {
      await page.keyboard.press("Enter");
      await expect(title).toBeFocused();
      await confirm.focus();
      await page.keyboard.press("Enter");
      await expect(confirm).toHaveText("Waiting for your key…");
      // Busy, but never `disabled`: some browsers drop the focus and the keys then.
      await expect(confirm).toHaveJSProperty("disabled", false);
      await expect(confirm).toBeFocused();
      await expect.poll(() => keyPrompt(page)).toEqual({ prompts: 1, aborted: 0 });
      await page.keyboard.press("Enter");
      expect(await keyPrompt(page)).toEqual({ prompts: 1, aborted: 0 });
      await page.keyboard.press("Escape");
      await expect(dialog).toHaveCount(0);
      await expect.poll(() => keyPrompt(page)).toEqual({ prompts: 1, aborted: 1 });
      await expect(panel).toContainText("Nothing was signed.");
      await expect(start).toBeFocused();
    });

    await test.step("once it can't be signed, the focus goes to Close", async () => {
      const expire = await openPR(page);
      await start.click();
      await expect(title).toBeFocused();
      await confirm.focus();
      expire();
      await expect(confirm).toHaveCount(0, { timeout: 15_000 });
      await expect(dialog).toContainText(
        "This request expired before enough people signed it. Close this and start again.",
      );
      await expect(close).toHaveText("Close");
      await expect(close).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(dialog).toHaveCount(0);
      await expect(start).toBeFocused();
      // The panel keeps what the dialog had found out.
      await expect(panel).toContainText("This request expired before enough people signed it.");
    });

    await test.step("while a result isn't known there is no key button", async () => {
      await openPR(page, { unreadable: true });
      await start.click();
      await expect(title).toBeFocused();
      await confirm.focus();
      await page.keyboard.press("Enter");
      await expect(confirm).toHaveText("Waiting for your key…");
      await touchKey(page);
      await expect(confirm).toHaveCount(0);
      await expect(dialog.getByRole("alert")).toHaveText(
        "We couldn't confirm that your signature arrived. We couldn't load the latest state. Close this and use Refresh before you try again.",
      );
      await expect(close).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(panel).toContainText("We can't tell if that went through");
      await expect(start).toHaveCount(0);
      await expect(panel).not.toContainText("Nothing was signed.");
    });

    for (const [width, height] of SIZES) {
      for (const colorScheme of ["light", "dark"] as const) {
        await test.step(`it fits at ${width}x${height}, ${colorScheme}`, async () => {
          await page.setViewportSize({ width, height });
          await page.emulateMedia({ colorScheme });
          const fits = async (state: string) => {
            await expectScreenFits(page, {
              screen: `key confirmation, ${state}, ${width}x${height} ${colorScheme}`,
              loaded: dialog,
            });
            await expect(confirm).toBeInViewport({ ratio: 1 });
            await expect(close).toBeInViewport({ ratio: 1 });
          };
          await openPR(page);
          await start.click();
          await expect(dialog).toBeVisible();
          await fits("as it opens");

          await openPR(page, { warnings: true });
          await start.click();
          await expect(dialog.locator(".callout")).toHaveCount(2);
          await fits("two warnings");

          // A long list between the sentence and the exact text, and an error.
          await page.evaluate(() => {
            const list = document.createElement("ul");
            for (let i = 0; i < 10; i++) {
              const row = document.createElement("li");
              row.textContent = `Row ${i}: one more thing to read before this is signed`;
              list.append(row);
            }
            document.querySelector("dialog .dialog-body")!.append(list);
          });
          await page.getByTestId("key-confirmation-signs").locator("summary").click();
          await confirm.click();
          await expect(confirm).toHaveText("Waiting for your key…");
          await touchKey(page);
          await expect(dialog.locator(".problem-banner")).toBeVisible();
          await expect(confirm).toHaveText("Release with your key");
          await fits("a list, the exact text and an error");
        });
      }
    }
  } finally {
    await context.close();
  }
});
