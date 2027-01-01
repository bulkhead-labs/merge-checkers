import { expect, test } from "playwright/test";
import type { Locator, Page } from "playwright";

import { expectScreenFits } from "./support/overflow";
import { appOrigin, preflightUI } from "./support/ui";

test.setTimeout(170_000);

const ALICE = "per_" + "a".repeat(32);
const BOB = "per_" + "b".repeat(32);
const CHANGE = "/proposals/prp_" + "e".repeat(32);
const OLD_RULES = "b".repeat(64);
const NEW_RULES = "c".repeat(64);
const PAST = "2026-12-20T12:00:00Z";
const LATER = "2099-01-01T00:00:00Z";
const SIZES = [
  [1280, 720],
  [390, 844],
] as const;

const KINDS = {
  "policy.change": { title: "Change the rules", fields: { policy_hash: NEW_RULES } },
  "person.add": {
    title: `Add ${"a-very-long-github-login-".repeat(2).slice(0, 39)} as an admin`,
    fields: {
      github_login: "a-very-long-github-login-".repeat(2).slice(0, 39),
      roles: ["admin"],
      first_key: true,
    },
  },
  "key.enroll": { title: "Let bob add a key", fields: { person_id: BOB } },
  "key.revoke": { title: "Remove bob's last key", fields: { credential_id: "KeyOfBob" } },
} as const;
type Kind = keyof typeof KINDS;

const approval = (person_id: string) => ({
  person_id,
  credential_id: person_id === ALICE ? "KeyOfAlice" : "KeyOfBob",
  signed_at: PAST,
  seq: 7,
});

/** Every state: how the box begins, and whether the reader can approve or reject. */
const STATES = {
  "not signed": { status: "pending", approvals: [BOB], title: "Waiting for approval", opens: true, rejects: true },
  "signed by the reader": { status: "pending", approvals: [ALICE], title: "You approved this", rejects: true },
  approved: { status: "approved", approvals: [ALICE, BOB], title: "Approved, not in effect yet", rejects: true },
  applied: { status: "applied", approvals: [ALICE, BOB], title: "Applied" },
  "ran out": { status: "expired", approvals: [], title: "This ran out" },
  replaced: { status: "superseded", approvals: [BOB], title: "Out of date" },
  rejected: { status: "rejected", approvals: [BOB], title: "Rejected" },
  "a newer gate": { status: "paused", approvals: [], title: "We don't know how this stands" },
} as const;
type State = keyof typeof STATES;

const rules = (required: number, prompt: string) => ({
  repos: ["acme/app"],
  checks: [{ id: "review", kind: "llm", mode: "required", weight: 1, llm: { prompt, model: "main" } }],
  release: { required, approvers: [ALICE, BOB], allow_initiators: false, allow_synced_passkeys: true, aaguids: null },
  governance: { admins: [ALICE, BOB], admin_quorum: 2, change_delay_seconds: 0 },
});
const LONG_WORD = "https://example.com/" + "path-".repeat(60);

function changeIn(kind: Kind, state: State) {
  const { status, approvals } = STATES[state];
  const loosens = kind === "policy.change" || kind === "person.add";
  return {
    proposal_id: CHANGE.slice("/proposals/".length),
    action: {
      action: kind,
      org: "acme",
      base_policy_hash: OLD_RULES,
      applies_at: 1_798_000_000,
      nonce: "n".repeat(43),
      expires: 4_070_908_800,
      ...KINDS[kind].fields,
    },
    digest: "A".repeat(43),
    display: `Change for acme.\naction: "${kind}"\nExactly this text is signed.`,
    base_policy_hash: OLD_RULES,
    applies_at: state === "approved" ? LATER : PAST,
    expires_at: LATER,
    created_at: PAST,
    status,
    approvals: approvals.map(approval),
    ...(state === "rejected"
      ? { rejection: { person_id: BOB, credential_id: "KeyOfBob", signed_at: PAST, seq: 9 } }
      : {}),
    quorum: { required_people: 2, approved_people: approvals.length, satisfied: approvals.length === 2 },
    approve_url: CHANGE,
    effect: { kind: loosens ? "loosening" : "neutral", egress: kind === "policy.change", waits: false, delay_seconds: 0 },
    ...(kind === "policy.change"
      ? {
          policy_diff: {
            base_policy_hash: OLD_RULES,
            policy_hash: NEW_RULES,
            changes: [
              {
                path: "release.required",
                area: "release",
                effect: "loosening",
                egress: false,
                summary: "required releases from 2 to 1",
                before: "2",
                after: "1",
                before_bytes: 1,
                after_bytes: 1,
                truncated: false,
              },
            ],
            total_changes: 1,
            omitted: { loosening: 0, tightening: 0, neutral: 0 },
          },
        }
      : {}),
  };
}

const key = (credential_id: string, person_id: string) => ({
  credential_id,
  person: { person_id, github_login: person_id === ALICE ? "alice" : "bob" },
  algorithm: "ES256",
  aaguid: "0".repeat(32),
  backup_eligible: false,
  sign_count: 1,
  enrolled_at: PAST,
  usable_after: PAST,
  status: "active",
  revoked_at: null,
});

/** What goes wrong: the full rules don't load, the text to sign changes, or the key is refused. */
type Trouble = "no full rules" | "another digest" | "key refused";

/** What the gate answers to Reject: an answer about this change, with a digest of its own. */
const rejectBegin = (proposal_digest: string) => ({
  action: {
    action: "proposal.reject",
    org: "acme",
    proposal_id: CHANGE.slice("/proposals/".length),
    proposal_digest,
    nonce: "n".repeat(43),
    expires: 4_070_908_800,
  },
  display: "Reject a suggested change.\nExactly this text is signed.",
  expires_at: LATER,
  options: {
    challenge: "B".repeat(42) + "A",
    rp_id: "localhost",
    timeout_ms: 60_000,
    user_verification: "required",
    allow_credential_ids: ["AQID"],
  },
});

/** The page of one change, with its gate played here. The result puts it in another state. */
async function openChange(
  page: Page,
  kind: Kind,
  first: State,
  trouble?: Trouble,
): Promise<(next: State) => void> {
  await page.unrouteAll({ behavior: "ignoreErrors" });
  let state = first;
  let digest = "A".repeat(43);
  let openFeed = () => undefined as void;
  const feedOpens = new Promise<void>((resolve) => {
    openFeed = resolve;
  });
  await page.route(
    (url) => url.pathname.startsWith("/v1/"),
    async (route) => {
      const { pathname } = new URL(route.request().url());
      const answer = (json: unknown, status = 200) =>
        route.fulfill({
          status,
          contentType: status < 400 ? "application/json" : "application/problem+json",
          body: JSON.stringify(json),
        });
      const base = rules(2, "Look for mistakes.");
      switch (pathname) {
        case "/v1/session":
          return answer({
            org: "acme",
            person: { person_id: ALICE, github_login: "alice", github_id: 42, roles: ["admin"] },
            expires_at: LATER,
          });
        case "/v1/people":
          return answer({
            items: [
              { person_id: ALICE, github_login: "alice", roles: ["admin"] },
              { person_id: BOB, github_login: "bob", roles: ["admin"] },
            ],
          });
        case "/v1/keys":
          return answer({ items: [key("KeyOfAlice", ALICE), key("KeyOfBob", BOB)] });
        case "/v1/policy":
          return answer({ policy: base, policy_hash: OLD_RULES, policy_seq: 1 });
        case "/v1/events":
          if (route.request().headers()["accept"]?.includes("text/event-stream")) {
            await feedOpens; // Waits, so nothing on the page changes by itself.
            return route.fulfill({ contentType: "text/event-stream", body: ": hello\n\n" });
          }
          return answer({ events: [], head: 5, next_after: 5 });
        case `/v1${CHANGE}`:
          return answer({ ...changeIn(kind, state), digest });
        case `/v1${CHANGE}/reject/begin`:
          return answer(rejectBegin(digest));
        case `/v1${CHANGE}/reject/finish`:
        case `/v1${CHANGE}/approve`:
          return answer(
            {
              type: "about:blank",
              title: "Forbidden",
              status: 403,
              code: "forbidden",
              detail: "caller is not allowed to perform this operation",
            },
            403,
          );
        case `/v1${CHANGE}/policy`:
          if (trouble === "no full rules") {
            return answer({ type: "about:blank", title: "internal", status: 500, code: "internal" }, 500);
          }
          return answer({
            base_policy_hash: OLD_RULES,
            policy_hash: NEW_RULES,
            base,
            proposed: rules(1, `Look for mistakes.\n${LONG_WORD}`),
          });
        default:
          return answer({ type: "about:blank", title: "none", status: 404, code: "not_found" }, 404);
      }
    },
  );
  await page.goto(appOrigin() + CHANGE, { waitUntil: "domcontentloaded" });
  await expect(page.locator("#proposal-title")).toBeVisible({ timeout: 15_000 });
  return (next) => {
    state = next;
    if (trouble === "another digest") {
      digest = "B".repeat(43);
    }
    openFeed(); // The page reads again once its live feed opens.
  };
}

/** How much of the text lies outside the box, above it or behind its pinned buttons, in pixels. */
const hiddenPart = (line: Locator) =>
  line.evaluate((el) => {
    const text = el.getBoundingClientRect();
    const box = el.closest("aside")!.getBoundingClientRect();
    const buttons = el.closest("aside")!.querySelector(".decision-box-actions")!.getBoundingClientRect();
    return Math.max(0, box.top - text.top, text.bottom - buttons.top);
  });

const DIALOG_ITSELF = "the dialog itself";

/** What Tab stops at, by its text, until one comes round again. */
async function tabStops(page: Page): Promise<string[]> {
  const stops: string[] = [];
  for (let i = 0; i < 40; i++) {
    await page.keyboard.press("Tab");
    const stop = await page.evaluate((dialogItself) => {
      const el = document.activeElement;
      if (!el || el === document.body || el === document.documentElement) {
        return ""; // The browser's own controls are outside the page.
      }
      if (el.matches("dialog[open]")) {
        return dialogItself;
      }
      const behind = document.querySelector("dialog[open]") && !el.closest("dialog");
      return `${behind ? "behind the dialog: " : ""}${(el.textContent ?? "").trim()}`;
    }, DIALOG_ITSELF);
    if (stops.includes(stop)) {
      break;
    }
    if (stop !== "") {
      stops.push(stop);
    }
  }
  return stops;
}

test("S-367-2 every kind of change in every state, by keyboard and at both widths", async ({
  browser,
}) => {
  await preflightUI();
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    const approve = page.getByTestId("proposal-approve-button");
    const reject = page.getByTestId("proposal-reject-button");
    const box = page.getByTestId("proposal-state");
    const dialog = page.getByTestId("key-confirmation");
    const close = page.getByTestId("key-confirmation-close");

    await test.step("the keyboard opens it, stays in it and comes back", async () => {
      const put = await openChange(page, "policy.change", "not signed");
      await expect(page.getByTestId("proposal-unlisted")).toBeVisible({ timeout: 15_000 });
      await approve.focus();
      await page.keyboard.press("Enter");
      await expect(dialog.getByRole("heading", { level: 2 })).toBeFocused();
      expect(await tabStops(page)).toEqual([
        "Exactly what your key signs",
        "Cancel",
        "Approve with your key",
        // WebKit also stops at any open <dialog>, before its first control: here, once Tab comes round.
        ...(browser.browserType().name() === "webkit" ? [DIALOG_ITSELF] : []),
      ]);
      await page.keyboard.press("Escape");
      await expect(dialog).toHaveCount(0);
      await expect(approve).toBeFocused();
      // From the button on: Reject, the other way to sign, what changes, then the details.
      const after = await tabStops(page);
      expect(after.slice(0, 3)).toEqual([
        "Reject",
        "Sign out and sign in with a different key",
        "View today's rules",
      ]);
      expect(after).toContain("Technical details");

      await reject.focus();
      await page.keyboard.press("Enter");
      await expect(dialog.getByRole("heading", { level: 2 })).toBeFocused();
      await expect(dialog).toHaveAccessibleName("Reject “Change the rules”?");
      await page.keyboard.press("Escape");
      await expect(dialog).toHaveCount(0);
      await expect(reject).toBeFocused();

      await approve.focus();
      await page.keyboard.press("Enter");
      await expect(dialog.getByRole("heading", { level: 2 })).toBeFocused();
      await page.getByTestId("key-confirmation-confirm").focus();
      put("rejected");
      await expect(page.getByTestId("key-confirmation-confirm")).toHaveCount(0, {
        timeout: 15_000,
      });
      await expect(dialog).toContainText("Rejected. bob rejected this change on");
      await expect(close).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(dialog).toHaveCount(0);
      await expect(approve).toHaveCount(0);
      await expect(page.getByRole("complementary", { name: "Decision" })).toBeFocused();
    });

    await test.step("on a phone, why it can't be approved is never behind the buttons", async () => {
      // The gate refuses this key. WebKit has none of the three over plain http.
      await page.addInitScript(() => {
        const bytes = new Uint8Array([1, 2, 3]).buffer;
        const get = async () => ({
          type: "public-key",
          rawId: bytes,
          response: { authenticatorData: bytes, clientDataJSON: bytes, signature: bytes, userHandle: null },
        });
        Object.defineProperty(navigator, "credentials", { value: { get } });
        Object.defineProperty(window, "PublicKeyCredential", { value: class {} });
        Object.defineProperty(window, "isSecureContext", { value: true });
      });
      for (const [width, height] of [
        [360, 640],
        [390, 844],
      ] as const) {
        await page.setViewportSize({ width, height });
        const inView = async (line: Locator, words: string) => {
          await expect(line).toContainText(words, { timeout: 15_000 });
          expect(await hiddenPart(line), `${words} at ${width}x${height}`).toBe(0);
        };
        await openChange(page, "policy.change", "not signed", "no full rules");
        await inView(page.getByTestId("proposal-approve-blocked"), "The full change didn't load.");

        const put = await openChange(page, "key.enroll", "not signed", "another digest");
        await expect(approve).toBeEnabled({ timeout: 15_000 });
        put("not signed");
        await inView(page.getByTestId("proposal-changed"), "This request changed.");

        await openChange(page, "key.enroll", "not signed", "key refused");
        await approve.click({ timeout: 15_000 });
        await page.getByTestId("key-confirmation-confirm").click();
        await expect(dialog).toContainText("not allowed to approve", { timeout: 15_000 });
        await close.click();
        await inView(page.locator("aside").getByTestId("error-banner"), "not allowed to approve");
        await reject.click();
        await page.getByTestId("key-confirmation-confirm").click();
        await expect(dialog).toHaveCount(0, { timeout: 15_000 });
        await inView(page.locator("aside").getByTestId("error-banner"), "The gate refused your signature. Start again.");

        // The box takes at most 40% of the window, with both buttons in it, and no warning stays under it.
        for (const [kind, state, count] of [
          ["policy.change", "not signed", 2],
          ["policy.change", "approved", 2],
          ["person.add", "not signed", 2],
          ["person.add", "approved", 2],
          ["key.revoke", "not signed", 1],
        ] as const) {
          const where = `${kind}, ${state}, ${width}x${height}`;
          await openChange(page, kind, state);
          const warnings = page.locator(".proposal-screen > .callout");
          await expect(warnings, where).toHaveCount(count, { timeout: 15_000 });
          await expect(reject).toBeEnabled({ timeout: 15_000 });
          await expect(reject).toBeInViewport({ ratio: 1 });
          if (state === "not signed") {
            await expect(approve).toBeInViewport({ ratio: 1 });
          }
          const aside = (await page.locator("aside.decision-box").boundingBox())!;
          expect(aside.height, where).toBeLessThanOrEqual(height * 0.4 + 1);
          for (const warning of await warnings.all()) {
            await warning.evaluate((el) => el.scrollIntoView({ block: "start" }));
            const shown = (await warning.boundingBox())!;
            expect(shown.y + shown.height, where).toBeLessThanOrEqual(aside.y);
          }
        }
      }
    });

    for (const kind of Object.keys(KINDS) as Kind[]) {
      await test.step(`${kind} says how it stands, and fits`, async () => {
        for (const state of Object.keys(STATES) as State[]) {
          const want = STATES[state];
          await openChange(page, kind, state);
          await expect(box.getByRole("heading")).toHaveText(want.title);
          await expect(box).toHaveAttribute("data-state", want.status);
          await expect(box).toContainText(`${want.approvals.length} of 2 approvals so far`);
          await expect(approve).toHaveCount("opens" in want ? 1 : 0);
          await expect(reject).toHaveCount("rejects" in want ? 1 : 0);
          // Whose last key it is only matters, and is only said, while it can be approved.
          await expect(page.locator("#proposal-title")).toHaveText(
            kind === "key.revoke" && want.status !== "pending" ? "Remove a key of bob" : KINDS[kind].title,
            { timeout: 15_000 },
          );
          for (const [width, height] of SIZES) {
            for (const colorScheme of ["light", "dark"] as const) {
              await page.setViewportSize({ width, height });
              await page.emulateMedia({ colorScheme });
              const name = `${kind}, ${state}, ${width}x${height} ${colorScheme}`;
              await expectScreenFits(page, { screen: name, loaded: box });
              if ("rejects" in want) {
                await expect(reject).toBeInViewport({ ratio: 1 });
                await reject.click();
                await expectScreenFits(page, { screen: `${name}, reject`, loaded: dialog });
                await expect(page.getByTestId("key-confirmation-confirm")).toBeInViewport({ ratio: 1 });
                await close.click();
                await expect(dialog).toHaveCount(0);
              }
              if (!("opens" in want)) {
                continue;
              }
              await expect(approve).toBeInViewport({ ratio: 1 });
              await approve.click();
              await expectScreenFits(page, { screen: `${name}, confirmation`, loaded: dialog });
              await expect(page.getByTestId("key-confirmation-confirm")).toBeInViewport({ ratio: 1 });
              await expect(close).toBeInViewport({ ratio: 1 });
              await close.click();
              await expect(dialog).toHaveCount(0);
            }
          }
        }
      });
    }
  } finally {
    await context.close();
  }
});
