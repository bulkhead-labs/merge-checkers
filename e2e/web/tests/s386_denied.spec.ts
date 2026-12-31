import { expect, test } from "playwright/test";
import type { Locator, Page } from "playwright";

import { expectScreenFits } from "./support/overflow";
import { appOrigin, preflightUI } from "./support/ui";

test.setTimeout(170_000);

const ALICE = "per_" + "a".repeat(32);
const BOB = "per_" + "b".repeat(32);
const LONG_LOGIN = "b".repeat(39);
const REQUEST = `rrq_${"a".repeat(32)}`;
const DECISION = "d".repeat(64);
const HEAD = "1".repeat(40);
const BASE = "2".repeat(40);
const INPUT = "f".repeat(64);
const POLICY = "c".repeat(64);
const PATH = "/prs/acme/app/7";
const NOTE = "Couldn't refresh. This may be out of date. Use Refresh.";
const BLOCKED =
  "Someone denied this pull request, so this can't be signed any more. Close this and read the new deny.";
const SIZES = [
  [1280, 720],
  [390, 844],
] as const;

interface Deny {
  deny_id: string;
  pr: number;
  person_id: string;
  reason: string;
  at: string;
  head_sha: string;
}
const FIRST: Deny = {
  deny_id: "e".repeat(64),
  pr: 7,
  person_id: ALICE,
  reason: "It sends the deploy token to the build log. Please mask it first.",
  at: "2026-12-27T09:30:00Z",
  head_sha: HEAD,
};
/** As long as a reason may be, and with nowhere to break the line. */
const LONG: Deny = {
  deny_id: "f".repeat(64),
  pr: 8,
  person_id: BOB,
  reason: "W".repeat(500),
  at: "2026-12-27T10:05:00Z",
  head_sha: HEAD,
};

/** The gate that this test plays. */
interface Gate {
  denies: Deny[];
  /** The denies that the release request was opened with; a request never changes. */
  requested: Deny[];
  /** Every read of pull requests and release requests fails. */
  broken: boolean;
  /** Lets the live feed open, which makes the page read again. */
  tell(): void;
}

const problem = (status: number, code: string) => ({
  status,
  json: { type: "about:blank", title: code, status, code },
});

function answerTo(path: string, gate: Gate): unknown {
  const denies = {
    state: gate.denies.length > 0 ? "stops" : "none",
    needed: gate.denies.length > 0 ? 1 : 0,
    people: gate.denies.length,
    items: gate.denies.map((deny) => ({ ...deny, overruled: false })),
  };
  const summary = {
    decision_id: DECISION,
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
  };
  const listed = { ...summary, deny_state: denies.state, verdicts: [] };
  const denyPeople = [...new Set(gate.denies.map((deny) => deny.person_id))].sort();
  const denied_by =
    gate.denies.length === 0
      ? null
      : {
          people: denyPeople,
          needed: 1,
          reason: gate.denies.length === 1 ? gate.denies[0]!.reason : null,
        };
  switch (path) {
    case "/v1/session":
      return {
        org: "acme",
        person: { person_id: ALICE, github_login: "alice", github_id: 42, roles: ["admin"] },
        expires_at: "2099-01-01T00:00:00Z",
      };
    case "/v1/people":
      return {
        items: [
          { person_id: ALICE, github_login: "alice", roles: ["admin"] },
          { person_id: BOB, github_login: LONG_LOGIN, roles: ["member"] },
        ],
      };
    case "/v1/proposals":
    case "/v1/keys":
      return { items: [], next_cursor: null };
    case "/v1/prs":
      return {
        items: [
          {
            owner: "acme",
            repo: "app",
            number: 7,
            title: "Edit CI",
            passes: false,
            outdated_by: null,
            decided_in_pr: null,
            released_by: null,
            denied_by,
            decision: listed,
          },
        ],
        next_cursor: null,
      };
    case `/v1${PATH}`:
      return {
        owner: "acme",
        repo: "app",
        number: 7,
        snapshot: null,
        input: { input_hash: INPUT, readable: true, reasons: [] },
        current: true,
        denies,
        decision: {
          ...summary,
          repo: "app",
          number: 7,
          input_hash: INPUT,
          snapshot_seq: 1,
          passes: false,
          reasons: [],
          verdicts: [],
          settlement: null,
          denies,
        },
        history: [listed],
        history_truncated: false,
      };
    case `/v1${PATH}/content`:
      return {
        owner: "acme",
        repo: "app",
        number: 7,
        input_hash: INPUT,
        head: HEAD,
        base: BASE,
        title: "Edit CI",
        body: "",
        title_truncated: false,
        body_truncated: false,
        diff: {
          state: "ok",
          text: "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n+y\n",
          truncated: false,
        },
        runs: [],
      };
    case `/v1${PATH}/explain`:
      return {
        repo: "app",
        number: 7,
        decision_id: DECISION,
        outcome: "held",
        held: true,
        passes: false,
        reasons: [],
        pending_checks: [],
        requires_person: true,
        summary: "Held.",
        release: {
          allowed: true,
          required_approvals: 1,
          initiator_rule: "initiators_excluded",
          // Only the open request, which lists every deny.
          ...(gate.denies.length > gate.requested.length
            ? {}
            : { approve_url: `/release-requests/${REQUEST}` }),
        },
        viewer: "can_sign",
        denies,
      };
    case "/v1/release-requests":
    case `/v1/release-requests/${REQUEST}`:
      return {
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
          overrules: gate.requested.map((deny) => deny.deny_id).join(","),
        },
        overrules: gate.requested,
        digest: "A".repeat(43),
        display: "Release acme/app #7\nExactly this text is signed.",
        approve_url: `/release-requests/${REQUEST}`,
        created_at: "2026-12-27T12:00:00Z",
        expires_at: "2099-01-01T00:00:00Z",
        status: gate.denies.length > gate.requested.length ? "superseded" : "open",
        approvals: [],
        quorum: { required_people: 1, approved_people: 0, satisfied: false },
      };
    default:
      return undefined;
  }
}

/** Opens a page of a gate played here, whose answers follow the returned state. */
async function openPage(page: Page, path: string, denies: Deny[]): Promise<Gate> {
  await page.unrouteAll({ behavior: "ignoreErrors" });
  let tell = () => undefined as void;
  const told = new Promise<void>((resolve) => {
    tell = resolve;
  });
  const gate: Gate = { denies, requested: denies, broken: false, tell };
  await page.route(
    (url) => url.pathname.startsWith("/v1/"),
    async (route) => {
      const { pathname } = new URL(route.request().url());
      if (pathname === "/v1/events") {
        if (!route.request().headers()["accept"]?.includes("text/event-stream")) {
          return route.fulfill({ json: { events: [], head: 5, next_after: 5 } });
        }
        await told; // Waits, so nothing on the page changes by itself.
        return route.fulfill({ contentType: "text/event-stream", body: ": hello\n\n" });
      }
      if (gate.broken && /^\/v1\/(prs|release-requests)/.test(pathname)) {
        return route.fulfill(problem(500, "internal"));
      }
      const json = answerTo(pathname, gate);
      const created = route.request().method() === "POST";
      return route.fulfill(
        json === undefined ? problem(404, "not_found") : { status: created ? 201 : 200, json },
      );
    },
  );
  await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
  return gate;
}

test("S-386-9 denied pull requests by keyboard, on a phone and in both themes", async ({
  browser,
}) => {
  await preflightUI();
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    const dialog = page.getByTestId("key-confirmation");
    const confirm = page.getByTestId("key-confirmation-confirm");
    const close = page.getByTestId("key-confirmation-close");
    const start = page.getByTestId("release-start-button");
    const panel = page.getByTestId("release-panel");
    const cards = page.getByTestId("pr-denies");
    const note = page.getByTestId("stale-note");

    await test.step("a deny can be read and overruled without a mouse", async () => {
      await openPage(page, PATH, [FIRST]);
      await expect(page.getByTestId("pr-summary")).toHaveText(
        `Denied by alice“${FIRST.reason}”The gate won't let it merge. After a new push it is checked again, and still needs a person to release it.`,
      );
      await expect(start).toHaveText("Overrule and release");
      await expect(cards).toContainText("alice denied this at 2026-12-27 09:30 UTC");
      await expect(cards).toContainText(FIRST.reason);
      await start.focus();
      await page.keyboard.press("Enter");
      await expect(dialog.getByRole("heading", { level: 2 })).toBeFocused();
      await expect(dialog).toHaveAccessibleName("Release “Edit CI” and overrule the deny?");
      await expect(dialog).toContainText("This overrules 1 deny.");
      await expect(page.getByTestId("release-overrules")).toHaveText(
        `alice denied it at 2026-12-27 09:30 UTC: “${FIRST.reason}”`,
      );
    });

    await test.step("a new deny takes the key button away and the focus goes to Close", async () => {
      const gate = await openPage(page, PATH, [FIRST]);
      await start.click();
      await expect(dialog.getByRole("heading", { level: 2 })).toBeFocused();
      await confirm.focus();
      gate.denies = [FIRST, LONG];
      gate.tell();
      await expect(confirm).toHaveCount(0, { timeout: 15_000 });
      await expect(dialog).toContainText(BLOCKED);
      await expect(close).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(dialog).toHaveCount(0);
      await expect(start).toBeFocused();
      await expect(panel).toContainText("You can overrule the denies and release it.");
      await expect(page.getByTestId("pr-summary")).toContainText("Denied by 2 people");
    });

    for (const [width, height] of SIZES) {
      for (const colorScheme of ["light", "dark"] as const) {
        const view = `${width}x${height} ${colorScheme}`;
        const fits = (screen: string, loaded: Locator) =>
          expectScreenFits(page, { screen: `${screen}, ${view}`, loaded });

        await test.step(`everything fits at ${view}`, async () => {
          await page.setViewportSize({ width, height });
          await page.emulateMedia({ colorScheme });

          for (const [path, id] of [
            ["/prs", "prs"],
            [PATH, "pr-detail"],
            [`/release-requests/${REQUEST}`, "release-request"],
          ] as const) {
            const gate = await openPage(page, path, [FIRST, LONG]);
            const screen = page.getByTestId(id);
            await expect(screen).toContainText(/denied/i, { timeout: 15_000 });
            await fits(`${id}, denied`, screen);
            gate.broken = true;
            gate.tell();
            await expect(note).toHaveText(NOTE, { timeout: 15_000 });
            await expect(screen).toContainText(/denied/i);
            await fits(`${id}, out of date`, note);
          }

          await openPage(page, PATH, [FIRST, LONG]);
          await start.click();
          await expect(page.getByTestId("release-overrules").getByRole("listitem")).toHaveCount(2);
          await fits("key confirmation, two denies", dialog);
          await expect(confirm).toBeInViewport({ ratio: 1 });
          await expect(close).toBeInViewport({ ratio: 1 });
        });
      }
    }
  } finally {
    await context.close();
  }
});
