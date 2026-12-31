import { expect, test } from "playwright/test";
import type { Locator, Page } from "playwright";

import { expectScreenFits } from "./support/overflow";
import { appOrigin, preflightUI } from "./support/ui";

test.setTimeout(170_000);

const ALICE = "per_" + "a".repeat(32);
const BOB = "per_" + "b".repeat(32);
const POLICY = "p".repeat(64);

interface Row {
  owner: string;
  repo: string;
  number: number;
  title: string;
  passes: boolean | null;
  outdated_by: "pull_request" | "rules" | null;
  decided_in_pr: number | null;
  released_by: string[] | null;
  denied_by: { people: string[]; needed: number; reason: string | null } | null;
  decision: {
    decision_id: string;
    head_sha: string;
    base_sha: string;
    base_ref: string;
    policy_hash: string;
    class: "ordinary";
    status: "deciding" | "held" | "pending" | "approved";
    complete: boolean;
    valid: boolean;
    opened_seq: number;
    recorded_seq: number | null;
    verdicts: Array<{ check: string; kind: "pass" | "deny" | "grey" | "error" }>;
    deny_state: "none" | "below" | "stops" | "overruled";
  };
}

function row(
  number: number,
  title: string,
  change: Partial<Omit<Row, "decision">> & { decision?: Partial<Row["decision"]> } = {},
): Row {
  const base: Row = {
    owner: "acme",
    repo: "app",
    number,
    title,
    passes: false,
    outdated_by: null,
    decided_in_pr: null,
    released_by: null,
    denied_by: null,
    decision: {
      decision_id: `${number}`.padStart(64, "0"),
      head_sha: `${number}`.padStart(40, "1"),
      base_sha: "2".repeat(40),
      base_ref: "main",
      policy_hash: POLICY,
      class: "ordinary",
      status: "held",
      complete: true,
      valid: true,
      opened_seq: 100 - number,
      recorded_seq: 50 + number,
      verdicts: [{ check: "ci-workflow-edits", kind: "deny" }],
      deny_state: "none",
    },
  };
  const { decision, ...rest } = change;
  return { ...base, ...rest, decision: { ...base.decision, ...(decision ?? {}) } };
}

const LONG_REASON = "W".repeat(500);
const ROWS: Row[] = [
  row(1, "Workflow edit one"),
  row(2, "AI review hold", {
    decision: { verdicts: [{ check: "ai-review", kind: "deny" }] },
  }),
  row(3, "Changed after decision", {
    passes: false,
    outdated_by: "pull_request",
  }),
  row(4, "Still checking", {
    passes: null,
    decision: { status: "deciding", recorded_seq: null, complete: false, verdicts: [] },
  }),
  row(5, "Rules changed", {
    passes: false,
    outdated_by: "rules",
  }),
  row(6, "Answer incomplete", {
    passes: false,
    decision: { status: "approved", verdicts: [], recorded_seq: 56 },
  }),
  row(7, "Released one", {
    passes: true,
    released_by: [ALICE],
    decision: { verdicts: [{ check: "ci-workflow-edits", kind: "pass" }] },
  }),
  row(8, "Every check passed", {
    passes: true,
    decision: {
      status: "approved",
      verdicts: [
        { check: "ci-workflow-edits", kind: "pass" },
        { check: "ai-review", kind: "pass" },
      ],
    },
  }),
  row(9, "Denied one", {
    passes: false,
    denied_by: { people: [ALICE], needed: 1, reason: "It logs the token." },
    decision: { deny_state: "stops" },
  }),
  row(10, "Denied with a long reason", {
    passes: false,
    denied_by: { people: [BOB], needed: 1, reason: LONG_REASON },
    decision: { deny_state: "stops" },
  }),
  row(11, "Checked for another", {
    passes: true,
    outdated_by: "rules",
    decided_in_pr: 8,
    decision: { status: "approved", verdicts: [{ check: "ci-workflow-edits", kind: "pass" }] },
  }),
];

const NEEDS = ROWS.filter(
  (entry) => entry.decision.recorded_seq !== null && entry.passes !== true,
);

interface Gate {
  broken: boolean;
}

const problem = (status: number, code: string) => ({
  status,
  json: { type: "about:blank", title: code, status, code },
});

function answerTo(path: string, query: URLSearchParams, gate: Gate): unknown {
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
          { person_id: BOB, github_login: "bob", roles: ["member"] },
        ],
      };
    case "/v1/events":
      return { events: [], head: 0, next_after: 0 };
    case "/v1/policy":
      return {
        policy_hash: POLICY,
        policy_seq: 1,
        policy: {
          checks: [
            { id: "ai-review", mode: "required", weight: 1, class_weights: null, kind: "llm" },
            { id: "ci-workflow-edits", mode: "required", weight: 1, class_weights: null },
          ],
          thresholds: {
            ordinary: { hold: 1, pass: 2 },
            sensitive: { hold: 1, pass: 2 },
            privileged: { hold: 1, pass: 4 },
          },
          class_paths: {},
          repos: ["acme/app"],
          governance: { admins: [ALICE], admin_quorum: 1 },
          release: {
            required: 1,
            approvers: [ALICE],
            allow_initiators: true,
            allow_synced_passkeys: true,
            aaguids: null,
          },
        },
      };
    case "/v1/prs": {
      if (gate.broken) {
        return null;
      }
      const items = query.get("status") === "needs_release" ? NEEDS : ROWS;
      return { items, next_cursor: null };
    }
    default:
      return undefined;
  }
}

async function openList(page: Page, path: string, gate: Gate): Promise<void> {
  await page.unrouteAll({ behavior: "ignoreErrors" });
  let tell = () => undefined as void;
  const told = new Promise<void>((resolve) => {
    tell = resolve;
  });
  void tell;
  await page.route(
    (url) => url.pathname.startsWith("/v1/"),
    async (route) => {
      const url = new URL(route.request().url());
      const { pathname } = url;
      if (pathname === "/v1/events") {
        if (!route.request().headers()["accept"]?.includes("text/event-stream")) {
          return route.fulfill({ json: { events: [], head: 0, next_after: 0 } });
        }
        await told;
        return route.fulfill({ contentType: "text/event-stream", body: ": hello\n\n" });
      }
      if (gate.broken && pathname === "/v1/prs") {
        return route.fulfill(problem(500, "internal"));
      }
      const json = answerTo(pathname, url.searchParams, gate);
      return route.fulfill(json === undefined ? problem(404, "not_found") : { status: 200, json });
    },
  );
  await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
}

const PART_IDS = ["prs-needs", "prs-waiting", "prs-decided"] as const;
const BADGES = ["Held", "Checking", "Unknown", "Released", "Passed", "Denied"] as const;

test("S-366-1 S-366-2 one pull request list: parts, badges, words, routes and states", async ({
  browser,
}) => {
  await preflightUI();
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    const gate: Gate = { broken: false };
    const screen = page.getByTestId("prs");
    const errorBanner = page.getByTestId("error-banner");

    await test.step("S-366-1 the list shows Needs a decision, Not decided yet and Decided with every badge", async () => {
      await openList(page, "/prs", gate);
      await expect(screen).toBeVisible({ timeout: 15_000 });
      for (const id of PART_IDS) {
        await expect(page.getByTestId(id)).toBeVisible();
      }
      const list = page.getByTestId("prs");
      for (const badge of BADGES) {
        await expect(
          list.locator(".status-badge-label", { hasText: new RegExp(`^${badge}$`) }).first(),
        ).toBeVisible();
      }
      await expect(page.getByTestId("prs-needs")).toContainText("Workflow edit one");
      await expect(page.getByTestId("prs-needs")).toContainText("Rule ci-workflow-edits found a problem.");
      await expect(page.getByTestId("prs-needs")).toContainText("AI check ai-review found a problem.");
      await expect(page.getByTestId("prs-waiting")).toContainText("It changed after the last decision. Wait for the new checks.");
      await expect(page.getByTestId("prs-waiting")).toContainText("Checks are still running.");
      await expect(page.getByTestId("prs-waiting")).toContainText("The rules have changed since. It has to be checked again first.");
      await expect(page.getByTestId("prs-waiting")).toContainText("The gate's answer for this one is incomplete. Open it to see more.");
      await expect(page.getByRole("heading", { name: "Not decided yet, or unknown" })).toBeVisible();
      const elsewhere = page.getByTestId("prs-waiting").locator("li.pr-row", { hasText: "Checked for another" });
      await expect(elsewhere).toContainText("Unknown");
      await expect(elsewhere).toContainText("were started for pull request #8, which had the same commit then. This row can't show their result.");
      await expect(page.getByTestId("prs-decided")).toContainText("Released by alice.");
      await expect(page.getByTestId("prs-decided")).toContainText("Every check passed.");
      await expect(page.getByTestId("prs-decided")).toContainText("Denied by alice: “It logs the token.”");
      await expect(screen).toContainText("The gate can't tell yet when a pull request was closed on GitHub");
      await expect(page.getByTestId("prs-decided").getByRole("link", { name: "Review app #7" })).toHaveCount(0);
      await expect(page.getByTestId("prs-needs").getByRole("link", { name: "Review app #1" })).toBeVisible();
    });

    await test.step("S-366-2 an AI check row never says denied or deny", async () => {
      const aiRow = screen.locator("li.pr-row", { hasText: "AI review hold" });
      await expect(aiRow).toBeVisible();
      await expect(aiRow).toContainText("AI check ai-review found a problem.");
      const text = (await aiRow.innerText()).toLowerCase();
      expect(text).not.toContain("deny");
      expect(text).not.toContain("denied");
    });

    await test.step("S-366-3 the old Holds address opens this list at /prs", async () => {
      await openList(page, "/holds", gate);
      await expect(screen).toBeVisible({ timeout: 15_000 });
      expect(new URL(page.url()).pathname).toBe("/prs");
    });

    await test.step("S-366-4 a failed read says so and never says nothing needs a decision", async () => {
      gate.broken = true;
      await openList(page, "/prs", gate);
      await expect(errorBanner).toBeVisible({ timeout: 15_000 });
      await expect(screen).toHaveCount(0);
      await expect(page.getByText("Nothing needs a decision.")).toHaveCount(0);
      await expect(page.getByTestId("prs-loading")).toHaveCount(0);
      gate.broken = false;
      await page.getByRole("button", { name: "Refresh" }).click();
      await expect(screen).toBeVisible({ timeout: 15_000 });
      await expect(screen).toContainText("Workflow edit one");
    });

    await test.step("S-366-1 keyboard reaches the Review link and opens the pull request", async () => {
      await openList(page, "/prs", gate);
      await expect(screen).toBeVisible({ timeout: 15_000 });
      const review = page.getByRole("link", { name: "Review app #1" });
      await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur?.());
      for (let i = 0; i < 40; i++) {
        await page.keyboard.press("Tab");
        if (await review.evaluate((el) => el === document.activeElement)) {
          break;
        }
      }
      await expect(review).toBeFocused();
      await page.keyboard.press("Enter");
      await expect.poll(() => new URL(page.url()).pathname).toBe("/prs/acme/app/1");
    });

    for (const [width, height] of [
      [1280, 720],
      [390, 844],
    ] as const) {
      for (const colorScheme of ["light", "dark"] as const) {
        const view = `${width}x${height} ${colorScheme}`;
        const fits = (name: string, loaded: Locator) =>
          expectScreenFits(page, { screen: `${name}, ${view}`, loaded });

        await test.step(`S-366-1 fits at ${view}`, async () => {
          await page.setViewportSize({ width, height });
          await page.emulateMedia({ colorScheme });
          await openList(page, "/prs", gate);
          await expect(screen).toBeVisible({ timeout: 15_000 });
          await expect(screen).toContainText("Denied by bob: “" + LONG_REASON + "”");
          await fits("pull requests", screen);
          await expect(page.getByTestId("prs-needs")).toBeVisible();
          await expect(page.getByTestId("prs-decided")).toBeVisible();
        });

        await test.step(`S-366-4 failed read fits at ${view}`, async () => {
          gate.broken = true;
          await openList(page, "/prs", gate);
          await expect(errorBanner).toBeVisible({ timeout: 15_000 });
          await fits("pull requests failed", errorBanner);
          await expect(page.getByText("Nothing needs a decision.")).toHaveCount(0);
          gate.broken = false;
        });
      }
    }
  } finally {
    await context.close();
  }
});
