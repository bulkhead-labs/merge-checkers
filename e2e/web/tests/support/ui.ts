// Real-UI helpers for the M2 browser scenarios. Every action drives the
// shipped React screens and their data-testid hooks; keys are real virtual
// authenticator credentials created and used through navigator.credentials.
// Error messages are intentionally generic and never include invite URLs or
// tokens.

import { expect } from "playwright/test";
import type { Browser, BrowserContext, Locator, Page } from "playwright";

import {
  type MergeResult,
  type PRInfo,
  type ProposalResponse,
} from "./control";
import {
  CdpWebAuthn,
  PINNED_AUTHENTICATOR_OPTIONS,
} from "./webauthn";
import { forgetWebKitPasskeys, installWebKitPasskeys } from "./webkit_passkeys";

export interface M2Human {
  context: BrowserContext;
  page: Page;
  /** Puts the key in use away and takes an empty one, which is not on any account yet. */
  takeAnotherKey: () => Promise<void>;
  close: () => Promise<void>;
}

function parsedApp(): URL {
  const raw = process.env.MC_APP_URL;
  if (!raw) {
    throw new Error("MC_APP_URL is not set");
  }
  return new URL(raw);
}

export function appOrigin(): string {
  // The WebKit HTTPS gate sets MC_E2E_APP_ORIGIN to the https://localhost:<port>
  // origin the browser opens; every other run keeps the http://localhost origin
  // of the dev stack.
  const raw = process.env.MC_E2E_APP_ORIGIN;
  if (raw) {
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      throw new Error("MC_E2E_APP_ORIGIN is not a URL");
    }
    if (
      parsed.protocol !== "https:" ||
      parsed.pathname !== "/" ||
      parsed.search !== "" ||
      parsed.hash !== ""
    ) {
      throw new Error("MC_E2E_APP_ORIGIN must be an https origin with no path");
    }
    return parsed.origin;
  }
  const parsed = parsedApp();
  if (!parsed.port) {
    throw new Error("MC_APP_URL has no port");
  }
  return `http://localhost:${parsed.port}`;
}

async function doPreflight(): Promise<void> {
  // Node would refuse the HTTPS gate's test certificate, so the preflight
  // always uses the plain loopback MC_APP_URL.
  const url = new URL("/sign-in", parsedApp()).toString();
  let resp: Response;
  try {
    resp = await fetch(url, { redirect: "manual" });
  } catch {
    throw new Error("UI preflight could not reach the app");
  }
  if (resp.status === 503) {
    let code = "";
    try {
      const body = (await resp.json()) as { code?: string };
      code = typeof body.code === "string" ? body.code : "";
    } catch {
      code = "";
    }
    if (code === "ui_not_built") {
      throw new Error("UI not built (503 ui_not_built); run make web");
    }
    throw new Error("UI preflight returned 503");
  }
  if (resp.status !== 200) {
    throw new Error(`UI preflight returned ${resp.status}`);
  }
  const contentType = resp.headers.get("content-type") ?? "";
  if (!contentType.includes("text/html")) {
    throw new Error("UI preflight did not return HTML");
  }
}

let preflightPromise: Promise<void> | undefined;

export function preflightUI(): Promise<void> {
  if (!preflightPromise) {
    preflightPromise = doPreflight();
  }
  return preflightPromise;
}

export async function newHuman(
  browser: Browser,
  options: { backupEligible?: boolean; backupState?: boolean; deviceScaleFactor?: number } = {},
): Promise<M2Human> {
  await preflightUI();
  const browserName = browser.browserType().name();
  if (browserName !== "chromium" && browserName !== "webkit") {
    throw new Error(`test passkeys are not supported in ${browserName}`);
  }
  if (browserName === "webkit" && (options.backupEligible || options.backupState)) {
    throw new Error("WebKit test passkeys cannot report as synced or backup eligible");
  }
  const context = await browser.newContext({
    ...(options.deviceScaleFactor && options.deviceScaleFactor > 0
      ? { deviceScaleFactor: options.deviceScaleFactor }
      : {}),
    ...(browserName === "webkit" ? { ignoreHTTPSErrors: true } : {}),
  });
  try {
    if (browserName === "webkit") {
      await installWebKitPasskeys(context);
      const page = await context.newPage();
      return {
        context,
        page,
        takeAnotherKey: () => forgetWebKitPasskeys(context),
        close: async () => {
          await context.close();
        },
      };
    }
    const page = await context.newPage();
    const cdp = await CdpWebAuthn.enable(page);
    try {
      const addKey = () =>
        cdp.addAuthenticator({
          ...PINNED_AUTHENTICATOR_OPTIONS,
          defaultBackupEligibility: options.backupEligible ?? false,
          defaultBackupState: options.backupState ?? false,
        });
      let held = await addKey();
      return {
        context,
        page,
        takeAnotherKey: async () => {
          await cdp.removeAuthenticator(held.id);
          held = await addKey();
        },
        close: async () => {
          try {
            await cdp.close();
          } finally {
            await context.close();
          }
        },
      };
    } catch (error) {
      await cdp.close().catch(() => undefined);
      throw error;
    }
  } catch (error) {
    await context.close().catch(() => undefined);
    throw error;
  }
}

export async function enrollKey(
  human: M2Human,
  inviteURL: string,
  login: string,
  expectedKeyType: "Hardware or device key" | "Synced passkey",
): Promise<void> {
  const page = human.page;
  try {
    await page.goto(inviteURL, { waitUntil: "domcontentloaded" });
  } catch {
    throw new Error("enrollment page failed to load");
  }
  const githubButton = page.getByTestId("enroll-github-button");
  await expect(githubButton).toBeVisible({ timeout: 15_000 });
  await githubButton.click();
  const persona = page.locator(`button[name="login"][value="${login}"]`);
  await expect(persona).toBeVisible({ timeout: 15_000 });
  await persona.click();
  const createKey = page.getByTestId("enroll-create-key-button");
  await expect(createKey).toBeVisible({ timeout: 15_000 });
  await createKey.click();
  const success = page.getByTestId("enroll-success");
  await expect(success).toBeVisible({ timeout: 15_000 });
  await expect(success).toContainText(expectedKeyType);
}

export async function signIn(human: M2Human, login: string): Promise<void> {
  const page = human.page;
  await page.goto(appOrigin() + "/sign-in", { waitUntil: "domcontentloaded" });
  const button = page.getByTestId("sign-in-button");
  await expect(button).toBeVisible({ timeout: 15_000 });
  await button.click();
  await expect(page.getByTestId("signed-in-user")).toContainText(login, {
    timeout: 15_000,
  });
}

export async function signOut(human: M2Human): Promise<void> {
  const page = human.page;
  const button = page.getByTestId("sign-out-button");
  await expect(button).toBeVisible({ timeout: 15_000 });
  await button.click();
  await expect(page.getByTestId("sign-in-button")).toBeVisible({
    timeout: 15_000,
  });
}

export async function signInOnPath(
  human: M2Human,
  path: string,
  login: string,
): Promise<void> {
  const page = human.page;
  await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
  const button = page.getByTestId("sign-in-button");
  await expect(button).toBeVisible({ timeout: 15_000 });
  await button.click();
  await expect(page.getByTestId("signed-in-user")).toContainText(login, {
    timeout: 15_000,
  });
  expect(new URL(page.url()).pathname).toBe(path);
}

export async function createEnrollmentInvite(
  human: M2Human,
  proposal: ProposalResponse,
): Promise<string> {
  const page = human.page;
  await page.goto(appOrigin() + proposal.approve_url, {
    waitUntil: "domcontentloaded",
  });
  await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
  const button = page.getByTestId("proposal-invite-create-button");
  await expect(button).toBeVisible({ timeout: 15_000 });
  await button.click();
  const urlBlock = page.getByTestId("proposal-invite-url");
  await expect(urlBlock).toBeVisible({ timeout: 15_000 });
  const url = (await urlBlock.inputValue()).trim();
  if (!url) {
    throw new Error("enrollment invite URL is empty");
  }
  return url;
}

function actionDisplayValue(value: unknown): string {
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (value === null || value === undefined) {
    return "";
  }
  return JSON.stringify(value) ?? "";
}

async function readActionTable(
  page: Page,
  containerTestId: string,
  expectedAction?: string,
): Promise<Record<string, string>> {
  const actionRow = page
    .getByTestId(containerTestId)
    .locator("table.action-fields tbody tr")
    .filter({ has: page.locator("th", { hasText: /^action$/ }) });
  await expect(actionRow, `${containerTestId} action row`).toHaveCount(1, {
    timeout: 15_000,
  });
  if (expectedAction !== undefined) {
    await expect(actionRow.locator("td"), `${containerTestId} signed action`).toHaveText(
      expectedAction,
      { timeout: 15_000 },
    );
  }
  return page
    .getByTestId(containerTestId)
    .locator("table.action-fields tbody tr")
    .evaluateAll((rows) => {
      const out: Record<string, string> = {};
      for (const row of rows) {
        const th = row.querySelector("th");
        const td = row.querySelector("td");
        if (th && td) {
          out[(th.textContent ?? "").trim()] = (td.textContent ?? "").trim();
        }
      }
      return out;
    });
}

async function readFieldRows(
  scope: ReturnType<Page["locator"]>,
): Promise<Record<string, string>> {
  const rows = scope.locator(".field-list .field-row");
  await expect(rows.first()).toBeVisible({ timeout: 15_000 });
  return rows.evaluateAll((rows) => {
    const out: Record<string, string> = {};
    for (const row of rows) {
      const dt = row.querySelector("dt");
      const dd = row.querySelector("dd");
      if (dt && dd) {
        out[(dt.textContent ?? "").trim()] = (dd.textContent ?? "").trim();
      }
    }
    return out;
  });
}

/** What the decision box of a change says about its approvals. */
export function approvalsText(approved: number, required: number): string {
  return `${approved} of ${required} ${required === 1 ? "approval" : "approvals"} so far`;
}

/** The gate says that the change on screen was applied, and it takes no more approvals. */
export async function expectApplied(page: Page, timeout = 15_000): Promise<void> {
  const state = page.getByTestId("proposal-state");
  await expect(state).toHaveAttribute("data-state", "applied", { timeout });
  await expect(state).toContainText("This change was applied.");
  await expect(page.getByTestId("proposal-approve-button")).toHaveCount(0);
}

/** Opens the key confirmation of the change on screen, signs, and waits until it applied. */
export async function approveOnScreen(page: Page, timeout = 15_000): Promise<void> {
  const approve = page.getByTestId("proposal-approve-button");
  await expect(approve).toBeEnabled({ timeout });
  await approve.click();
  const confirm = page.getByTestId("key-confirmation-confirm");
  await expect(confirm).toHaveText("Approve with your key", { timeout });
  await confirm.click();
  await expect(page.getByTestId("key-confirmation")).toHaveCount(0, { timeout });
  await expectApplied(page, timeout);
}

async function assertProposalFields(
  page: Page,
  proposal: ProposalResponse,
): Promise<void> {
  await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
  await openTechnicalDetails(page);
  const rows = await readActionTable(page, "proposal", proposal.action.action);
  await expect(page.getByTestId("proposal-digest")).toHaveText(proposal.digest, {
    timeout: 15_000,
  });
  const displayEl = page.getByTestId("proposal-display");
  await expect(displayEl).toBeVisible({ timeout: 15_000 });
  const display = await displayEl.evaluate((el) => el.textContent ?? "");
  expect(display).toBe(proposal.display);
  const action = proposal.action as Record<string, unknown>;
  const keys = ["action", "org", "base_policy_hash", "applies_at", "nonce", "expires"];
  switch (proposal.action.action) {
    case "policy.change":
      keys.push("policy_hash");
      break;
    case "person.add":
      keys.push("github_login", "roles");
      if (proposal.action.first_key === true) {
        keys.push("first_key");
      }
      break;
    case "key.enroll":
      keys.push("person_id");
      break;
    case "key.revoke":
      keys.push("credential_id");
      break;
  }
  for (const key of keys) {
    expect(rows[key], `proposal signed field ${key}`).toBeDefined();
    const value = action[key];
    if ((key === "applies_at" || key === "expires") && typeof value === "number") {
      expect(rows[key]).toContain(`${value} (`);
    } else {
      expect(rows[key]).toBe(actionDisplayValue(value));
    }
  }
  const jsonEl = page.getByTestId("proposal").locator("pre.action-json");
  await expect(jsonEl).toBeVisible({ timeout: 15_000 });
  const jsonText = await jsonEl.evaluate((el) => el.textContent ?? "");
  expect(JSON.parse(jsonText)).toEqual(proposal.action);
}

export async function approveProposal(
  human: M2Human,
  proposal: ProposalResponse,
  options: { fromSignedOut?: boolean; reloadAfter?: boolean } = {},
): Promise<void> {
  const page = human.page;
  await page.goto(appOrigin() + proposal.approve_url, {
    waitUntil: "domcontentloaded",
  });
  const signInButton = page.getByTestId("sign-in-button");
  const signedInUser = page.getByTestId("signed-in-user");
  // Wait for either the sign-in button or the signed-in shell, then branch, so
  // a slow session boot can never be mistaken for "already signed in" (#252).
  await expect(signInButton.or(signedInUser).first()).toBeVisible({
    timeout: 15_000,
  });
  if (options.fromSignedOut) {
    await expect(signInButton).toBeVisible({ timeout: 15_000 });
  }
  if (await signInButton.isVisible().catch(() => false)) {
    await signInButton.click();
    await expect(signedInUser).toBeVisible({ timeout: 15_000 });
    expect(new URL(page.url()).pathname).toBe(proposal.approve_url);
  }
  await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
  await assertProposalFields(page, proposal);
  const quorum = page.getByTestId("proposal-quorum");
  const { approved_people, required_people } = proposal.quorum;
  await expect(quorum).toContainText(approvalsText(approved_people, required_people));
  await expect(page.getByTestId("proposal-state")).toHaveAttribute("data-state", "pending");
  await approveOnScreen(page);
  await expect(quorum).toContainText(approvalsText(required_people, required_people));
  if (options.reloadAfter) {
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("proposal")).toBeVisible({ timeout: 15_000 });
    await assertProposalFields(page, proposal);
    await expectApplied(page);
    await expect(quorum).toContainText(approvalsText(required_people, required_people));
  }
}

export async function openHeldPR(
  human: M2Human,
  pr: PRInfo,
  options: { org?: string; repo?: string } = {},
): Promise<void> {
  const org = options.org ?? "local";
  const repo = options.repo ?? "app";
  const page = human.page;
  await page.goto(appOrigin() + "/prs", { waitUntil: "domcontentloaded" });
  const table = page.getByTestId("prs-needs");
  await expect(table).toBeVisible({ timeout: 15_000 });
  const link = table
    .locator("a")
    .filter({ hasText: new RegExp(`#${pr.pr}\\b`) })
    .first();
  await expect(link).toBeVisible({ timeout: 15_000 });
  await link.click();
  await expect(page.getByTestId("pr-detail")).toBeVisible({ timeout: 15_000 });
  expect(new URL(page.url()).pathname).toBe(`/prs/${org}/${repo}/${pr.pr}`);
  await expect(page.getByTestId("pr-diff")).toContainText(
    ".github/workflows/ci.yml",
  );
  await expect(page.getByTestId("pr-verdicts")).toContainText("ci-workflow-edits");
  await expect(page.getByTestId("pr-verdicts")).toContainText("deny");
  await expect(page.getByTestId("pr-verdicts")).toContainText(
    ".github/workflows/ci.yml",
  );
  await expect(page.getByTestId("pr-detail")).toContainText(pr.decision_id);
}

export interface ReleaseRequestView {
  path: string;
  request_id: string;
  fields: Record<string, string>;
  digest: string;
  display: string;
  quorumText: string;
}

/** The two names of the button that opens the key confirmation. */
const RELEASE = /^(Release|Overrule and release)$/;

/**
 * The button in the decision box that starts a release. After a change on screen the
 * page asks the reader to look at the new version first.
 */
async function releaseButton(page: Page): Promise<Locator> {
  const start = page.getByTestId("release-start-button");
  const changed = page.getByRole("button", { name: "Show the new version" });
  await expect(start.or(changed)).toBeVisible({ timeout: 15_000 });
  if (await changed.isVisible()) {
    await changed.click();
    await expect(start).toBeVisible({ timeout: 15_000 });
  }
  return start;
}

/**
 * Presses Release on the pull request page and waits for the key confirmation.
 * Returns the path of the request's own page, the link to share.
 */
export async function openReleaseDialog(page: Page): Promise<string> {
  const start = await releaseButton(page);
  await expect(start).toHaveText(RELEASE);
  const before = page.url();
  const [created] = await Promise.all([
    page.waitForResponse(
      (response) =>
        new URL(response.url()).pathname === "/v1/release-requests" &&
        response.request().method() === "POST",
    ),
    start.click(),
  ]);
  const { release_request_id: id } = (await created.json()) as { release_request_id: string };
  expect(id).toMatch(/^rrq_[0-9a-f]{32}$/);
  await expect(page.getByTestId("key-confirmation")).toBeVisible({ timeout: 15_000 });
  expect(page.url()).toBe(before);
  return `/release-requests/${id}`;
}

/** Starts a release from the pull request page and goes on to the request's own page. */
export async function openReleasePage(page: Page): Promise<string> {
  const path = await openReleaseDialog(page);
  await page.getByTestId("key-confirmation-close").click();
  await expect(page.getByTestId("key-confirmation")).toHaveCount(0);
  await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
  await expect(page.getByTestId("release-request")).toBeVisible({ timeout: 15_000 });
  return path;
}

/** Signs in the open key confirmation, and waits until the page shows the release. */
export async function signReleaseDialog(page: Page): Promise<void> {
  await page.getByTestId("key-confirmation-confirm").click();
  await expect(page.getByTestId("key-confirmation")).toHaveCount(0, { timeout: 15_000 });
  await expect(page.getByTestId("release-panel")).toHaveAttribute("data-state", "released", {
    timeout: 15_000,
  });
  await expect(page.getByTestId("release-start-button")).toHaveCount(0);
}

/**
 * Starts a release from the pull request page and checks every signed field on
 * the request's own page. People who can't sign it get there with the button.
 */
export async function startRelease(
  human: M2Human,
  pr: PRInfo,
  expectedRequired: number,
  expectedApproved = 0,
  options: { org?: string; repo?: string } = {},
): Promise<ReleaseRequestView> {
  const org = options.org ?? "local";
  const repo = options.repo ?? "app";
  const page = human.page;
  const start = await releaseButton(page);
  if (RELEASE.test((await start.innerText()).trim())) {
    await openReleasePage(page);
  } else {
    await start.click();
  }
  await expect(page.getByTestId("release-request")).toBeVisible({
    timeout: 15_000,
  });
  const path = new URL(page.url()).pathname;
  expect(path).toMatch(/^\/release-requests\/rrq_[0-9a-f]{32}$/);
  const fields = await readActionTable(page, "release-request", "release");
  const expected: Record<string, string> = {
    action: "release",
    org,
    repo,
    pr: String(pr.pr),
    head: pr.head,
    base: pr.base,
    base_ref: "main",
    decision: pr.decision_id,
    policy_hash: pr.policy_hash,
  };
  for (const [key, value] of Object.entries(expected)) {
    expect(fields[key], `release signed field ${key}`).toBe(value);
  }
  expect(fields["nonce"]).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(fields["expires"]).toMatch(/^\d+ \(.+Z\)$/);
  const actionSection = page.locator(
    'section[aria-labelledby="release-action-title"]',
  );
  const fieldRows = await readFieldRows(actionSection);
  const digest = (await page.getByTestId("release-digest").innerText()).trim();
  expect(digest).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(fieldRows["Created"]).toBeTruthy();
  expect(fieldRows["Expires"]).toBeTruthy();
  const displayEl = page.getByTestId("release-display");
  await expect(displayEl).toBeVisible({ timeout: 15_000 });
  const display = await displayEl.evaluate((el) => el.textContent ?? "");
  expect(display).toContain("Release held decision for one commit only.");
  expect(display).toContain(
    "A new push, moved base or new policy holds again and needs a new release.",
  );
  expect(display).toContain('action: "release"');
  expect(display).toContain(`org: "${org}"`);
  expect(display).toContain(`repo: "${repo}"`);
  expect(display).toContain(`pr: ${pr.pr}`);
  expect(display).toContain(`head: "${pr.head}"`);
  expect(display).toContain(`base: "${pr.base}"`);
  expect(display).toContain('base_ref: "main"');
  expect(display).toContain(`decision: "${pr.decision_id}"`);
  expect(display).toContain(`policy_hash: "${pr.policy_hash}"`);
  expect(display).toContain(`nonce: "${fields["nonce"]}"`);
  const expiresUnix = Number(fields["expires"]?.split(" ")[0]);
  expect(expiresUnix).toBeGreaterThan(0);
  expect(display).toContain(
    `expires: ${new Date(expiresUnix * 1000).toISOString().replace(".000Z", "Z")}`,
  );
  const quorum = page.getByTestId("release-quorum");
  const suffix = expectedApproved >= expectedRequired ? "satisfied" : "not yet satisfied";
  const expectedQuorum = `${expectedApproved} / ${expectedRequired} people approved · ${suffix}`;
  await expect(quorum).toContainText(expectedQuorum, { timeout: 15_000 });
  const quorumText = (await quorum.innerText()).replace(/\s+/g, " ");
  expect(quorumText).toContain(expectedQuorum);
  return {
    path,
    request_id: path.split("/").pop() ?? "",
    fields,
    digest,
    display,
    quorumText,
  };
}

async function approvalPeople(
  page: Page,
  containerTestId: string,
  expectedRows: number,
): Promise<string[]> {
  const container = page.getByTestId(containerTestId);
  await expect(
    container.locator("table.approvals-table tbody tr"),
  ).toHaveCount(expectedRows, { timeout: 15_000 });
  // Names load beside the page, so wait for them before the one-shot read.
  await expect(
    container
      .locator("table.approvals-table tbody tr td:first-child")
      .filter({ hasText: "Unknown person" }),
  ).toHaveCount(0, { timeout: 15_000 });
  const raw = await container
    .locator("table.approvals-table tbody tr td:first-child")
    .allInnerTexts();
  return raw.map((text) => text.replace(/\s*\(You\)\s*$/, "").trim());
}

export async function openReleaseRequest(
  human: M2Human,
  path: string,
): Promise<void> {
  await human.page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
  await expect(human.page.getByTestId("release-request")).toBeVisible({
    timeout: 15_000,
  });
  await readActionTable(human.page, "release-request", "release");
}

export async function approveReleaseWaiting(
  human: M2Human,
  expectedApproved: number,
  expectedRequired: number,
  expectedRows: number,
): Promise<string[]> {
  const page = human.page;
  const approve = page.getByTestId("release-approve-button");
  await expect(approve).toBeVisible({ timeout: 15_000 });
  await approve.click();
  const expectedQuorum = `${expectedApproved} / ${expectedRequired} people approved · ${
    expectedApproved >= expectedRequired ? "satisfied" : "not yet satisfied"
  }`;
  const quorum = page.getByTestId("release-quorum");
  await expect(quorum).toContainText(expectedQuorum, { timeout: 15_000 });
  const quorumText = (await quorum.innerText()).replace(/\s+/g, " ");
  expect(quorumText).toContain(expectedQuorum);
  await expect(page.getByTestId("release-request")).toContainText(
    `Approval recorded — waiting for ${expectedRequired - expectedApproved} more people.`,
  );
  const people = await approvalPeople(page, "release-request", expectedRows);
  expect(people).toHaveLength(expectedRows);
  return people;
}

export async function approveReleaseSuccess(
  human: M2Human,
  expectedRequired: number,
): Promise<void> {
  const page = human.page;
  const approve = page.getByTestId("release-approve-button");
  await expect(approve).toBeVisible({ timeout: 15_000 });
  await approve.click();
  await expect(page.getByText("Release complete:")).toBeVisible({
    timeout: 15_000,
  });
  const expectedQuorum = `${expectedRequired} / ${expectedRequired} people approved · satisfied`;
  const quorum = page.getByTestId("release-quorum");
  await expect(quorum).toContainText(expectedQuorum, { timeout: 15_000 });
  const quorumText = (await quorum.innerText()).replace(/\s+/g, " ");
  expect(quorumText).toContain(expectedQuorum);
  await expect(page.getByTestId("release-approve-button")).toHaveCount(0);
}

export async function approveReleaseRefusal(
  human: M2Human,
  expectedApproved: number,
  expectedRequired: number,
  expectedRows: number,
): Promise<string> {
  const page = human.page;
  const approve = page.getByTestId("release-approve-button");
  await expect(approve).toBeVisible({ timeout: 15_000 });
  await approve.click();
  const banner = page.getByTestId("error-banner");
  await expect(banner).toBeVisible({ timeout: 15_000 });
  const text = (await banner.innerText()).trim();
  expect(text.length).toBeGreaterThan(0);
  const expectedQuorum = `${expectedApproved} / ${expectedRequired} people approved · not yet satisfied`;
  const quorum = page.getByTestId("release-quorum");
  await expect(quorum).toContainText(expectedQuorum, { timeout: 15_000 });
  const quorumText = (await quorum.innerText()).replace(/\s+/g, " ");
  expect(quorumText).toContain(expectedQuorum);
  const people = await approvalPeople(page, "release-request", expectedRows);
  expect(people).toHaveLength(expectedRows);
  await expect(page.getByTestId("release-approve-button")).toBeVisible();
  return text;
}

export async function assertReleaseSuperseded(
  human: M2Human,
  path: string,
): Promise<void> {
  const page = human.page;
  await page.goto(appOrigin() + path, { waitUntil: "domcontentloaded" });
  await expect(page.getByTestId("release-request")).toBeVisible({
    timeout: 15_000,
  });
  await expect(
    page.getByTestId("release-request").locator(".status-badge-superseded"),
  ).toBeVisible({ timeout: 15_000 });
  await expect(page.getByTestId("release-request")).toContainText(
    "superseded by a newer commit, base, policy or deny",
  );
  await expect(page.getByTestId("release-approve-button")).toHaveCount(0);
}

export function assertMergeRefused(result: MergeResult, pr: number): void {
  expect(result.pr).toBe(pr);
  expect(result.status).toBe(405);
  expect(result.merged).toBe(false);
  expect(result.main_after).toBe(result.main_before);
}

export function assertMergeAllowed(result: MergeResult, pr: number): void {
  expect(result.pr).toBe(pr);
  expect(result.status).toBe(200);
  expect(result.merged).toBe(true);
  expect(result.sha).toBeTruthy();
  expect(result.main_after).toBe(result.sha);
  expect(result.main_after).not.toBe(result.main_before);
}

/** Opens the page's "Technical details", which must start closed. */
export async function openTechnicalDetails(page: Page): Promise<void> {
  const section = page.getByTestId("technical-details");
  await expect(section).toHaveJSProperty("open", false, { timeout: 15_000 });
  await section.locator("summary").click();
  await expect(section).toHaveJSProperty("open", true);
}

/** Every menu and account link, and Sign out, is inside a 390 by 844 window. */
export async function expectNavInView(page: Page): Promise<void> {
  const navLinks = page.locator(".app-rail a, .app-rail button");
  await expect(navLinks.first()).toBeVisible({ timeout: 15_000 });
  const count = await navLinks.count();
  expect(count).toBeGreaterThanOrEqual(8);
  const boxes = await navLinks.evaluateAll((links) =>
    links.map((link) => {
      const rect = link.getBoundingClientRect();
      return {
        text: (link.textContent ?? "").trim(),
        left: rect.left,
        right: rect.right,
        top: rect.top,
        bottom: rect.bottom,
        visible: rect.width > 0 && rect.height > 0,
      };
    }),
  );
  for (const box of boxes) {
    expect(box.visible, `${box.text} visible`).toBe(true);
    expect(box.left, `${box.text} left`).toBeGreaterThanOrEqual(0);
    expect(box.right, `${box.text} right`).toBeLessThanOrEqual(390);
    expect(box.top, `${box.text} top`).toBeGreaterThanOrEqual(0);
    expect(box.bottom, `${box.text} bottom`).toBeLessThanOrEqual(844);
  }
}
