// People, invites and first setup through the real screens, for the specs of
// issue #276. Invite links are only ever returned to the spec, never printed.

import { expect } from "playwright/test";
import type { Locator, Page } from "playwright";

import { getBootstrapInvite } from "./control";
import { appOrigin, type M2Human } from "./ui";

/** A new gate to signed starter rules, with "No wait" and one person to release. */
export async function setUpGate(
  human: M2Human,
  login: string,
  options: { inviteURL?: string; repo?: string } = {},
): Promise<void> {
  const page = human.page;
  const inviteURL = options.inviteURL ?? (await getBootstrapInvite()).invite_url;
  const repo = options.repo ?? "app";
  try {
    await page.goto(inviteURL, { waitUntil: "domcontentloaded" });
  } catch {
    throw new Error("setup page failed to load");
  }
  await expect(page.getByTestId("create-org-confirm")).toBeVisible({ timeout: 15_000 });
  await page.getByTestId("enroll-github-button").click();
  await page.locator(`button[name="login"][value="${login}"]`).click();
  await page.getByTestId("enroll-create-key-button").click();
  await expect(page.getByTestId("enroll-success")).toBeVisible({ timeout: 15_000 });
  await page.getByTestId("enroll-sign-in-link").click();
  await expect(page.getByTestId("setup")).toBeVisible({ timeout: 15_000 });
  await page.getByTestId("setup-repo-input").fill(repo);
  await page.getByTestId("setup-repo-check-button").click();
  await expect(page.getByTestId("setup-continue-button")).toBeEnabled({ timeout: 15_000 });
  await page.getByTestId("setup-continue-button").click();
  await page.getByTestId("setup-wait-none").check();
  await page.getByTestId("setup-review-sign-button").click();
  await signChange(page);
}

/** Signs the change on screen once and waits until it applied. */
export async function signChange(page: Page): Promise<void> {
  const approve = page.getByTestId("proposal-approve-button");
  await expect(approve).toBeEnabled({ timeout: 15_000 });
  expect(new URL(page.url()).pathname).toMatch(/^\/proposals\/prp_[0-9a-f]{32}$/);
  await approve.click();
  await expect(page.getByText("Proposal applied.", { exact: true })).toBeVisible({
    timeout: 15_000,
  });
}

export async function openPeople(page: Page): Promise<void> {
  await page.getByTestId("app-nav").getByRole("link", { name: "People" }).click();
  await expect(page.getByTestId("people-table")).toBeVisible({ timeout: 15_000 });
}

export function personRow(page: Page, login: string): Locator {
  return page.getByTestId("people-table").locator("tr[data-person]").filter({
    has: page.locator(".people-login", { hasText: new RegExp(`^${login}( \\(You\\))?$`) }),
  });
}

/** Creates the one-time link of the applied change on screen, reads it and puts it away. */
export async function takeInviteLink(page: Page): Promise<string> {
  await page.getByTestId("proposal-invite-create-button").click();
  const field = page.getByTestId("proposal-invite-url");
  await expect(field).toBeVisible({ timeout: 15_000 });
  const url = await field.inputValue();
  if (!url.startsWith(appOrigin() + "/enroll#token=")) {
    throw new Error("the invite link does not have the expected form");
  }
  await page.getByTestId("proposal-invite-dismiss-button").click();
  await expect(field).toHaveCount(0);
  if ((await page.content()).includes(url)) {
    throw new Error("the invite link stayed on the page after Dismiss");
  }
  return url;
}

/** Adds a person from the People screen with one signature; returns their link. */
export async function addPerson(page: Page, login: string): Promise<string> {
  await openPeople(page);
  await page.getByTestId("people-add-button").click();
  await page.getByTestId("people-form-login").fill(login);
  await expect(page.getByRole("radio", { name: /^Member/ })).toBeChecked();
  await page.getByTestId("people-form-submit").click();
  await expect(page.getByTestId("proposal-people-sentence")).toHaveText(
    `Adds ${login} to this gate as a Member.`,
    { timeout: 15_000 },
  );
  await signChange(page);
  return takeInviteLink(page);
}

/** Opens an invite link and goes to GitHub's account picker. */
export async function openInvite(page: Page, url: string): Promise<void> {
  try {
    await page.goto(url, { waitUntil: "domcontentloaded" });
  } catch {
    throw new Error("enrollment page failed to load");
  }
  await page.getByTestId("enroll-github-button").click();
}

/**
 * Waits until the address is /enroll with nothing after it. The screen can draw
 * its message just before it cleans the address (#384), so one read is too
 * early. A failure prints the path and never the code or state after it.
 */
export async function expectCleanEnrollAddress(page: Page): Promise<void> {
  await expect
    .poll(
      () => {
        const url = new URL(page.url());
        return { path: url.pathname, clean: url.search === "" && url.hash === "" };
      },
      { timeout: 5_000 },
    )
    .toEqual({ path: "/enroll", clean: true });
}
