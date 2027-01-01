import { createHash } from "node:crypto";

import { expect } from "playwright/test";

import type { M2Human } from "./ui";

interface RejectBegin {
  action: Record<string, string | number>;
  display: string;
  options: { challenge: string };
}

/** SHA-256 over the canonical JSON of the signed fields, which are plain text and whole numbers. */
function digestOf(action: RejectBegin["action"]): string {
  const canonical = JSON.stringify(action, Object.keys(action).sort());
  return createHash("sha256").update(canonical).digest("base64url");
}

/** Opens the Reject dialog of the change on screen, and returns what the gate answered. */
export async function startReject({ page }: M2Human): Promise<RejectBegin> {
  const path = new URL(page.url()).pathname;
  const button = page.getByTestId("proposal-reject-button");
  await expect(button).toBeEnabled({ timeout: 15_000 });
  const [begun] = await Promise.all([
    page.waitForResponse((response) => new URL(response.url()).pathname === `/v1${path}/reject/begin`),
    button.click(),
  ]);
  expect(begun.status()).toBe(200);
  const dialog = page.getByTestId("key-confirmation");
  await expect(dialog.getByRole("heading", { level: 2 })).toBeFocused();
  // S-379-5: said before the key is asked for anything.
  await expect(dialog).toContainText("Your key rejects this change. It doesn't approve it.");
  return (await begun.json()) as RejectBegin;
}

/**
 * Rejects the change on screen with the person's key, by its Reject button. It checks that the
 * key signs the reject of exactly this change, and that nothing but that signature is sent.
 */
export async function rejectOnScreen(human: M2Human, login: string): Promise<void> {
  const { page } = human;
  const path = new URL(page.url()).pathname;
  const read = await page.request.get(new URL(`/v1${path}`, page.url()).href);
  const change = (await read.json()) as { proposal_id: string; digest: string };
  const { action, display, options } = await startReject(human);
  expect(action).toMatchObject({
    action: "proposal.reject",
    proposal_id: change.proposal_id,
    proposal_digest: change.digest,
  });
  expect(options.challenge).toBe(digestOf(action));
  expect(options.challenge).not.toBe(change.digest);

  await page.getByTestId("key-confirmation-signs").locator("summary").click();
  await expect(page.getByTestId("key-confirmation-digest")).toHaveText(options.challenge);
  expect(await page.getByTestId("key-confirmation-text").textContent()).toBe(display);
  expect(display).toContain("Reject a suggested change. This does not approve it.");

  const sending = page.waitForRequest((request) => new URL(request.url()).pathname === `/v1${path}/reject/finish`);
  await page.getByTestId("key-confirmation-confirm").click();
  const body = (await sending).postDataJSON() as { assertion: { client_data_json: string } };
  expect(Object.keys(body)).toEqual(["assertion"]);
  const signed = JSON.parse(Buffer.from(body.assertion.client_data_json, "base64url").toString("utf8")) as {
    challenge: string;
  };
  expect(signed.challenge).toBe(options.challenge);

  await expect(page.getByTestId("key-confirmation")).toHaveCount(0, { timeout: 15_000 });
  const state = page.getByTestId("proposal-state");
  await expect(state).toHaveAttribute("data-state", "rejected", { timeout: 15_000 });
  await expect(state).toContainText(`${login} rejected this change on`);
  await expect(state).toContainText("It was not applied.");
  await expect(page.getByTestId("proposal-approve-button")).toHaveCount(0);
  await expect(page.getByTestId("proposal-reject-button")).toHaveCount(0);
}
