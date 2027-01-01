import { expect } from "playwright/test";

import type { M2Human } from "./ui";

/**
 * Denies the pull request on screen with the person's key, by its Deny button. Returns the
 * deny's id once the page shows the deny.
 */
export async function denyPR({ page }: M2Human, path: string, reason: string): Promise<string> {
  expect(new URL(page.url()).pathname).toBe(path);
  await page.getByTestId("deny-start-button").click();
  const first = page.getByTestId("deny-dialog");
  // Until the title has the focus, the dialog can still take it from the field.
  await expect(first.getByRole("heading", { level: 2 })).toBeFocused();
  await page.getByTestId("deny-reason").fill(reason);
  const [begun] = await Promise.all([
    page.waitForResponse((response) => new URL(response.url()).pathname === `/v1${path}/deny/begin`),
    page.getByTestId("deny-continue").click(),
  ]);
  const { deny_id: id, display } = (await begun.json()) as { deny_id: string; display: string };
  expect(display).toContain(`reason: ${JSON.stringify(reason)}`);

  const second = page.getByTestId("key-confirmation");
  await expect(second.getByRole("heading", { level: 2 })).toBeFocused();
  await expect(second).toContainText(`“${reason}”`);
  await page.getByTestId("key-confirmation-confirm").click();
  await expect(second).toHaveCount(0, { timeout: 15_000 });
  await expect(page.getByTestId("pr-denies")).toContainText(reason, { timeout: 15_000 });
  return id;
}
