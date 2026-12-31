// Playwright's own virtual WebAuthn authenticator, used only by the WebKit
// (Safari engine) run. This is the only file in e2e/web allowed to use
// context.credentials. Chromium keeps its CDP helper in webauthn.ts.
//
// What this does not exercise: Safari's own passkey prompt, Touch ID or iCloud
// Keychain, synced passkeys (Playwright's key reports itself as a hardware or
// device key that is not synced), or an exact Safari release's WebKit build.

import type { BrowserContext } from "playwright";

export async function installWebKitPasskeys(context: BrowserContext): Promise<void> {
  // WebKit on Linux may expose no PublicKeyCredential at all, and Playwright
  // does not add one for WebKit. Give the product's availability check an
  // empty class first, then install the authenticator, both before any page
  // opens.
  await context.addInitScript(() => {
    const target = globalThis as unknown as { PublicKeyCredential?: unknown };
    if (typeof target.PublicKeyCredential === "undefined") {
      target.PublicKeyCredential = class PublicKeyCredential {};
    }
  });
  await context.credentials.install();
}

/** Puts every test passkey of this context away, as if another key is held next. */
export async function forgetWebKitPasskeys(context: BrowserContext): Promise<void> {
  for (const credential of await context.credentials.get()) {
    await context.credentials.delete(credential.id);
  }
}
