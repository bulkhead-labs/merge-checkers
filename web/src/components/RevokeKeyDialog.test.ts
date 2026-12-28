import { describe, expect, it } from "vitest";
import type { LastKeyWarning } from "../lib/keystate";
import { keyRecoveryText, lastKeyText } from "./RevokeKeyDialog";

const warning = (overrides: Partial<LastKeyWarning> = {}): LastKeyWarning => ({
  kind: "last-usable",
  keepsSignIn: false,
  nextUsableAt: null,
  recovery: { kind: "admins", count: 1 },
  ...overrides,
});

describe("S-276-3 last-key words", () => {
  it("says what the owner loses", () => {
    expect(lastKeyText(warning(), null)).toBe(
      "This is your last usable key. Without it you can't sign in, release or approve anything.",
    );
    expect(lastKeyText(warning({ keepsSignIn: true }), "bob")).toBe(
      "This is bob's last usable key. Without it bob can't release or approve anything.",
    );
    expect(lastKeyText(warning({ kind: "only-active" }), null)).toContain("This is your only active key.");
    expect(lastKeyText(warning({ kind: "last-waiting", keepsSignIn: true }), null)).toBe(
      "This key isn't usable yet, but the release rules refuse your other keys. Without it you can't release or approve anything.",
    );
    expect(lastKeyText(warning({ kind: "unknown", keepsSignIn: true }), "bob")).toContain(
      "can't tell whether bob's other keys can release or approve",
    );
  });

  it("points to the waiting key instead of a new link", () => {
    const waits = warning({ keepsSignIn: true, nextUsableAt: "2026-12-29T12:00:00Z" });
    expect(lastKeyText(waits, null)).toContain(
      "can't release or approve anything until another key becomes usable at 2026-12-29 12:00 UTC.",
    );
    expect(keyRecoveryText(waits, null)).toBeNull();
  });

  it("says who can approve a new link, or that too few can", () => {
    expect(keyRecoveryText(warning(), null)).toBe(
      "To get a new key, you will need a new invite link that another admin approves.",
    );
    expect(keyRecoveryText(warning({ recovery: { kind: "admins", count: 2 } }), null)).toContain(
      "that 2 other admins approve.",
    );
    expect(keyRecoveryText(warning(), "bob")).toBe(
      "To get a new key, bob will need a new invite link that an admin approves.",
    );
    const none = (canAddFirst: boolean) => warning({ recovery: { kind: "none", canAddFirst } });
    expect(keyRecoveryText(none(true), null)).toBe(
      "Not enough other admins have a usable key to approve a new invite link now. Add another key first and wait until it is usable.",
    );
    expect(keyRecoveryText(none(false), null)).not.toContain("Add another key");
    expect(keyRecoveryText(warning({ recovery: { kind: "unknown" } }), null)).toContain(
      "depends on other admins being able to approve",
    );
  });
});
