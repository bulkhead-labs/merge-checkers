import { describe, expect, it } from "vitest";
import type { PolicyReleaseRule } from "../api/client";
import { formatWhen, isLastUsableKey, keyState } from "./keystate";

const NOW = Date.parse("2026-12-27T12:00:00Z");
const MODEL = "0102030405060708090a0b0c0d0e0f10";

function key(id: string, overrides: Partial<Parameters<typeof keyState>[0]> = {}) {
  return {
    credential_id: id,
    status: "active" as const,
    usable_after: "2026-12-26T12:00:00Z",
    backup_eligible: false,
    aaguid: MODEL,
    ...overrides,
  };
}

function release(overrides: Partial<PolicyReleaseRule> = {}): PolicyReleaseRule {
  return {
    required: 1,
    approvers: [],
    allow_initiators: false,
    allow_synced_passkeys: false,
    aaguids: null,
    ...overrides,
  };
}

describe("S-276-3 key state", () => {
  it("tells usable, waiting, refused and revoked keys apart", () => {
    const waiting = { usable_after: "2026-12-27T12:00:01Z" };
    expect(keyState(key("a"), release(), NOW)).toBe("usable");
    expect(keyState(key("a", { usable_after: "2026-12-27T12:00:00Z" }), release(), NOW)).toBe("usable");
    expect(keyState(key("a", waiting), release(), NOW)).toBe("waiting");
    expect(keyState(key("a", { usable_after: "?" }), release(), NOW)).toBe("waiting");
    expect(keyState(key("a", { backup_eligible: true }), release(), NOW)).toBe("refused");
    expect(
      keyState(key("a", { backup_eligible: true }), release({ allow_synced_passkeys: true }), NOW),
    ).toBe("usable");
    expect(keyState(key("a"), release({ aaguids: [] }), NOW)).toBe("usable");
    expect(keyState(key("a"), release({ aaguids: [MODEL] }), NOW)).toBe("usable");
    expect(keyState(key("a", waiting), release({ aaguids: ["f".repeat(32)] }), NOW)).toBe("refused");
    expect(keyState(key("a", { status: "revoked", backup_eligible: true }), release(), NOW)).toBe(
      "revoked",
    );
    expect(keyState(key("a", { backup_eligible: true }), null, NOW)).toBe("usable");
  });

  it("counts only usable keys when it looks for the last one", () => {
    const rules = release();
    const waiting = key("w", { usable_after: "2026-12-28T12:00:00Z" });
    const refused = key("r", { backup_eligible: true });
    const revoked = key("x", { status: "revoked" });
    expect(isLastUsableKey([key("a"), key("b")], "a", rules, NOW)).toBe(false);
    expect(isLastUsableKey([key("a"), waiting, refused, revoked], "a", rules, NOW)).toBe(true);
    expect(isLastUsableKey([key("a"), waiting], "w", rules, NOW)).toBe(false);
    expect(isLastUsableKey([key("a"), revoked], "x", rules, NOW)).toBe(false);
    // Without the rules a second key may be refused, so the page asks.
    expect(isLastUsableKey([key("a"), key("b")], "a", null, NOW)).toBe(true);
  });

  it("writes times to the minute in UTC and leaves unreadable ones alone", () => {
    expect(formatWhen("2026-12-27T12:34:56.789Z")).toBe("2026-12-27 12:34 UTC");
    expect(formatWhen("soon")).toBe("soon");
  });
});
