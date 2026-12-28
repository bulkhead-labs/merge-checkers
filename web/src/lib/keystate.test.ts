import { describe, expect, it } from "vitest";
import type { CredentialSummary, PersonEntry, PolicyDocument, PolicyReleaseRule } from "../api/client";
import { formatWhen, keyState, lastKeyWarning, type RevokeFacts } from "./keystate";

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

  it("writes times to the minute in UTC and leaves unreadable ones alone", () => {
    expect(formatWhen("2026-12-27T12:34:56.789Z")).toBe("2026-12-27 12:34 UTC");
    expect(formatWhen("soon")).toBe("soon");
  });
});

describe("S-276-3 last-key warning", () => {
  const ALICE = "per_" + "a".repeat(32);
  const BOB = "per_" + "b".repeat(32);
  const LATER = "2026-12-28T12:00:00Z";
  const waiting = { usable_after: LATER };
  const refused = { backup_eligible: true };
  const own = (owner: string, id: string, overrides = {}) =>
    ({ ...key(id, overrides), person: { person_id: owner, github_login: owner } }) as CredentialSummary;
  const person = (person_id: string, role: string) =>
    ({ person_id, github_login: person_id, roles: [role] }) as unknown as PersonEntry;
  const admins = [person(ALICE, "admin"), person(BOB, "admin")];
  const facts = (
    keys: CredentialSummary[],
    { governance = { admin_quorum: 1 }, people = admins }: {
      governance?: PolicyDocument["governance"];
      people?: PersonEntry[] | null;
    } = {},
  ): RevokeFacts => ({
    keys,
    people,
    policy: { release: release(), governance } as unknown as PolicyDocument,
  });
  const kindOf = (keys: CredentialSummary[], id = "a") => lastKeyWarning(id, facts(keys), NOW)?.kind ?? null;
  const a = own(ALICE, "a");

  it("calls only a usable key the last usable one", () => {
    expect(kindOf([a])).toBe("last-usable");
    expect(kindOf([a, own(ALICE, "b")])).toBeNull();
    expect(kindOf([a, own(BOB, "b")])).toBe("last-usable");
    expect(kindOf([a, own(ALICE, "r", refused), own(ALICE, "x", { status: "revoked" })])).toBe("last-usable");
    expect(kindOf([own(ALICE, "a", { status: "revoked" })])).toBeNull();
    expect(kindOf([], "a")).toBeNull();
  });

  it.each([["waiting", waiting], ["refused", refused]])("knows a %s key isn't usable", (_name, state) => {
    const target = own(ALICE, "t", state);
    expect(kindOf([target], "t")).toBe("only-active");
    expect(kindOf([target, a], "t")).toBeNull();
    expect(kindOf([target, own(ALICE, "w", waiting)], "t")).toBeNull();
  });

  it("warns about a waiting key when the others are refused, not the other way round", () => {
    const keys = [own(ALICE, "w", waiting), own(ALICE, "r", refused)];
    expect(kindOf(keys, "w")).toBe("last-waiting");
    expect(kindOf(keys, "r")).toBeNull();
  });

  it("says when the next waiting key becomes usable", () => {
    const later = own(ALICE, "w2", { usable_after: "2026-12-30T12:00:00Z" });
    expect(lastKeyWarning("a", facts([a, later, own(ALICE, "w", waiting)]), NOW)).toMatchObject({
      kind: "last-usable",
      keepsSignIn: true,
      nextUsableAt: LATER,
    });
  });

  it("can't tell about other keys without the rules, but knows an only active key", () => {
    const blind = (keys: CredentialSummary[]) => lastKeyWarning("a", { keys, policy: null, people: admins }, NOW);
    expect(blind([a, own(ALICE, "b")])).toMatchObject({ kind: "unknown", recovery: { kind: "unknown" } });
    expect(blind([a])?.kind).toBe("only-active");
  });

  it("counts the other admins who can sign for a new link against the quorum", () => {
    const recovery = (keys: CredentialSummary[], options = {}, id = "a") =>
      lastKeyWarning(id, facts(keys, options), NOW)?.recovery;
    const b = own(BOB, "b");
    expect(recovery([a, b])).toEqual({ kind: "admins", count: 1 });
    // No quorum in the rules means every effective admin, the owner too.
    for (const governance of [undefined, {}, { admin_quorum: 0 }, { admin_quorum: 2 }]) {
      expect(recovery([a, b], { governance: governance ?? {} })).toEqual({ kind: "none", canAddFirst: true });
    }
    // The rules name alice only, so bob's Admin role is not enough.
    expect(recovery([a, b], { governance: { admins: [ALICE], admin_quorum: 1 } })).toEqual({
      kind: "none",
      canAddFirst: true,
    });
    expect(recovery([a])).toEqual({ kind: "none", canAddFirst: true });
    expect(recovery([a, own(BOB, "b", refused)])).toEqual({ kind: "none", canAddFirst: true });
    expect(recovery([a, own(BOB, "b", waiting)])).toEqual({ kind: "unknown" });
    expect(recovery([a, b], { people: null })).toEqual({ kind: "unknown" });
    // A sole admin whose only key is refused can't sign for another one either.
    expect(recovery([own(ALICE, "a", refused)])).toEqual({ kind: "none", canAddFirst: false });
    // A member never counts, but the admins they rely on do.
    const team = { people: [person(ALICE, "admin"), person(BOB, "member")], governance: {} };
    expect(recovery([a, b], team, "b")).toEqual({ kind: "admins", count: 1 });
    expect(recovery([b], team, "b")).toEqual({ kind: "none", canAddFirst: false });
  });
});
