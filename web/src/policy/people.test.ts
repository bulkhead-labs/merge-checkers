import { describe, expect, it } from "vitest";
import firstPolicy from "./firstPolicy.json";
import type { PolicyDocument } from "../api/client";
import { allowToRelease, isEffectiveAdmin, togglePersonId } from "./people";

const A = "per_" + "a".repeat(32);
const B = "per_" + "b".repeat(32);
const C = "per_" + "c".repeat(32);

function policy(approvers: string[], admins?: string[]): PolicyDocument {
  const base = structuredClone(firstPolicy) as unknown as PolicyDocument;
  return {
    ...base,
    release: { ...base.release, required: 2, approvers },
    governance: { ...base.governance, admins },
  };
}

describe("S-276-1 allow to release", () => {
  it("adds the person last and changes nothing else", () => {
    const before = policy([C, A]);
    const copy = structuredClone(before);
    const after = allowToRelease(before, B);
    expect(after).toEqual({ ...copy, release: { ...copy.release, approvers: [C, A, B] } });
    expect(after?.release.required).toBe(2);
    expect(before).toEqual(copy);
  });

  it("does nothing for someone already listed", () => {
    expect(allowToRelease(policy([A, B]), A)).toBeNull();
  });

  it("counts every Admin when the rules name none, and only the named ones otherwise", () => {
    const admin = { person_id: A, roles: ["admin"] } as const;
    const member = { person_id: B, roles: ["member"] } as const;
    const person = (p: { person_id: string; roles: readonly string[] }) =>
      p as unknown as Parameters<typeof isEffectiveAdmin>[1];
    expect(isEffectiveAdmin(policy([]), person(admin))).toBe(true);
    expect(isEffectiveAdmin(policy([], []), person(admin))).toBe(true);
    expect(isEffectiveAdmin(policy([], [C]), person(admin))).toBe(false);
    expect(isEffectiveAdmin(policy([], [A]), person(admin))).toBe(true);
    expect(isEffectiveAdmin(policy([], [B]), person(member))).toBe(false);
  });
});

describe("S-276-4 ticking people", () => {
  it("appends new ids and puts a loaded id back where it was", () => {
    const loaded = [C, A, B];
    expect(togglePersonId([C, A], B, [C, A])).toEqual([C, A, B]);
    expect(togglePersonId(loaded, A, loaded)).toEqual([C, B]);
    expect(togglePersonId([C, B], A, loaded)).toEqual(loaded);
    expect(togglePersonId([A, B], C, loaded)).toEqual(loaded);
    expect(togglePersonId([C, A], B, loaded)).toEqual(loaded);
    expect(togglePersonId([C, "per_new"], A, [C, A])).toEqual([C, A, "per_new"]);
  });
});
