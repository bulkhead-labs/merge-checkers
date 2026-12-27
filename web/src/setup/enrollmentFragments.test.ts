import { describe, expect, it } from "vitest";
import { classifyEnrollmentFragment } from "../auth/flows";
import { CREATE_ORG_COPY } from "../screens/CreateOrganization";
import { ENROLL_LINK_UNAVAILABLE_MESSAGE } from "../screens/Enroll";

const CODE = "ABCD-EFGH-JKMN-PQRS-TVWX";
const TOKEN = "A".repeat(43);

describe("N5 enrollment fragments are always stripped", () => {
  it("classifies every #code= or #token= fragment, valid or not", () => {
    expect(classifyEnrollmentFragment(`#code=${CODE}`)).toEqual({
      kind: "setup-code",
      code: "ABCDEFGHJKMNPQRSTVWX",
    });
    expect(classifyEnrollmentFragment("#code=abcd efgh jkmn pqrs tvwx")).toEqual({
      kind: "setup-code",
      code: "ABCDEFGHJKMNPQRSTVWX",
    });
    expect(classifyEnrollmentFragment(`#token=${TOKEN}`)).toEqual({
      kind: "invite-token",
      token: TOKEN,
    });
    for (const hash of [
      "#code=",
      "#code=short",
      "#code=ABCD-EFGH-JKMN-PQRS-TVWI",
      "#code=ABCD-EFGH-JKMN-PQRS-TVWX-extra",
      "#token=",
      "#token=short",
      "#token=not a token",
    ]) {
      const fragment = classifyEnrollmentFragment(hash);
      expect(fragment.kind, hash).toBe("invalid");
    }
    for (const hash of [`#token=${TOKEN}`, "#token=short"]) {
      const fragment = classifyEnrollmentFragment(hash);
      if (fragment.kind !== "none") {
        expect(JSON.stringify(fragment)).not.toContain(hash.slice(1));
      }
    }
    expect(classifyEnrollmentFragment("")).toEqual({ kind: "none" });
    expect(classifyEnrollmentFragment("#other=1")).toEqual({ kind: "none" });
  });
});

describe("N6 setup code copy differs from invite copy", () => {
  it("tells the first admin to rerun the server command, while invites ask an admin", () => {
    expect(CREATE_ORG_COPY.invalidCode).toContain("mc init keys");
    expect(CREATE_ORG_COPY.invalidCode).not.toContain("Ask an admin");
    expect(ENROLL_LINK_UNAVAILABLE_MESSAGE).toContain("Ask an admin for a new link");
    expect(ENROLL_LINK_UNAVAILABLE_MESSAGE).not.toContain("mc init keys");
    expect(CREATE_ORG_COPY.invalidCode).not.toBe(ENROLL_LINK_UNAVAILABLE_MESSAGE);
  });
});
