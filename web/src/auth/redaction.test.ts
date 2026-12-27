import { describe, expect, it } from "vitest";
import { redactInviteMaterial } from "./flows";

describe("N7 shared redaction helper", () => {
  it("redacts setup codes with and without dashes, in any case", () => {
    for (const code of [
      "ABCD-EFGH-JKMN-PQRS-TVWX",
      "abcd-efgh-jkmn-pqrs-tvwx",
      "AbCd-EfGh-JkMn-PqRs-TvWx",
      "ABCDEFGHJKMNPQRSTVWX",
      "abcdefghjkmnpqrstvwx",
      "AbCdEfGhJkMnPqRsTvWx",
    ]) {
      const out = redactInviteMaterial(`before ${code} after`);
      expect(out, code).toBe("before [redacted] after");
      expect(out).not.toContain(code);
    }
  });

  it("redacts fragments and invite tokens too", () => {
    const token = "A".repeat(43);
    expect(redactInviteMaterial(`x#token=${token}y`)).toBe("x#token=[redacted]");
    expect(redactInviteMaterial(`#code=${"abcd-efgh-jkmn-pqrs-tvwx"}`)).toBe("#code=[redacted]");
    expect(redactInviteMaterial("#code=bad!")).toBe("#code=[redacted]");
    expect(redactInviteMaterial(`bare ${token} token`)).toBe("bare [redacted] token");
    expect(redactInviteMaterial("nothing secret here")).toBe("nothing secret here");
  });
});
