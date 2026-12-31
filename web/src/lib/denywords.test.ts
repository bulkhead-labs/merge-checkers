/** S-436: the reason of a deny, and what a deny line says and when it ends. */
import { describe, expect, it } from "vitest";
import { PERSON_ID } from "../testing/gate";
import { DENY, DETAIL, RELEASE_REQUEST } from "../testing/readFactRows";
import { denyEffects, denyLineEnds, denyRefusal, denyStartError, plainSpaces, reasonIsReady, reasonLength, refusedCharacter, type DenyLine } from "./denywords";
import { knownFrom } from "./releasefacts";

describe("the reason: the gate's own rules (facts.ValidateDenyReason)", () => {
  it.each([
    ["letters, marks, numbers", "Añejo 日本語 e\u0301 ½", null],
    ["punctuation and symbols", "“why?” – 3€ + 🙂", null],
    ["a variation selector", "ok\uFE0F", "U+FE0F"],
    ["a joiner", "👩\u200D💻", "U+200D"],
    ["a direction change", "a\u202Eb", "U+202E"],
    ["a soft hyphen", "a\u00ADb", "U+00AD"],
    ["a control character", "a\u0007b", "U+0007"],
    ["a blank Braille cell", "a\u2800b", "U+2800"],
    ["a Hangul filler", "a\u3164b", "U+3164"],
    ["private use", "a\uE000b", "U+E000"],
    ["half a pair", "a\uD800b", "U+D800"],
    ["an unassigned one", "a\u0378b", "U+0378"],
    ["one beyond four digits", "a\u{E0061}b", "U+E0061"],
    ["a line break, before plainSpaces", "a\nb", "U+000A"],
  ])("%s", (_name, reason, refused) => {
    expect(refusedCharacter(reason)).toBe(refused);
    expect(reasonIsReady(reason)).toBe(refused === null);
  });

  it("makes every space plain, one for one", () => {
    expect(plainSpaces("a\r\nb\tc\u00A0d\u2028e\u3000f\u0085g")).toBe("a b c d e f g");
  });

  it("counts code points", () => {
    expect(reasonLength("🙂a")).toBe(2);
    expect(reasonIsReady("🙂".repeat(500))).toBe(true);
    expect(reasonIsReady("a".repeat(501))).toBe(false);
    expect(reasonIsReady("  ")).toBe(false);
  });
});

describe("what a deny does", () => {
  const { overrules: _, ...rest } = RELEASE_REQUEST.action;
  const action = { ...rest, action: "deny" as const, reason: "No." };
  const effects = (needed: number, conclusion: "success" | "failure" | null) =>
    denyEffects(
      { action, needed },
      knownFrom(
        { ...DETAIL, decision: { ...DETAIL.decision!, settlement: conclusion && { conclusion, check_run_id: 1, seq: 16 } } },
        null,
        PERSON_ID,
      ),
    ).join(" ");

  it.each([
    [1, "success", true],
    [1, "failure", false],
    [1, null, false],
    [2, "success", false],
  ] as const)("%i needed, GitHub shows %s", (needed, conclusion, stillMerges) => {
    expect(effects(needed, conclusion).includes("Until GitHub is updated, it can still merge.")).toBe(stillMerges);
    // It never says what the check shows: after a release whose key was revoked that is "Error".
    expect(effects(needed, conclusion)).toContain("GitHub doesn't show your reason.");
    expect(effects(needed, conclusion)).not.toContain("Denied");
  });
});

describe("S-436-3 a refusal that isn't one of the gate's own", () => {
  it.each([400, 403, 404, 409, 413, 429])("a %i without a code never shows its text", (status) => {
    const refusal = { status, message: `unexpected HTTP status ${status}` };
    expect(denyStartError(refusal)).toBe("The gate gave no usable answer, so nothing was signed. Try again.");
    expect(denyRefusal(refusal)).toBe("The gate gave no usable answer to your signature. Start again.");
  });

  it("nor does a refusal of the gate that isn't about denying", () => {
    const refusal = { status: 406, code: "not_acceptable", message: "Accept must allow it" };
    expect(denyStartError(refusal)).toBe("The gate didn't start this deny.");
    expect(denyRefusal(refusal)).toBe("The gate refused your signature. Start again.");
  });
});

describe("S-436-4 when a deny line ends", () => {
  const line = (state: DenyLine["state"]): DenyLine => ({ deny: DENY.deny_id, state, text: "" });
  const page = (item?: Partial<typeof DENY>) => {
    const denies = item
      ? { state: "stops" as const, needed: 1, people: 1, items: [{ ...DENY, overruled: false, head_sha: DETAIL.decision!.head_sha, ...item }] }
      : DETAIL.denies;
    return knownFrom({ ...DETAIL, denies, decision: { ...DETAIL.decision!, denies } }, null, PERSON_ID);
  };
  const other = page({ deny_id: "8".repeat(64), person_id: PERSON_ID });

  it.each(["sent", "unconfirmed", "cancelled", "failed"] as const)("%s", (state) => {
    expect(denyLineEnds(line(state), page({}), false)).toBe(true);
    expect(denyLineEnds(line(state), page(), false)).toBe(false);
    // Another deny by the reader says nothing about one that may have been recorded.
    expect(denyLineEnds(line(state), other, false)).toBe(state === "cancelled" || state === "failed");
    // A Refresh can overtake a signature that is still on its way.
    expect(denyLineEnds(line(state), page(), true)).toBe(state !== "sent");
  });
});
