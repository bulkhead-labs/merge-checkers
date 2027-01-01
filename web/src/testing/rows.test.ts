/**
 * S-472-3: words that no answer can make false carry a reason beside them. Every row in
 * releaseLines.ts SENTENCES has exactly one of a falseWhen function or a stands string,
 * and every entry in changeModel.ts FIXED has a why string; a reason must say something
 * (at least 10 non-space characters). The guard reads the exported arrays, not their
 * text, and a failure names the file and the row.
 */
import { describe, expect, it } from "vitest";
import { FIXED } from "./changeModel";
import { SENTENCES } from "./releaseLines";

const nonSpace = (text: string): number => text.replace(/\s+/g, "").length;

describe("words that nothing can make false carry a reason", () => {
  it("every releaseLines.ts SENTENCES row has exactly one of falseWhen or a stands reason", () => {
    expect(SENTENCES.length).toBeGreaterThan(0);
    for (const row of SENTENCES) {
      const hasFalseWhen = typeof row.falseWhen === "function";
      const hasStands = typeof row.stands === "string" && nonSpace(row.stands) >= 10;
      const named = `web/src/testing/releaseLines.ts row "${row.text}"`;
      expect(hasFalseWhen && row.stands !== undefined, `${named} has both falseWhen and stands`).toBe(false);
      expect(hasFalseWhen || hasStands, `${named} needs falseWhen or a stands reason of at least 10 non-space characters`).toBe(true);
    }
  });

  it("every changeModel.ts FIXED entry has a reason", () => {
    expect(FIXED.length).toBeGreaterThan(0);
    for (const [words, why] of FIXED) {
      const named = `web/src/testing/changeModel.ts FIXED row ${String(words)}`;
      expect(typeof why === "string" && nonSpace(why) >= 10, `${named} needs a reason of at least 10 non-space characters`).toBe(true);
    }
  });
});
