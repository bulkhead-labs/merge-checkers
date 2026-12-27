import { describe, expect, it } from "vitest";
import { checkContextFor } from "./checkname";

describe("per-base check context encoding", () => {
  it("matches the Go ContextFor encoding", () => {
    expect(checkContextFor("main")).toBe("merge-checkers/main");
    expect(checkContextFor("Main")).toBe("merge-checkers/%4dain");
    expect(checkContextFor("%4dain")).toBe("merge-checkers/%254dain");
    expect(checkContextFor("feature/ümlaut")).toBe("merge-checkers/feature/%c3%bcmlaut");
    expect(checkContextFor("release/v1.2_x-y")).toBe("merge-checkers/release/v1.2_x-y");
    expect(checkContextFor("")).toBe("");
  });

  it("refuses over-long check contexts", () => {
    expect(checkContextFor("a".repeat(100))).toBe("");
    expect(checkContextFor("a".repeat(85))).toBe("merge-checkers/" + "a".repeat(85));
    expect(checkContextFor("A".repeat(30))).toBe("");
  });
});
