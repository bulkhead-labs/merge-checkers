import { afterEach, describe, expect, it } from "vitest";
import { withExtraSeeds } from "./randomSteps";

const FIXED = [1, 2, 3];

describe("withExtraSeeds", () => {
  const original = process.env.MC_WALK_SEEDS;
  afterEach(() => {
    if (original === undefined) {
      delete process.env.MC_WALK_SEEDS;
    } else {
      process.env.MC_WALK_SEEDS = original;
    }
  });

  it("keeps the fixed seeds when MC_WALK_SEEDS is unset or unparseable", () => {
    delete process.env.MC_WALK_SEEDS;
    expect(withExtraSeeds(FIXED)).toEqual(FIXED);
    for (const bad of ["", "x", "1-x", "1-2-3", "-5", "0", "0-2", "5-4"]) {
      process.env.MC_WALK_SEEDS = bad;
      expect(withExtraSeeds(FIXED), bad).toEqual(FIXED);
    }
  });

  it("adds a range or one number, and drops seeds already fixed", () => {
    process.env.MC_WALK_SEEDS = "2-5";
    expect(withExtraSeeds(FIXED)).toEqual([1, 2, 3, 4, 5]);
    process.env.MC_WALK_SEEDS = "10000";
    expect(withExtraSeeds(FIXED)).toEqual([1, 2, 3, 10000]);
  });
});
