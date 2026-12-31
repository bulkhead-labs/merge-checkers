/**
 * S-419-1 and S-419-2: the random walks catch two of the faults that reviews found
 * on #405. Each mock puts one back in the functions behind the page, so these tests
 * don't depend on how the page is built.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import type * as Decision from "./lib/decisionbox";
import type * as ReleaseFacts from "./lib/releasefacts";
import type * as ReleaseWords from "./lib/releasewords";
import { runWalk, SEEDS } from "./testing/releaseWalk";

const undone = vi.hoisted(() => ({ round: 0 }));

vi.mock("./lib/releasewords", async (original) => {
  const real = await original<typeof ReleaseWords>();
  return {
    ...real,
    releaseBlock: (...args: Parameters<typeof real.releaseBlock>) => {
      const block = real.releaseBlock(...args);
      // The panel isn't told why there was nothing to sign.
      return block && undone.round === 2 ? { ...block, panel: null } : block;
    },
    // Nor does a newer decision that only explainHold names; see decisionState below.
    lineEnds: (line: ReleaseWords.ReleaseLine, known: ReleaseFacts.Known, read: "older" | "live" | "refresh") =>
      real.lineEnds(line, undone.round === 3 ? { ...known, newer: null } : known, read),
  };
});

vi.mock("./lib/releasefacts", async (original) => {
  const real = await original<typeof ReleaseFacts>();
  return {
    ...real,
    // The page doesn't forget an old hint that the reader can sign, whatever it reads since.
    readerHint: (known: ReleaseFacts.Known) => (undone.round === 2 ? real.currentHint(known) : real.readerHint(known)),
    hasSignedPage: (known: ReleaseFacts.Known) => undone.round !== 2 && real.hasSignedPage(known),
  };
});

vi.mock("./lib/decisionbox", async (original) => {
  const real = await original<typeof Decision>();
  return {
    ...real,
    decisionState: (known: ReleaseFacts.Known) => {
      const state = real.decisionState(known);
      // A newer commit no longer ends a line about a signature.
      return undone.round === 3 && (state.state === "stale" || state.state === "blocked")
        ? { ...state, state: "unknown" as const }
        : state;
    },
  };
});

afterEach(() => {
  undone.round = 0;
});

const walk = async (seed: number) =>
  (await runWalk(seed, { sentences: new Set(), steps: new Set() })).problem;

/** The first three fixed seeds that fail by saying this. */
async function failures(says: RegExp): Promise<Array<{ seed: number; problem: string }>> {
  const found: Array<{ seed: number; problem: string }> = [];
  for (const seed of SEEDS) {
    const problem = await walk(seed);
    if (problem && says.test(problem)) {
      found.push({ seed, problem });
    }
    if (found.length === 3) {
      break;
    }
  }
  return found;
}

describe("the random walks fail when they should", () => {
  it.each([
    ["S-419-1", 2, /the decision box says "(?:Your decision|One person needs to release it\. You can\.|2 people need to release it\. You can be one of them\.)"\nbut the page has been told that (the reader has signed|the pull request was released) \(step \d+\)\./],
    ["S-419-2", 3, /the decision box says "(Your signature is recorded|Release recorded)"\nbut the page has been told that there is a newer commit, base or policy \(step \d+\)\./],
  ] as const)(
    "%s finds round %i's fault of #405 and prints the seed and the steps",
    async (_, round, says) => {
      undone.round = round;
      const found = await failures(says);
      expect(found).toHaveLength(3);
      for (const { seed, problem } of found) {
        expect(problem).toMatch(new RegExp(`^seed ${seed}, step \\d+: `));
        expect(problem).toMatch(/\nSteps: 1 .+ · 2 .+ · 3 /);
        expect(problem).toContain(`-t "seed ${seed}$"`);
      }
      undone.round = 0;
      for (const { seed } of found) {
        expect(await walk(seed)).toBeNull();
      }
    },
    60_000,
  );
});
