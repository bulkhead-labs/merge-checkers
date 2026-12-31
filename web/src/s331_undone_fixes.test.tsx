/**
 * S-331-1 and S-331-2: the read-facts check catches the two mistakes that
 * reviews found on #261 and #277. Each mock repeats the mistake in the data
 * behind the screen, so these tests don't depend on how the screen is built.
 * The last test breaks rows on purpose: a check that passes for nothing is
 * worse than none.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type * as Flows from "./auth/flows";
import type * as OverviewData from "./lib/overview";
import { READ_FACT_ROWS, ROWS_NOW } from "./testing/readFactRows";
import { readFactProblems, type ReadFacts, type ReadFactsRow } from "./testing/readFacts";

const undone = vi.hoisted(() => ({ proposals: false, optional: false }));

vi.mock("./auth/flows", async (original) => {
  const real = await original<typeof Flows>();
  return {
    ...real,
    loadPolicyProposals: async (...args: Parameters<typeof real.loadPolicyProposals>) => {
      try {
        return await real.loadPolicyProposals(...args);
      } catch (error) {
        if (undone.proposals) {
          return { items: [], nextCursor: null };
        }
        throw error;
      }
    },
  };
});

vi.mock("./lib/overview", async (original) => {
  const real = await original<typeof OverviewData>();
  type Input = Parameters<typeof real.setupView>[0];
  const asEmpty = <T,>(list: T): T =>
    (undone.optional && (list as { kind: string }).kind === "error" ? { kind: "ok", value: [] } : list) as T;
  return {
    ...real,
    setupView: (input: Input) =>
      real.setupView({ ...input, people: asEmpty(input.people), keys: asEmpty(input.keys) }),
  };
});

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: ROWS_NOW });
});
afterEach(() => {
  undone.proposals = false;
  undone.optional = false;
  vi.useRealTimers();
});

function rowCase(kind: string, name: string) {
  const row = READ_FACT_ROWS[kind]!;
  const facts = row.cases.find((one) => one.name === name)!;
  return { row, facts };
}

describe("the read-facts check fails when it should", () => {
  it("S-331-1 names Rules, the proposals read and its sentence when a failure looks empty", async () => {
    const { row, facts } = rowCase("policy", "no proposals");
    expect(await readFactProblems(row, facts)).toEqual([]);
    undone.proposals = true;
    expect(await readFactProblems(row, facts)).toContain(
      'Rules (/policy), case "no proposals", GET /proposals, 500 on first load: says "No proposals recorded yet."',
    );
  });

  it("S-331-2 names Home, each read and its sentence when a failure looks empty", async () => {
    const { row, facts } = rowCase("home", "empty");
    expect(await readFactProblems(row, facts)).toEqual([]);
    undone.optional = true;
    const problems = await readFactProblems(row, facts);
    for (const read of ["/people", "/keys"]) {
      expect(problems).toContain(
        `Home (/), case "empty", GET ${read}, 500 on first load: says "Optional left"`,
      );
    }
  });

  it("S-331-4 reports whatever outlives a read that the row says nothing about", async () => {
    const without = async (kind: string, name: string, read: string, stands?: string[]) => {
      const { row, facts } = rowCase(kind, name);
      const broken = { ...facts, reads: { ...facts.reads, [read]: { ...facts.reads[read]!, stands } } };
      return readFactProblems(row, broken);
    };
    // "Active" is listed under the keys and the rules, and stays when the people fail.
    const people = READ_FACT_ROWS.people!.cases[0]!.reads["/people"]!.stands!;
    expect(await without("people", "only you", "/people", people.filter((line) => line !== "Active"))).toEqual([
      'People (/people), case "only you", GET /people, 500 on Refresh after a good load: says "Active", which this read has in neither needs nor stands',
    ]);
    // Sentences that may stand while the rules are unknown need the rules' row to say so.
    expect(await without("home", "empty", "/policy")).toContain(
      'Home (/), case "empty", GET /policy, no answer yet: says "Nothing needs you.", which this read has in neither needs nor stands',
    );
    // It never waits for the rules: listing it under the keys alone isn't enough.
    expect(await without("keys", "empty", "/policy")).toEqual([
      'My keys (/keys), case "empty", GET /policy, no answer yet: says "No keys are enrolled for your account yet.", which this read has in neither needs nor stands',
      'My keys (/keys), case "empty", GET /policy, no answer yet: says "Keep at least two keys, so losing one doesn\'t lock you out.", which this read has in neither needs nor stands',
    ]);
    // No row lists an old pull request's title anywhere else.
    expect((await without("prs", "loaded", "/prs")).join("\n")).toContain(
      '500 on Refresh after a good load: says "Edit CI", which this read has in neither needs nor stands',
    );
  });

  it("reports a row that would make it pass for nothing", async () => {
    const { row, facts } = rowCase("prs", "empty");
    const check = async (reads: Record<string, ReadFacts>): Promise<string> => {
      const broken = { ...facts, reads };
      const only: ReadFactsRow = { ...row, cases: [broken] };
      return (await readFactProblems(only, broken)).join("\n");
    };
    const {
      "/policy": policy,
      "/prs": prs,
      "/prs?status=needs_release": needs,
      ...rest
    } = facts.reads;
    const reads = { ...rest, "/policy": policy!, "/prs": prs!, "/prs?status=needs_release": needs! };
    expect(await check(reads)).toBe("");
    expect(await check({ ...rest, "/prs": prs!, "/prs?status=needs_release": needs! })).toContain(
      "asks for GET /policy, which the case doesn't list",
    );
    expect(await check({ ...reads, "/keys": { answer: {}, needs: ["Usable now"] } })).toContain(
      "GET /keys, is never asked",
    );
    expect(await check({ ...reads, "/prs": { ...prs!, needs: [...prs!.needs, "Nobody is waiting."] } })).toContain(
      `good load: doesn't say "Nobody is waiting."`,
    );
    const unlisted = await check({
      ...reads,
      "/prs": { ...prs!, needs: [] },
      "/prs?status=needs_release": { ...needs!, needs: [] },
    });
    expect(unlisted).toContain('says "No pull requests with a decision yet.", which no read\'s needs lists');
    expect(unlisted).toContain("GET /prs lists no sentence that needs it");
    expect(await check({ ...reads, "/policy": { answer: policy!.answer, needs: [], noNeeds: "none" } })).toContain(
      "GET /policy, 500 on first load: shows no error",
    );
    expect(await check({ ...reads, "/prs": { ...prs!, stands: ["Edit CI"] } })).toContain(
      'GET /prs, stands lists "Edit CI", which never outlives this read; remove it',
    );
    expect(await check({ ...reads, "/prs": { ...prs!, refresh: "Try again" } })).toContain('has no "Try again" button');
    expect(await check({ ...reads, "/prs": { ...prs!, refresh: { none: "none" } } })).toContain(
      `"Refresh" asks again, but the case says it doesn't`,
    );
  });
});
