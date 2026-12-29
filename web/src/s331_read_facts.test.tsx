/**
 * S-331: no signed-in screen states something as fact when the read behind it
 * failed or has not answered. S-331-3 makes every screen have a row, S-331-4
 * runs the rows. S-331-1 and S-331-2 are in s331_undone_fixes.test.tsx.
 */
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { parseRoute } from "./routes";
import { missingRows, readFactProblems } from "./testing/readFacts";
import { READ_FACT_ROWS, ROWS_NOW } from "./testing/readFactRows";

const read = (path: string) => readFileSync(fileURLToPath(new URL(path, import.meta.url)), "utf8");
const ROUTES = read("./routes.ts");
const SCREENS = readdirSync(fileURLToPath(new URL("./screens", import.meta.url)))
  .filter((name) => name.endsWith(".tsx") && !name.endsWith(".test.tsx"))
  .map((name) => read(`./screens/${name}`));

describe("S-331-3 every signed-in screen has a read-facts row", () => {
  it("finds a row for every route and screen, at that route", () => {
    expect(missingRows(ROUTES, SCREENS, READ_FACT_ROWS)).toEqual([]);
    for (const [kind, row] of Object.entries(READ_FACT_ROWS)) {
      expect(parseRoute(row.path).kind).toBe(kind);
    }
  });

  it("says what to add for a new route or screen without one", () => {
    const routes = ROUTES.replace('    case "setup":\n    case "people":', '    case "reports":\n$&');
    expect(routes).not.toBe(ROUTES);
    const add =
      "has no read-facts row. Add one to web/src/testing/readFactRows.ts: its path, the good " +
      "answer for each GET, and the sentences that need each read.";
    expect(missingRows(routes, SCREENS, READ_FACT_ROWS)).toEqual([`Route "reports" ${add}`]);
    const screen = "<section data-testid={screenTestId(TEST_IDS.reports, loaded)}>";
    expect(missingRows(ROUTES, [...SCREENS, screen], READ_FACT_ROWS)).toEqual([`Screen "reports" ${add}`]);
    const { audit: _audit, ...rest } = READ_FACT_ROWS;
    expect(missingRows(ROUTES, SCREENS, rest)).toHaveLength(2);
  });

  it("fails when it can't read the source any more", () => {
    expect(missingRows("", SCREENS, READ_FACT_ROWS)).toHaveLength(1);
    expect(missingRows(ROUTES, [], READ_FACT_ROWS)).toHaveLength(1);
  });
});

const CASES = Object.values(READ_FACT_ROWS).flatMap((row) =>
  row.cases.map((facts) => ({ row, name: `${row.screen}, ${facts.name}`, facts })),
);

describe("S-331-4 nothing is stated from a read that failed or hasn't answered", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: ROWS_NOW });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it.each(CASES)("$name", async ({ row, facts }) => {
    expect(await readFactProblems(row, facts)).toEqual([]);
  });
});
