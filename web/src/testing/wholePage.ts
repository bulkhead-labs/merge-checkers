/**
 * What the whole pull request page may not say, in any section, also the closed ones: words
 * about the checks that an answer has made false. The page draws some of its parts from
 * getPR alone and others from every answer, and the two must never disagree (#457). It is
 * written from the answers (releaseModel.ts) and never asks the page's own code.
 */
import { TEST_IDS } from "../testids";
import { byTestId, type MiniElement } from "./miniDom";
import type { Fact, PRFact } from "./releaseModel";

/** What all answers together say about the checks of the decision on screen. */
interface Told {
  /** Each check that has a verdict in any answer, and what it said. */
  verdicts: Record<string, string>;
  /** The gate has recorded a result. */
  result: boolean;
  /** Every check has a verdict. */
  allIn: boolean;
}

/** The words, and when they are false. A group in the pattern is given as `value`. */
const FALSE_WORDS: Array<[words: RegExp, falseWhen: (told: Told, value: string) => boolean]> = [
  [/No check has objected so far/, ({ verdicts }) => Object.values(verdicts).some((kind) => kind !== "pass")],
  [/No check objected\./, ({ verdicts, allIn }) => !allIn || Object.values(verdicts).some((kind) => kind !== "pass")],
  [/No checks passed yet/, ({ verdicts }) => Object.values(verdicts).includes("pass")],
  [/No verdicts recorded yet/, ({ verdicts, allIn }) => allIn || Object.keys(verdicts).length > 0],
  // "2 loaded" doesn't say that there are no more.
  [
    /Passed checks \((\d+)(?! loaded)\b/,
    ({ verdicts }, count) => Number(count) !== Object.values(verdicts).filter((kind) => kind === "pass").length,
  ],
  [/deciding/i, ({ result }) => result],
  [/([a-z0-9-]+) also left output, but this decision has no result/, ({ verdicts }, check) => check in verdicts],
  [/This decision has no verdict from this check/, ({ allIn }) => allIn],
  [/a check has no verdict yet/, ({ allIn }) => allIn],
  [/Decision statecomplete/, ({ allIn }) => !allIn],
  [/Decision reasons(?!, as recorded).*waiting_for_verdict/, ({ allIn }) => allIn],
  [/incomplete/i, () => true],
];

/** The states of the box that say nothing about what the checks concluded beyond getPR. */
const NEWER = ["behind", "finished"];
/** What the page can't say beside these states of the box. */
const BESIDE: Record<string, RegExp> = {
  waiting: /Deciding|Decision statecomplete|releasable|can't be released|newer result/i,
  behind: /Deciding|releasable|can't be released|No (check|verdict)s? |no verdict/i,
  finished: /Deciding|releasable|can't be released|No (check|verdict)s? |no verdict/i,
  can_sign: /Deciding|no verdict|newer result|; passes/i,
  deny_recorded: /Decision state(?:complete|a check)|; passes|does not pass|releasable/i,
  released: /Deciding|no verdict|does not pass|denied by a person/i,
  approved: /Deciding|no verdict|does not pass|denied by a person|newer result/i,
};

/** What is wrong on the page as a whole, or null. `pr` is the getPR answer that it draws. */
export function wholePageProblem(page: MiniElement, facts: readonly Fact[], pr: PRFact): string | null {
  const known = facts.filter((fact) => fact.n === pr.n);
  const told: Told = {
    verdicts: Object.assign({}, ...known.map((fact) => (fact.kind === "request" ? {} : fact.verdicts))) as Record<string, string>,
    result: known.some((fact) => fact.kind === "request" || fact.decided),
    allIn: known.some((fact) => fact.kind === "request" || fact.complete),
  };
  const text = page.textContent ?? "";
  for (const [words, falseWhen] of FALSE_WORDS) {
    const match = words.exec(text);
    if (match && falseWhen(told, match[1] ?? "")) {
      return `the page says "${match[0]}"\nbut the page has been told: ${JSON.stringify(told)}.`;
    }
  }
  const panel = byTestId(page, TEST_IDS.releasePanel);
  const state = panel?.getAttribute("data-state") ?? "";
  const beside = BESIDE[state]?.exec(text);
  if (beside) {
    return `the decision box is "${state}"\nbut the page says "${beside[0]}".`;
  }
  const newer = Object.keys(told.verdicts).filter((check) => !(check in pr.verdicts));
  const misses = newer.length > 0 || (told.result && !pr.decided) || (told.allIn && !pr.complete);
  if (misses && (state === "waiting" || byTestId(page, TEST_IDS.releaseStartButton))) {
    return `the decision box is "${state}"\nbut the check cards miss a result that the page has been told.`;
  }
  if (NEWER.includes(state) && !misses) {
    return `the decision box is "${state}"\nbut the check cards have every result that the page has been told.`;
  }
  return misses && !text.includes("There are newer results than the ones here. Use Refresh to see them.")
    ? "the check cards miss a result that the page has been told, and nothing beside them says so."
    : null;
}
