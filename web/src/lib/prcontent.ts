import type { PRContent, PRContentRun, PRDetail } from "../api/client";
import {
  diffNotices,
  parseDiff,
  placeFindings,
  type DiffNotices,
  type ParsedDiff,
} from "./diff";
import { textHasHiddenCharacters } from "./text";

/**
 * What a content read may be shown as. getPR and getPRContent are separate
 * reads, so either can be older than the other: nothing from the content is
 * shown as part of the decision or input on screen unless it names the same
 * one. What is missing is listed as not loaded, never as not recorded.
 */
export interface MatchedContent {
  /** Title and description, when they are from the input getPR names. */
  text: PRContent | null;
  /** The diff, when it is from that input or from the decision's exact commits. */
  diff: PRContent | null;
  /** Check id to the run behind the decision's verdict, matched by run id. */
  runs: ReadonlyMap<string, PRContentRun>;
  /** Checks whose verdict has a run that the content read doesn't have. */
  missingRuns: ReadonlySet<string>;
  /** Recorded output of checks without a verdict in the decision. */
  otherRuns: PRContentRun[];
  /** False when getPR names an input that the content read doesn't have. */
  inputLoaded: boolean;
}

export function matchContent(detail: PRDetail, content: PRContent | null): MatchedContent {
  const decision = detail.decision;
  const verdicts = decision?.verdicts ?? [];
  const recorded = content?.runs ?? [];
  const runs = new Map<string, PRContentRun>();
  const missingRuns = new Set<string>();
  for (const verdict of verdicts) {
    // A run id covers the decision, the check and the input.
    const run = verdict.run && recorded.find((item) => item.run_id === verdict.run?.run_id);
    if (run) {
      runs.set(verdict.check, run);
    } else if (verdict.run || recorded.some((item) => item.check === verdict.check)) {
      missingRuns.add(verdict.check);
    }
  }
  const sameInput = Boolean(content && content.input_hash === detail.input?.input_hash);
  const sameCommits = Boolean(
    content &&
      decision &&
      content.diff.state === "ok" &&
      content.head === decision.head_sha &&
      content.base === decision.base_sha,
  );
  return {
    text: sameInput ? content : null,
    diff: sameInput || sameCommits ? content : null,
    runs,
    missingRuns,
    otherRuns: recorded.filter((item) => !verdicts.some((verdict) => verdict.check === item.check)),
    inputLoaded: content ? sameInput : !detail.input,
  };
}

/** True when nothing getPR names is missing from the content read. */
export function contentIsComplete(matched: MatchedContent): boolean {
  return matched.inputLoaded && matched.missingRuns.size === 0;
}

/** Names what the page doesn't have, or null when it has everything. */
export function notLoadedNotice(matched: MatchedContent, ending = ". Use Refresh."): string | null {
  const parts: string[] = [];
  if (matched.missingRuns.size > 0) {
    parts.push("findings");
  }
  if (!matched.inputLoaded) {
    parts.push("title", "description");
    if (!matched.diff) {
      parts.push("diff");
    }
  }
  if (parts.length === 0) {
    return null;
  }
  const last = parts.pop()!;
  const list = parts.length > 0 ? `${parts.join(", ")} and ${last}` : last;
  return `The latest ${list} aren't loaded${ending}`;
}

/** Why there is no diff to read, or null when there is one. */
export function diffStateText(state: PRContent["diff"]["state"]): string | null {
  switch (state) {
    case "binary":
      return "The diff is binary and is not shown as readable review text.";
    case "too_large":
      return "The diff was too large to record; a person must review the input without it.";
    case "unavailable":
      return "The diff was unavailable when this input was recorded.";
    default:
      return null;
  }
}

/** Says when the diff on the page isn't between the decision's own commits. */
export function otherCommitWarning(detail: PRDetail, matched: MatchedContent): string | null {
  const { decision } = detail;
  const { diff } = matched;
  if (!decision || !diff) {
    return null;
  }
  if (diff.head !== decision.head_sha) {
    return "This diff is for a different commit, so findings aren't marked on lines.";
  }
  return diff.base !== decision.base_sha
    ? "This diff is against a different base, so findings aren't marked on lines."
    : null;
}

/** A finding of one of this decision's checks. */
export type CheckFinding = PRContentRun["findings"][number] & { check: string };

/** Every finding behind a verdict on the page; a marker's number is its place here. */
export function pageFindings(matched: MatchedContent): CheckFinding[] {
  return [...matched.runs].flatMap(([check, run]) =>
    run.findings.map((finding) => ({ ...finding, check })),
  );
}

/** The diff as the page draws it, and where its findings go. */
export interface PageDiff {
  parsed: ParsedDiff | null;
  markingsEnabled: boolean;
  /** For each of `pageFindings`, its line in the diff or -1; empty without marks. */
  placement: number[];
  notices: DiffNotices | null;
}

export function readPageDiff(
  detail: PRDetail,
  matched: MatchedContent,
  showAll: boolean,
): PageDiff {
  const { diff } = matched;
  const parsed = diff?.diff.state === "ok" ? parseDiff(diff.diff.text) : null;
  const markingsEnabled = Boolean(
    detail.decision && diff && !otherCommitWarning(detail, matched),
  );
  const findings = pageFindings(matched);
  const placement = parsed && markingsEnabled ? placeFindings(parsed, findings) : [];
  return {
    parsed,
    markingsEnabled,
    placement,
    notices:
      parsed &&
      diffNotices(
        parsed,
        placement.filter((index) => index >= 0),
        findings.length,
        showAll,
      ),
  };
}

/** One warning: as the page says it, and as a confirmation over the page does. */
export interface PageWarning {
  page: string;
  dialog: string;
}

/**
 * Everything the page says is missing, cut off, hidden or not as expected in the
 * title, the description, the findings, the diff and its commits. The page takes
 * each of its lines from here and the confirmation repeats them all, so a new
 * warning goes here and nowhere else.
 */
export type PageWarnings = Record<
  | "changed"
  | "notLoaded"
  | "titleHidden"
  | "titleTruncated"
  | "bodyHidden"
  | "bodyTruncated"
  | "findingsTruncated"
  | "noInput"
  | "diffState"
  | "otherCommit"
  | "diffHidden"
  | "diffTruncated"
  | "diffUnnumbered"
  | "diffShort",
  PageWarning | null
>;

export function pageWarnings(
  detail: PRDetail,
  matched: MatchedContent,
  view: { changed: boolean; diff: PageDiff },
): PageWarnings {
  const { text, diff } = matched;
  const { notices } = view.diff;
  const when = (shown: unknown, page: string | null, dialog = page): PageWarning | null =>
    shown && page && dialog ? { page, dialog } : null;
  const heldRuns = (detail.decision?.verdicts ?? [])
    .filter((verdict) => verdict.kind !== "pass")
    .map((verdict) => matched.runs.get(verdict.check));
  return {
    changed: when(view.changed, changedText(detail, matched)),
    notLoaded: when(true, notLoadedNotice(matched), notLoadedNotice(matched, " on this page.")),
    titleHidden: when(
      text && textHasHiddenCharacters(text.title),
      "The title has hidden or direction-changing characters.",
    ),
    titleTruncated: when(text?.title_truncated, "Title was truncated for display."),
    bodyHidden: when(
      text && textHasHiddenCharacters(text.body),
      "The description has hidden or direction-changing characters.",
    ),
    bodyTruncated: when(
      text?.body_truncated,
      "Body was truncated for display.",
      "The description was truncated for display.",
    ),
    findingsTruncated: when(
      heldRuns.some((run) => run?.findings_truncated),
      "Findings were capped for display at 200 entries.",
    ),
    noInput: when(!diff && matched.inputLoaded, "No recorded input for this pull request."),
    diffState: when(diff, diff && diffStateText(diff.diff.state)),
    otherCommit: when(diff, otherCommitWarning(detail, matched)),
    diffHidden: when(
      notices,
      notices?.hidden ?? null,
      notices?.hidden ? `In the diff, ${notices.hidden}` : null,
    ),
    diffTruncated: when(
      diff?.diff.truncated,
      "The diff was truncated for display at the gate's 1 MiB cap.",
    ),
    diffUnnumbered: when(notices, notices?.unnumbered ?? null),
    diffShort: when(
      notices,
      notices?.short ?? null,
      notices?.short ? `${notices.short} of the diff on this page.` : null,
    ),
  };
}

/** The warnings as a confirmation over the page says them. */
export function dialogWarnings(warnings: PageWarnings): string[] {
  return Object.values(warnings).flatMap((warning) => (warning ? [warning.dialog] : []));
}

/** Says the reader is looking at a commit only when its diff is on the page. */
function changedText(detail: PRDetail, content: MatchedContent): string | null {
  const decision = detail.decision;
  if (!decision) {
    return null;
  }
  const shown = contentIsComplete(content) && content.diff?.head === decision.head_sha;
  return `This pull request changed while you were reading. ${
    shown ? "You're now looking at" : "The decision shown is for"
  } commit ${decision.head_sha.slice(0, 7)}.`;
}
