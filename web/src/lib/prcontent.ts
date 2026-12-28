import type { PRContent, PRContentRun, PRDetail } from "../api/client";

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
export function notLoadedNotice(matched: MatchedContent): string | null {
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
  return `The latest ${list} aren't loaded. Use Refresh.`;
}
