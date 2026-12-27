import { useMemo, useState } from "react";
import {
  diffHiddenLineCount,
  parseDiff,
  placeFindings,
  visibleDiffLimit,
  type DiffFindingRef,
  type DiffLineInfo,
} from "../lib/diff";
import { TEST_IDS } from "../testids";

export interface DiffViewProps {
  text: string;
  findings?: DiffFindingRef[];
  /** When false, no markers are placed (for example, a diff from another commit). */
  markingsEnabled?: boolean;
  /** Shown above the diff instead of markers when markings are off. */
  markingsWarning?: string | null;
}

function lineClass(line: DiffLineInfo, marked: boolean): string {
  const classes = ["diff-line", `diff-line-${line.kind}`];
  if (line.hidden) {
    classes.push("diff-line-hidden");
  }
  if (marked) {
    classes.push("diff-line-finding");
  }
  return classes.join(" ");
}

export function DiffView({
  text,
  findings = [],
  markingsEnabled = true,
  markingsWarning = null,
}: DiffViewProps) {
  const diff = useMemo(() => parseDiff(text), [text]);
  const placement = useMemo(
    () => (markingsEnabled ? placeFindings(diff, findings) : []),
    [diff, findings, markingsEnabled],
  );
  const markersByLine = useMemo(() => {
    const map = new Map<number, number[]>();
    placement.forEach((lineIndex, findingIndex) => {
      if (lineIndex < 0) {
        return;
      }
      const list = map.get(lineIndex);
      if (list) {
        list.push(findingIndex);
      } else {
        map.set(lineIndex, [findingIndex]);
      }
    });
    return map;
  }, [placement]);
  const [showAll, setShowAll] = useState(false);

  if (!diff.ok) {
    const hidden = diffHiddenLineCount(diff);
    return (
      <div className="diff-view" data-testid={TEST_IDS.prDiff}>
        <p className="hint">Line numbers aren&apos;t available for this diff.</p>
        {hidden > 0 ? (
          <p className="warning-banner diff-hidden-warning" role="status">
            {hidden === 1 ? "1 line has" : `${hidden} lines have`} hidden or direction-changing
            characters and {hidden === 1 ? "is" : "are"} marked.
          </p>
        ) : null}
        <pre className="diff-fallback text-block">
          {diff.lines.map((line) => line.text).join("\n")}
        </pre>
      </div>
    );
  }

  const markedIndexes = placement.filter((index) => index >= 0);
  const limit = visibleDiffLimit(diff.lines.length, markedIndexes, showAll);
  const visible = diff.lines.slice(0, limit);
  const truncated = limit < diff.lines.length;
  const hidden = diffHiddenLineCount(diff);

  return (
    <div className="diff-view" data-testid={TEST_IDS.prDiff}>
      {markingsWarning ? (
        <p className="warning-banner diff-markings-warning" role="status">
          {markingsWarning}
        </p>
      ) : null}
      {hidden > 0 ? (
        <p className="warning-banner diff-hidden-warning" role="status">
          {hidden === 1 ? "1 line has" : `${hidden} lines have`} hidden or direction-changing
          characters and {hidden === 1 ? "is" : "are"} marked.
        </p>
      ) : null}
      {truncated ? (
        <p className="hint diff-truncation">
          Showing {limit.toLocaleString("en-US")} of {diff.lines.length.toLocaleString("en-US")}{" "}
          lines{" "}
          <button
            type="button"
            className="button button-secondary"
            onClick={() => setShowAll(true)}
          >
            Show all
          </button>
        </p>
      ) : null}
      <div className="diff-lines" role="group" aria-label="Unified diff">
        {visible.map((line, index) => {
          const markerIds = markersByLine.get(index) ?? [];
          return (
            <div
              key={index}
              className={lineClass(line, markerIds.length > 0)}
              data-kind={line.kind}
              data-hidden={line.hidden ? "true" : undefined}
            >
              <span className="diff-lnum diff-lnum-old" aria-hidden="true">
                {line.oldLine ?? ""}
              </span>
              <span className="diff-lnum diff-lnum-new" aria-hidden="true">
                {line.newLine ?? ""}
              </span>
              <span className="diff-markers">
                {markerIds.map((findingIndex) => (
                  <span
                    key={findingIndex}
                    id={`finding-${findingIndex}`}
                    className="diff-finding-marker"
                    data-finding-index={findingIndex}
                  >
                    !
                  </span>
                ))}
                {line.hidden ? (
                  <span
                    className="diff-hidden-mark"
                    title="Hidden or direction-changing characters"
                  >
                    !
                  </span>
                ) : null}
              </span>
              <span className="diff-line-text">{line.text}</span>
            </div>
          );
        })}
      </div>
      {truncated ? (
        <p className="hint diff-truncation">
          Showing {limit.toLocaleString("en-US")} of {diff.lines.length.toLocaleString("en-US")}{" "}
          lines.
        </p>
      ) : null}
    </div>
  );
}
