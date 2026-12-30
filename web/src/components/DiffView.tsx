import { useMemo, useState } from "react";
import {
  diffNotices,
  parseDiff,
  placeFindings,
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
  /** Set by the page when it needs to know which lines are rendered. */
  showAll?: boolean;
  onShowAll?: () => void;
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
  showAll: showAllProp,
  onShowAll,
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
  const [showAllState, setShowAllState] = useState(false);
  const showAll = showAllProp ?? showAllState;

  const markedIndexes = placement.filter((index) => index >= 0);
  const notices = diffNotices(diff, markedIndexes, findings.length, showAll);
  const visible = diff.lines.slice(0, notices.shown);

  return (
    <div className="diff-view" data-testid={TEST_IDS.prDiff}>
      {markingsWarning ? (
        <p className="warning-banner diff-markings-warning" role="status">
          {markingsWarning}
        </p>
      ) : null}
      {notices.unnumbered ? <p className="hint">{notices.unnumbered}</p> : null}
      {notices.hidden ? (
        <p className="warning-banner diff-hidden-warning" role="status">
          {notices.hidden}
        </p>
      ) : null}
      {notices.short ? (
        <p className="hint diff-truncation">
          {notices.short}{" "}
          <button
            type="button"
            className="button button-secondary"
            onClick={onShowAll ?? (() => setShowAllState(true))}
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
                    <span aria-hidden="true">!</span>
                    <span className="visually-hidden">
                      Finding{findings[findingIndex]?.check ? ` from ${findings[findingIndex].check}` : ""}
                      {findings[findingIndex]?.message ? `: ${findings[findingIndex].message}` : ""}
                    </span>
                  </span>
                ))}
                {line.hidden ? (
                  <span
                    className="diff-hidden-mark"
                    title="Hidden or direction-changing characters"
                  >
                    <span aria-hidden="true">!</span>
                    <span className="visually-hidden">Hidden characters</span>
                  </span>
                ) : null}
              </span>
              <span className="diff-line-text">{line.text}</span>
            </div>
          );
        })}
      </div>
      {notices.short ? <p className="hint diff-truncation">{notices.short}.</p> : null}
    </div>
  );
}
