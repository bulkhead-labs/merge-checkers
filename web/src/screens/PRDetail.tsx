import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { ApiClient, DecisionRun, ExplainHold, PRContent, PRDetail } from "../api/client";
import {
  errorMessage,
  FlowError,
  gateErrorMessage,
  loadExplain,
  loadPRContent,
  loadPRDetail,
  loadPRDetailContent,
  releaseStartPath,
  startReleaseRequest,
  type StorageLike,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { CheckContext } from "../components/CheckContext";
import { CodeText } from "../components/CodeText";
import { Details } from "../components/Details";
import { DiffView } from "../components/DiffView";
import { LiveStatus } from "../components/LiveStatus";
import { FieldList } from "../components/FieldList";
import { ProblemBanner } from "../components/ProblemBanner";
import { ReleasePanel } from "../components/ReleasePanel";
import { StatusBadge } from "../components/StatusBadge";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { TextBlock } from "../components/TextBlock";
import { parseDiff, placeFindings, visibleDiffLimit } from "../lib/diff";
import { LIVE_REQUEST_TIMEOUT_MS, useEvents } from "../lib/useEvents";
import { usePeopleNames } from "../lib/usePeopleNames";
import { useReleaseSigning } from "../lib/useReleaseSigning";
import { contentIsComplete, matchContent, notLoadedNotice, type MatchedContent } from "../lib/prcontent";
import { checkKindLabel, prBadgeStatus, prSummarySentence } from "../lib/prwords";
import { textHasHiddenCharacters } from "../lib/text";
import { screenTestId, TEST_IDS } from "../testids";
import { shortSha } from "./Holds";

export function formatCostMicros(micros: number): string {
  if (!Number.isFinite(micros) || micros < 0) {
    return "—";
  }
  return `$${(micros / 1_000_000).toFixed(6)}`;
}

export function providerModel(run: DecisionRun | null | undefined): string {
  if (!run) {
    return "No run recorded";
  }
  if (!run.provider && !run.model) {
    return "rule";
  }
  return `${run.provider || "—"} / ${run.model || "—"}`;
}

export type PRDetailView =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | {
      kind: "loaded";
      detail: PRDetail;
      content: PRContent | null;
      explain?: ExplainHold | null;
      names?: Record<string, string> | null;
    };

export interface PRDetailScreenProps {
  view: PRDetailView;
  releaseBusy?: boolean;
  releaseError?: string | null;
  releaseNotice?: string | null;
  /** The decision changed while the reader had the page open. */
  changed?: boolean;
  onStartRelease?: () => void;
  onRefresh?: () => void;
  liveSlot?: ReactNode;
}

function DiffStateMessage({ state }: { state: PRContent["diff"]["state"] }) {
  switch (state) {
    case "binary":
      return <p className="hint">The diff is binary and is not shown as readable review text.</p>;
    case "too_large":
      return <p className="hint">The diff was too large to record; a person must review the input without it.</p>;
    case "unavailable":
      return <p className="hint">The diff was unavailable when this input was recorded.</p>;
    default:
      return null;
  }
}

function prTitle(detail: PRDetail, content: MatchedContent | null): string {
  const title = content?.text?.title;
  return typeof title === "string" && title !== "" ? title : `Pull request #${detail.number}`;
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
  } commit ${shortSha(decision.head_sha)}.`;
}

export function PRDetailScreen({
  view,
  releaseBusy = false,
  releaseError = null,
  releaseNotice = null,
  changed = false,
  onStartRelease,
  onRefresh,
  liveSlot,
}: PRDetailScreenProps) {
  const loaded = view.kind === "loaded" ? view : null;
  const detail = loaded?.detail ?? null;
  const rawContent = loaded?.content ?? null;
  const content = useMemo(
    () => (detail ? matchContent(detail, rawContent) : null),
    [detail, rawContent],
  );
  const changedNotice = changed && detail && content ? changedText(detail, content) : null;
  const notLoaded = content ? notLoadedNotice(content) : null;
  const explain = loaded?.explain ?? null;
  const names = loaded?.names ?? null;
  const title = detail ? prTitle(detail, content) : "Pull request";
  return (
    <section
      className="screen pr-detail-screen"
      data-testid={screenTestId(TEST_IDS.prDetail, view.kind === "loaded")}
      aria-labelledby="pr-detail-title"
    >
      <div className="screen-heading pr-detail-heading">
        <div className="pr-detail-heading-text">
          <h2 id="pr-detail-title" className="pr-detail-title">
            <bdi>{title}</bdi>
          </h2>
          {detail ? (
            <div className="pr-detail-meta">
              <span className="mono">
                {detail.repo} #{detail.number}
              </span>
              <StatusBadge status={detail.decision ? prBadgeStatus(detail) : "not_checked"} label={detail.decision ? undefined : "Not checked"} />
            </div>
          ) : null}
          {textHasHiddenCharacters(title) ? (
            <p className="hint">The title has hidden or direction-changing characters.</p>
          ) : null}
          {loaded && content ? (
            <p className="pr-summary" data-testid={TEST_IDS.prSummary}>
              <CodeText text={prSummarySentence(loaded.detail, content, explain)} />
            </p>
          ) : null}
        </div>
        <div className="screen-actions">
          {liveSlot}
          {onRefresh ? (
            <button type="button" className="button button-secondary" onClick={onRefresh}>
              Refresh
            </button>
          ) : null}
        </div>
      </div>

      {changedNotice ? (
        <div className="warning-banner" role="status" data-testid="pr-changed-notice">
          {changedNotice}
        </div>
      ) : null}
      {notLoaded ? (
        <div className="warning-banner" role="status" data-testid="pr-content-not-loaded">
          {notLoaded}
        </div>
      ) : null}
      {view.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.prDetailLoading}>
          Loading pull request…
        </p>
      ) : null}
      {view.kind === "error" ? <ProblemBanner message={view.message} /> : null}

      {loaded && content ? (
        <div className="pr-detail-layout">
          <ReleasePanel
            detail={loaded.detail}
            explain={explain}
            names={names}
            busy={releaseBusy}
            error={releaseError}
            notice={releaseNotice}
            onStartRelease={onStartRelease}
          />
          <div className="pr-detail-main">
            <LoadedPRDetail
              detail={loaded.detail}
              content={content}
            />
          </div>
        </div>
      ) : null}
    </section>
  );
}

function LoadedPRDetail({
  detail,
  content,
}: {
  detail: PRDetail;
  content: MatchedContent;
}) {
  const { text, diff } = content;
  const decision = detail.decision;
  const inputReasons = detail.input?.reasons ?? [];

  const allFindings = useMemo(
    () =>
      [...content.runs].flatMap(([check, run]) =>
        run.findings.map((finding) => ({ ...finding, check })),
      ),
    [content],
  );

  const parsedDiff = useMemo(
    () => (diff && diff.diff.state === "ok" ? parseDiff(diff.diff.text) : null),
    [diff],
  );
  let markingsWarning: string | null = null;
  if (decision && diff && diff.head !== decision.head_sha) {
    markingsWarning = "This diff is for a different commit, so findings aren't marked on lines.";
  } else if (decision && diff && diff.base !== decision.base_sha) {
    markingsWarning = "This diff is against a different base, so findings aren't marked on lines.";
  }
  const markingsEnabled = Boolean(decision && diff && !markingsWarning);
  const placement = useMemo(
    () => (parsedDiff && markingsEnabled ? placeFindings(parsedDiff, allFindings) : []),
    [parsedDiff, markingsEnabled, allFindings],
  );
  const [showAll, setShowAll] = useState(false);
  const shownLines = parsedDiff
    ? visibleDiffLimit(
        parsedDiff.lines.length,
        placement.filter((index) => index >= 0),
        showAll,
      )
    : 0;
  /** Links a finding to its marker, or says truthfully why there is none. */
  const findingPlace = (finding: { line: number }, index: number): ReactNode => {
    const name = finding.line === 0 ? "whole file" : `line ${finding.line}`;
    const placed = placement[index] ?? -1;
    if (placed >= 0 && placed < shownLines) {
      return <a href={`#finding-${index}`}>{name[0]!.toUpperCase() + name.slice(1)}</a>;
    }
    let why: string;
    if (!parsedDiff) {
      why = "No diff is shown";
    } else if (!markingsEnabled) {
      why = "Not marked on this diff";
    } else if (!parsedDiff.ok) {
      why = "Can't be marked on this diff";
    } else if (placed >= 0) {
      why = "Past the lines shown. Use Show all in the diff.";
    } else {
      why = "Not in the diff shown";
    }
    return (
      <>
        <span className="held-finding-line">{name}</span>
        <span className="hint">{why}</span>
      </>
    );
  };
  const findingsOf = (check: string) => {
    const entries = allFindings
      .map((finding, index) => ({ finding, index }))
      .filter((entry) => entry.finding.check === check);
    if (entries.length === 0) {
      return null;
    }
    return (
      <ul className="held-findings">
        {entries.map(({ finding, index }) => (
          <li className="held-finding" key={`${finding.path}-${finding.line}-${index}`}>
            <div className="held-finding-meta">
              <span className="mono break-all">{finding.path}</span>
              {findingPlace(finding, index)}
            </div>
            <p className="held-finding-message">{finding.message}</p>
          </li>
        ))}
      </ul>
    );
  };
  const heldVerdicts = decision
    ? decision.verdicts.filter((verdict) => verdict.kind !== "pass")
    : [];
  const passingVerdicts = decision
    ? decision.verdicts.filter((verdict) => verdict.kind === "pass")
    : [];

  return (
    <>
      {!detail.current && decision ? (
        <div className="warning-banner" role="status" data-testid={TEST_IDS.statusBanner}>
          This decision is stale. A newer commit, base or policy exists; release needs a fresh decision.
        </div>
      ) : null}

      <section className="detail-section" aria-labelledby="pr-held-title" data-testid={TEST_IDS.prHeldReasons}>
        <h3 id="pr-held-title">Why it&#x27;s held</h3>
        {decision ? (
          heldVerdicts.length === 0 ? (
            <p className="status-text">No check objected.</p>
          ) : (
            heldVerdicts.map((verdict) => {
              const runContent = content.runs.get(verdict.check);
              const checkFindings = findingsOf(verdict.check);
              const checkWord =
                verdict.kind === "deny"
                  ? "This check objected."
                  : verdict.kind === "grey"
                    ? "This check wasn't sure."
                    : "This check couldn't finish.";
              return (
                <article className="check-card held-card" key={verdict.check}>
                  <div className="check-card-heading">
                    <h4>{verdict.check}</h4>
                    <span className="check-kind-tag">{checkKindLabel(detail, verdict.check)}</span>
                    <StatusBadge status={verdict.kind} />
                  </div>
                  {checkFindings ?? (
                    <p className="status-text">
                      {checkWord}{" "}
                      {content.missingRuns.has(verdict.check)
                        ? "Its findings aren't loaded. Use Refresh."
                        : "No findings were recorded for this check."}
                    </p>
                  )}
                  {runContent?.findings_truncated ? (
                    <p className="hint">Findings were capped for display at 200 entries.</p>
                  ) : null}
                </article>
              );
            })
          )
        ) : (
          <p className="status-text">No decision has been recorded for this pull request yet.</p>
        )}
      </section>

      <section className="detail-section" aria-labelledby="pr-description-title">
        <h3 id="pr-description-title" className="visually-hidden">
          Author&#x27;s description
        </h3>
        <Details summary="Author's description (untrusted)">
          {text ? (
            <>
              {textHasHiddenCharacters(text.body) ? (
                <p className="warning-banner" role="status">
                  The description has hidden or direction-changing characters.
                </p>
              ) : null}
              {text.title_truncated ? <p className="hint">Title was truncated for display.</p> : null}
              <TextBlock text={text.body} label="Body" />
              {text.body_truncated ? <p className="hint">Body was truncated for display.</p> : null}
            </>
          ) : (
            <div className="empty-state" data-testid={TEST_IDS.emptyState}>
              {content.inputLoaded
                ? "No recorded input for this pull request."
                : "The description isn't loaded. Use Refresh."}
            </div>
          )}
        </Details>
      </section>

      <section className="detail-section" aria-labelledby="pr-diff-title">
        <h3 id="pr-diff-title">Diff</h3>
        {diff ? (
          <>
            <p className="hint">
              Commit <span className="mono">{shortSha(diff.head)}</span>
            </p>
            <DiffStateMessage state={diff.diff.state} />
            {diff.diff.state === "ok" ? (
              <DiffView
                text={diff.diff.text}
                findings={allFindings}
                markingsEnabled={markingsEnabled}
                markingsWarning={markingsWarning}
                showAll={showAll}
                onShowAll={() => setShowAll(true)}
              />
            ) : null}
            {diff.diff.truncated ? (
              <p className="hint">The diff was truncated for display at the gate&apos;s 1 MiB cap.</p>
            ) : null}
          </>
        ) : (
          <p className="status-text">
            {content.inputLoaded
              ? "No recorded input for this pull request."
              : "The diff isn't loaded. Use Refresh."}
          </p>
        )}
      </section>

      <section
        className="detail-section"
        aria-labelledby="pr-passing-title"
        data-testid={TEST_IDS.prPassingChecks}
      >
        <h3 id="pr-passing-title">Passing checks</h3>
        {passingVerdicts.length === 0 ? (
          <p className="status-text">No checks passed yet.</p>
        ) : (
          <ul className="passing-checks">
            {passingVerdicts.map((verdict) => (
              <li key={verdict.check} className="passing-check">
                <div className="check-card-heading">
                  <span>{verdict.check}</span>
                  <span className="check-kind-tag">{checkKindLabel(detail, verdict.check)}</span>
                  <StatusBadge status={verdict.kind} />
                </div>
                {findingsOf(verdict.check)}
                {content.missingRuns.has(verdict.check) ? (
                  <p className="hint">Its findings aren&apos;t loaded. Use Refresh.</p>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="detail-section" aria-labelledby="pr-history-title">
        <h3 id="pr-history-title">History</h3>
        {detail.history.length === 0 ? (
          <p className="status-text">No decisions recorded yet.</p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Commit</th>
                  <th scope="col">Status</th>
                  <th scope="col">Class</th>
                  <th scope="col">Order</th>
                </tr>
              </thead>
              <tbody>
                {detail.history.map((item) => {
                  const latest = decision?.decision_id === item.decision_id;
                  return (
                    <tr key={item.decision_id}>
                      <td className="mono">{shortSha(item.head_sha)}</td>
                      <td>
                        <StatusBadge status={item.status} />
                      </td>
                      <td>
                        <StatusBadge status={item.class} />
                      </td>
                      <td>{latest ? (detail.current ? "current" : "latest (stale)") : "older"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {detail.history_truncated ? (
          <p className="hint">Showing the newest 20 decisions; older decisions exist.</p>
        ) : null}
      </section>

      <TechnicalDetails testId="pr-technical-details">
        <div className="summary-grid">
          {decision ? (
            <FieldList
              fields={[
                { label: "Status", value: <StatusBadge status={decision.status} /> },
                { label: "Class", value: <StatusBadge status={decision.class} /> },
                {
                  label: "Current",
                  value: detail.current ? "Current" : "Stale — newer commit, base or policy exists",
                },
                { label: "Head", value: decision.head_sha, mono: true },
                { label: "Base", value: decision.base_sha, mono: true },
                { label: "Base branch", value: decision.base_ref || "—", mono: true },
                {
                  label: "GitHub check",
                  value: <CheckContext baseRef={decision.base_ref} baseSha={decision.base_sha} />,
                },
                { label: "Decision", value: decision.decision_id, mono: true },
                { label: "Policy hash", value: decision.policy_hash, mono: true },
                {
                  label: "Decision state",
                  value:
                    decision.recorded_seq === null
                      ? "Deciding"
                      : `${decision.complete ? "complete" : "incomplete"}; ${decision.valid ? "valid" : "invalid"}; ${
                          decision.passes === true
                            ? "passes"
                            : decision.passes === false
                              ? "does not pass"
                              : "passes unknown"
                        }`,
                },
                {
                  label: "Settlement",
                  value: decision.settlement
                    ? `${decision.settlement.conclusion} (check run #${decision.settlement.check_run_id}, seq ${decision.settlement.seq})`
                    : "none",
                },
              ]}
            />
          ) : (
            <p className="status-text">No decision has been recorded for this pull request yet.</p>
          )}
          {detail.snapshot ? (
            <FieldList
              fields={[
                { label: "Snapshot", value: `#${detail.snapshot.seq}`, mono: true },
                { label: "Snapshot head", value: detail.snapshot.head_sha, mono: true },
                { label: "Snapshot base", value: detail.snapshot.base_sha, mono: true },
                { label: "Snapshot base branch", value: detail.snapshot.base_ref || "—", mono: true },
                { label: "Snapshot complete", value: detail.snapshot.complete ? "yes" : "no" },
              ]}
            />
          ) : null}
          {detail.input ? (
            <FieldList
              fields={[
                { label: "Input hash", value: detail.input.input_hash, mono: true },
                { label: "Input readable", value: detail.input.readable ? "readable" : "not readable" },
                {
                  label: "Input reasons",
                  value:
                    inputReasons.length > 0
                      ? inputReasons.join(", ")
                      : detail.input.readable
                        ? "none"
                        : "not reported",
                },
              ]}
            />
          ) : null}
        </div>

        {diff ? (
          <FieldList
            fields={[
              { label: "Shown input hash", value: diff.input_hash, mono: true },
              { label: "Shown commit", value: diff.head, mono: true },
              { label: "Shown base", value: diff.base, mono: true },
            ]}
          />
        ) : null}

        {detail.history.length > 0 ? (
          <>
            <h4>Decision records</h4>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Decision</th>
                    <th scope="col">Head / Base</th>
                    <th scope="col">Check</th>
                    <th scope="col">Events</th>
                  </tr>
                </thead>
                <tbody>
                  {detail.history.map((item) => (
                    <tr key={item.decision_id}>
                      <td className="mono break-all">{item.decision_id}</td>
                      <td className="mono">
                        {shortSha(item.head_sha)} / {shortSha(item.base_sha)}
                      </td>
                      <td>
                        <CheckContext baseRef={item.base_ref} baseSha={item.base_sha} />
                      </td>
                      <td>
                        #{item.opened_seq}
                        {item.recorded_seq === null
                          ? " · deciding"
                          : ` · recorded seq ${item.recorded_seq}`}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ) : null}

        {decision?.reasons && decision.reasons.length > 0 ? (
          <>
            <h4>Decision reasons</h4>
            <ul className="plain-list">
              {decision.reasons.map((reason, index) => (
                <li key={`${reason.code}-${reason.subject ?? ""}-${reason.run ?? ""}-${index}`}>
                  <span className="mono">{reason.code}</span>
                  {reason.subject ? (
                    <>
                      {" "}
                      · subject <span className="mono">{reason.subject}</span>
                    </>
                  ) : null}
                  {reason.run ? (
                    <>
                      {" "}
                      · run <span className="mono">{reason.run}</span>
                    </>
                  ) : null}
                </li>
              ))}
            </ul>
          </>
        ) : null}

        <section
          className="detail-section"
          aria-labelledby="pr-checks-title"
          data-testid={TEST_IDS.prVerdicts}
        >
          <h3 id="pr-checks-title">Checks and verdicts</h3>
          {decision ? (
            <>
              {decision.verdicts.length === 0 ? (
                <p className="status-text">No verdicts recorded yet.</p>
              ) : (
                decision.verdicts.map((verdict) => {
                  const run = verdict.run;
                  const runContent = content.runs.get(verdict.check);
                  return (
                    <article className="check-card" key={verdict.check}>
                      <div className="check-card-heading">
                        <h4>{verdict.check}</h4>
                        <StatusBadge status={verdict.kind} />
                      </div>
                      {run ? (
                        <FieldList
                          fields={[
                            { label: "Model", value: providerModel(run) },
                            { label: "Cost", value: formatCostMicros(run.cost_micros) },
                            { label: "Tokens", value: `${run.tokens_in} in / ${run.tokens_out} out` },
                            { label: "Latency", value: `${run.latency_ms} ms` },
                            { label: "Attempts", value: String(run.attempts), mono: true },
                            ...(run.error ? [{ label: "Error", value: run.error, mono: true }] : []),
                            { label: "Output digest", value: run.output_digest, mono: true },
                          ]}
                        />
                      ) : (
                        <p className="hint">No run recorded for this verdict.</p>
                      )}
                      {runContent ? (
                        <div className="run-output">
                          <h5>Findings</h5>
                          {runContent.findings.length === 0 ? (
                            <p className="hint">No structured findings decoded from this output.</p>
                          ) : (
                            <div className="table-wrap">
                              <table className="data-table findings-table">
                                <thead>
                                  <tr>
                                    <th scope="col">Path</th>
                                    <th scope="col">Line</th>
                                    <th scope="col">Side</th>
                                    <th scope="col">Status</th>
                                    <th scope="col">Kind</th>
                                    <th scope="col">Message</th>
                                  </tr>
                                </thead>
                                <tbody>
                                  {runContent.findings.map((finding, index) => (
                                    <tr key={`${finding.kind}-${finding.path}-${finding.side}-${index}`}>
                                      <td className="mono break-all">{finding.path}</td>
                                      <td>{finding.line === 0 ? "whole file" : finding.line}</td>
                                      <td>{finding.side || "—"}</td>
                                      <td>{finding.status || "—"}</td>
                                      <td>{finding.kind}</td>
                                      <td>{finding.message}</td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          )}
                          {runContent.findings_truncated ? (
                            <p className="hint">Findings were capped for display at 200 entries.</p>
                          ) : null}
                          <details className="raw-output">
                            <summary>Raw output</summary>
                            <pre className="text-block">{runContent.output}</pre>
                          </details>
                          {runContent.truncated ? (
                            <p className="hint">Raw output was truncated for display at 64 KiB.</p>
                          ) : null}
                        </div>
                      ) : content.missingRuns.has(verdict.check) ? (
                        <p className="hint">
                          This run&apos;s findings and output aren&apos;t loaded. Use Refresh.
                        </p>
                      ) : null}
                    </article>
                  );
                })
              )}
              {content.otherRuns.map((item) => (
                <article className="check-card" key={`extra-${item.check}`}>
                  <div className="check-card-heading">
                    <h4>{item.check}</h4>
                  </div>
                  <p className="hint">
                    This decision has no verdict from this check. The output may be from another
                    decision.
                  </p>
                  <details className="raw-output">
                    <summary>Raw output</summary>
                    <pre className="text-block">{item.output}</pre>
                  </details>
                </article>
              ))}
            </>
          ) : (
            <p className="status-text">No decision yet.</p>
          )}
        </section>
      </TechnicalDetails>
    </>
  );
}

/** Changes exactly when the recorded content of a pull request may have changed. */
function contentKey(detail: PRDetail): string {
  return JSON.stringify({
    input: detail.input?.input_hash ?? null,
    decision: detail.decision?.decision_id ?? null,
    verdicts: (detail.decision?.verdicts ?? []).map((verdict) => ({
      check: verdict.check,
      kind: verdict.kind,
      seq: verdict.seq,
      run: verdict.run?.run_id ?? null,
    })),
    current: detail.current,
  });
}

/** The key to keep for content just read; null when it isn't what getPR names. */
function contentKeyFor(detail: PRDetail, content: PRContent | null): string | null {
  return contentIsComplete(matchContent(detail, content)) ? contentKey(detail) : null;
}

export interface PRDetailPageProps {
  client: ApiClient;
  webauthn: WebAuthnClient;
  storage?: StorageLike | null;
  owner: string;
  repo: string;
  number: number;
  onUnauthorized: () => void;
  navigate: (path: string) => void;
}

export function PRDetailPage({
  client,
  webauthn,
  storage,
  owner,
  repo,
  number,
  onUnauthorized,
  navigate,
}: PRDetailPageProps) {
  const [view, setView] = useState<PRDetailView>({ kind: "loading" });
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);
  const { names, refreshNames } = usePeopleNames(client);
  const [releaseBusy, setReleaseBusy] = useState(false);
  const [releaseError, setReleaseError] = useState<string | null>(null);
  const [changed, setChanged] = useState(false);
  const viewRef = useRef<PRDetailView>(view);
  // Every load takes a number and only the newest may change the page.
  const seqRef = useRef(0);
  const missedRef = useRef(false);
  /** What the content was read for; null when it doesn't match, to reread it. */
  const contentKeyRef = useRef<string | null>(null);

  const show = useCallback((next: PRDetailView) => {
    viewRef.current = next;
    setView(next);
  }, []);

  /** Rereads the page in place. It keeps the old view when that fails. */
  const reread = async (isCurrent: () => boolean) => {
    const previous = viewRef.current;
    if (!isCurrent()) {
      return;
    }
    if (previous.kind === "loading") {
      missedRef.current = true;
      return;
    }
    if (previous.kind !== "loaded") {
      return;
    }
    const seq = ++seqRef.current;
    const dropped = () => seq !== seqRef.current || !isCurrent();
    refreshNames();
    try {
      const [detail, explain] = await Promise.all([
        loadPRDetail(liveClient, { owner, repo, number }),
        loadExplain(liveClient, { owner, repo, number }).catch(() => null),
      ]);
      let content = previous.content;
      let nextKey = contentKeyRef.current;
      if (nextKey !== contentKey(detail)) {
        try {
          content = await loadPRContent(liveClient, { owner, repo, number });
          nextKey = contentKeyFor(detail, content);
        } catch (error) {
          if (error instanceof FlowError && error.status === 401) {
            throw error;
          }
          // Keep the old key, so the next refetch tries again. The page shows
          // only the parts of the old content that match the new detail.
        }
      }
      if (dropped()) {
        return;
      }
      contentKeyRef.current = nextKey;
      const previousDecision = previous.detail.decision?.decision_id;
      const nextDecision = detail.decision?.decision_id;
      if (previousDecision !== nextDecision) {
        setReleaseError(null);
      }
      if (previousDecision && nextDecision && previousDecision !== nextDecision) {
        setChanged(true);
      }
      show({ kind: "loaded", detail, content, explain });
    } catch (error) {
      if (!dropped() && error instanceof FlowError && error.status === 401) {
        onUnauthorized();
      }
      // Keep the old view when a quiet refresh fails.
    }
  };

  // The page's own reads go through the gate that signing locks, so nothing on
  // the page changes while the key prompt is open.
  const signing = useReleaseSigning({
    client,
    webauthn,
    storage,
    onUnauthorized,
    refetch: (_readRequest, isCurrent) => reread(isCurrent),
  });
  const { gate, reset } = signing;

  /** Loads the whole page; true when it is on screen. */
  const load = useCallback(async (): Promise<boolean> => {
    const seq = ++seqRef.current;
    // Ends any signing first: a load never runs under a locked gate. The load
    // covers the refetch that unlocking starts.
    reset();
    gate.invalidate();
    missedRef.current = false;
    refreshNames();
    show({ kind: "loading" });
    setChanged(false);
    setReleaseError(null);
    try {
      const [result, explain] = await Promise.all([
        loadPRDetailContent(client, { owner, repo, number }),
        loadExplain(client, { owner, repo, number }).catch(() => null),
      ]);
      if (seq !== seqRef.current) {
        return false;
      }
      // An event during the load may be newer than the content just read, and
      // the content may have been read before what getPR names was recorded.
      contentKeyRef.current = missedRef.current
        ? null
        : contentKeyFor(result.detail, result.content);
      show({
        kind: "loaded",
        detail: result.detail,
        content: result.content,
        explain,
      });
      if (missedRef.current) {
        void gate.refresh();
      }
      return true;
    } catch (error) {
      if (seq !== seqRef.current) {
        return false;
      }
      if (error instanceof FlowError && error.status === 401) {
        onUnauthorized();
        return false;
      }
      show({ kind: "error", message: gateErrorMessage(error) });
      return false;
    }
  }, [client, owner, repo, number, onUnauthorized, show, refreshNames, gate, reset]);

  useEffect(() => {
    void load();
  }, [load]);

  const liveStatus = useEvents({
    client,
    eventTypes: [
      "decision.*",
      "verdict.recorded",
      "release.recorded",
      "policy.version",
      "pr.input",
      "pr.snapshot",
      "run.recorded",
      "release.requested",
      "signer.settled",
    ],
    onRefresh: () => gate.refresh(),
  });

  const onStartRelease = useCallback(async () => {
    if (view.kind !== "loaded" || !view.detail.decision || releaseBusy) {
      return;
    }
    const decisionId = view.detail.decision.decision_id;
    setReleaseBusy(true);
    setReleaseError(null);
    try {
      const request = await startReleaseRequest(decisionId, { client });
      navigate(releaseStartPath(request));
    } catch (error) {
      if (error instanceof FlowError && error.status === 401) {
        onUnauthorized();
        return;
      }
      const message = errorMessage(error);
      if (error instanceof FlowError && error.status === 409) {
        // A failed reload replaces the page with its own error.
        if (await load()) {
          setReleaseError(`This decision is no longer releasable; the state was refreshed. ${message}`);
        }
      } else {
        setReleaseError(message);
      }
    } finally {
      setReleaseBusy(false);
    }
  }, [view, releaseBusy, client, navigate, onUnauthorized, load]);

  return (
    <PRDetailScreen
      view={view.kind === "loaded" ? { ...view, names } : view}
      releaseBusy={releaseBusy}
      releaseError={releaseError}
      changed={changed}
      onStartRelease={() => void onStartRelease()}
      onRefresh={() => void load()}
      liveSlot={<LiveStatus status={liveStatus} />}
    />
  );
}
