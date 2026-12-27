import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import type { ApiClient, DecisionRun, ExplainHold, PRContent, PRDetail } from "../api/client";
import {
  errorMessage,
  FlowError,
  gateErrorMessage,
  loadExplain,
  loadPeopleNames,
  loadPRContent,
  loadPRDetail,
  loadPRDetailContent,
  releaseStartPath,
  startReleaseRequest,
} from "../auth/flows";
import { CheckContext } from "../components/CheckContext";
import { Details } from "../components/Details";
import { DiffView } from "../components/DiffView";
import { LiveStatus } from "../components/LiveStatus";
import { FieldList } from "../components/FieldList";
import { ProblemBanner } from "../components/ProblemBanner";
import { ReleasePanel } from "../components/ReleasePanel";
import { StatusBadge } from "../components/StatusBadge";
import { TextBlock } from "../components/TextBlock";
import { parseDiff, placeFindings } from "../lib/diff";
import { useEvents } from "../lib/useEvents";
import { checkKindLabel, prBadgeStatus, prSummarySentence } from "../lib/prwords";
import { TEST_IDS } from "../testids";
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
  changedNotice?: string | null;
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

function prTitle(detail: PRDetail, content: PRContent | null): string {
  if (content && typeof content.title === "string" && content.title !== "") {
    return content.title;
  }
  return `Pull request #${detail.number}`;
}

export function PRDetailScreen({
  view,
  releaseBusy = false,
  releaseError = null,
  releaseNotice = null,
  changedNotice = null,
  onStartRelease,
  onRefresh,
  liveSlot,
}: PRDetailScreenProps) {
  const loaded = view.kind === "loaded" ? view : null;
  const detail = loaded?.detail ?? null;
  const content = loaded?.content ?? null;
  const explain = loaded?.explain ?? null;
  const names = loaded?.names ?? null;
  const title = detail ? prTitle(detail, content) : "Pull request";
  return (
    <section
      className="screen pr-detail-screen"
      data-testid={TEST_IDS.prDetail}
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
          {loaded ? (
            <p className="pr-summary" data-testid={TEST_IDS.prSummary}>
              {prSummarySentence(loaded.detail, loaded.content, explain)}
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
      {view.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
          Loading pull request…
        </p>
      ) : null}
      {view.kind === "error" ? <ProblemBanner message={view.message} /> : null}

      {loaded ? (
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
              content={loaded.content}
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
  content: PRContent | null;
}) {
  const decision = detail.decision;
  const inputReasons = detail.input?.reasons ?? [];

  const allFindings = useMemo(() => {
    if (!content) {
      return [];
    }
    return content.runs.flatMap((run) =>
      run.findings.map((finding) => ({ ...finding, check: run.check })),
    );
  }, [content]);

  const parsedDiff = useMemo(
    () => (content && content.diff.state === "ok" ? parseDiff(content.diff.text) : null),
    [content],
  );
  const markingsEnabled = Boolean(decision && content && content.head === decision.head_sha);
  const placement = useMemo(
    () => (parsedDiff && markingsEnabled ? placeFindings(parsedDiff, allFindings) : []),
    [parsedDiff, markingsEnabled, allFindings],
  );
  const markingsWarning =
    decision && content && content.head !== decision.head_sha
      ? "This diff is for a different commit, so findings aren't marked on lines."
      : null;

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
              const runContent = content?.runs.find((item) => item.check === verdict.check);
              const checkFindings = allFindings
                .map((finding, index) => ({ finding, index }))
                .filter((entry) => entry.finding.check === verdict.check);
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
                  {checkFindings.length === 0 ? (
                    <p className="status-text">{checkWord} No findings were recorded for this check.</p>
                  ) : (
                    <ul className="held-findings">
                      {checkFindings.map(({ finding, index }) => {
                        const placed = markingsEnabled && index < placement.length ? placement[index]! : -1;
                        return (
                          <li className="held-finding" key={`${finding.path}-${finding.line}-${index}`}>
                            <div className="held-finding-meta">
                              <span className="mono break-all">{finding.path}</span>
                              <span className="held-finding-line">line {finding.line}</span>
                              {placed >= 0 ? (
                                <a href={`#finding-${index}`}>Line {finding.line}</a>
                              ) : markingsEnabled ? (
                                <span className="hint">Not in the diff shown</span>
                              ) : (
                                <span className="hint">Not marked on this diff</span>
                              )}
                            </div>
                            <p className="held-finding-message">{finding.message}</p>
                          </li>
                        );
                      })}
                    </ul>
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
          {content ? (
            <>
              {content.title_truncated ? <p className="hint">Title was truncated for display.</p> : null}
              <TextBlock text={content.body} label="Body" />
              {content.body_truncated ? <p className="hint">Body was truncated for display.</p> : null}
            </>
          ) : (
            <div className="empty-state" data-testid={TEST_IDS.emptyState}>
              No recorded input for this pull request.
            </div>
          )}
        </Details>
      </section>

      <section className="detail-section" aria-labelledby="pr-diff-title">
        <h3 id="pr-diff-title">Diff</h3>
        {content ? (
          <>
            <p className="hint">
              Recorded input <span className="mono break-all">{content.input_hash}</span> for commit{" "}
              <span className="mono break-all">{content.head}</span> (base{" "}
              <span className="mono break-all">{content.base}</span>).
            </p>
            <DiffStateMessage state={content.diff.state} />
            {content.diff.state === "ok" ? (
              <DiffView
                text={content.diff.text}
                findings={allFindings}
                markingsEnabled={markingsEnabled}
                markingsWarning={markingsWarning}
              />
            ) : null}
            {content.diff.truncated ? (
              <p className="hint">The diff was truncated for display at the gate&apos;s 1 MiB cap.</p>
            ) : null}
          </>
        ) : (
          <p className="status-text">No recorded input for this pull request.</p>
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
                <span>{verdict.check}</span>
                <span className="check-kind-tag">{checkKindLabel(detail, verdict.check)}</span>
                <StatusBadge status={verdict.kind} />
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
                  <th scope="col">Decision</th>
                  <th scope="col">Status</th>
                  <th scope="col">Class</th>
                  <th scope="col">Head / Base</th>
                  <th scope="col">Check</th>
                  <th scope="col">Opened</th>
                  <th scope="col">Marker</th>
                </tr>
              </thead>
              <tbody>
                {detail.history.map((item) => {
                  const latest = decision?.decision_id === item.decision_id;
                  return (
                    <tr key={item.decision_id}>
                      <td className="mono break-all">{item.decision_id}</td>
                      <td>
                        <StatusBadge status={item.status} />
                      </td>
                      <td>
                        <StatusBadge status={item.class} />
                      </td>
                      <td className="mono">
                        {shortSha(item.head_sha)} / {shortSha(item.base_sha)}
                      </td>
                      <td>
                        <CheckContext baseRef={item.base_ref} baseSha={item.base_sha} />
                      </td>
                      <td>
                        #{item.opened_seq}
                        {item.recorded_seq === null ? " · deciding" : ` · recorded seq ${item.recorded_seq}`}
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

      <Details summary="Technical details" testId="pr-technical-details">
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
                  const runContent = content?.runs.find((item) => item.check === verdict.check);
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
                                      <td>{finding.line}</td>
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
                      ) : null}
                    </article>
                  );
                })
              )}
              {content?.runs
                .filter((item) => !decision.verdicts.some((verdict) => verdict.check === item.check))
                .map((item) => (
                  <article className="check-card" key={`extra-${item.check}`}>
                    <div className="check-card-heading">
                      <h4>{item.check}</h4>
                    </div>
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
      </Details>
    </>
  );
}

export interface PRDetailPageProps {
  client: ApiClient;
  owner: string;
  repo: string;
  number: number;
  onUnauthorized: () => void;
  navigate: (path: string) => void;
}

export function PRDetailPage({
  client,
  owner,
  repo,
  number,
  onUnauthorized,
  navigate,
}: PRDetailPageProps) {
  const [view, setView] = useState<PRDetailView>({ kind: "loading" });
  const [releaseBusy, setReleaseBusy] = useState(false);
  const [releaseError, setReleaseError] = useState<string | null>(null);
  const [changedNotice, setChangedNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setView({ kind: "loading" });
    setChangedNotice(null);
    try {
      const [result, explain, names] = await Promise.all([
        loadPRDetailContent(client, { owner, repo, number }),
        loadExplain(client, { owner, repo, number }).catch(() => null),
        loadPeopleNames(client).catch(() => null),
      ]);
      setView({
        kind: "loaded",
        detail: result.detail,
        content: result.content,
        explain,
        names,
      });
    } catch (error) {
      if (error instanceof FlowError && error.status === 401) {
        onUnauthorized();
        return;
      }
      setView({ kind: "error", message: gateErrorMessage(error) });
    }
  }, [client, owner, repo, number, onUnauthorized]);

  useEffect(() => {
    void load();
  }, [load]);

  const quietRefresh = useCallback(async () => {
    if (view.kind !== "loaded") {
      return;
    }
    const previous = view;
    try {
      const [detail, explain, names] = await Promise.all([
        loadPRDetail(client, { owner, repo, number }),
        loadExplain(client, { owner, repo, number }).catch(() => null),
        loadPeopleNames(client).catch(() => null),
      ]);
      const signature = (value: PRDetail) =>
        JSON.stringify({
          input: value.input?.input_hash ?? null,
          decision: value.decision?.decision_id ?? null,
          verdicts: (value.decision?.verdicts ?? []).map((verdict) => ({
            check: verdict.check,
            kind: verdict.kind,
            seq: verdict.seq,
            run: verdict.run?.run_id ?? null,
          })),
          current: value.current,
        });
      let content = previous.content;
      if (signature(previous.detail) !== signature(detail)) {
        try {
          content = await loadPRContent(client, { owner, repo, number });
        } catch (error) {
          if (error instanceof FlowError && error.status === 401) {
            onUnauthorized();
            return;
          }
          // Keep the old content if loading the new content failed.
          content = previous.content;
        }
      }
      const previousDecision = previous.detail.decision?.decision_id;
      const nextDecision = detail.decision?.decision_id;
      if (previousDecision && nextDecision && previousDecision !== nextDecision && detail.decision) {
        setChangedNotice(
          `This pull request changed while you were reading. You're now looking at commit ${shortSha(detail.decision.head_sha)}.`,
        );
      }
      setView({ kind: "loaded", detail, content, explain, names });
    } catch (error) {
      if (error instanceof FlowError && error.status === 401) {
        onUnauthorized();
      }
      // Keep the old view when a quiet refresh fails.
    }
  }, [view, client, owner, repo, number, onUnauthorized]);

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
    onRefresh: quietRefresh,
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
        setReleaseError(`This decision is no longer releasable; the state was refreshed. ${message}`);
        await load();
      } else {
        setReleaseError(message);
      }
    } finally {
      setReleaseBusy(false);
    }
  }, [view, releaseBusy, client, navigate, onUnauthorized, load]);

  return (
    <PRDetailScreen
      view={view}
      releaseBusy={releaseBusy}
      releaseError={releaseError}
      changedNotice={changedNotice}
      onStartRelease={() => void onStartRelease()}
      onRefresh={() => void load()}
      liveSlot={<LiveStatus status={liveStatus} />}
    />
  );
}
