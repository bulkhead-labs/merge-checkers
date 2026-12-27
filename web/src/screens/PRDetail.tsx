import { useCallback, useEffect, useState } from "react";
import type { ApiClient, DecisionRun, PRContent, PRDetail } from "../api/client";
import {
  errorMessage,
  FlowError,
  loadPRDetailContent,
  releaseStartPath,
  startReleaseRequest,
} from "../auth/flows";
import { CheckContext } from "../components/CheckContext";
import { FieldList } from "../components/FieldList";
import { ProblemBanner } from "../components/ProblemBanner";
import { StatusBadge } from "../components/StatusBadge";
import { TextBlock } from "../components/TextBlock";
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

export interface ReleaseAvailability {
  canStart: boolean;
  message: string;
}

export function releaseAvailability(detail: PRDetail): ReleaseAvailability {
  const decision = detail.decision;
  if (!decision) {
    return { canStart: false, message: "No decision has been recorded for this pull request yet." };
  }
  if (decision.recorded_seq === null || decision.status === "deciding") {
    return { canStart: false, message: "The decision is still being computed (deciding)." };
  }
  if (!detail.current) {
    return {
      canStart: false,
      message: "This decision is stale. A newer commit, base or policy needs a fresh decision before release.",
    };
  }
  if (decision.passes === true || decision.status === "approved") {
    return {
      canStart: false,
      message: "This decision passes; the pull request is released or passing.",
    };
  }
  if (!decision.complete || !decision.valid) {
    return {
      canStart: false,
      message: "The recorded decision is incomplete or invalid, so it cannot be released here.",
    };
  }
  if (decision.status !== "held" && decision.status !== "pending") {
    return { canStart: false, message: `A ${decision.status} decision cannot be released.` };
  }
  return { canStart: true, message: "" };
}

export type PRDetailView =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "loaded"; detail: PRDetail; content: PRContent | null };

export interface PRDetailScreenProps {
  view: PRDetailView;
  releaseBusy?: boolean;
  releaseError?: string | null;
  releaseNeedsRefresh?: boolean;
  onStartRelease?: () => void;
  onRefresh?: () => void;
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

export function PRDetailScreen({
  view,
  releaseBusy = false,
  releaseError = null,
  releaseNeedsRefresh = false,
  onStartRelease,
  onRefresh,
}: PRDetailScreenProps) {
  return (
    <section className="screen pr-detail-screen" data-testid={TEST_IDS.prDetail} aria-labelledby="pr-detail-title">
      <div className="screen-heading">
        <div>
          <h2 id="pr-detail-title">
            {view.kind === "loaded" ? (
              <>
                <span className="mono">{view.detail.repo}</span> #{view.detail.number}
              </>
            ) : (
              "Pull request"
            )}
          </h2>
          {view.kind === "loaded" ? <p className="hint">Owner: {view.detail.owner}</p> : null}
        </div>
        {onRefresh ? (
          <button type="button" className="button-secondary" onClick={onRefresh}>
            Refresh
          </button>
        ) : null}
      </div>

      {view.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
          Loading pull request…
        </p>
      ) : null}
      {view.kind === "error" ? <ProblemBanner message={view.message} /> : null}

      {view.kind === "loaded" ? (
        <LoadedPRDetail
          detail={view.detail}
          content={view.content}
          releaseBusy={releaseBusy}
          releaseError={releaseError}
          releaseNeedsRefresh={releaseNeedsRefresh}
          onStartRelease={onStartRelease}
          onRefresh={onRefresh}
        />
      ) : null}
    </section>
  );
}

function LoadedPRDetail({
  detail,
  content,
  releaseBusy,
  releaseError,
  releaseNeedsRefresh,
  onStartRelease,
  onRefresh,
}: Required<Pick<PRDetailScreenProps, "releaseBusy" | "releaseError" | "releaseNeedsRefresh">> & {
  detail: PRDetail;
  content: PRContent | null;
  onStartRelease?: () => void;
  onRefresh?: () => void;
}) {
  const decision = detail.decision;
  const availability = releaseAvailability(detail);
  const inputReasons = detail.input?.reasons ?? [];

  return (
    <>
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
                        decision.passes === true ? "passes" : decision.passes === false ? "does not pass" : "passes unknown"
                      }`,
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

      {!detail.current && decision ? (
        <div className="warning-banner" role="status" data-testid={TEST_IDS.statusBanner}>
          This decision is stale. A newer commit, base or policy exists; release needs a fresh decision.
        </div>
      ) : null}

      <section className="detail-section" aria-labelledby="pr-text-title">
        <h3 id="pr-text-title">PR text (untrusted)</h3>
        {content ? (
          <>
            <TextBlock text={content.title} label="Title" />
            {content.title_truncated ? <p className="hint">Title was truncated for display.</p> : null}
            <TextBlock text={content.body} label="Body" />
            {content.body_truncated ? <p className="hint">Body was truncated for display.</p> : null}
          </>
        ) : (
          <div className="empty-state" data-testid={TEST_IDS.emptyState}>
            No recorded input for this pull request.
          </div>
        )}
      </section>

      <section className="detail-section" aria-labelledby="pr-diff-title">
        <h3 id="pr-diff-title">Diff</h3>
        {content ? (
          <>
            <p className="hint">
              Recorded input <span className="mono">{content.input_hash}</span> for commit{" "}
              <span className="mono">{content.head}</span> (base{" "}
              <span className="mono">{content.base}</span>).
            </p>
            <DiffStateMessage state={content.diff.state} />
            {content.diff.state === "ok" ? (
              <TextBlock
                text={content.diff.text}
                testId={TEST_IDS.prDiff}
                className="diff-block"
                label="Unified diff"
              />
            ) : null}
            {content.diff.truncated ? (
              <p className="hint">The diff was truncated for display at the gate's 1 MiB cap.</p>
            ) : null}
          </>
        ) : (
          <p className="status-text">No recorded input for this pull request.</p>
        )}
      </section>

      <section className="detail-section" aria-labelledby="pr-checks-title" data-testid={TEST_IDS.prVerdicts}>
        <h3 id="pr-checks-title">Checks and verdicts</h3>
        {decision ? (
          <>
            {decision.reasons && decision.reasons.length > 0 ? (
              <>
                <h4>Decision reasons</h4>
                <ul className="plain-list">
                  {decision.reasons.map((reason, index) => (
                    <li key={`${reason.code}-${reason.subject ?? ""}-${reason.run ?? ""}-${index}`}>
                      <span className="mono">{reason.code}</span>
                      {reason.subject ? <> · subject <span className="mono">{reason.subject}</span></> : null}
                      {reason.run ? <> · run <span className="mono">{reason.run}</span></> : null}
                    </li>
                  ))}
                </ul>
              </>
            ) : null}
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

      <section className="detail-section" aria-labelledby="pr-history-title">
        <h3 id="pr-history-title">Decision history</h3>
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
                      <td>
                        {latest ? (detail.current ? "current" : "latest (stale)") : "older"}
                      </td>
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

      <section className="detail-section" aria-labelledby="pr-release-title">
        <h3 id="pr-release-title">Release</h3>
        <ProblemBanner message={releaseError} />
        {availability.canStart ? (
          <>
            <p>Releasing starts a request to sign this commit's decision with keys; nothing releases until the required people approve it.</p>
            <button
              type="button"
              className="button-primary"
              data-testid={TEST_IDS.releaseStartButton}
              onClick={onStartRelease}
              disabled={releaseBusy}
            >
              {releaseBusy ? "Starting release…" : "Release this commit…"}
            </button>
          </>
        ) : (
          <p className="status-text">{availability.message}</p>
        )}
        {releaseNeedsRefresh && onRefresh ? (
          <button type="button" className="button-secondary" onClick={onRefresh}>
            Refresh
          </button>
        ) : null}
      </section>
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
  const [releaseNeedsRefresh, setReleaseNeedsRefresh] = useState(false);

  const load = useCallback(async () => {
    setView({ kind: "loading" });
    try {
      const result = await loadPRDetailContent(client, { owner, repo, number });
      setView({ kind: "loaded", detail: result.detail, content: result.content });
    } catch (error) {
      if (error instanceof FlowError && error.status === 401) {
        onUnauthorized();
        return;
      }
      setView({ kind: "error", message: errorMessage(error) });
    }
  }, [client, owner, repo, number, onUnauthorized]);

  useEffect(() => {
    void load();
  }, [load]);

  const onStartRelease = useCallback(async () => {
    if (view.kind !== "loaded" || !view.detail.decision || releaseBusy) {
      return;
    }
    const decisionId = view.detail.decision.decision_id;
    setReleaseBusy(true);
    setReleaseError(null);
    setReleaseNeedsRefresh(false);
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
        setReleaseNeedsRefresh(true);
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
      releaseNeedsRefresh={releaseNeedsRefresh}
      onStartRelease={() => void onStartRelease()}
      onRefresh={() => void load()}
    />
  );
}
