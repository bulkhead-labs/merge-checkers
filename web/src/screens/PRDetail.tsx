import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode, type Ref } from "react";
import type {
  ApiClient,
  DecisionRun,
  ExplainHold,
  PRContent,
  PRDetail,
  ReleaseRequest,
  Session,
} from "../api/client";
import {
  errorMessage,
  FlowError,
  gateErrorMessage,
  loadExplain,
  loadPRContent,
  loadPRDetail,
  loadPRDetailContent,
  releaseStartPath,
  SIGNATURE_UNCONFIRMED,
  startReleaseRequest,
  type StorageLike,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { CheckContext } from "../components/CheckContext";
import { DecisionBox } from "../components/DecisionBox";
import { DenyCards } from "../components/DenyCards";
import { DenyDialog } from "../components/DenyDialog";
import { Details } from "../components/Details";
import { DiffView } from "../components/DiffView";
import { LiveStatus } from "../components/LiveStatus";
import { FieldList } from "../components/FieldList";
import { ProblemBanner } from "../components/ProblemBanner";
import { PRState } from "../components/PRState";
import { ReleaseConfirmation } from "../components/ReleaseConfirmation";
import { StaleNote } from "../components/StaleNote";
import { StatusBadge } from "../components/StatusBadge";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { TextBlock } from "../components/TextBlock";
import { decisionBox, stateBanners, type AttemptLine, type BoxView } from "../lib/decisionbox";
import { denyLineEnds, isDenyLine, overruledIds, type DenyLine } from "../lib/denywords";
import { textHasHiddenCharacters } from "../lib/text";
import { LIVE_REQUEST_TIMEOUT_MS, useEvents, type LiveFeedStatus } from "../lib/useEvents";
import { useDenySigning } from "../lib/useDenySigning";
import { usePeopleNames } from "../lib/usePeopleNames";
import { useReleaseSigning, type RequestReadResult } from "../lib/useReleaseSigning";
import {
  contentIsComplete,
  dialogWarnings,
  matchContent,
  pageFindings,
  pageWarnings,
  readPageDiff,
  type MatchedContent,
  type PageDiff,
  type PageWarnings,
} from "../lib/prcontent";
import {
  checkKindLabel,
  decisionStateWords,
  historyBadgeStatus,
  holdingChecks,
  prBadgeStatus,
} from "../lib/prwords";
import {
  checksState,
  decisionDenyState,
  denyNotRead,
  isBehind,
  isComplete,
  isDenied,
  isOver,
  isPast,
  isReleased,
  knownFrom,
  learn,
  missesDeny,
  missesResult,
  missingVerdicts,
  nothingKnown,
  pageDenies,
  requestFacts,
  startOver,
  type Answer,
  type Known,
} from "../lib/releasefacts";
import {
  lineEnds,
  releaseApprovalNotice,
  releaseBlock,
  requestMatchesPage,
  type ReleaseLine,
} from "../lib/releasewords";
import { screenTestId, TEST_IDS } from "../testids";
import { shortSha } from "../lib/prpaths";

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
      /** All that the page has been told; without it, only what `detail` and `explain` say. */
      known?: Known;
      names?: Record<string, string> | null;
    };

export interface PRDetailScreenProps {
  view: PRDetailView;
  releaseBusy?: boolean;
  releaseError?: string | null;
  /** The last thing that is known about an attempt to release or deny it. */
  releaseLine?: AttemptLine | null;
  /** A read or the live feed says that the event log failed its check. */
  badLog?: boolean;
  titleRef?: Ref<HTMLHeadingElement>;
  releasePanelRef?: Ref<HTMLElement>;
  releaseButtonRef?: Ref<HTMLButtonElement>;
  denyButtonRef?: Ref<HTMLButtonElement>;
  /** The decision changed while the reader had the page open. */
  changed?: boolean;
  /** The last reread of the pull request failed, so the page shows an older answer. */
  stale?: boolean;
  /** Set by the page when it needs to know which diff lines are shown. */
  showAll?: boolean;
  onShowAll?: () => void;
  onStartRelease?: () => void;
  onDeny?: () => void;
  onRefresh?: () => void;
  /** The button of the decision box that reads the whole page again. */
  onReload?: () => void;
  liveSlot?: ReactNode;
}

const BADGE_LABELS: Record<string, string> = {
  not_checked: "Not checked",
  behind: "Newer result",
  deny_recorded: "Deny recorded",
  finished: "Checks finished",
};
/** In place of every "none" and "not yet", while another answer knows more than getPR. */
const NEWER_RESULTS = "There are newer results than the ones here. Use Refresh to see them.";

function prTitle(detail: PRDetail, content: MatchedContent | null): string {
  const title = content?.text?.title;
  return typeof title === "string" && title !== "" ? title : `Pull request #${detail.number}`;
}

export function PRDetailScreen({
  view,
  releaseBusy = false,
  releaseError = null,
  releaseLine = null,
  badLog = false,
  titleRef,
  releasePanelRef,
  releaseButtonRef,
  changed = false,
  stale = false,
  showAll: showAllProp,
  onShowAll,
  denyButtonRef,
  onStartRelease,
  onDeny,
  onRefresh,
  onReload = onRefresh,
  liveSlot,
}: PRDetailScreenProps) {
  const [showAllState, setShowAllState] = useState(false);
  const showAll = showAllProp ?? showAllState;
  const loaded = view.kind === "loaded" ? view : null;
  const detail = loaded?.detail ?? null;
  const rawContent = loaded?.content ?? null;
  const content = useMemo(
    () => (detail ? matchContent(detail, rawContent) : null),
    [detail, rawContent],
  );
  const diff = useMemo(
    () => (detail && content ? readPageDiff(detail, content, showAll) : null),
    [detail, content, showAll],
  );
  // Every line about something missing, cut off or hidden comes from here, so
  // the key confirmation can repeat them all.
  const warnings =
    detail && content && diff ? pageWarnings(detail, content, { changed, diff }) : null;
  const known = useMemo(
    () => (loaded ? (loaded.known ?? knownFrom(loaded.detail, loaded.explain ?? null)) : null),
    [loaded],
  );
  const badge = known && prBadgeStatus(known);
  const names = loaded?.names ?? null;
  const boxView: BoxView = { names, line: releaseLine, changed, badLog };
  const title = detail ? prTitle(detail, content) : "Pull request";
  return (
    <section
      className="screen pr-detail-screen"
      data-testid={screenTestId(TEST_IDS.prDetail, view.kind === "loaded")}
      aria-labelledby="pr-detail-title"
    >
      <div className="screen-heading pr-detail-heading">
        <div className="pr-detail-heading-text">
          <h2 id="pr-detail-title" className="pr-detail-title" ref={titleRef} tabIndex={-1}>
            <bdi>{title}</bdi>
          </h2>
          {detail ? (
            <div className="pr-detail-meta">
              <span className="mono">
                {detail.repo} #{detail.number}
              </span>
              {badge ? <StatusBadge status={badge} label={BADGE_LABELS[badge]} /> : null}
            </div>
          ) : null}
          {warnings?.titleHidden ? <p className="hint">{warnings.titleHidden.page}</p> : null}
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

      <StaleNote stale={stale && loaded !== null} />
      {warnings?.changed ? (
        <div className="warning-banner" role="status" data-testid="pr-changed-notice">
          {warnings.changed.page}
        </div>
      ) : null}
      {warnings?.notLoaded ? (
        <div className="warning-banner" role="status" data-testid="pr-content-not-loaded">
          {warnings.notLoaded.page}
        </div>
      ) : null}
      {view.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.prDetailLoading}>
          Loading pull request…
        </p>
      ) : null}
      {view.kind === "error" ? <ProblemBanner message={view.message} /> : null}

      {known && content ? <PRState banners={stateBanners(known, content, boxView)} /> : null}

      {loaded && known && content && diff && warnings ? (
        <div className="pr-detail-layout">
          <DecisionBox
            known={known}
            view={boxView}
            busy={releaseBusy}
            error={releaseError}
            boxRef={releasePanelRef}
            buttonRef={releaseButtonRef}
            denyRef={denyButtonRef}
            onStartRelease={onStartRelease}
            onDeny={onDeny}
            onReload={onReload}
          />
          <div className="pr-detail-main">
            <LoadedPRDetail
              detail={loaded.detail}
              known={known}
              names={names}
              content={content}
              pageDiff={diff}
              warnings={warnings}
              showAll={showAll}
              onShowAll={onShowAll ?? (() => setShowAllState(true))}
            />
          </div>
        </div>
      ) : null}
    </section>
  );
}

function LoadedPRDetail({
  detail,
  known,
  names,
  content,
  pageDiff,
  warnings,
  showAll,
  onShowAll,
}: {
  detail: PRDetail;
  known: Known;
  names: Record<string, string> | null;
  content: MatchedContent;
  pageDiff: PageDiff;
  warnings: PageWarnings;
  showAll: boolean;
  onShowAll: () => void;
}) {
  const { text, diff } = content;
  const decision = detail.decision;
  const inputReasons = detail.input?.reasons ?? [];

  const allFindings = useMemo(() => pageFindings(content), [content]);
  const { parsed: parsedDiff, markingsEnabled, placement } = pageDiff;
  const shownLines = pageDiff.notices?.shown ?? 0;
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
  const otherVerdicts = decision
    ? decision.verdicts.filter((verdict) => verdict.kind !== "pass")
    : [];
  const passingVerdicts = decision
    ? decision.verdicts.filter((verdict) => verdict.kind === "pass")
    : [];
  const passedFindings = allFindings.filter((finding) =>
    passingVerdicts.some((verdict) => verdict.check === finding.check),
  ).length;
  // Another answer knows of a verdict or a result that isn't in `detail`.
  const behind = isBehind(known);
  const passedSummary = `Passed checks (${passingVerdicts.length}${behind ? " loaded" : ""}${
    passedFindings > 0 ? `, with ${passedFindings} ${passedFindings === 1 ? "finding" : "findings"}` : ""
  })`;

  // The section has everything that didn't pass, and not all of that has to hold anything.
  const holding = holdingChecks(decision);
  const denied = isDenied(known);
  const denies = pageDenies(known).items.length > 0;
  const notLoaded = missingVerdicts(known);
  const statusOf = (item: Pick<PRDetail["history"][number], "decision_id" | "recorded_seq" | "status">) =>
    denyNotRead(known) && item.decision_id === decision?.decision_id
      ? "deny_recorded"
      : missesResult(known, item)
        ? "behind"
        : item.status;
  const allHeldIt =
    !behind &&
    (otherVerdicts.length > 0 || denied) &&
    otherVerdicts.every((verdict) => holding.includes(verdict.check)) &&
    denies === denied &&
    content.otherRuns.length === 0;
  const checksFinished = checksState(known) === "recorded" && decision?.complete;

  return (
    <>
      <section className="detail-section" aria-labelledby="pr-held-title" data-testid={TEST_IDS.prHeldReasons}>
        <h3 id="pr-held-title">
          {allHeldIt ? "What held it" : denies ? "What people and checks said" : "What the checks found"}
        </h3>
        <DenyCards detail={detail} known={known} names={names} />
        {decision ? (
          otherVerdicts.length === 0 ? (
            behind ? null : (
              <p className="status-text">{checksFinished ? "No check objected." : "No check has objected so far."}</p>
            )
          ) : (
            otherVerdicts.map((verdict) => {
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
                  {runContent?.findings_truncated && warnings.findingsTruncated ? (
                    <p className="hint">{warnings.findingsTruncated.page}</p>
                  ) : null}
                  {verdict.run?.error ? <RunError text={verdict.run.error} /> : null}
                </article>
              );
            })
          )
        ) : (
          <p className="status-text">No decision has been recorded for this pull request yet.</p>
        )}
        {behind ? <p className="status-text">{NEWER_RESULTS}</p> : null}
        {content.otherRuns.map((item) => (
          <article className="check-card held-card" key={`other-${item.check}`}>
            <p>
              <code>{item.check}</code> also left output,{" "}
              {notLoaded.includes(item.check)
                ? "but its result isn't loaded. Use Refresh."
                : "but this decision has no result from it. The output may be from another decision."}{" "}
              It is in Technical details.
            </p>
          </article>
        ))}
      </section>

      <section className="detail-section" aria-labelledby="pr-diff-title">
        <h3 id="pr-diff-title">What changed</h3>
        {diff ? (
          <>
            <p className="hint">
              Commit <span className="mono">{shortSha(diff.head)}</span>
            </p>
            {warnings.diffState ? <p className="hint">{warnings.diffState.page}</p> : null}
            {diff.diff.state === "ok" ? (
              <DiffView
                text={diff.diff.text}
                findings={allFindings}
                markingsEnabled={markingsEnabled}
                markingsWarning={warnings.otherCommit?.page}
                showAll={showAll}
                onShowAll={onShowAll}
              />
            ) : null}
            {warnings.diffTruncated ? (
              <p className="hint">{warnings.diffTruncated.page}</p>
            ) : null}
          </>
        ) : (
          <p className="status-text">
            {warnings.noInput?.page ?? "The diff isn't loaded. Use Refresh."}
          </p>
        )}
      </section>

      <section className="detail-section" aria-labelledby="pr-description-title">
        <h3 id="pr-description-title" className="visually-hidden">
          Author&#x27;s description
        </h3>
        <Details summary="Author's description (untrusted)">
          {text ? (
            <>
              {warnings.bodyHidden ? (
                <p className="warning-banner" role="status">
                  {warnings.bodyHidden.page}
                </p>
              ) : null}
              {warnings.titleTruncated ? (
                <p className="hint">{warnings.titleTruncated.page}</p>
              ) : null}
              <TextBlock text={text.body} label="Body" />
              {warnings.bodyTruncated ? (
                <p className="hint">{warnings.bodyTruncated.page}</p>
              ) : null}
            </>
          ) : (
            <div className="empty-state" data-testid={TEST_IDS.emptyState}>
              {warnings.noInput?.page ?? "The description isn't loaded. Use Refresh."}
            </div>
          )}
        </Details>
      </section>

      <section
        className="detail-section"
        aria-labelledby="pr-passing-title"
        data-testid={TEST_IDS.prPassingChecks}
      >
        <h3 id="pr-passing-title" className="visually-hidden">
          Passed checks
        </h3>
        {passingVerdicts.length === 0 ? (
          <p className="status-text">{behind ? NEWER_RESULTS : "No checks passed yet."}</p>
        ) : (
          <Details summary={passedSummary}>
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
          </Details>
        )}
      </section>

      <section className="detail-section" aria-labelledby="pr-history-title">
        <h3 id="pr-history-title" className="visually-hidden">
          History
        </h3>
        <Details summary={`History (${detail.history.length}${detail.history_truncated ? "+" : ""})`}>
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
                    const status =
                      latest && denyNotRead(known)
                        ? statusOf(item)
                        : historyBadgeStatus({
                            ...item,
                            status: statusOf(item),
                            deny_state: latest ? decisionDenyState(known) : item.deny_state,
                          });
                    return (
                      <tr key={item.decision_id}>
                        <td className="mono">{shortSha(item.head_sha)}</td>
                        <td>
                          <StatusBadge status={status} label={BADGE_LABELS[status]} />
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
        </Details>
      </section>

      <TechnicalDetails testId="pr-technical-details">
        <div className="summary-grid">
          {decision ? (
            <FieldList
              fields={[
                { label: "Status", value: <StatusBadge status={statusOf(decision)} label={BADGE_LABELS[statusOf(decision)]} /> },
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
                  value: decisionStateWords(known, decision),
                },
                {
                  label: "Settlement",
                  value: decision.settlement
                    ? `${decision.settlement.conclusion} (check run #${decision.settlement.check_run_id}, seq ${decision.settlement.seq})`
                    : behind
                      ? "not loaded"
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
                          ? missesResult(known, item)
                            ? " · newer result not loaded"
                            : " · deciding"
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
            <h4>Decision reasons, as recorded</h4>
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
              {behind ? <p className="status-text">{NEWER_RESULTS}</p> : null}
              {decision.verdicts.length === 0 ? (
                behind ? null : <p className="status-text">No verdicts recorded yet.</p>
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
                    {notLoaded.includes(item.check)
                      ? "This check's verdict isn't loaded. Use Refresh."
                      : "This decision has no verdict from this check. The output may be from another decision."}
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

/** How much of a check's recorded error the page shows; Technical details has all of it. */
const ERROR_LENGTH = 300;

/** The error that a check's run recorded. It can come from outside, so it is only text. */
function RunError({ text }: { text: string }) {
  const characters = Array.from(text);
  const cut = characters.length > ERROR_LENGTH;
  return (
    <>
      <p className="held-finding-message">
        It reported: <bdi>{cut ? `${characters.slice(0, ERROR_LENGTH).join("")}…` : text}</bdi>
        {cut ? " The rest is in Technical details." : null}
      </p>
      {textHasHiddenCharacters(text) ? (
        <p className="hint">This error has hidden or direction-changing characters.</p>
      ) : null}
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

/** One press of the release button, until its request is on screen. */
interface ReleaseStart {
  /** An event arrived meanwhile, so the request may be older than the page. */
  missed: boolean;
}

/** One press of the key button; `closed` once the reader closed the dialog. */
interface ReleaseRun {
  decision: string;
  closed: "aborted" | "sent" | null;
}

const SEE_CHANGES = "Use Refresh to see what changed.";

/** Beside the state, once a deny has ended the request that the reader signed. */
const SIGNED_BEFORE_DENY = "Your signature was recorded, but someone has denied this pull request since.";

/** Why a release couldn't start. `refused`: the gate said no, and the page was read again. */
interface StartError {
  refused: boolean;
  text: string;
}

function startErrorText({ refused, text }: StartError, known: Known): string {
  if (!refused) {
    return text;
  }
  const decision = known.detail?.decision;
  return isPast(known) || (decision && isReleased(known, decision.decision_id))
    ? `This decision is no longer releasable; the state was refreshed. ${text}`
    : `The release couldn't start. Read what changed, then try again. ${text}`;
}

/** "partial": the pull request itself was read, but not all that goes with it. */
type RereadResult = "ok" | "partial" | "failed" | "chain_invalid" | "dropped";

/** How the last reread went, for the page and for the request. */
type Rereads = Record<"page" | "request", "ok" | "failed" | "chain_invalid">;

/** True until what reported a failed event log answers well again. */
function logFailed(rereads: Rereads, live: LiveFeedStatus): boolean {
  return rereads.page === "chain_invalid" || rereads.request === "chain_invalid" || live === "unhealthy";
}

/** What the reader had on the page when they chose Release. */
interface ReleaseReading {
  title: string | null;
  warnings: string[];
}

function isChainInvalid(error: unknown): boolean {
  return error instanceof FlowError && error.code === "chain_invalid";
}

/** What the page says about the view, in the words of the confirmation. */
function warningsOf(
  { detail, content }: Extract<PRDetailView, { kind: "loaded" }>,
  { changed, showAll }: { changed: boolean; showAll: boolean },
): string[] {
  const matched = matchContent(detail, content);
  const diff = readPageDiff(detail, matched, showAll);
  return dialogWarnings(pageWarnings(detail, matched, { changed, diff }));
}

/** What a failed read beside the pull request makes of the whole reread. */
function worseSide(side: RereadResult, error: unknown): RereadResult {
  return side === "chain_invalid" || isChainInvalid(error) ? "chain_invalid" : "partial";
}

export interface PRDetailPageProps {
  client: ApiClient;
  webauthn: WebAuthnClient;
  storage?: StorageLike | null;
  session: Session;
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
  session,
  owner,
  repo,
  number,
  onUnauthorized,
  navigate,
}: PRDetailPageProps) {
  const personId = session.person.person_id;
  const [view, setView] = useState<PRDetailView>({ kind: "loading" });
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);
  const { names, refreshNames } = usePeopleNames(client);
  const [releaseBusy, setReleaseBusy] = useState(false);
  const [releaseError, setReleaseError] = useState<StartError | null>(null);
  const [changed, setChangedState] = useState(false);
  const changedRef = useRef(false);
  /** Raised to connect the live feed again after it ended on a failed event log. */
  const [feedAttempt, setFeedAttempt] = useState(0);
  /** Set while the key confirmation is open. */
  const [reading, setReading] = useState<ReleaseReading | null>(null);
  const [rereads, setRereadsState] = useState<Rereads>({ page: "ok", request: "ok" });
  const rereadsRef = useRef(rereads);
  /** The last read of the pull request itself failed; what goes with it says so itself. */
  const [stale, setStale] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const [result, setResultState] = useState<AttemptLine | null>(null);
  // Clicks and late answers read these refs, never what was last rendered.
  const resultRef = useRef<AttemptLine | null>(null);
  const startRef = useRef<ReleaseStart | null>(null);
  const runRef = useRef<ReleaseRun | null>(null);
  const panelRef = useRef<HTMLElement>(null);
  const startButtonRef = useRef<HTMLButtonElement>(null);
  const denyButtonRef = useRef<HTMLButtonElement>(null);
  /** The title on the page when the reader chose Deny. */
  const [denyTitle, setDenyTitle] = useState<string | null>(null);
  const titleRef = useRef<HTMLHeadingElement>(null);
  const viewRef = useRef<PRDetailView>(view);
  const knownRef = useRef<Known>(nothingKnown(personId));
  /** While a load runs: what is known if every read in it works. */
  const freshRef = useRef<Known | null>(null);
  // Every load takes a number and only the newest may change the page.
  const seqRef = useRef(0);
  const missedRef = useRef(false);
  /** What the content was read for; null when it doesn't match, to reread it. */
  const contentKeyRef = useRef<string | null>(null);

  const show = useCallback((next: PRDetailView) => {
    viewRef.current = next;
    setView(next);
  }, []);

  const setChanged = useCallback((next: boolean) => {
    changedRef.current = next;
    setChangedState(next);
  }, []);

  const setResult = useCallback((next: AttemptLine | null) => {
    resultRef.current = next;
    setResultState(next);
  }, []);

  /** Only a good read of the same thing ends an event-log warning. */
  const noteReread = useCallback(
    (source: keyof Rereads, found: RereadResult | RequestReadResult) => {
      const current = rereadsRef.current;
      const good = found === "ok" || found === "shown" || found === "changed";
      if (found === "dropped" || (!good && current[source] === "chain_invalid")) {
        return;
      }
      const next = found === "failed" || found === "chain_invalid" ? found : "ok";
      rereadsRef.current = { ...current, [source]: next };
      setRereadsState(rereadsRef.current);
    },
    [],
  );

  /** Hands the box a line, unless what is known already contradicts it. */
  const carry = useCallback(
    (line: ReleaseLine) => {
      const last = resultRef.current;
      if (last && isDenyLine(last) && (last.state === "sent" || last.state === "unconfirmed")) {
        // That was the later attempt, and nobody knows yet how it ended.
        return;
      }
      if (viewRef.current.kind !== "loaded" || !lineEnds(line, knownRef.current, "older")) {
        setResult(line);
      } else if (last && !isDenyLine(last) && last.decision === line.decision) {
        setResult(null);
      }
    },
    [setResult],
  );

  /** The same for a deny; null takes its line away. */
  const sayDeny = useCallback(
    (deny: string, line: DenyLine | null) => {
      const last = resultRef.current;
      if (line && !denyLineEnds(line, knownRef.current, false)) {
        setResult(line);
      } else if (last && isDenyLine(last) && last.deny === deny) {
        setResult(null);
      }
    },
    [setResult],
  );

  /**
   * Shows what is known now, and ends the box's line when that contradicts it. `whole`: every
   * read of a Refresh worked.
   */
  const settle = useCallback(
    (next: Known, read: "older" | "live" | "refresh", whole = false) => {
      knownRef.current = next;
      const line = resultRef.current;
      const over = line && (isDenyLine(line) ? denyLineEnds(line, next, read === "refresh" && whole) : lineEnds(line, next, read));
      if (over) {
        setResult(null);
      }
      const current = viewRef.current;
      if (current.kind === "loaded") {
        show({ ...current, known: next });
      }
    },
    [setResult, show],
  );

  /** Takes in an answer that isn't a whole read of the page. */
  const tell = useCallback(
    (answer: Answer, asked: number, read: "older" | "live" = "older") => {
      if (freshRef.current) {
        freshRef.current = learn(freshRef.current, answer, asked);
      }
      const next = learn(knownRef.current, answer, asked);
      if (viewRef.current.kind === "loaded") {
        settle(next, read);
      } else {
        // The load that is running decides what becomes of the line.
        knownRef.current = next;
      }
    },
    [settle],
  );

  /** Call it as something is asked; it takes the answer. */
  const listen = useCallback(() => {
    const asked = knownRef.current.time;
    return (answer: Answer) => tell(answer, asked);
  }, [tell]);

  /** Rereads the page in place. It keeps the old view when that fails. */
  const reread = async (isCurrent: () => boolean): Promise<RereadResult> => {
    const previous = viewRef.current;
    if (previous.kind === "loading") {
      missedRef.current = true;
      return "dropped";
    }
    if (previous.kind !== "loaded") {
      return "dropped";
    }
    const seq = ++seqRef.current;
    const dropped = () => seq !== seqRef.current || !isCurrent();
    refreshNames();
    const asked = knownRef.current.time;
    // The page does without the other two reads, but not without their warning.
    let side: RereadResult = "ok";
    const reading = loadPRDetail(liveClient, { owner, repo, number });
    const explaining = loadExplain(liveClient, { owner, repo, number }).catch((error: unknown) => {
      side = worseSide(side, error);
      return null;
    });
    try {
      const [detail, explain] = await Promise.all([reading, explaining]);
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
          side = worseSide(side, error);
          // Keep the old key, so the next refetch tries again. The page shows
          // only the parts of the old content that match the new detail.
        }
      }
      if (dropped()) {
        return "dropped";
      }
      contentKeyRef.current = nextKey;
      const next = learn(knownRef.current, { kind: "page", detail, explain }, asked);
      const previousDecision = previous.detail.decision?.decision_id;
      const nextDecision = detail.decision?.decision_id;
      if (previousDecision !== nextDecision || (detail.decision?.passes === true && !isDenied(next))) {
        setReleaseError(null);
      }
      if (previousDecision && nextDecision && previousDecision !== nextDecision) {
        setChanged(true);
      }
      show({ kind: "loaded", detail, content, explain, known: next });
      // The gate drops reads that began before the line, so this one is newer.
      settle(next, "live");
      setStale(false);
      return side;
    } catch (error) {
      if (dropped()) {
        return "dropped";
      }
      if (error instanceof FlowError && error.status === 401) {
        onUnauthorized();
      }
      // Keep the old view when a quiet refresh fails, and say that it is old. What
      // explainHold says still counts: it can show a deny, the release or a new decision.
      setStale(true);
      void explaining.then((explain) => {
        if (explain && !dropped()) {
          tell({ kind: "explain", explain, reason: false }, asked, "live");
        }
      });
      return isChainInvalid(error) ? "chain_invalid" : "failed";
    }
  };

  // The page's own reads go through the gate that signing locks, so nothing on
  // the page changes while the key prompt is open.
  const signing = useReleaseSigning({
    client,
    webauthn,
    storage,
    personId,
    onUnauthorized,
    refetch: async (readRequest, isCurrent) => {
      if (!isCurrent()) {
        return;
      }
      if (startRef.current) {
        startRef.current.missed = true;
      }
      // Each is noted as soon as it is known.
      const note = (source: keyof Rereads) => (found: RereadResult | RequestReadResult) => {
        if (isCurrent()) {
          noteReread(source, found);
        }
      };
      await Promise.all([
        reread(isCurrent).then(note("page")),
        readRequest?.().then(note("request")),
      ]);
    },
    listen,
    // The hook checks `changed` itself.
    canSign: (request) =>
      viewRef.current.kind === "loaded" &&
      releaseBlock(request, { changed: false, known: knownRef.current }) === null,
  });
  const { gate, request, reset, latest } = signing;

  const deny = useDenySigning({
    client,
    webauthn,
    pull: { owner, repo, number },
    personId,
    gate,
    known: view.kind === "loaded" ? (view.known ?? null) : null,
    latest: () => knownRef.current,
    tell: (answer) => listen()(answer),
    say: sayDeny,
    readPage: (isCurrent) =>
      reread(isCurrent).then((found) => {
        if (isCurrent()) {
          noteReread("page", found);
        }
      }),
    onUnauthorized,
  });
  const { close: closeDeny } = deny;

  /**
   * Closes the confirmation, whatever it was doing. The box then says the last
   * thing it knew, and the page is read again.
   */
  const closeConfirmation = useCallback(() => {
    const { request, changed, failure } = latest();
    const ended = reset();
    setReading(null);
    const current = viewRef.current;
    if (!request || current.kind !== "loaded") {
      return;
    }
    const line = (state: ReleaseLine["state"], text: string) =>
      carry({
        decision: request.action.decision,
        request: request.release_request_id,
        state,
        text,
        complete: isComplete(request),
      });
    if (ended === "sent" || ended === "aborted") {
      if (runRef.current) {
        runRef.current.closed = ended;
      }
      // Ending it has started a reread.
      return ended === "sent"
        ? line("sent", "Your signature was sent. Waiting for the gate's answer.")
        : line("cancelled", "Nothing was signed.");
    }
    const block = releaseBlock(request, { changed, known: knownRef.current });
    if (ended === "unconfirmed") {
      line("unconfirmed", SIGNATURE_UNCONFIRMED);
    } else if (block?.panel && block.panel !== "failure") {
      line(block.panel, block.panel === "stale" ? `${block.text} ${SEE_CHANGES}` : block.text);
    } else if (block?.panel !== null && failure) {
      line(failure.kind === "cancelled" ? failure.kind : "failed", failure.message);
    }
    if (rereadsRef.current.page === "failed") {
      listen()({ kind: "doubt" });
    }
    // Also drops the page's answers in flight, which may be older than the line.
    void gate.refresh();
  }, [latest, reset, carry, listen, gate]);

  // Answers that arrive after the reader has left change nothing.
  useEffect(
    () => () => {
      startRef.current = null;
      runRef.current = null;
    },
    [],
  );

  const liveRef = useRef<LiveFeedStatus>("connecting");

  /** Loads the whole page; true when it is on screen. */
  const load = useCallback(async (): Promise<boolean> => {
    const seq = ++seqRef.current;
    // Ends any signing first: a load never runs under a locked gate. The load
    // covers the refetch that unlocking starts.
    closeConfirmation();
    closeDeny();
    gate.invalidate();
    startRef.current = null;
    setReleaseBusy(false);
    // An answer that arrives during this load may be newer than what it reads.
    const before = resultRef.current;
    missedRef.current = false;
    refreshNames();
    show({ kind: "loading" });
    setStale(false);
    setChanged(false);
    setShowAll(false);
    setReleaseError(null);
    freshRef.current = startOver(knownRef.current);
    const asked = knownRef.current.time;
    let side: RereadResult = "ok";
    try {
      const [result, explain] = await Promise.all([
        loadPRDetailContent(client, { owner, repo, number }),
        loadExplain(client, { owner, repo, number }).catch((error: unknown) => {
          side = worseSide(side, error);
          return null;
        }),
      ]);
      if (seq !== seqRef.current) {
        return false;
      }
      // An event during the load may be newer than the content just read, and
      // the content may have been read before what getPR names was recorded.
      contentKeyRef.current = missedRef.current
        ? null
        : contentKeyFor(result.detail, result.content);
      const { detail, content } = result;
      const fresh = side === "ok" ? freshRef.current : null;
      freshRef.current = null;
      const known = learn(fresh ?? knownRef.current, { kind: "page", detail, explain }, asked);
      settle(known, resultRef.current === before ? "refresh" : "older", side === "ok");
      noteReread("page", side);
      if (side === "ok") {
        // Every read of the page checks the event log, and there is no request.
        noteReread("request", "shown");
        if (liveRef.current === "unhealthy") {
          setFeedAttempt((attempt) => attempt + 1);
        }
      }
      show({
        kind: "loaded",
        detail,
        content,
        explain,
        known,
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
      freshRef.current = null;
      noteReread("page", isChainInvalid(error) ? "chain_invalid" : "failed");
      show({ kind: "error", message: gateErrorMessage(error) });
      return false;
    }
  }, [client, owner, repo, number, onUnauthorized, show, refreshNames, gate, closeConfirmation, closeDeny, settle, noteReread]);

  useEffect(() => {
    void load();
  }, [load]);

  const liveStatus = useEvents({
    client,
    eventTypes: [
      "decision.*",
      "verdict.recorded",
      "release.recorded",
      "deny.recorded",
      "policy.version",
      "pr.input",
      "pr.snapshot",
      "run.recorded",
      "release.requested",
      "signer.settled",
      // They decide whether the reader can deny.
      "credential.enrolled",
      "credential.revoked",
    ],
    onRefresh: () => gate.refresh(),
    attempt: feedAttempt,
  });
  liveRef.current = liveStatus;

  // A waiting key sends no event when it can be used, so read the page once just after that.
  const viewerDeny = view.kind === "loaded" ? view.detail.viewer_deny : null;
  const keyUsableAt = (viewerDeny?.state === "key_waiting" && viewerDeny.key_usable_at) || null;
  useEffect(() => {
    const delay = Math.max(0, Date.parse(keyUsableAt ?? "") - Date.now()) + 1000;
    // A longer one overflows, and would fire at once.
    if (!keyUsableAt || !(delay < 2 ** 31)) {
      return;
    }
    const timer = setTimeout(() => void gate.refresh(), delay);
    return () => clearTimeout(timer);
  }, [keyUsableAt, gate]);

  /** What a click finds, which may be newer than what was last drawn. */
  const viewNow = (): BoxView => ({
    line: resultRef.current,
    changed: changedRef.current,
    badLog: logFailed(rereadsRef.current, liveRef.current),
  });

  /** The box and its button go while the page loads, so the reader is taken to the title. */
  const loadFromBox = async (): Promise<boolean> => {
    const loaded = await load();
    if (!document.activeElement || document.activeElement === document.body) {
      titleRef.current?.focus();
    }
    return loaded;
  };

  const openConfirmation = (next: ReleaseRequest, missed: boolean, take: (answer: Answer) => void) => {
    const current = viewRef.current;
    if (current.kind !== "loaded" || !requestMatchesPage(next.action, current.detail)) {
      setReleaseError({
        refused: false,
        text: "This pull request changed while the release was starting. Read what changed, then try again.",
      });
      return;
    }
    take({ kind: "request", request: next });
    // The answer has every signature so far, so an earlier result is known now.
    setResult(null);
    setReading({
      title: matchContent(current.detail, current.content).text?.title || null,
      warnings: warningsOf(current, { changed, showAll }),
    });
    const logWarning = rereadsRef.current.request === "chain_invalid";
    // Not a reread: this answer ends a failed one, but never an event-log warning.
    noteReread("request", logWarning ? "chain_invalid" : "shown");
    signing.show(next);
    // Another request may be the newer one: the next read tells.
    const unsure = Boolean(requestFacts(knownRef.current, next.release_request_id)?.unsure);
    if (missed || logWarning || unsure) {
      void gate.refresh();
    }
  };

  const onStartRelease = async () => {
    const current = viewRef.current;
    if (current.kind !== "loaded" || !current.detail.decision || startRef.current) {
      return;
    }
    const opens = decisionBox(knownRef.current, viewNow()).buttons[0]?.does;
    if (opens !== "dialog" && opens !== "page") {
      return;
    }
    const { decision_id: decision } = current.detail.decision;
    const take = listen();
    const start: ReleaseStart = { missed: false };
    startRef.current = start;
    setReleaseBusy(true);
    setReleaseError(null);
    setResult(null);
    try {
      const next = await startReleaseRequest(decision, { client });
      if (startRef.current !== start) {
        return;
      }
      if (opens === "page") {
        navigate(releaseStartPath(next));
      } else {
        openConfirmation(next, start.missed, take);
      }
    } catch (error) {
      if (error instanceof FlowError && error.status === 401) {
        onUnauthorized();
        return;
      }
      if (startRef.current !== start) {
        return;
      }
      const message = errorMessage(error);
      if (error instanceof FlowError && error.status === 409) {
        take({ kind: "start refused", decision });
        // A failed reload replaces the page with its own error.
        if (await loadFromBox()) {
          setReleaseError({ refused: true, text: message });
        }
      } else {
        setReleaseError({ refused: false, text: message });
      }
    } finally {
      if (startRef.current === start) {
        startRef.current = null;
        setReleaseBusy(false);
      }
    }
  };

  const onDeny = () => {
    const current = viewRef.current;
    if (
      current.kind !== "loaded" ||
      startRef.current ||
      !decisionBox(knownRef.current, viewNow()).buttons.some(({ does }) => does === "deny")
    ) {
      return;
    }
    setReleaseError(null);
    setResult(null);
    const title = matchContent(current.detail, current.content).text?.title || null;
    setDenyTitle(title && !textHasHiddenCharacters(title) ? title : null);
    deny.open();
  };

  const onConfirm = async () => {
    if (!request || gate.isLocked()) {
      return;
    }
    const run: ReleaseRun = { decision: request.action.decision, closed: null };
    runRef.current = run;
    const outcome = await signing.sign();
    if (runRef.current === run && (outcome.kind === "failed" || outcome.kind === "unconfirmed")) {
      listen()({ kind: "doubt" });
    }
    // While the dialog is open it says itself what failed.
    if (
      runRef.current !== run ||
      outcome.kind === "none" ||
      run.closed === "aborted" ||
      (outcome.kind !== "recorded" && !run.closed)
    ) {
      return;
    }
    if (outcome.kind !== "recorded") {
      carry({
        decision: run.decision,
        request: request.release_request_id,
        state: outcome.kind,
        text: outcome.message,
      });
    } else {
      if (!run.closed) {
        // Otherwise another confirmation may be open by now.
        reset();
        setReading(null);
      }
      const { status, release_request_id: id } = outcome.request;
      const complete = isComplete(outcome.request);
      const stale = !complete && status === "superseded";
      const text = releaseApprovalNotice(outcome.request);
      const known = knownRef.current;
      const denied =
        missesDeny(known, overruledIds(outcome.request.action)) &&
        (complete ? isDenied(known) : isOver(known, id));
      carry(
        denied
          ? { decision: run.decision, request: id, state: "notice", text: SIGNED_BEFORE_DENY }
          : {
              decision: run.decision,
              request: id,
              // Once the request has run out, a new one may still need this person.
              state: stale ? "stale" : complete || status === "open" ? "recorded" : "notice",
              text: stale ? `${text} ${SEE_CHANGES}` : text,
              complete,
            },
      );
    }
    if (run.closed) {
      void gate.refresh();
    }
  };

  // What the page warned about when the dialog opened, and what it warns about
  // now: the reader may have read either.
  const warnings = useMemo(() => {
    if (!reading || !request || view.kind !== "loaded") {
      return [];
    }
    const now = requestMatchesPage(request.action, view.detail)
      ? warningsOf(view, { changed: false, showAll })
      : [];
    return [...new Set([...reading.warnings, ...now])];
  }, [reading, request, view, showAll]);
  const lastReads = [rereads.page, rereads.request];
  const failed = releaseError
    ? startErrorText(releaseError, knownRef.current)
    : (result?.state === "failed" ? result.text : null);

  return (
    <>
      <PRDetailScreen
        view={view.kind === "loaded" ? { ...view, names } : view}
        releaseBusy={releaseBusy}
        releaseError={failed}
        releaseLine={result}
        badLog={logFailed(rereads, liveStatus)}
        titleRef={titleRef}
        releasePanelRef={panelRef}
        releaseButtonRef={startButtonRef}
        denyButtonRef={denyButtonRef}
        changed={changed}
        stale={stale}
        showAll={showAll}
        onShowAll={() => setShowAll(true)}
        onStartRelease={() => void onStartRelease()}
        onDeny={onDeny}
        onRefresh={() => void load()}
        onReload={() => void loadFromBox()}
        liveSlot={<LiveStatus status={liveStatus} />}
      />
      {request && reading && view.kind === "loaded" ? (
        <ReleaseConfirmation
          request={request}
          session={session}
          names={names}
          title={reading.title}
          pageWarnings={warnings}
          known={view.known ?? knownRef.current}
          changed={signing.changed}
          reread={
            lastReads.includes("chain_invalid")
              ? "chain_invalid"
              : lastReads.includes("failed")
                ? "failed"
                : "ok"
          }
          live={liveStatus}
          stage={signing.stage}
          failure={signing.failure}
          unconfirmed={signing.unconfirmed}
          onConfirm={() => void onConfirm()}
          onClose={closeConfirmation}
          returnFocus={() =>
            startButtonRef.current?.disabled === false ? startButtonRef.current : panelRef.current
          }
        />
      ) : null}
      {deny.dialog && view.kind === "loaded" ? (
        <DenyDialog
          deny={deny}
          dialog={deny.dialog}
          title={denyTitle}
          repo={view.detail.repo}
          number={number}
          login={session.person.github_login}
          known={view.known ?? knownRef.current}
          returnFocus={() => denyButtonRef.current ?? panelRef.current}
        />
      ) : null}
    </>
  );
}
