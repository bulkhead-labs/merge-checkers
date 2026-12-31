import type { ReactNode } from "react";
import type { ApiClient, PersonEntry, Session } from "../api/client";
import { Button } from "../components/Button";
import { Link } from "../components/Link";
import { LiveStatus } from "../components/LiveStatus";
import { PageHeader } from "../components/PageHeader";
import { ProblemBanner } from "../components/ProblemBanner";
import { PRRow } from "../components/PRRow";
import { StaleNote } from "../components/StaleNote";
import { Stepper } from "../components/Stepper";
import {
  activityContext,
  activityEmptyText,
  activityRows,
} from "../lib/activity";
import {
  changeRow,
  gateHealth,
  hasSeeAll,
  heldHint,
  needsYouCountLine,
  needsYouNothing,
  overviewAllFailed,
  overviewLoaded,
  overviewStale,
  pendingChanges,
  setupView,
  viewerIsAdmin,
  type HealthInput,
  type ListRead,
  type PolicyRead,
  type SetupStepView,
} from "../lib/overview";
import { rowDenyState } from "../lib/denywords";
import { classifyRow } from "../lib/prlist";
import { policyKinds } from "../lib/prwords";
import { useOverview, type OverviewReads } from "../lib/useOverview";
import type { LiveFeedStatus } from "../lib/useEvents";
import { formatWhen } from "../lib/keystate";
import { screenTestId, TEST_IDS } from "../testids";
import { prDetailPath } from "../lib/prpaths";

function policyReadFrom(read: OverviewReads["policy"]): PolicyRead {
  if (read.data !== undefined) {
    return { kind: "ok", view: read.data, error: read.error };
  }
  if (read.error !== null) {
    return { kind: "error", message: read.error };
  }
  return { kind: "loading" };
}

function listReadFrom<T>(read: { data: T | undefined; error: string | null }): ListRead<T> {
  if (read.data !== undefined) {
    return { kind: "ok", value: read.data, error: read.error };
  }
  if (read.error !== null) {
    return { kind: "error", message: read.error };
  }
  return { kind: "loading" };
}

function namesFrom(people: readonly PersonEntry[] | undefined): Record<string, string> {
  const names: Record<string, string> = {};
  for (const person of people ?? []) {
    if (
      person &&
      typeof person.person_id === "string" &&
      typeof person.github_login === "string" &&
      person.github_login !== ""
    ) {
      names[person.person_id] = person.github_login;
    }
  }
  return names;
}

function stepDescription(
  step: SetupStepView,
  onCheckAgain?: () => void,
): ReactNode {
  if (
    !step.text &&
    !step.link &&
    !step.checkAgain &&
    !step.detail &&
    !step.fix &&
    !step.checkedAt
  ) {
    return undefined;
  }
  const toneClass = step.tone ? ` overview-tone-${step.tone}` : "";
  return (
    <span className={`overview-step-desc${toneClass}`}>
      {step.text ? <span>{step.text}</span> : null}
      {step.link ? <Link to={step.link.to}>{step.link.label}</Link> : null}
      {step.detail ? <span className="overview-step-detail">{step.detail}</span> : null}
      {step.fix ? <span className="overview-step-fix">Fix: {step.fix}</span> : null}
      {step.checkedAt ? (
        <span className="overview-step-checked">Checked {step.checkedAt}</span>
      ) : null}
      {step.checkAgain ? (
        <button
          type="button"
          className="button button-secondary"
          data-testid={TEST_IDS.overviewCheckButton}
          onClick={() => onCheckAgain?.()}
        >
          Check again
        </button>
      ) : null}
    </span>
  );
}

export interface OverviewScreenProps {
  session: Session;
  reads: OverviewReads;
  liveStatus?: LiveFeedStatus;
  onRefresh?: () => void;
  onCheckAgain?: () => void;
}

const ALL_FAILED_MESSAGE =
  "None of Home's sources could be read. Use Refresh to try again.";

/** Presentational Overview screen. OverviewPage owns the reads and state. */
export function OverviewScreen({
  session,
  reads,
  liveStatus,
  onRefresh,
  onCheckAgain,
}: OverviewScreenProps) {
  const loaded = overviewLoaded(reads);
  const allFailed = overviewAllFailed(reads);
  const policy = policyReadFrom(reads.policy);
  const names = reads.people.data === undefined ? null : namesFrom(reads.people.data);
  const keys = reads.keys.data ?? null;
  const admin = viewerIsAdmin(reads.policy.data ?? null, session);

  const heldData = reads.held.data;
  const heldItems = heldData?.items ?? [];
  const heldNeeds = heldItems.filter((item) => classifyRow(item).part === "needs");
  const heldShown = heldNeeds.slice(0, 5);
  const heldIncomplete = heldItems.some((item) => classifyRow(item).incomplete);
  const changesData = reads.changes.data;
  const changeItems = pendingChanges(changesData?.items ?? []);
  const heldCount = heldData
    ? { count: heldNeeds.length, more: heldData.nextCursor !== null }
    : null;
  const changeCount = changesData
    ? { count: changeItems.length, more: changesData.nextCursor !== null }
    : null;
  const countLine = needsYouCountLine({ held: heldCount, changes: changeCount });
  const nothing = needsYouNothing({
    held: heldCount,
    changes: changeCount,
    heldFailed: heldData === undefined || reads.held.error !== null,
    changesFailed: changesData === undefined || reads.changes.error !== null,
    heldStale: reads.held.stale === true,
    heldIncomplete,
  });
  const heldSeeAll =
    heldData !== undefined &&
    (heldNeeds.length > heldShown.length ||
      heldData.nextCursor !== null ||
      heldItems.length > heldNeeds.length);

  const setup = setupView({
    session,
    policy,
    doctor: reads.doctor,
    people: listReadFrom(reads.people),
    keys: listReadFrom(reads.keys),
  });

  const eventInput: HealthInput["events"] =
    reads.events.data !== undefined
      ? { kind: "ok", events: reads.events.data.events, error: reads.events.error }
      : reads.events.error !== null
        ? { kind: "error", error: reads.events.error }
        : { kind: "loading" };
  const health = gateHealth({
    policy,
    doctor: reads.doctor,
    events: eventInput,
    chainInvalid:
      Object.values(reads.chainInvalid).some(Boolean) ||
      Object.values(reads.hintChainInvalid).some(Boolean),
    feedUnhealthy: liveStatus === "unhealthy",
  });

  const activity = reads.events.data
    ? activityRows(
        reads.events.data.events,
        activityContext(reads.people.data, reads.keys.data),
        8,
      )
    : [];
  const kinds = policyKinds(reads.policy.data ?? null);

  return (
    <section
      className="screen overview-screen"
      data-testid={screenTestId(TEST_IDS.overview, loaded)}
      aria-labelledby="overview-title"
    >
      <PageHeader
        id="overview-title"
        title="Home"
        description="What needs you, how setup is going, and whether the gate is healthy."
        actions={
          <>
            {liveStatus ? <LiveStatus status={liveStatus} /> : null}
            <Button
              variant="secondary"
              data-testid={TEST_IDS.overviewRefreshButton}
              onClick={() => onRefresh?.()}
              disabled={reads.refreshing}
            >
              {reads.refreshing ? "Refreshing…" : "Refresh"}
            </Button>
          </>
        }
      />

      {allFailed ? (
        <ProblemBanner message={ALL_FAILED_MESSAGE} />
      ) : (
        <>
          <StaleNote stale={overviewStale(reads)} />
          {!loaded ? (
            <p
              className="status-text"
              role="status"
              data-testid={TEST_IDS.overviewLoading}
            >
              Loading Home…
            </p>
          ) : null}

          <div className="overview-grid">
            <section
              className="overview-block"
              data-testid={TEST_IDS.overviewNeeds}
              aria-labelledby="overview-needs-title"
            >
              <h3 id="overview-needs-title" className="overview-block-title">
                Needs you
              </h3>
              {countLine ? <p className="overview-count">{countLine}</p> : null}

              {reads.held.error ? <ProblemBanner message={reads.held.error} /> : null}
              {heldData && heldShown.length > 0 ? (
                <ul className="pr-list">
                  {heldShown.map((item) => {
                    const decisionId = item.decision?.decision_id ?? null;
                    const hint = heldHint(
                      decisionId ? (reads.hints[decisionId] ?? null) : null,
                      decisionId,
                      rowDenyState(item),
                    );
                    return (
                      <PRRow
                        key={`${item.owner}/${item.repo}/${item.number}`}
                        item={item}
                        href={prDetailPath(item.owner, item.repo, item.number)}
                        policy={kinds}
                        names={names}
                        hint={hint}
                      />
                    );
                  })}
                </ul>
              ) : null}
              {heldSeeAll ? (
                <p className="overview-see-all">
                  <Link to="/prs">See all</Link>
                </p>
              ) : null}

              {reads.changes.error ? <ProblemBanner message={reads.changes.error} /> : null}
              {changesData && changeItems.length > 0 ? (
                <>
                  <ul className="change-list">
                    {changeItems.slice(0, 5).map((item) => {
                      const row = changeRow({
                        summary: item,
                        session,
                        names,
                        keys,
                        admin,
                        approvals: reads.approvals[item.proposal_id] ?? null,
                      });
                      return (
                        <li key={row.id} className="change-row">
                          <div className="change-row-main">
                            <p className="change-row-sentence">{row.sentence}</p>
                            {row.quorumText ? (
                              <p className="change-row-quorum">{row.quorumText}</p>
                            ) : null}
                            {row.approvedNote ? (
                              <p className="change-row-approved">{row.approvedNote}</p>
                            ) : null}
                            {row.blockerText ? (
                              <p className="change-row-blocker">{row.blockerText}</p>
                            ) : null}
                          </div>
                          <Link
                            to={row.to}
                            className={`button button-${row.buttonVariant}`}
                          >
                            {row.buttonLabel}
                          </Link>
                        </li>
                      );
                    })}
                  </ul>
                  {hasSeeAll(changeItems.length, changesData.nextCursor !== null) ? (
                    <p className="overview-see-all">
                      <Link to="/policy">See all</Link>
                    </p>
                  ) : null}
                </>
              ) : null}

              {nothing ? (
                <div className="empty-state">
                  Nothing needs you. New holds and changes appear here.
                </div>
              ) : null}
            </section>

            <section
              className="overview-block"
              data-testid={TEST_IDS.overviewSetup}
              aria-labelledby="overview-setup-title"
            >
              <h3 id="overview-setup-title" className="overview-block-title">
                Setup
              </h3>
              {reads.policy.error ? <ProblemBanner message={reads.policy.error} /> : null}
              {setup.pending ? (
                <p className="status-text" role="status">
                  Checking setup…
                </p>
              ) : (
                <details
                  key={setup.collapsed ? "closed" : "open"}
                  className="details overview-setup"
                  open={!setup.collapsed}
                >
                  <summary className="details-summary">{setup.summary}</summary>
                  <div className="details-body">
                    <Stepper
                      steps={setup.steps.map((step) => ({
                        label: step.label,
                        state: step.state,
                        description: stepDescription(step, onCheckAgain),
                      }))}
                    />
                    <ul className="plain-list overview-optional">
                      {setup.optional.map((item) => (
                        <li key={item.key}>
                          <strong>{item.label} (optional):</strong> {item.text}
                        </li>
                      ))}
                    </ul>
                  </div>
                </details>
              )}
            </section>

            <section
              className="overview-block"
              data-testid={TEST_IDS.overviewHealth}
              aria-labelledby="overview-health-title"
            >
              <h3 id="overview-health-title" className="overview-block-title">
                Gate health
              </h3>
              {health.collapsed ? (
                <p className="overview-health-line">
                  <strong>{health.summary}</strong>
                  {health.checkedRepo ? (
                    <span className="overview-health-repo"> · {health.checkedRepo}</span>
                  ) : null}
                  {health.checkedAt ? (
                    <span className="overview-health-line-checked"> · Checked {health.checkedAt}</span>
                  ) : null}
                  {health.aiNote ? (
                    <span className="overview-health-ai"> · {health.aiNote}</span>
                  ) : null}
                </p>
              ) : (
                <ul className="plain-list overview-health-rows">
                  {health.rows.map((row) => (
                    <li
                      key={row.key}
                      className={`overview-health-row overview-tone-${row.tone}`}
                    >
                      <strong>{row.label}:</strong> <span>{row.text}</span>
                      {row.checkedAt ? (
                        <span className="overview-health-checked"> Checked {row.checkedAt}</span>
                      ) : null}
                      {row.detail ? (
                        <span className="overview-health-detail"> {row.detail}</span>
                      ) : null}
                      {row.fix ? (
                        <span className="overview-health-fix"> Fix: {row.fix}</span>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section
              className="overview-block"
              data-testid={TEST_IDS.overviewActivity}
              aria-labelledby="overview-activity-title"
            >
              <h3 id="overview-activity-title" className="overview-block-title">
                Recent activity
              </h3>
              {reads.events.error ? <ProblemBanner message={reads.events.error} /> : null}
              {reads.events.data === undefined ? (
                reads.events.error === null ? (
                  <p className="status-text" role="status">
                    Loading recent activity…
                  </p>
                ) : null
              ) : activity.length === 0 ? (
                reads.events.error === null ? (
                  <div className="empty-state">
                    {activityEmptyText(reads.events.data.head)}
                  </div>
                ) : null
              ) : (
                <ul className="activity-list">
                  {activity.map((row) => (
                    <li
                      key={row.seq}
                      className={`activity-row${row.warning ? " overview-tone-warning" : ""}`}
                    >
                      <time className="activity-time" dateTime={row.at || undefined}>
                        {row.at ? formatWhen(row.at) : ""}
                      </time>{" "}
                      <span className="activity-text">{row.text}</span>
                      {row.link ? (
                        <>
                          {" "}
                          <Link to={row.link.to}>{row.link.label}</Link>
                        </>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
              <p className="overview-audit-link">
                <Link to="/audit">Open activity log</Link>
              </p>
            </section>
          </div>
        </>
      )}
    </section>
  );
}

export interface OverviewPageProps {
  client: ApiClient;
  session: Session;
  onUnauthorized: () => void;
  now?: () => number;
}

export function OverviewPage({
  client,
  session,
  onUnauthorized,
  now,
}: OverviewPageProps) {
  const clock = now ?? (() => Date.now());
  const { reads, liveStatus, refresh, checkDoctor } = useOverview({
    client,
    onUnauthorized,
    now: clock,
  });
  return (
    <OverviewScreen
      session={session}
      reads={reads}
      liveStatus={liveStatus}
      onRefresh={() => void refresh()}
      onCheckAgain={() => void checkDoctor()}
    />
  );
}
