import type { ReactNode } from "react";
import type { ApiClient, PRSummary } from "../api/client";
import { LiveStatus } from "../components/LiveStatus";
import { PRRow } from "../components/PRRow";
import { ProblemBanner } from "../components/ProblemBanner";
import { StaleNote } from "../components/StaleNote";
import { prDetailPath } from "../lib/prpaths";
import { classifyRow, type PRClassification } from "../lib/prlist";
import type { PolicyKinds } from "../lib/prwords";
import { usePRList } from "../lib/usePRList";
import { screenTestId, TEST_IDS } from "../testids";

export interface PullRequestsScreenProps {
  items: PRSummary[] | null;
  /** Non-null while either read has another page. */
  nextCursor: string | null;
  needsCursor: string | null;
  loading: boolean;
  loadingMore: boolean;
  error: string | null;
  /** The rows are from before a reread that failed. */
  stale?: boolean;
  policy?: PolicyKinds | null;
  names?: Record<string, string> | null;
  onLoadMore?: () => void;
  onRefresh?: () => void;
  liveSlot?: ReactNode;
}

interface ClassifiedRow {
  item: PRSummary;
  cls: PRClassification;
}

function PartRows({
  rows,
  policy,
  names,
}: {
  rows: ClassifiedRow[];
  policy: PolicyKinds | null;
  names: Record<string, string> | null;
}) {
  return (
    <ul className="pr-list">
      {rows.map(({ item }) => (
        <PRRow
          key={`${item.owner}/${item.repo}/${item.number}`}
          item={item}
          href={prDetailPath(item.owner, item.repo, item.number)}
          policy={policy}
          names={names}
        />
      ))}
    </ul>
  );
}

export function PullRequestsScreen({
  items,
  nextCursor,
  needsCursor,
  loading,
  loadingMore,
  error,
  stale = false,
  policy = null,
  names = null,
  onLoadMore,
  onRefresh,
  liveSlot,
}: PullRequestsScreenProps) {
  const loaded = items !== null;
  const rows = items ?? [];
  const classified: ClassifiedRow[] = rows.map((item) => ({ item, cls: classifyRow(item) }));
  const needs = classified.filter((row) => row.cls.part === "needs");
  const waiting = classified.filter((row) => row.cls.part === "waiting");
  const decided = classified.filter((row) => row.cls.part === "decided");
  const incomplete = classified.some((row) => row.cls.incomplete);

  let needsEmpty: string | null = null;
  if (loaded && needs.length === 0 && error === null && !stale) {
    if (needsCursor !== null) {
      needsEmpty = "None in the part loaded so far. Use Load more to see the rest.";
    } else if (!incomplete) {
      needsEmpty = "Nothing needs a decision.";
    }
  }

  return (
    <section
      className="screen prs-screen"
      data-testid={screenTestId(TEST_IDS.prs, loaded)}
      aria-labelledby="prs-title"
    >
      <div className="screen-heading">
        <div>
          <h2 id="prs-title">Pull requests</h2>
          <p>
            Which pull requests need a decision and what was decided about the rest, newest
            first.
          </p>
        </div>
        <div className="screen-actions">
          {liveSlot}
          {onRefresh ? (
            <button
              type="button"
              className="button button-secondary"
              data-testid={TEST_IDS.prsRefreshButton}
              onClick={onRefresh}
              disabled={loading}
            >
              {loading ? "Refreshing…" : "Refresh"}
            </button>
          ) : null}
        </div>
      </div>
      <ProblemBanner message={error} />
      <StaleNote stale={stale && loaded} />
      {items === null ? (
        loading ? (
          <p className="status-text" role="status" data-testid={TEST_IDS.prsLoading}>
            Loading pull requests…
          </p>
        ) : null
      ) : rows.length === 0 ? (
        error === null && !stale ? (
          <div className="empty-state" data-testid={TEST_IDS.prsEmpty}>
            No pull requests with a decision yet.
          </div>
        ) : null
      ) : (
        <>
          <section
            className="pr-part"
            data-testid={TEST_IDS.prsNeeds}
            aria-labelledby="prs-needs-title"
          >
            <h3 id="prs-needs-title" className="pr-part-title">
              Needs a decision
            </h3>
            {needs.length > 0 ? (
              <PartRows rows={needs} policy={policy} names={names} />
            ) : needsEmpty ? (
              <div className="empty-state" data-testid={TEST_IDS.prsNeedsEmpty}>
                {needsEmpty}
              </div>
            ) : null}
          </section>
          {waiting.length > 0 ? (
            <section
              className="pr-part"
              data-testid={TEST_IDS.prsWaiting}
              aria-labelledby="prs-waiting-title"
            >
              <h3 id="prs-waiting-title" className="pr-part-title">
                {waiting.some((row) => row.cls.incomplete)
                  ? "Not decided yet, or unknown"
                  : "Not decided yet"}
              </h3>
              <PartRows rows={waiting} policy={policy} names={names} />
            </section>
          ) : null}
          {decided.length > 0 ? (
            <section
              className="pr-part"
              data-testid={TEST_IDS.prsDecided}
              aria-labelledby="prs-decided-title"
            >
              <h3 id="prs-decided-title" className="pr-part-title">
                Decided
              </h3>
              <PartRows rows={decided} policy={policy} names={names} />
            </section>
          ) : null}
          <p className="hint">
            The gate can&apos;t tell yet when a pull request was closed on GitHub, so a closed
            one may still be listed. A pull request isn&apos;t listed until checks were started
            for it.
          </p>
        </>
      )}
      {items !== null && nextCursor !== null ? (
        <p className="load-more">
          <button
            type="button"
            className="button button-secondary"
            data-testid={TEST_IDS.prsLoadMoreButton}
            onClick={onLoadMore}
            disabled={loadingMore}
          >
            {loadingMore ? "Loading more…" : "Load more"}
          </button>
        </p>
      ) : null}
    </section>
  );
}

export interface PullRequestsPageProps {
  client: ApiClient;
  onUnauthorized: () => void;
}

export function PullRequestsPage({ client, onUnauthorized }: PullRequestsPageProps) {
  const list = usePRList({ client, onUnauthorized });
  return (
    <PullRequestsScreen
      items={list.items}
      nextCursor={list.nextCursor}
      needsCursor={list.needsCursor}
      loading={list.loading}
      loadingMore={list.loadingMore}
      error={list.error}
      stale={list.stale}
      policy={list.policy}
      names={list.names}
      liveSlot={<LiveStatus status={list.liveStatus} />}
      onLoadMore={() => void list.loadMore()}
      onRefresh={() => void list.load()}
    />
  );
}
