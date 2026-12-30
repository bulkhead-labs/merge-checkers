import type { ReactNode } from "react";
import type { ApiClient, PRSummary } from "../api/client";
import { loadPRsPage, loadPRsPages } from "../auth/flows";
import { LiveStatus } from "../components/LiveStatus";
import { PRRow } from "../components/PRRow";
import { PRTabs } from "../components/PRTabs";
import { ProblemBanner } from "../components/ProblemBanner";
import { StaleNote } from "../components/StaleNote";
import type { PolicyKinds } from "../lib/prwords";
import { usePRList } from "../lib/usePRList";
import { screenTestId, TEST_IDS } from "../testids";
import { prDetailPath } from "./Holds";

export interface PRsScreenProps {
  items: PRSummary[] | null;
  nextCursor: string | null;
  loading: boolean;
  loadingMore: boolean;
  error: string | null;
  /** The rows are from before a reread that failed. */
  stale?: boolean;
  policy?: PolicyKinds | null;
  onLoadMore?: () => void;
  onRefresh?: () => void;
  liveSlot?: ReactNode;
}

export function PRsScreen({
  items,
  nextCursor,
  loading,
  loadingMore,
  error,
  stale = false,
  policy = null,
  onLoadMore,
  onRefresh,
  liveSlot,
}: PRsScreenProps) {
  return (
    <section className="screen prs-screen" data-testid={screenTestId(TEST_IDS.prs, items !== null)} aria-labelledby="prs-title">
      <div className="screen-heading">
        <div>
          <h2 id="prs-title">Pull requests</h2>
          <p>
            All pull requests that have a gate decision, newest first, with the reason for each
            state. This list has no open or closed state and omits pull requests that have no
            decision yet.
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
      <PRTabs current="all" />
      <ProblemBanner message={error} />
      <StaleNote stale={stale} />
      {items === null ? (
        loading ? (
          <p className="status-text" role="status" data-testid={TEST_IDS.prsLoading}>
            Loading pull requests…
          </p>
        ) : null
      ) : items.length === 0 ? (
        error ? null : (
          <div className="empty-state" data-testid={TEST_IDS.prsEmpty}>
            No pull requests with a decision yet.
          </div>
        )
      ) : (
        <>
          <ul className="pr-list" data-testid={TEST_IDS.prsTable}>
            {items.map((item) => (
              <PRRow
                key={`${item.owner}/${item.repo}/${item.number}`}
                item={item}
                href={prDetailPath(item.owner, item.repo, item.number)}
                policy={policy}
              />
            ))}
          </ul>
          {nextCursor ? (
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
        </>
      )}
    </section>
  );
}

export interface PRsPageProps {
  client: ApiClient;
  onUnauthorized: () => void;
}

export function PRsPage({ client, onUnauthorized }: PRsPageProps) {
  const list = usePRList({
    client,
    loadPage: loadPRsPage,
    loadPages: loadPRsPages,
    onUnauthorized,
  });
  return (
    <PRsScreen
      items={list.items}
      nextCursor={list.nextCursor}
      loading={list.loading}
      loadingMore={list.loadingMore}
      error={list.error}
      stale={list.stale}
      policy={list.policy}
      liveSlot={<LiveStatus status={list.liveStatus} />}
      onLoadMore={() => void list.loadMore()}
      onRefresh={() => void list.load()}
    />
  );
}
