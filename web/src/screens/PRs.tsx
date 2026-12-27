import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { ApiClient, PRSummary } from "../api/client";
import { errorMessage, FlowError, loadPRsPage, loadPolicy } from "../auth/flows";
import { PRRow } from "../components/PRRow";
import { PRTabs } from "../components/PRTabs";
import { ProblemBanner } from "../components/ProblemBanner";
import { policyKinds, type PolicyKinds } from "../lib/prwords";
import { TEST_IDS } from "../testids";
import { prDetailPath } from "./Holds";

export interface PRsScreenProps {
  items: PRSummary[] | null;
  nextCursor: string | null;
  loading: boolean;
  loadingMore: boolean;
  error: string | null;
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
  policy = null,
  onLoadMore,
  onRefresh,
  liveSlot,
}: PRsScreenProps) {
  return (
    <section className="screen prs-screen" data-testid={TEST_IDS.prs} aria-labelledby="prs-title">
      <div className="screen-heading">
        <div>
          <h2 id="prs-title">Pull requests</h2>
          <p>
            All pull requests that have a gate decision, newest first, with each check&apos;s
            verdict. This list has no open or closed state and omits pull requests that have no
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
      {items === null ? (
        loading ? (
          <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
            Loading pull requests…
          </p>
        ) : null
      ) : items.length === 0 ? (
        <div className="empty-state" data-testid={TEST_IDS.prsEmpty}>
          No pull requests with a decision yet.
        </div>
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
  const [items, setItems] = useState<PRSummary[] | null>(null);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [policy, setPolicy] = useState<PolicyKinds | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [page, view] = await Promise.all([
        loadPRsPage(client),
        loadPolicy(client).catch(() => null),
      ]);
      setItems(page.items);
      setNextCursor(page.nextCursor);
      setPolicy(policyKinds(view));
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [client, onUnauthorized]);

  useEffect(() => {
    void load();
  }, [load]);

  const loadMore = useCallback(async () => {
    if (!nextCursor || loadingMore) {
      return;
    }
    setLoadingMore(true);
    setError(null);
    try {
      const page = await loadPRsPage(client, nextCursor);
      setItems((prev) => (prev ? [...prev, ...page.items] : page.items));
      setNextCursor(page.nextCursor);
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setError(errorMessage(err));
    } finally {
      setLoadingMore(false);
    }
  }, [client, nextCursor, loadingMore, onUnauthorized]);

  return (
    <PRsScreen
      items={items}
      nextCursor={nextCursor}
      loading={loading}
      loadingMore={loadingMore}
      error={error}
      policy={policy}
      onLoadMore={() => void loadMore()}
      onRefresh={() => void load()}
    />
  );
}
