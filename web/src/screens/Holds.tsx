import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { ApiClient, PRSummary } from "../api/client";
import {
  FlowError,
  gateErrorMessage,
  loadHoldsPage,
  loadHoldsPages,
  loadPolicy,
} from "../auth/flows";
import { LiveStatus } from "../components/LiveStatus";
import { PRRow } from "../components/PRRow";
import { PRTabs } from "../components/PRTabs";
import { ProblemBanner } from "../components/ProblemBanner";
import { policyKinds, type PolicyKinds } from "../lib/prwords";
import { useEvents } from "../lib/useEvents";
import { TEST_IDS } from "../testids";

export function shortSha(sha: string): string {
  return sha.length > 7 ? sha.slice(0, 7) : sha;
}

export function shortId(id: string): string {
  return id.length > 12 ? id.slice(0, 12) : id;
}

export function prDetailPath(owner: string, repo: string, number: number): string {
  return `/prs/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${number}`;
}

export interface HoldsScreenProps {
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

export function HoldsScreen({
  items,
  nextCursor,
  loading,
  loadingMore,
  error,
  policy = null,
  onLoadMore,
  onRefresh,
  liveSlot,
}: HoldsScreenProps) {
  return (
    <section
      className="screen holds-screen"
      data-testid={TEST_IDS.holds}
      aria-labelledby="holds-title"
    >
      <div className="screen-heading">
        <div>
          <h2 id="holds-title">Pull requests</h2>
          <p>
            Pull requests that need a release, newest first. Open one to read its diff and
            findings, then release it with keys.
          </p>
        </div>
        <div className="screen-actions">
          {liveSlot}
          {onRefresh ? (
            <button
              type="button"
              className="button button-secondary"
              onClick={onRefresh}
              disabled={loading}
            >
              {loading ? "Refreshing…" : "Refresh"}
            </button>
          ) : null}
        </div>
      </div>
      <PRTabs current="needs-release" />
      <ProblemBanner message={error} />
      {items === null ? (
        loading ? (
          <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
            Loading pull requests that need a release…
          </p>
        ) : null
      ) : items.length === 0 ? (
        <div className="empty-state" data-testid={TEST_IDS.holdsEmpty}>
          Nothing needs a release. New holds appear here.
        </div>
      ) : (
        <>
          <ul className="pr-list" data-testid={TEST_IDS.holdsTable}>
            {items.map((item) => (
              <PRRow
                key={`${item.owner}/${item.repo}/${item.number}`}
                item={item}
                href={prDetailPath(item.owner, item.repo, item.number)}
                policy={policy}
              />
            ))}
          </ul>
          <p className="hint">
            The gate doesn&apos;t record when a pull request is closed, so closed ones can stay here.
          </p>
          {nextCursor ? (
            <p className="load-more">
              <button
                type="button"
                className="button button-secondary"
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

export interface HoldsPageProps {
  client: ApiClient;
  onUnauthorized: () => void;
}

export function HoldsPage({ client, onUnauthorized }: HoldsPageProps) {
  const [items, setItems] = useState<PRSummary[] | null>(null);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [policy, setPolicy] = useState<PolicyKinds | null>(null);
  const [loadedPages, setLoadedPages] = useState(1);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [page, view] = await Promise.all([
        loadHoldsPage(client),
        loadPolicy(client).catch(() => null),
      ]);
      setItems(page.items);
      setNextCursor(page.nextCursor);
      setPolicy(policyKinds(view));
      setLoadedPages(1);
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setError(gateErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [client, onUnauthorized]);

  useEffect(() => {
    void load();
  }, [load]);

  const quietRefresh = useCallback(async () => {
    try {
      const [page, view] = await Promise.all([
        loadHoldsPages(client, loadedPages),
        loadPolicy(client).catch(() => null),
      ]);
      setItems(page.items);
      setNextCursor(page.nextCursor);
      setPolicy(policyKinds(view));
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
      }
      // Keep the old data on a quiet refresh failure.
    }
  }, [client, loadedPages, onUnauthorized]);

  const liveStatus = useEvents({
    client,
    eventTypes: ["decision.*", "verdict.recorded", "release.recorded", "policy.version", "pr.input"],
    onRefresh: quietRefresh,
  });

  const loadMore = useCallback(async () => {
    if (!nextCursor || loadingMore) {
      return;
    }
    setLoadingMore(true);
    setError(null);
    try {
      const page = await loadHoldsPage(client, nextCursor);
      setItems((prev) => (prev ? [...prev, ...page.items] : page.items));
      setNextCursor(page.nextCursor);
      setLoadedPages((prev) => prev + 1);
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setError(gateErrorMessage(err));
    } finally {
      setLoadingMore(false);
    }
  }, [client, nextCursor, loadingMore, onUnauthorized]);

  return (
    <HoldsScreen
      items={items}
      nextCursor={nextCursor}
      loading={loading}
      loadingMore={loadingMore}
      error={error}
      policy={policy}
      liveSlot={<LiveStatus status={liveStatus} />}
      onLoadMore={() => void loadMore()}
      onRefresh={() => void load()}
    />
  );
}
