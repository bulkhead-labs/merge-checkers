import type { ReactNode } from "react";
import type { ApiClient, PRSummary } from "../api/client";
import { loadHoldsPage, loadHoldsPages } from "../auth/flows";
import { LiveStatus } from "../components/LiveStatus";
import { PRRow } from "../components/PRRow";
import { PRTabs } from "../components/PRTabs";
import { ProblemBanner } from "../components/ProblemBanner";
import { StaleNote } from "../components/StaleNote";
import type { PolicyKinds } from "../lib/prwords";
import { usePRList } from "../lib/usePRList";
import { screenTestId, TEST_IDS } from "../testids";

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
  /** The rows are from before a reread that failed. */
  stale?: boolean;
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
  stale = false,
  policy = null,
  onLoadMore,
  onRefresh,
  liveSlot,
}: HoldsScreenProps) {
  return (
    <section
      className="screen holds-screen"
      data-testid={screenTestId(TEST_IDS.holds, items !== null)}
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
      <StaleNote stale={stale} />
      {items === null ? (
        loading ? (
          <p className="status-text" role="status" data-testid={TEST_IDS.holdsLoading}>
            Loading pull requests that need a release…
          </p>
        ) : null
      ) : items.length === 0 ? (
        error ? null : (
          <div className="empty-state" data-testid={TEST_IDS.holdsEmpty}>
            Nothing needs a release. New holds appear here.
          </div>
        )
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
  const list = usePRList({
    client,
    loadPage: loadHoldsPage,
    loadPages: loadHoldsPages,
    onUnauthorized,
  });
  return (
    <HoldsScreen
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
