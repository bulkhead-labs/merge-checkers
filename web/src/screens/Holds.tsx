import { useCallback, useEffect, useState } from "react";
import type { ApiClient, PRSummary } from "../api/client";
import { errorMessage, FlowError, loadHoldsPage } from "../auth/flows";
import { CheckContext } from "../components/CheckContext";
import { Link } from "../components/Link";
import { ProblemBanner } from "../components/ProblemBanner";
import { StatusBadge } from "../components/StatusBadge";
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
  onLoadMore?: () => void;
  onRefresh?: () => void;
}

export function HoldsScreen({
  items,
  nextCursor,
  loading,
  loadingMore,
  error,
  onLoadMore,
  onRefresh,
}: HoldsScreenProps) {
  return (
    <section className="screen holds-screen" aria-labelledby="holds-title">
      <div className="screen-heading">
        <div>
          <h2 id="holds-title">Holds</h2>
          <p>Pull requests held by the gate, newest first. Open one to read its diff and findings, then release it with keys.</p>
        </div>
        {onRefresh ? (
          <button
            type="button"
            className="button-secondary"
            onClick={onRefresh}
            disabled={loading}
          >
            {loading ? "Refreshing…" : "Refresh"}
          </button>
        ) : null}
      </div>
      <ProblemBanner message={error} />
      {items === null ? (
        loading ? (
          <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
            Loading held pull requests…
          </p>
        ) : null
      ) : items.length === 0 ? (
        <div className="empty-state" data-testid={TEST_IDS.emptyState}>
          No held PRs.
        </div>
      ) : (
        <>
          <div className="table-wrap">
            <table className="data-table" data-testid={TEST_IDS.holdsTable}>
              <thead>
                <tr>
                  <th scope="col">Pull request</th>
                  <th scope="col">Status</th>
                  <th scope="col">Class</th>
                  <th scope="col">Head / Base</th>
                  <th scope="col">GitHub check</th>
                  <th scope="col">Verdicts</th>
                  <th scope="col">Decision</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={`${item.owner}/${item.repo}/${item.number}/${item.decision.decision_id}`}>
                    <td>
                      <Link to={prDetailPath(item.owner, item.repo, item.number)}>
                        <span className="mono">{item.repo}</span> #{item.number}
                      </Link>
                    </td>
                    <td>
                      <StatusBadge status={item.decision.status} />
                    </td>
                    <td>
                      <StatusBadge status={item.decision.class} />
                    </td>
                    <td className="mono">
                      {shortSha(item.decision.head_sha)} / {shortSha(item.decision.base_sha)}
                    </td>
                    <td>
                      <CheckContext baseRef={item.decision.base_ref} baseSha={item.decision.base_sha} />
                    </td>
                    <td>
                      <span className="badge-list">
                        {item.decision.verdicts.map((verdict) => (
                          <StatusBadge
                            key={verdict.check}
                            status={verdict.kind}
                            label={`${verdict.check}: ${verdict.kind}`}
                          />
                        ))}
                      </span>
                    </td>
                    <td className="mono" title={item.decision.decision_id}>
                      {shortId(item.decision.decision_id)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {nextCursor ? (
            <p className="load-more">
              <button
                type="button"
                className="button-secondary"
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

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const page = await loadHoldsPage(client);
      setItems(page.items);
      setNextCursor(page.nextCursor);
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
      const page = await loadHoldsPage(client, nextCursor);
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
    <HoldsScreen
      items={items}
      nextCursor={nextCursor}
      loading={loading}
      loadingMore={loadingMore}
      error={error}
      onLoadMore={() => void loadMore()}
      onRefresh={() => void load()}
    />
  );
}
