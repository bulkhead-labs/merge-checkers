import { useCallback, useEffect, useState } from "react";
import type { ApiClient, PRSummary } from "../api/client";
import { errorMessage, FlowError, loadPRsPage } from "../auth/flows";
import { CheckContext } from "../components/CheckContext";
import { Link } from "../components/Link";
import { ProblemBanner } from "../components/ProblemBanner";
import { StatusBadge } from "../components/StatusBadge";
import { TEST_IDS } from "../testids";
import { prDetailPath, shortId, shortSha } from "./Holds";

function fallbackText(value: string | null | undefined, fallback = "—"): string {
  return value && value.trim() !== "" ? value : fallback;
}

export interface PRsScreenProps {
  items: PRSummary[] | null;
  nextCursor: string | null;
  loading: boolean;
  loadingMore: boolean;
  error: string | null;
  onLoadMore?: () => void;
  onRefresh?: () => void;
}

export function PRsScreen({
  items,
  nextCursor,
  loading,
  loadingMore,
  error,
  onLoadMore,
  onRefresh,
}: PRsScreenProps) {
  return (
    <section className="screen prs-screen" data-testid={TEST_IDS.prs} aria-labelledby="prs-title">
      <div className="screen-heading">
        <div>
          <h2 id="prs-title">Pull requests with a decision</h2>
          <p>
            Pull requests that have a gate decision, newest first, with each check&apos;s verdict.
            This list has no open or closed state and omits pull requests that have no decision yet.
            Open one to read its diff, findings and release details.
          </p>
        </div>
        {onRefresh ? (
          <button
            type="button"
            className="button-secondary"
            data-testid={TEST_IDS.prsRefreshButton}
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
            Loading pull requests…
          </p>
        ) : null
      ) : items.length === 0 ? (
        <div className="empty-state" data-testid={TEST_IDS.prsEmpty}>
          No pull requests with a decision yet.
        </div>
      ) : (
        <>
          <div className="table-wrap">
            <table className="data-table" data-testid={TEST_IDS.prsTable}>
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
                {items.map((item, rowIndex) => {
                  const decision = item.decision;
                  const decisionId = fallbackText(decision?.decision_id, "");
                  const headSha = fallbackText(decision?.head_sha, "");
                  const baseSha = fallbackText(decision?.base_sha, "");
                  const verdicts = Array.isArray(decision?.verdicts) ? decision.verdicts : [];
                  const key = `${item.owner}/${item.repo}/${item.number}/${decisionId || rowIndex}`;
                  return (
                    <tr key={key}>
                      <td>
                        <Link to={prDetailPath(item.owner, item.repo, item.number)}>
                          <span className="mono">
                            {fallbackText(item.owner, "")}/{fallbackText(item.repo, "")}
                          </span>{" "}
                          #{item.number}
                        </Link>
                      </td>
                      <td>
                        <StatusBadge status={fallbackText(decision?.status, "unknown")} />
                      </td>
                      <td>
                        <StatusBadge status={fallbackText(decision?.class, "unknown")} />
                      </td>
                      <td className="mono">
                        {headSha ? shortSha(headSha) : "—"} / {baseSha ? shortSha(baseSha) : "—"}
                      </td>
                      <td>
                        <CheckContext baseRef={decision?.base_ref} baseSha={baseSha} />
                      </td>
                      <td>
                        {verdicts.length === 0 ? (
                          <span className="hint">No verdicts recorded</span>
                        ) : (
                          <span className="badge-list">
                            {verdicts.map((verdict, verdictIndex) => {
                              const check = fallbackText(verdict?.check, "unknown check");
                              const kind = fallbackText(verdict?.kind, "unknown");
                              return (
                                <StatusBadge
                                  key={`${check}-${verdictIndex}`}
                                  status={kind}
                                  label={`${check}: ${kind}`}
                                />
                              );
                            })}
                          </span>
                        )}
                      </td>
                      <td className="mono" title={decisionId}>
                        {decisionId ? shortId(decisionId) : "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {nextCursor ? (
            <p className="load-more">
              <button
                type="button"
                className="button-secondary"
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

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const page = await loadPRsPage(client);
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
      onLoadMore={() => void loadMore()}
      onRefresh={() => void load()}
    />
  );
}
