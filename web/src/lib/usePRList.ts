import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiClient, PRSummary } from "../api/client";
import { FlowError, gateErrorMessage, loadPolicy, type PRsPageResult } from "../auth/flows";
import { policyKinds, type PolicyKinds } from "./prwords";
import { LIVE_REQUEST_TIMEOUT_MS, useEvents, type LiveFeedStatus } from "./useEvents";

/** How many already loaded pages a live refetch reloads. */
export const LIVE_PAGES_MAX = 4;

export interface PRListOptions {
  client: ApiClient;
  loadPage: (client: ApiClient, cursor?: string) => Promise<PRsPageResult>;
  loadPages: (client: ApiClient, pages: number) => Promise<PRsPageResult>;
  onUnauthorized: () => void;
}

export interface PRList {
  items: PRSummary[] | null;
  nextCursor: string | null;
  loading: boolean;
  loadingMore: boolean;
  /** The last failed read; it stays until a retry of that read succeeds. */
  error: string | null;
  /** The last reread of the rows failed, so they may be out of date. */
  stale: boolean;
  policy: PolicyKinds | null;
  liveStatus: LiveFeedStatus;
  load: () => Promise<void>;
  loadMore: () => Promise<void>;
}

function rowKey(item: PRSummary): string {
  return `${item.owner}/${item.repo}/${item.number}`;
}

/** Adds a page, skipping pull requests that moved and are already listed. */
export function appendPage(shown: PRSummary[], page: PRSummary[]): PRSummary[] {
  const seen = new Set(shown.map(rowKey));
  return [...shown, ...page.filter((item) => !seen.has(rowKey(item)))];
}

/**
 * State for /holds and /prs. Every request takes a number and only the newest
 * may change the list, so a live refetch can't undo a Refresh or Load more
 * that overlaps it; the live refetch then runs again when they settle.
 */
export function usePRList({ client, loadPage, loadPages, onUnauthorized }: PRListOptions): PRList {
  const [items, setItems] = useState<PRSummary[] | null>(null);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [moreError, setMoreError] = useState<string | null>(null);
  const [stale, setStale] = useState(false);
  const [policy, setPolicy] = useState<PolicyKinds | null>(null);
  const pagesRef = useRef(1);
  const seqRef = useRef(0);
  const busyRef = useRef(false);
  const missedRef = useRef(false);
  const quietRef = useRef<() => Promise<void>>(async () => undefined);

  // A failed policy load (undefined) keeps the kinds already known.
  const readPolicy = useCallback(async (from: ApiClient) => {
    try {
      return await loadPolicy(from);
    } catch {
      return undefined;
    }
  }, []);
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);

  const settle = useCallback(() => {
    busyRef.current = false;
    setLoading(false);
    setLoadingMore(false);
    if (missedRef.current) {
      missedRef.current = false;
      void quietRef.current();
    }
  }, []);

  const load = useCallback(async () => {
    const seq = ++seqRef.current;
    busyRef.current = true;
    setLoading(true);
    setLoadingMore(false);
    try {
      const [page, view] = await Promise.all([loadPage(client), readPolicy(client)]);
      if (seq !== seqRef.current) {
        return;
      }
      pagesRef.current = 1;
      setItems(page.items);
      setNextCursor(page.nextCursor);
      setError(null);
      setMoreError(null);
      setStale(false);
      if (view !== undefined) {
        setPolicy(policyKinds(view));
      }
    } catch (err) {
      if (seq !== seqRef.current) {
        return;
      }
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setError(gateErrorMessage(err));
      setStale(true);
    } finally {
      if (seq === seqRef.current) {
        settle();
      }
    }
  }, [client, loadPage, onUnauthorized, readPolicy, settle]);

  useEffect(() => {
    void load();
  }, [load]);

  quietRef.current = async () => {
    if (busyRef.current) {
      missedRef.current = true;
      return;
    }
    const seq = ++seqRef.current;
    const pages = Math.min(pagesRef.current, LIVE_PAGES_MAX);
    try {
      const [page, view] = await Promise.all([loadPages(liveClient, pages), readPolicy(liveClient)]);
      if (seq !== seqRef.current) {
        // A Refresh or Load more started meanwhile: refetch after it.
        await quietRef.current();
        return;
      }
      pagesRef.current = pages;
      setItems(page.items);
      setNextCursor(page.nextCursor);
      setError(null);
      setMoreError(null);
      setStale(false);
      if (view !== undefined) {
        setPolicy(policyKinds(view));
      }
    } catch (err) {
      if (seq !== seqRef.current) {
        // Load more doesn't reread the rows, so this failure would go unsaid.
        await quietRef.current();
        return;
      }
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      // Keep the old rows, and say that they are old.
      setStale(true);
    }
  };

  const liveStatus = useEvents({
    client,
    eventTypes: ["decision.*", "verdict.recorded", "release.recorded", "deny.recorded", "policy.version", "pr.input"],
    onRefresh: () => quietRef.current(),
  });

  const loadMore = useCallback(async () => {
    if (!nextCursor || busyRef.current) {
      return;
    }
    const seq = ++seqRef.current;
    busyRef.current = true;
    setLoadingMore(true);
    try {
      const page = await loadPage(client, nextCursor);
      if (seq !== seqRef.current) {
        return;
      }
      pagesRef.current += 1;
      setItems((prev) => (prev ? appendPage(prev, page.items) : page.items));
      setNextCursor(page.nextCursor);
      setMoreError(null);
    } catch (err) {
      if (seq !== seqRef.current) {
        return;
      }
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setMoreError(gateErrorMessage(err));
    } finally {
      if (seq === seqRef.current) {
        settle();
      }
    }
  }, [client, loadPage, nextCursor, onUnauthorized, settle]);

  return {
    items,
    nextCursor,
    loading,
    loadingMore,
    error: error ?? moreError,
    stale: stale && items !== null,
    policy,
    liveStatus,
    load,
    loadMore,
  };
}
