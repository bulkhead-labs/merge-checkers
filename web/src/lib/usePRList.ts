import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiClient, PRSummary } from "../api/client";
import {
  FlowError,
  gateErrorMessage,
  loadHoldsPage,
  loadHoldsPages,
  loadPolicy,
  loadPRsPage,
  loadPRsPages,
} from "../auth/flows";
import { policyKinds, type PolicyKinds } from "./prwords";
import { LIVE_REQUEST_TIMEOUT_MS, useEvents, type LiveFeedStatus } from "./useEvents";
import { usePeopleNames } from "./usePeopleNames";

/** How many already loaded pages a live refetch reloads. */
export const LIVE_PAGES_MAX = 4;

export interface PRListOptions {
  client: ApiClient;
  onUnauthorized: () => void;
}

export interface PRList {
  items: PRSummary[] | null;
  /** Non-null while either read has another page. */
  nextCursor: string | null;
  /** The needs-release read's cursor, for the empty Needs part. */
  needsCursor: string | null;
  loading: boolean;
  loadingMore: boolean;
  /** The last failed read; it stays until a retry of that read succeeds. */
  error: string | null;
  /** The last reread of the rows failed, so they may be out of date. */
  stale: boolean;
  policy: PolicyKinds | null;
  names: Record<string, string> | null;
  liveStatus: LiveFeedStatus;
  load: () => Promise<void>;
  loadMore: () => Promise<void>;
}

function rowKey(item: PRSummary): string {
  return `${item.owner}/${item.repo}/${item.number}`;
}

function openedSeq(item: PRSummary): number {
  const seq = item?.decision?.opened_seq;
  return typeof seq === "number" && Number.isFinite(seq) ? seq : 0;
}

/**
 * Adds a page, replacing a pull request that is already listed with its newer
 * row, and keeps the list newest first by opened_seq. Read all first, then
 * needs_release, so the needs row wins when both carry one.
 */
export function appendPage(shown: PRSummary[], page: PRSummary[]): PRSummary[] {
  const rows = new Map<string, PRSummary>();
  for (const item of shown) {
    rows.set(rowKey(item), item);
  }
  for (const item of page) {
    rows.set(rowKey(item), item);
  }
  return [...rows.values()].sort((a, b) => openedSeq(b) - openedSeq(a));
}

/** Joins the two reads of one answer: the needs_release row wins on a match. */
export function joinReads(all: PRSummary[], needs: PRSummary[]): PRSummary[] {
  return appendPage(appendPage([], all), needs);
}

/**
 * State for the one pull request list at /prs. One load is two reads, in
 * order: GET /v1/prs then GET /v1/prs?status=needs_release. Together they are
 * one answer: if either fails, nothing on screen changes. Every request takes
 * a number and only the newest may change the list, so a live refetch can't
 * undo a Refresh or Load more that overlaps it; the live refetch then runs
 * again when they settle.
 */
export function usePRList({ client, onUnauthorized }: PRListOptions): PRList {
  const [items, setItems] = useState<PRSummary[] | null>(null);
  const [allCursor, setAllCursor] = useState<string | null>(null);
  const [needsCursor, setNeedsCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [moreError, setMoreError] = useState<string | null>(null);
  const [stale, setStale] = useState(false);
  const [policy, setPolicy] = useState<PolicyKinds | null>(null);
  const { names, refreshNames } = usePeopleNames(client);
  const pagesRef = useRef(1);
  const seqRef = useRef(0);
  const busyRef = useRef(false);
  const missedRef = useRef(false);
  const quietRef = useRef<() => Promise<void>>(async () => undefined);
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);

  // A failed policy load keeps the kinds already known, and never holds up the rows.
  const readPolicy = useCallback(async (from: ApiClient, seq: number) => {
    try {
      const view = await loadPolicy(from);
      if (seq === seqRef.current) {
        setPolicy(policyKinds(view));
      }
    } catch {
      // Keep the kinds already known.
    }
  }, []);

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
    refreshNames();
    void readPolicy(client, seq);
    try {
      const all = await loadPRsPage(client);
      if (seq !== seqRef.current) {
        return;
      }
      const needs = await loadHoldsPage(client);
      if (seq !== seqRef.current) {
        return;
      }
      pagesRef.current = 1;
      setItems(joinReads(all.items, needs.items));
      setAllCursor(all.nextCursor);
      setNeedsCursor(needs.nextCursor);
      setError(null);
      setMoreError(null);
      setStale(false);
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
  }, [client, onUnauthorized, readPolicy, refreshNames, settle]);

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
    refreshNames();
    void readPolicy(liveClient, seq);
    try {
      const all = await loadPRsPages(liveClient, pages);
      if (seq !== seqRef.current) {
        // A Refresh or Load more started meanwhile: refetch after it.
        await quietRef.current();
        return;
      }
      const needs = await loadHoldsPages(liveClient, pages);
      if (seq !== seqRef.current) {
        // A Refresh or Load more started meanwhile: refetch after it.
        await quietRef.current();
        return;
      }
      pagesRef.current = pages;
      setItems(joinReads(all.items, needs.items));
      setAllCursor(all.nextCursor);
      setNeedsCursor(needs.nextCursor);
      setError(null);
      setMoreError(null);
      setStale(false);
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
    eventTypes: [
      "decision.*",
      "verdict.recorded",
      "release.recorded",
      "deny.recorded",
      "policy.version",
      "pr.input",
      "pr.snapshot",
    ],
    onRefresh: () => quietRef.current(),
  });

  const loadMore = useCallback(async () => {
    if (busyRef.current || (allCursor === null && needsCursor === null)) {
      return;
    }
    const seq = ++seqRef.current;
    busyRef.current = true;
    setLoadingMore(true);
    try {
      let allPage: PRSummary[] | null = null;
      let needsPage: PRSummary[] | null = null;
      let nextAll = allCursor;
      let nextNeeds = needsCursor;
      if (allCursor !== null) {
        const page = await loadPRsPage(client, allCursor);
        if (seq !== seqRef.current) {
          return;
        }
        allPage = page.items;
        nextAll = page.nextCursor;
      }
      if (needsCursor !== null) {
        const page = await loadHoldsPage(client, needsCursor);
        needsPage = page.items;
        nextNeeds = page.nextCursor;
      }
      if (seq !== seqRef.current) {
        return;
      }
      pagesRef.current += 1;
      setItems((prev) => {
        let rows = prev ?? [];
        if (allPage) {
          rows = appendPage(rows, allPage);
        }
        if (needsPage) {
          rows = appendPage(rows, needsPage);
        }
        return rows;
      });
      setAllCursor(nextAll);
      setNeedsCursor(nextNeeds);
      setMoreError(null);
    } catch (err) {
      if (seq !== seqRef.current) {
        return;
      }
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      // Both pages are dropped; the cursors stay so pressing again works.
      setMoreError(gateErrorMessage(err));
    } finally {
      if (seq === seqRef.current) {
        settle();
      }
    }
  }, [allCursor, client, needsCursor, onUnauthorized, settle]);

  return {
    items,
    nextCursor: allCursor ?? needsCursor,
    needsCursor,
    loading,
    loadingMore,
    error: error ?? moreError,
    stale: stale && items !== null,
    policy,
    names,
    liveStatus,
    load,
    loadMore,
  };
}
