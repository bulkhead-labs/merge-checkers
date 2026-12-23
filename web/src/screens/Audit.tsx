import { useCallback, useEffect, useState } from "react";
import type { ApiClient, EventRecord } from "../api/client";
import { errorMessage, FlowError, loadEventsPage } from "../auth/flows";
import { ProblemBanner } from "../components/ProblemBanner";
import { TextBlock } from "../components/TextBlock";
import { TEST_IDS } from "../testids";
import { shortId } from "./Holds";

export const AUDIT_PAGE_SIZE = 100;
export const PAYLOAD_DISPLAY_LIMIT = 8 * 1024;

export const CHAIN_INVALID_MESSAGE =
  "Chain verification failed (chain_invalid): the server rejected the event page against the hash chain, so none of its rows were shown or appended. Full-log verification: mc audit verify.";

export interface EventPageQuery {
  after: number;
  limit: number;
}

/** Newest page query after probing the head: the last 100 events or fewer. */
export function initialPageQuery(head: number): EventPageQuery {
  const safeHead = Number.isFinite(head) && head > 0 ? Math.floor(head) : 0;
  return { after: Math.max(safeHead - AUDIT_PAGE_SIZE, 0), limit: AUDIT_PAGE_SIZE };
}

/** Query for up to 100 events immediately before firstSeq, or null at seq 1. */
export function olderPageQuery(firstSeq: number): EventPageQuery | null {
  if (!Number.isFinite(firstSeq) || firstSeq <= 1) {
    return null;
  }
  const first = Math.floor(firstSeq);
  const limit = Math.min(AUDIT_PAGE_SIZE, first - 1);
  return { after: first - 1 - limit, limit };
}

/** Query for events after the loaded lastSeq, to check for new events. */
export function newerPageQuery(lastSeq: number): EventPageQuery {
  const last = Number.isFinite(lastSeq) && lastSeq > 0 ? Math.floor(lastSeq) : 0;
  return { after: last, limit: AUDIT_PAGE_SIZE };
}

/** Merges pages by seq, deduplicated, ascending by seq. */
export function mergeEvents(
  existing: readonly EventRecord[],
  incoming: readonly EventRecord[],
): EventRecord[] {
  const bySeq = new Map<number, EventRecord>();
  for (const event of existing) {
    if (event && typeof event.seq === "number" && Number.isFinite(event.seq)) {
      bySeq.set(event.seq, event);
    }
  }
  for (const event of incoming) {
    if (event && typeof event.seq === "number" && Number.isFinite(event.seq)) {
      bySeq.set(event.seq, event);
    }
  }
  return [...bySeq.values()].sort((a, b) => a.seq - b.seq);
}

export function minEventSeq(events: readonly EventRecord[]): number | null {
  let min: number | null = null;
  for (const event of events) {
    if (event && typeof event.seq === "number" && Number.isFinite(event.seq)) {
      min = min === null ? event.seq : Math.min(min, event.seq);
    }
  }
  return min;
}

export function maxEventSeq(events: readonly EventRecord[]): number | null {
  let max: number | null = null;
  for (const event of events) {
    if (event && typeof event.seq === "number" && Number.isFinite(event.seq)) {
      max = max === null ? event.seq : Math.max(max, event.seq);
    }
  }
  return max;
}

export type ChainStatusKind = "full" | "partial" | "empty";

export interface ChainStatus {
  kind: ChainStatusKind;
  text: string;
}

/**
 * Honest chain indicator for the loaded rows only. "full" requires the loaded
 * rows to be exactly contiguous seq 1..head; otherwise it says the shown rows
 * were server-verified and points at mc audit verify for the full-log check.
 */
export function auditChainStatus(
  events: readonly EventRecord[],
  head: number,
): ChainStatus {
  if (events.length === 0) {
    if (head === 0) {
      return {
        kind: "empty",
        text: "No events recorded yet; nothing to verify (head #0).",
      };
    }
    return {
      kind: "partial",
      text: `No rows loaded of head #${head}; full-log verification: mc audit verify`,
    };
  }
  const seqs = [...new Set(events.map((event) => event.seq))].sort((a, b) => a - b);
  const first = seqs[0]!;
  const last = seqs[seqs.length - 1]!;
  const contiguousFull =
    Number.isFinite(head) &&
    head > 0 &&
    seqs.length === head &&
    first === 1 &&
    last === head &&
    seqs.every((seq, index) => seq === index + 1);
  if (contiguousFull) {
    return {
      kind: "full",
      text: `Full log loaded; every row verified against the hash chain (head #${head})`,
    };
  }
  return {
    kind: "partial",
    text: `Rows shown verified by the server against the hash chain (seq ${first}–${last} of head #${head}); full-log verification: mc audit verify`,
  };
}

export interface PayloadDisplay {
  text: string;
  truncated: boolean;
}

/** Pretty-prints a payload as text, bounded to PAYLOAD_DISPLAY_LIMIT chars. */
export function formatEventPayload(payload: unknown): PayloadDisplay {
  if (payload === undefined || payload === null) {
    return { text: "—", truncated: false };
  }
  let raw: string;
  try {
    const json = JSON.stringify(payload, null, 2);
    raw = typeof json === "string" ? json : String(payload);
  } catch {
    raw = String(payload);
  }
  if (raw.length > PAYLOAD_DISPLAY_LIMIT) {
    return {
      text: `${raw.slice(0, PAYLOAD_DISPLAY_LIMIT)}\n… [truncated for display]`,
      truncated: true,
    };
  }
  return { text: raw, truncated: false };
}

function fallbackText(value: string | null | undefined, fallback = "—"): string {
  return value && value.trim() !== "" ? value : fallback;
}

export interface AuditScreenProps {
  events: EventRecord[] | null;
  head: number;
  loading: boolean;
  loadingOlder: boolean;
  loadingNewer: boolean;
  error: string | null;
  chainError: string | null;
  onRefresh?: () => void;
  onLoadOlder?: () => void;
  onLoadNewer?: () => void;
}

export function AuditScreen({
  events,
  head,
  loading,
  loadingOlder,
  loadingNewer,
  error,
  chainError,
  onRefresh,
  onLoadOlder,
  onLoadNewer,
}: AuditScreenProps) {
  const busy = loading || loadingOlder || loadingNewer;
  const display = events ? [...events].sort((a, b) => b.seq - a.seq) : null;
  const firstSeq = events ? minEventSeq(events) : null;
  const canLoadOlder = firstSeq !== null && firstSeq > 1;
  const canLoadNewer = events !== null && events.length > 0 && head > 0;
  const chain = events ? auditChainStatus(events, head) : null;

  return (
    <section className="screen audit-screen" data-testid={TEST_IDS.audit} aria-labelledby="audit-title">
      <div className="screen-heading">
        <div>
          <h2 id="audit-title">Audit</h2>
          <p>
            The event log, newest first, read-only. Each page shown here is checked by the server
            against the hash chain before it is returned. Check for new events or Refresh to load
            again; full-log verification is the mc audit verify command.
          </p>
        </div>
        {onRefresh ? (
          <button
            type="button"
            className="button-secondary"
            data-testid={TEST_IDS.auditRefreshButton}
            onClick={onRefresh}
            disabled={busy}
          >
            {loading ? "Refreshing…" : "Refresh"}
          </button>
        ) : null}
      </div>

      <ProblemBanner message={error} />

      {chainError ? (
        <div className="problem-banner" role="alert" data-testid={TEST_IDS.auditChainStatus}>
          {chainError}
        </div>
      ) : chain ? (
        <p
          className={chain.kind === "full" ? "status-text chain-status" : "hint chain-status"}
          role="status"
          data-testid={TEST_IDS.auditChainStatus}
        >
          {chain.text}
        </p>
      ) : null}

      {events === null ? (
        loading ? (
          <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
            Loading event log…
          </p>
        ) : null
      ) : events.length === 0 ? (
        <div className="empty-state" data-testid={TEST_IDS.auditEmpty}>
          No events recorded yet.
        </div>
      ) : (
        <>
          <div className="table-wrap">
            <table className="data-table" data-testid={TEST_IDS.auditTable}>
              <thead>
                <tr>
                  <th scope="col">Seq</th>
                  <th scope="col">At</th>
                  <th scope="col">Type</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Subject</th>
                  <th scope="col">Writer</th>
                  <th scope="col">Hash</th>
                  <th scope="col">Payload</th>
                </tr>
              </thead>
              <tbody>
                {(display ?? []).map((event, rowIndex) => {
                  const seq =
                    typeof event.seq === "number" && Number.isFinite(event.seq)
                      ? String(event.seq)
                      : "—";
                  const hash = fallbackText(event.hash);
                  const prevHash = fallbackText(event.prev_hash);
                  const payload = formatEventPayload(event.payload);
                  const title =
                    hash !== "—" ? `hash ${hash}\nprev_hash ${prevHash}` : undefined;
                  return (
                    <tr key={`${seq}-${hash}-${rowIndex}`}>
                      <td className="mono">{seq}</td>
                      <td className="mono">{fallbackText(event.at)}</td>
                      <td>{fallbackText(event.type)}</td>
                      <td>{fallbackText(event.actor)}</td>
                      <td className="break-all">{fallbackText(event.subject)}</td>
                      <td className="mono">{fallbackText(event.writer)}</td>
                      <td className="mono">
                        <span title={title}>{hash === "—" ? "—" : shortId(hash)}</span>
                        <details className="row-details">
                          <summary>Hashes</summary>
                          <div className="break-all">hash: {hash}</div>
                          <div className="break-all">prev_hash: {prevHash}</div>
                        </details>
                      </td>
                      <td>
                        <details className="event-payload">
                          <summary>Payload</summary>
                          <TextBlock text={payload.text} />
                        </details>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="audit-controls">
            {canLoadOlder && onLoadOlder ? (
              <button
                type="button"
                className="button-secondary"
                data-testid={TEST_IDS.auditLoadOlderButton}
                onClick={onLoadOlder}
                disabled={busy}
              >
                {loadingOlder ? "Loading older…" : "Load older"}
              </button>
            ) : null}
            {canLoadNewer && onLoadNewer ? (
              <button
                type="button"
                className="button-secondary"
                data-testid={TEST_IDS.auditLoadNewerButton}
                onClick={onLoadNewer}
                disabled={busy}
              >
                {loadingNewer ? "Checking for new events…" : "Check for new events"}
              </button>
            ) : null}
          </div>
        </>
      )}
    </section>
  );
}

export interface AuditPageProps {
  client: ApiClient;
  onUnauthorized: () => void;
}

export function AuditPage({ client, onUnauthorized }: AuditPageProps) {
  const [events, setEvents] = useState<EventRecord[] | null>(null);
  const [head, setHead] = useState(0);
  const [loading, setLoading] = useState(true);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [loadingNewer, setLoadingNewer] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [chainError, setChainError] = useState<string | null>(null);

  const handleFailure = useCallback(
    (err: unknown) => {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      if (err instanceof FlowError && err.code === "chain_invalid") {
        setChainError(CHAIN_INVALID_MESSAGE);
        return;
      }
      setError(errorMessage(err));
    },
    [onUnauthorized],
  );

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    setChainError(null);
    try {
      const probe = await loadEventsPage(client, 0, 1);
      const query = initialPageQuery(probe.head);
      const page = await loadEventsPage(client, query.after, query.limit);
      setEvents((prev) => mergeEvents(prev ?? [], page.events));
      setHead((prev) => Math.max(prev, probe.head, page.head));
    } catch (err) {
      handleFailure(err);
    } finally {
      setLoading(false);
    }
  }, [client, handleFailure]);

  useEffect(() => {
    void load();
  }, [load]);

  const loadOlder = useCallback(async () => {
    if (loading || loadingOlder || loadingNewer || events === null) {
      return;
    }
    const first = minEventSeq(events);
    const query = first === null ? null : olderPageQuery(first);
    if (!query) {
      return;
    }
    setLoadingOlder(true);
    setError(null);
    setChainError(null);
    try {
      const page = await loadEventsPage(client, query.after, query.limit);
      setEvents((prev) => mergeEvents(prev ?? [], page.events));
      setHead((prev) => Math.max(prev, page.head));
    } catch (err) {
      handleFailure(err);
    } finally {
      setLoadingOlder(false);
    }
  }, [client, events, handleFailure, loading, loadingNewer, loadingOlder]);

  const loadNewer = useCallback(async () => {
    if (loading || loadingOlder || loadingNewer || events === null) {
      return;
    }
    const last = maxEventSeq(events);
    if (last === null) {
      return;
    }
    const query = newerPageQuery(last);
    setLoadingNewer(true);
    setError(null);
    setChainError(null);
    try {
      const page = await loadEventsPage(client, query.after, query.limit);
      setEvents((prev) => mergeEvents(prev ?? [], page.events));
      setHead((prev) => Math.max(prev, page.head));
    } catch (err) {
      handleFailure(err);
    } finally {
      setLoadingNewer(false);
    }
  }, [client, events, handleFailure, loading, loadingNewer, loadingOlder]);

  return (
    <AuditScreen
      events={events}
      head={head}
      loading={loading}
      loadingOlder={loadingOlder}
      loadingNewer={loadingNewer}
      error={error}
      chainError={chainError}
      onRefresh={() => void load()}
      onLoadOlder={() => void loadOlder()}
      onLoadNewer={() => void loadNewer()}
    />
  );
}
