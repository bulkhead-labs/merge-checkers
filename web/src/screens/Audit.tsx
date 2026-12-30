import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiClient, EventRecord } from "../api/client";
import { errorMessage, FlowError, loadEventsPage, loadKeys, loadPeople, type EventsPageResult } from "../auth/flows";
import { Button } from "../components/Button";
import { ProblemBanner } from "../components/ProblemBanner";
import { TextBlock } from "../components/TextBlock";
import { activityContext, type ActivityContext } from "../lib/activity";
import { auditRows, type AuditRow } from "../lib/auditwords";
import { overviewErrorMessage, ROLE_CANNOT_SEE } from "../lib/overview";
import { escapeHiddenCharactersForJson } from "../lib/text";
import { screenTestId, TEST_IDS } from "../testids";

export const AUDIT_PAGE_SIZE = 100;
/** Maximum raw JSON display size in UTF-8 bytes (8 KiB). */
export const PAYLOAD_DISPLAY_LIMIT = 8 * 1024;

export const CHAIN_INVALID_MESSAGE =
  "The gate's event log failed its check. Don't release anything until an admin has looked at it. The requested events aren't shown. Run mc audit verify to check the whole log.";

export const EMPTY_AUDIT_MESSAGE =
  "Nothing has been recorded yet. Choose Refresh after a pull request or a change arrives.";

export const START_OF_LOG_MESSAGE = "That's the start of the log.";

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

/** Safe non-negative integer head value for display and state updates. */
export function normalizeHead(head: number): number {
  return Number.isFinite(head) && head > 0 ? Math.floor(head) : 0;
}

export function maxHead(...heads: readonly number[]): number {
  let max = 0;
  for (const head of heads) {
    max = Math.max(max, normalizeHead(head));
  }
  return max;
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
 * Honest chain indicator for the loaded rows only. "full" requires every
 * loaded row to have a finite seq and the rows to be exactly contiguous
 * 1..head; otherwise it reports the loaded rows or says a gap is present,
 * without giving a range for a gap, and points at mc audit verify for the
 * full-log check.
 */
export function auditChainStatus(
  events: readonly EventRecord[],
  head: number,
): ChainStatus {
  const safeHead = normalizeHead(head);
  if (events.length === 0) {
    if (safeHead === 0) {
      return {
        kind: "empty",
        text: "This is the whole log: 0 events. Nothing to verify.",
      };
    }
    return {
      kind: "partial",
      text: "No events are shown of this log. To check the whole log, run mc audit verify.",
    };
  }
  const seqs: number[] = [];
  let allRowsHaveSeq = true;
  for (const event of events) {
    if (event && typeof event.seq === "number" && Number.isFinite(event.seq)) {
      seqs.push(event.seq);
    } else {
      allRowsHaveSeq = false;
    }
  }
  if (seqs.length === 0) {
    const total = safeHead > 0 ? ` of ${safeHead}` : "";
    return {
      kind: "partial",
      text: `No events with a valid number are shown${total}. To check the whole log, run mc audit verify.`,
    };
  }
  const sorted = [...new Set(seqs)].sort((a, b) => a - b);
  const noDuplicateSeqs = sorted.length === seqs.length;
  const contiguous =
    allRowsHaveSeq &&
    noDuplicateSeqs &&
    sorted.every((seq, index) => index === 0 || seq === sorted[index - 1]! + 1);
  const contiguousFull =
    contiguous &&
    safeHead > 0 &&
    events.length === safeHead &&
    sorted.length === safeHead &&
    sorted.every((seq, index) => seq === index + 1);
  if (contiguousFull) {
    return {
      kind: "full",
      text: `This is the whole log: ${safeHead} ${safeHead === 1 ? "event" : "events"}. The gate checked every one against the hash chain.`,
    };
  }
  const loadedCount = events.length;
  if (contiguous) {
    const first = sorted[0]!;
    const last = sorted[sorted.length - 1]!;
    const total = safeHead > 0 ? ` of ${safeHead}` : "";
    if (first === last) {
      return {
        kind: "partial",
        text: `Showing event ${first}${total}. The gate checked this against the hash chain. To check the whole log, run mc audit verify.`,
      };
    }
    return {
      kind: "partial",
      text: `Showing events ${first} to ${last}${total}. The gate checked these against the hash chain. To check the whole log, run mc audit verify.`,
    };
  }
  const total = safeHead > 0 ? ` of ${safeHead}` : "";
  const loadedNoun = loadedCount === 1 && safeHead <= 0 ? "event" : "events";
  return {
    kind: "partial",
    text: `Showing ${loadedCount}${total} ${loadedNoun}. Some events between these aren't shown. The gate checked the events shown against the hash chain. To check the whole log, run mc audit verify.`,
  };
}

export interface RawJsonDisplay {
  /** The whole event as escaped pretty-printed JSON. */
  full: string;
  /** The first PAYLOAD_DISPLAY_LIMIT UTF-8 bytes, with a marker when cut. */
  shown: string;
  truncated: boolean;
}

function utf8CodePointBytes(codePoint: number): number {
  if (codePoint <= 0x7f) {
    return 1;
  }
  if (codePoint <= 0x7ff) {
    return 2;
  }
  if (codePoint <= 0xffff) {
    return 3;
  }
  return 4;
}

/** Cuts text to limit UTF-8 bytes without splitting a code point. */
export function truncateTextForDisplay(text: string, limit = PAYLOAD_DISPLAY_LIMIT): { text: string; truncated: boolean } {
  let bytes = 0;
  let end = 0;
  for (const char of text) {
    const size = utf8CodePointBytes(char.codePointAt(0)!);
    if (bytes + size > limit) {
      return { text: text.slice(0, end), truncated: true };
    }
    bytes += size;
    end += char.length;
  }
  return { text, truncated: false };
}

/**
 * Formats a whole event as raw JSON for display: pretty-printed, hidden and
 * direction-changing characters escaped as \uXXXX, then bounded to
 * PAYLOAD_DISPLAY_LIMIT UTF-8 bytes.
 */
export function formatEventJson(event: unknown): RawJsonDisplay {
  let raw: string;
  try {
    const json = JSON.stringify(event, null, 2);
    raw = typeof json === "string" ? json : String(event);
  } catch {
    raw = String(event);
  }
  const full = escapeHiddenCharactersForJson(raw);
  const cut = truncateTextForDisplay(full, PAYLOAD_DISPLAY_LIMIT);
  return {
    full,
    shown: cut.truncated ? `${cut.text}\n… [truncated for display]` : cut.text,
    truncated: cut.truncated,
  };
}

function AuditRowItem({ row }: { row: AuditRow }) {
  const raw = useMemo(() => formatEventJson(row.event), [row.event]);
  const [showAll, setShowAll] = useState(false);
  const summaryRef = useRef<HTMLElement | null>(null);
  const seqText = row.seq === null ? "—" : String(row.seq);
  const rowClass = [
    "audit-row",
    row.warning ? "audit-row-warning" : "",
    row.unknown ? "audit-row-unknown" : "",
  ]
    .filter(Boolean)
    .join(" ");
  return (
    <li className={rowClass} data-testid={TEST_IDS.auditRow}>
      <time className="audit-time" dateTime={row.at || undefined}>
        {row.at || "—"}
      </time>
      <span className="audit-seq mono">#{seqText}</span>
      <span
        className="audit-sentence"
        data-testid={row.unknown ? TEST_IDS.auditUnknownEvent : undefined}
      >
        {row.text}
        {row.code !== undefined ? (
          <>
            {" "}
            <code>{escapeHiddenCharactersForJson(row.code)}</code>
          </>
        ) : null}
      </span>
      <details className="audit-raw-json" data-testid={TEST_IDS.auditRawJson}>
        <summary ref={summaryRef}>
          Raw JSON<span className="visually-hidden"> of event {seqText}</span>
        </summary>
        <TextBlock text={showAll ? raw.full : raw.shown} className="audit-json" />
        {raw.truncated && !showAll ? (
          <Button
            variant="secondary"
            className="audit-show-all"
            onClick={() => {
              setShowAll(true);
              summaryRef.current?.focus();
            }}
          >
            Show all
          </Button>
        ) : null}
      </details>
    </li>
  );
}

export type AuditAction = "refresh" | "older" | "newer";

const RETRY_TEXT: Record<AuditAction, string> = {
  refresh: "Choose Refresh to try again.",
  older: "Choose Load older to try again.",
  newer: "Choose Check for new events to try again.",
};

/** Overview error wording plus a next step naming the button that failed. */
export function auditErrorMessage(error: unknown, action: AuditAction): string {
  const base = overviewErrorMessage(error);
  if (base === ROLE_CANNOT_SEE) {
    return "Your role can't see this. Ask an Admin.";
  }
  const sentence = /[.!?]$/.test(base) ? base : `${base}.`;
  return `${sentence} ${RETRY_TEXT[action]}`;
}

export interface AuditScreenProps {
  events: EventRecord[] | null;
  head: number;
  loading: boolean;
  loadingOlder: boolean;
  loadingNewer: boolean;
  error: string | null;
  chainError: string | null;
  context?: ActivityContext;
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
  context,
  onRefresh,
  onLoadOlder,
  onLoadNewer,
}: AuditScreenProps) {
  const busy = loading || loadingOlder || loadingNewer;
  const rows = events ? auditRows(events, context ?? {}) : null;
  const firstSeq = events ? minEventSeq(events) : null;
  const canLoadOlder = firstSeq !== null && firstSeq > 1;
  const canLoadNewer = events !== null && events.length > 0 && head > 0;
  const startOfLog = events !== null && events.length > 0 && firstSeq === 1;
  const chain = events ? auditChainStatus(events, head) : null;
  const startRef = useRef<HTMLParagraphElement | null>(null);
  const sawLoadOlder = useRef(canLoadOlder);
  const requestedOlder = useRef(false);

  useEffect(() => {
    if (sawLoadOlder.current && !canLoadOlder && startOfLog && requestedOlder.current) {
      const active = typeof document !== "undefined" ? document.activeElement : null;
      const leaving =
        !active ||
        active === document.body ||
        (active as HTMLElement | null)?.getAttribute?.("data-testid") ===
          TEST_IDS.auditLoadOlderButton;
      if (leaving) {
        startRef.current?.focus();
      }
    }
    if (!canLoadOlder) {
      requestedOlder.current = false;
    }
    sawLoadOlder.current = canLoadOlder;
  }, [canLoadOlder, startOfLog]);

  useEffect(() => {
    if (!loadingOlder && canLoadOlder) {
      requestedOlder.current = false;
    }
  }, [loadingOlder, canLoadOlder]);

  const refreshBusy = busy;
  const loadOlderBusy = busy;
  const loadNewerBusy = busy;

  return (
    <section
      className="screen audit-screen"
      data-testid={screenTestId(TEST_IDS.audit, events !== null)}
      aria-labelledby="audit-title"
    >
      <div className="screen-heading">
        <div>
          <h2 id="audit-title">Activity log</h2>
          <p>
            The event log in plain words, newest first, read-only. Each page shown here is checked
            by the server against the hash chain before it is returned. Choose Check for new
            events or Refresh to load again; to check the whole log, run mc audit verify.
          </p>
        </div>
        {onRefresh ? (
          <Button
            variant="secondary"
            data-testid={TEST_IDS.auditRefreshButton}
            onClick={() => {
              if (!refreshBusy) {
                onRefresh();
              }
            }}
            aria-disabled={refreshBusy ? "true" : undefined}
          >
            {loading ? "Refreshing…" : "Refresh"}
          </Button>
        ) : null}
      </div>

      <ProblemBanner message={error} />

      {chainError ? (
        <div className="problem-banner" role="alert" data-testid={TEST_IDS.auditChainStatus}>
          {chainError}
        </div>
      ) : chain && !error ? (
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
          <p className="status-text" role="status" data-testid={TEST_IDS.auditLoading}>
            Loading the activity log…
          </p>
        ) : null
      ) : events.length === 0 ? (
        error || chainError ? null : (
          <div className="empty-state" data-testid={TEST_IDS.auditEmpty}>
            {EMPTY_AUDIT_MESSAGE}
          </div>
        )
      ) : (
        <>
          <ul className="audit-list" data-testid={TEST_IDS.auditTable}>
            {(rows ?? []).map((row, index) => (
              <AuditRowItem
                key={row.seq !== null ? `seq-${row.seq}` : `none-${index}`}
                row={row}
              />
            ))}
          </ul>
          <div className="audit-controls">
            {canLoadOlder && onLoadOlder ? (
              <Button
                variant="secondary"
                data-testid={TEST_IDS.auditLoadOlderButton}
                onClick={() => {
                  if (!loadOlderBusy && canLoadOlder) {
                    requestedOlder.current = true;
                    onLoadOlder();
                  }
                }}
                aria-disabled={loadOlderBusy ? "true" : undefined}
              >
                {loadingOlder ? "Loading older…" : "Load older"}
              </Button>
            ) : startOfLog ? (
              <p className="hint audit-start" tabIndex={-1} ref={startRef}>
                {START_OF_LOG_MESSAGE}
              </p>
            ) : null}
            {canLoadNewer && onLoadNewer ? (
              <Button
                variant="secondary"
                data-testid={TEST_IDS.auditLoadNewerButton}
                onClick={() => {
                  if (!loadNewerBusy) {
                    onLoadNewer();
                  }
                }}
                aria-disabled={loadNewerBusy ? "true" : undefined}
              >
                {loadingNewer ? "Checking for new events…" : "Check for new events"}
              </Button>
            ) : null}
          </div>
        </>
      )}
    </section>
  );
}

export interface AuditDataState {
  events: EventRecord[] | null;
  head: number;
}

/**
 * Refresh/initial load state: replaces the rows with the newest page so an
 * earlier loaded slice cannot leave an unfillable gap in the middle of the
 * rows. Load older can still walk below the new page's first seq.
 */
export function replaceWithNewestPage(
  previous: AuditDataState,
  probeHead: number,
  page: EventsPageResult,
): AuditDataState {
  return {
    events: mergeEvents([], page.events),
    head: maxHead(previous.head, probeHead, page.head),
  };
}

/** Older/newer page state: merges deduped rows by seq and advances the head. */
export function mergeAuditPage(
  previous: AuditDataState,
  page: EventsPageResult,
): AuditDataState {
  return {
    events: mergeEvents(previous.events ?? [], page.events),
    head: maxHead(previous.head, page.head),
  };
}

export interface AuditFailureHandlers {
  onUnauthorized: () => void;
  onChainInvalid: () => void;
  onError: (message: string) => void;
}

/** Maps audit page failures to the session gate, chain banner or error banner. */
export function handleAuditFailure(err: unknown, handlers: AuditFailureHandlers): void {
  if (err instanceof FlowError && err.status === 401) {
    handlers.onUnauthorized();
    return;
  }
  if (err instanceof FlowError && err.code === "chain_invalid") {
    handlers.onChainInvalid();
    return;
  }
  handlers.onError(errorMessage(err));
}

/** One button's plain error; a failed chain check has its own warning. */
interface AuditFailure {
  action: AuditAction;
  message: string;
}

export interface AuditPageProps {
  client: ApiClient;
  onUnauthorized: () => void;
}

export function AuditPage({ client, onUnauthorized }: AuditPageProps) {
  const [data, setData] = useState<AuditDataState>({ events: null, head: 0 });
  const { events, head } = data;
  const [context, setContext] = useState<ActivityContext>({});
  const [loading, setLoading] = useState(true);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [loadingNewer, setLoadingNewer] = useState(false);
  // Newest first. A read starting clears nothing: only an answer can.
  const [failures, setFailures] = useState<AuditFailure[]>([]);
  const [chainFailed, setChainFailed] = useState<readonly AuditAction[]>([]);
  const namesSeq = useRef(0);

  const loadNames = useCallback(async () => {
    const seq = ++namesSeq.current;
    const [people, keys] = await Promise.all([
      loadPeople(client).catch(() => undefined),
      loadKeys(client).catch(() => undefined),
    ]);
    if (seq !== namesSeq.current || (people === undefined && keys === undefined)) {
      return;
    }
    setContext((prev) => {
      const loaded = activityContext(people, keys);
      return {
        names: people !== undefined ? loaded.names : (prev.names ?? {}),
        credentialOwners:
          keys !== undefined ? loaded.credentialOwners : (prev.credentialOwners ?? {}),
      };
    });
  }, [client]);

  const handleFailure = useCallback(
    (err: unknown, action: AuditAction) => {
      handleAuditFailure(err, {
        onUnauthorized,
        onChainInvalid: () => {
          setChainFailed((prev) => [action, ...prev.filter((item) => item !== action)]);
          setFailures((prev) => prev.filter((item) => item.action !== action));
        },
        onError: () =>
          setFailures((prev) => [
            { action, message: auditErrorMessage(err, action) },
            ...prev.filter((item) => item.action !== action),
          ]),
      });
    },
    [onUnauthorized],
  );

  /**
   * Refresh starts the page over, so it clears every plain error. The server
   * checks only the events it returns, so one button's answer says nothing
   * about the events another button couldn't show: each chain warning stays
   * until the same button succeeds. After a Refresh, Load older can ask for
   * newer events than the ones that failed, so its warning can end before
   * those are read; the read that reaches them brings it back.
   */
  const handleSuccess = useCallback((action: AuditAction) => {
    setFailures((prev) =>
      action === "refresh" ? [] : prev.filter((item) => item.action !== action),
    );
    setChainFailed((prev) => prev.filter((item) => item !== action));
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    void loadNames();
    try {
      const probe = await loadEventsPage(client, 0, 1);
      const query = initialPageQuery(probe.head);
      const page = await loadEventsPage(client, query.after, query.limit);
      setData((prev) => replaceWithNewestPage(prev, probe.head, page));
      handleSuccess("refresh");
    } catch (err) {
      handleFailure(err, "refresh");
    } finally {
      setLoading(false);
    }
  }, [client, handleFailure, handleSuccess, loadNames]);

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
    try {
      const page = await loadEventsPage(client, query.after, query.limit);
      setData((prev) => mergeAuditPage(prev, page));
      handleSuccess("older");
    } catch (err) {
      handleFailure(err, "older");
    } finally {
      setLoadingOlder(false);
    }
  }, [client, events, handleFailure, handleSuccess, loading, loadingNewer, loadingOlder]);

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
    try {
      const page = await loadEventsPage(client, query.after, query.limit);
      setData((prev) => mergeAuditPage(prev, page));
      handleSuccess("newer");
    } catch (err) {
      handleFailure(err, "newer");
    } finally {
      setLoadingNewer(false);
    }
  }, [client, events, handleFailure, handleSuccess, loading, loadingNewer, loadingOlder]);

  return (
    <AuditScreen
      events={events}
      head={head}
      loading={loading}
      loadingOlder={loadingOlder}
      loadingNewer={loadingNewer}
      error={failures[0]?.message ?? null}
      chainError={chainFailed.length > 0 ? CHAIN_INVALID_MESSAGE : null}
      context={context}
      onRefresh={() => void load()}
      onLoadOlder={() => void loadOlder()}
      onLoadNewer={() => void loadNewer()}
    />
  );
}
