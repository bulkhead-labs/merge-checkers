import { useEffect, useRef, useState } from "react";
import type { ApiClient } from "../api/client";
import { loadEventHead } from "../auth/flows";

/**
 * How long one request of a live refetch may take. Refetches run one at a
 * time, so one that never answers would stop live updates for good. Pages use
 * it through client.withTimeout, also for the reads after a failed release
 * signature, which hold the refresh gate locked. Never for sending a signature.
 */
export const LIVE_REQUEST_TIMEOUT_MS = 60_000;

export type LiveFeedStatus = "connecting" | "live" | "off" | "unhealthy";

export interface EventSourceLike {
  readyState?: number;
  addEventListener(type: string, listener: (event: unknown) => void): void;
  removeEventListener(type: string, listener: (event: unknown) => void): void;
  close(): void;
}

export interface FeedTimers {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(id: unknown): void;
  now(): number;
}

export interface FeedVisibility {
  isHidden(): boolean;
  subscribe(onChange: () => void): () => void;
}

export interface EventFeedOptions {
  getHead: () => Promise<number>;
  eventsUrl: (after: number) => string;
  eventTypes: string[];
  refetch: () => void | Promise<void>;
  onStatus?: (status: LiveFeedStatus) => void;
  EventSourceImpl?: (url: string) => EventSourceLike;
  timers?: FeedTimers;
  visibility?: FeedVisibility;
  baseRetryMs?: number;
  maxRetryMs?: number;
}

export interface EventFeed {
  start(): Promise<void>;
  stop(): void;
}

export function eventTypeMatches(types: string[], type: string): boolean {
  for (const wanted of types) {
    if (wanted.endsWith(".*")) {
      if (type.startsWith(wanted.slice(0, -1))) {
        return true;
      }
    } else if (type === wanted) {
      return true;
    }
  }
  return false;
}

function defaultTimers(): FeedTimers {
  return {
    setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
    clearTimeout: (id) => globalThis.clearTimeout(id as ReturnType<typeof setTimeout>),
    now: () => Date.now(),
  };
}

function defaultVisibility(): FeedVisibility {
  return {
    isHidden: () =>
      typeof document !== "undefined" &&
      (document.visibilityState === "hidden" || document.hidden === true),
    subscribe: (onChange) => {
      if (typeof document === "undefined") {
        return () => undefined;
      }
      document.addEventListener("visibilitychange", onChange);
      return () => document.removeEventListener("visibilitychange", onChange);
    },
  };
}

function defaultEventSource(url: string): EventSourceLike {
  if (typeof EventSource === "undefined") {
    throw new Error("EventSource is unavailable");
  }
  return new EventSource(url) as unknown as EventSourceLike;
}

function errorStatus(error: unknown): number | undefined {
  if (typeof error === "object" && error !== null && "status" in error) {
    const status = (error as { status?: unknown }).status;
    if (typeof status === "number") {
      return status;
    }
  }
  return undefined;
}

function errorCode(error: unknown): string | undefined {
  if (typeof error === "object" && error !== null && "code" in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string") {
      return code;
    }
  }
  return undefined;
}

function isForbidden(error: unknown): boolean {
  const status = errorStatus(error);
  const code = errorCode(error);
  return status === 403 || code === "insufficient_scope" || code === "forbidden";
}

/**
 * The live event feed: reads the head seq once, opens one EventSource at that
 * cursor, refetches (paced 250 ms, at most 1 s) on relevant event types and
 * on every open, closes while the tab is hidden and retries closed streams at
 * 5 s..60 s. Only event types are read; payloads are never rendered.
 */
export function createEventFeed(options: EventFeedOptions): EventFeed {
  const timers = options.timers ?? defaultTimers();
  const visibility = options.visibility ?? defaultVisibility();
  const baseRetry = options.baseRetryMs ?? 5000;
  const maxRetry = options.maxRetryMs ?? 60000;
  let stopped = false;
  let ended = false;
  let source: EventSourceLike | null = null;
  let head: number | null = null;
  let lastSeq: number | null = null;
  let retryDelay = baseRetry;
  let retryTimer: unknown = null;
  let paceTimer: unknown = null;
  let firstQueued = 0;
  let inFlight = false;
  let queuedAgain = false;
  let unsubscribeVisibility: (() => void) | null = null;
  let status: LiveFeedStatus | null = null;

  const setStatus = (next: LiveFeedStatus) => {
    if (status === next) {
      return;
    }
    status = next;
    options.onStatus?.(next);
  };

  const clearRetry = () => {
    if (retryTimer !== null) {
      timers.clearTimeout(retryTimer);
      retryTimer = null;
    }
  };

  const clearPace = () => {
    if (paceTimer !== null) {
      timers.clearTimeout(paceTimer);
      paceTimer = null;
    }
  };

  const closeSource = () => {
    const current = source;
    source = null;
    if (current) {
      try {
        current.close();
      } catch {
        // Already closed or never connected.
      }
    }
  };

  const scheduleRetry = () => {
    if (stopped || ended || visibility.isHidden() || retryTimer !== null) {
      return;
    }
    const delay = retryDelay;
    retryDelay = Math.min(retryDelay * 2, maxRetry);
    retryTimer = timers.setTimeout(() => {
      retryTimer = null;
      if (!stopped && !ended && !visibility.isHidden()) {
        void connect();
      }
    }, delay);
  };

  const runRefetch = () => {
    if (stopped || ended) {
      return;
    }
    if (inFlight) {
      queuedAgain = true;
      return;
    }
    inFlight = true;
    queuedAgain = false;
    void Promise.resolve()
      .then(() => options.refetch())
      .catch(() => undefined)
      .then(() => {
        inFlight = false;
        if (queuedAgain && !stopped && !ended) {
          queuedAgain = false;
          firstQueued = timers.now();
          paceTimer = timers.setTimeout(() => {
            paceTimer = null;
            runRefetch();
          }, 250);
        }
      });
  };

  const scheduleRefetch = () => {
    if (stopped || ended) {
      return;
    }
    if (inFlight) {
      queuedAgain = true;
      return;
    }
    const now = timers.now();
    if (paceTimer !== null) {
      if (now - firstQueued >= 1000) {
        clearPace();
        runRefetch();
      }
      return;
    }
    firstQueued = now;
    paceTimer = timers.setTimeout(() => {
      paceTimer = null;
      runRefetch();
    }, 250);
  };

  const openSource = (after: number) => {
    if (stopped || ended || visibility.isHidden()) {
      return;
    }
    closeSource();
    let opened: EventSourceLike;
    try {
      opened = (options.EventSourceImpl ?? defaultEventSource)(options.eventsUrl(after));
    } catch {
      setStatus("off");
      scheduleRetry();
      return;
    }
    source = opened;

    const onOpen = () => {
      if (source !== opened) {
        return;
      }
      retryDelay = baseRetry;
      setStatus("live");
      // On each open, refetch once to cover the gap.
      scheduleRefetch();
    };

    const onMessage = (event: unknown) => {
      if (source !== opened) {
        return;
      }
      const data = (event as { data?: unknown } | null)?.data;
      if (typeof data !== "string") {
        return;
      }
      let record: unknown;
      try {
        record = JSON.parse(data);
      } catch {
        return;
      }
      if (typeof record !== "object" || record === null) {
        return;
      }
      const seq = (record as { seq?: unknown }).seq;
      if (
        typeof seq === "number" &&
        Number.isFinite(seq) &&
        (lastSeq === null || seq > lastSeq)
      ) {
        lastSeq = seq;
      }
      const type = (record as { type?: unknown }).type;
      if (typeof type === "string" && eventTypeMatches(options.eventTypes, type)) {
        scheduleRefetch();
      }
    };

    const onError = (event: unknown) => {
      if (source !== opened) {
        return;
      }
      const data = (event as { data?: unknown } | null)?.data;
      if (typeof data === "string" && data !== "") {
        // The server's terminal event: error has data; the browser's does not.
        let code = "";
        try {
          const problem = JSON.parse(data) as { code?: unknown };
          if (typeof problem.code === "string") {
            code = problem.code;
          }
        } catch {
          code = "";
        }
        closeSource();
        if (code === "chain_invalid") {
          ended = true;
          setStatus("unhealthy");
          return;
        }
        if (code === "insufficient_scope" || code === "forbidden" || code === "unauthenticated") {
          ended = true;
          setStatus("off");
          return;
        }
        setStatus("off");
        scheduleRetry();
        return;
      }
      const ready = opened.readyState;
      if (ready === 2 || ready === undefined) {
        closeSource();
        setStatus("off");
        scheduleRetry();
      } else {
        setStatus("off");
      }
    };

    opened.addEventListener("open", onOpen);
    opened.addEventListener("message", onMessage);
    opened.addEventListener("error", onError);
  };

  const connect = async () => {
    if (stopped || ended || visibility.isHidden()) {
      return;
    }
    clearRetry();
    if (head === null) {
      try {
        const value = await options.getHead();
        if (stopped || ended) {
          return;
        }
        head = Number.isFinite(value) && value >= 0 ? value : 0;
        lastSeq = head;
      } catch (error) {
        if (stopped || ended) {
          return;
        }
        if (isForbidden(error)) {
          ended = true;
          setStatus("off");
          return;
        }
        if (errorCode(error) === "chain_invalid") {
          ended = true;
          setStatus("unhealthy");
          return;
        }
        setStatus("off");
        scheduleRetry();
        return;
      }
    }
    openSource(lastSeq ?? head ?? 0);
  };

  return {
    async start(): Promise<void> {
      setStatus("connecting");
      unsubscribeVisibility = visibility.subscribe(() => {
        if (stopped || ended) {
          return;
        }
        if (visibility.isHidden()) {
          clearRetry();
          clearPace();
          closeSource();
          return;
        }
        void connect();
      });
      if (!visibility.isHidden()) {
        await connect();
      }
    },
    stop(): void {
      stopped = true;
      ended = true;
      clearRetry();
      clearPace();
      closeSource();
      unsubscribeVisibility?.();
      unsubscribeVisibility = null;
    },
  };
}

export interface RefreshGateOptions {
  isInviteShowing?: () => boolean;
}

export interface RefreshGate {
  lock(): void;
  unlock(): void;
  /** Resolves when the refetch it started (if any) has settled; never rejects. */
  refresh(): Promise<void>;
  /** Drops answers already in flight without locking, for an explicit reload. */
  invalidate(): void;
  isLocked(): boolean;
  token(): number;
  isCurrent(token: number): boolean;
}

/**
 * Security-critical refresh gate: while locked (key prompt, answer being
 * applied, invite being created) or while an invite is on screen, no live
 * refetch starts and answers already in flight are discarded by generation
 * token. Unlocking refetches once unless an invite is showing.
 */
export function createRefreshGate(
  run: (token: number) => void | Promise<void>,
  options: RefreshGateOptions = {},
): RefreshGate {
  let locked = false;
  let generation = 0;
  const isInviteShowing = options.isInviteShowing ?? (() => false);

  const blocked = () => locked || isInviteShowing();

  const start = (): Promise<void> => {
    if (blocked()) {
      return Promise.resolve();
    }
    const token = ++generation;
    return Promise.resolve()
      .then(() => run(token))
      .catch(() => undefined);
  };

  return {
    lock() {
      locked = true;
      generation += 1;
    },
    unlock() {
      if (!locked) {
        return;
      }
      locked = false;
      generation += 1;
      void start();
    },
    refresh() {
      return start();
    },
    invalidate() {
      generation += 1;
    },
    isLocked() {
      return locked;
    },
    token() {
      return generation;
    },
    isCurrent(token: number) {
      return !blocked() && token === generation;
    },
  };
}

export interface UseEventsOptions {
  client: ApiClient;
  eventTypes: string[];
  onRefresh: () => void | Promise<void>;
  enabled?: boolean;
  /** Raise it to connect again after the feed ended for good ("unhealthy"). */
  attempt?: number;
}

/** Small hook over the existing event stream; returns the live status. */
export function useEvents({
  client,
  eventTypes,
  onRefresh,
  enabled = true,
  attempt = 0,
}: UseEventsOptions): LiveFeedStatus {
  const [status, setStatus] = useState<LiveFeedStatus>("connecting");
  const refreshRef = useRef(onRefresh);
  refreshRef.current = onRefresh;
  const typesKey = eventTypes.join(",");

  useEffect(() => {
    if (!enabled) {
      setStatus("off");
      return;
    }
    let cancelled = false;
    const feed = createEventFeed({
      getHead: () => loadEventHead(client),
      eventsUrl: (after) => client.eventsUrl(after),
      eventTypes: typesKey === "" ? [] : typesKey.split(","),
      refetch: () => refreshRef.current(),
      onStatus: (next) => {
        if (!cancelled) {
          setStatus(next);
        }
      },
    });
    void feed.start();
    return () => {
      cancelled = true;
      feed.stop();
    };
  }, [client, enabled, typesKey, attempt]);

  return status;
}
