import { describe, expect, it, vi } from "vitest";
import {
  createEventFeed,
  createRefreshGate,
  eventTypeMatches,
  type EventSourceLike,
  type FeedTimers,
  type FeedVisibility,
  type LiveFeedStatus,
} from "./useEvents";

class FakeTimers implements FeedTimers {
  private nowMs = 0;
  private nextId = 1;
  private tasks = new Map<number, { at: number; fn: () => void }>();

  setTimeout(fn: () => void, ms: number): unknown {
    const id = this.nextId++;
    this.tasks.set(id, { at: this.nowMs + ms, fn });
    return id;
  }

  clearTimeout(id: unknown): void {
    this.tasks.delete(id as number);
  }

  now(): number {
    return this.nowMs;
  }

  times(): number[] {
    return [...this.tasks.values()].map((task) => task.at - this.nowMs).sort((a, b) => a - b);
  }

  advance(ms: number): void {
    const target = this.nowMs + ms;
    for (;;) {
      let nextId: number | null = null;
      let nextAt = Number.POSITIVE_INFINITY;
      for (const [id, task] of this.tasks) {
        if (task.at <= target && task.at < nextAt) {
          nextAt = task.at;
          nextId = id;
        }
      }
      if (nextId === null) {
        break;
      }
      const task = this.tasks.get(nextId)!;
      this.tasks.delete(nextId);
      this.nowMs = task.at;
      task.fn();
    }
    this.nowMs = target;
  }
}

async function flush(): Promise<void> {
  for (let i = 0; i < 12; i++) {
    await Promise.resolve();
  }
}

class FakeSource implements EventSourceLike {
  readyState = 0;
  closed = false;
  private listeners = new Map<string, Array<(event: unknown) => void>>();

  constructor(readonly url: string) {}

  addEventListener(type: string, listener: (event: unknown) => void): void {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }

  removeEventListener(type: string, listener: (event: unknown) => void): void {
    this.listeners.set(
      type,
      (this.listeners.get(type) ?? []).filter((entry) => entry !== listener),
    );
  }

  close(): void {
    this.closed = true;
    this.readyState = 2;
  }

  emit(type: string, event: unknown = {}): void {
    for (const listener of this.listeners.get(type) ?? []) {
      listener(event);
    }
  }

  open(): void {
    this.readyState = 1;
    this.emit("open");
  }

  message(record: unknown): void {
    this.emit("message", { data: JSON.stringify(record) });
  }

  browserError(readyState: number): void {
    this.readyState = readyState;
    this.emit("error", {});
  }

  serverError(problem: unknown): void {
    this.emit("error", { data: JSON.stringify(problem) });
  }
}

class FakeVisibility implements FeedVisibility {
  hidden = false;
  private listeners: Array<() => void> = [];

  isHidden(): boolean {
    return this.hidden;
  }

  subscribe(onChange: () => void): () => void {
    this.listeners.push(onChange);
    return () => {
      this.listeners = this.listeners.filter((entry) => entry !== onChange);
    };
  }

  setHidden(hidden: boolean): void {
    this.hidden = hidden;
    for (const listener of this.listeners) {
      listener();
    }
  }
}

function feedHarness(overrides: { refetch?: () => void | Promise<void>; head?: Promise<number> } = {}) {
  const timers = new FakeTimers();
  const visibility = new FakeVisibility();
  const sources: FakeSource[] = [];
  const statuses: LiveFeedStatus[] = [];
  const refetch = vi.fn(overrides.refetch ?? (() => Promise.resolve()));
  const feed = createEventFeed({
    getHead: () => overrides.head ?? Promise.resolve(5),
    eventsUrl: (after) => `/v1/events?after=${after}`,
    eventTypes: ["decision.*", "verdict.recorded", "release.recorded"],
    refetch,
    onStatus: (status) => statuses.push(status),
    timers,
    visibility,
    EventSourceImpl: (url) => {
      const source = new FakeSource(url);
      sources.push(source);
      return source;
    },
  });
  return { feed, timers, visibility, sources, statuses, refetch };
}

describe("S-258-6 event feed", () => {
  it("opens at the head, refetches on open and only on relevant event types", async () => {
    const h = feedHarness();
    await h.feed.start();
    expect(h.sources).toHaveLength(1);
    expect(h.sources[0]!.url).toBe("/v1/events?after=5");
    h.sources[0]!.open();
    expect(h.statuses).toContain("live");
    h.timers.advance(249);
    expect(h.refetch).not.toHaveBeenCalled();
    h.timers.advance(1);
    await flush();
    expect(h.refetch).toHaveBeenCalledTimes(1);

    // A relevant event schedules one refetch after 250 ms.
    h.sources[0]!.message({ type: "decision.recorded", seq: 6, payload: "<script>x</script>" });
    h.timers.advance(249);
    await flush();
    expect(h.refetch).toHaveBeenCalledTimes(1);
    h.timers.advance(1);
    await flush();
    expect(h.refetch).toHaveBeenCalledTimes(2);

    // Unrelated event types and malformed messages do nothing.
    h.sources[0]!.message({ type: "person.added", seq: 7 });
    h.sources[0]!.emit("message", { data: "not json" });
    h.sources[0]!.emit("message", { data: 5 });
    h.timers.advance(2000);
    await flush();
    expect(h.refetch).toHaveBeenCalledTimes(2);
    h.feed.stop();
  });

  it("paces bursts: one refetch at a time, then one more", async () => {
    let resolve: (() => void) | null = null;
    const h = feedHarness({
      refetch: () =>
        new Promise<void>((done) => {
          resolve = done;
        }),
    });
    await h.feed.start();
    h.sources[0]!.open();
    h.timers.advance(250);
    await flush();
    expect(h.refetch).toHaveBeenCalledTimes(1);
    expect(resolve).not.toBeNull();

    // Events while in flight queue exactly one more refetch.
    h.sources[0]!.message({ type: "decision.recorded", seq: 6 });
    h.sources[0]!.message({ type: "verdict.recorded", seq: 7 });
    h.sources[0]!.message({ type: "release.recorded", seq: 8 });
    await flush();
    expect(h.refetch).toHaveBeenCalledTimes(1);
    resolve!();
    await flush();
    h.timers.advance(249);
    await flush();
    expect(h.refetch).toHaveBeenCalledTimes(1);
    h.timers.advance(1);
    await flush();
    expect(h.refetch).toHaveBeenCalledTimes(2);
    h.feed.stop();
  });

  it("closes the stream while the tab is hidden and reopens from the latest seq", async () => {
    const h = feedHarness();
    await h.feed.start();
    const first = h.sources[0]!;
    first.open();
    h.timers.advance(250);
    await flush();
    expect(h.refetch).toHaveBeenCalledTimes(1);
    first.message({ type: "decision.recorded", seq: 9 });
    h.timers.advance(250);
    await flush();
    expect(h.refetch).toHaveBeenCalledTimes(2);

    h.visibility.setHidden(true);
    expect(first.closed).toBe(true);
    h.timers.advance(60_000);
    expect(h.sources).toHaveLength(1);

    h.visibility.setHidden(false);
    await flush();
    expect(h.sources).toHaveLength(2);
    expect(h.sources[1]!.url).toBe("/v1/events?after=9");
    h.sources[1]!.open();
    h.timers.advance(250);
    await flush();
    expect(h.refetch).toHaveBeenCalledTimes(3);
    h.feed.stop();
  });

  it("retries closed streams at 5 s up to 60 s", async () => {
    const h = feedHarness();
    await h.feed.start();
    const first = h.sources[0]!;
    first.open();
    h.timers.advance(250);
    await flush();
    const delays: number[] = [];
    for (let attempt = 0; attempt < 6; attempt++) {
      const source = h.sources[h.sources.length - 1]!;
      const before = h.sources.length;
      source.browserError(2);
      expect(source.closed).toBe(true);
      const [nextDelay] = h.timers.times();
      delays.push(nextDelay!);
      h.timers.advance(nextDelay! - 1);
      expect(h.sources.length).toBe(before);
      h.timers.advance(1);
      await flush();
      expect(h.sources.length).toBe(before + 1);
    }
    expect(delays).toEqual([5000, 10000, 20000, 40000, 60000, 60000]);
    expect(h.statuses).toContain("off");
    h.feed.stop();
  });

  it("stops on 403 and on a terminal chain_invalid server event", async () => {
    const forbidden = feedHarness({
      head: Promise.reject(Object.assign(new Error("forbidden"), { status: 403 })),
    });
    await forbidden.feed.start();
    expect(forbidden.sources).toHaveLength(0);
    expect(forbidden.statuses[forbidden.statuses.length - 1]).toBe("off");
    forbidden.timers.advance(120_000);
    expect(forbidden.sources).toHaveLength(0);
    forbidden.feed.stop();

    const unhealthy = feedHarness();
    await unhealthy.feed.start();
    const source = unhealthy.sources[0]!;
    source.open();
    source.serverError({ status: 500, code: "chain_invalid", title: "bad" });
    expect(source.closed).toBe(true);
    expect(unhealthy.statuses[unhealthy.statuses.length - 1]).toBe("unhealthy");
    unhealthy.timers.advance(120_000);
    expect(unhealthy.sources).toHaveLength(1);
    unhealthy.feed.stop();

    const scope = feedHarness();
    await scope.feed.start();
    const scoped = scope.sources[0]!;
    scoped.open();
    scoped.serverError({ status: 403, code: "insufficient_scope", title: "no" });
    expect(scoped.closed).toBe(true);
    expect(scope.statuses[scope.statuses.length - 1]).toBe("off");
    scope.timers.advance(120_000);
    expect(scope.sources).toHaveLength(1);
    scope.feed.stop();
  });

  it("tells the browser's error event from the server's terminal error event", async () => {
    const connecting = feedHarness();
    await connecting.feed.start();
    const source = connecting.sources[0]!;
    source.open();
    connecting.timers.advance(250);
    await flush();
    source.browserError(0);
    expect(source.closed).toBe(false);
    expect(connecting.statuses[connecting.statuses.length - 1]).toBe("off");
    expect(connecting.timers.times()).toEqual([]);
    connecting.feed.stop();

    // A server error without chain_invalid or 403 retries after 5 s.
    const other = feedHarness();
    await other.feed.start();
    const second = other.sources[0]!;
    second.open();
    other.timers.advance(250);
    await flush();
    second.serverError({ status: 500, code: "internal", title: "boom" });
    expect(second.closed).toBe(true);
    expect(other.timers.times()).toEqual([5000]);
    other.feed.stop();
  });

  it("matches exact and prefix event types", () => {
    expect(eventTypeMatches(["decision.*"], "decision.recorded")).toBe(true);
    expect(eventTypeMatches(["decision.*"], "decision")).toBe(false);
    expect(eventTypeMatches(["release.recorded"], "release.recorded")).toBe(true);
    expect(eventTypeMatches(["release.recorded"], "release.requested")).toBe(false);
  });
});

describe("S-258-6 refresh gate", () => {
  it("starts nothing while locked and refetches once on unlock", async () => {
    const run = vi.fn();
    const gate = createRefreshGate(run);
    gate.refresh();
    await flush();
    expect(run).toHaveBeenCalledTimes(1);
    const firstToken = gate.token();
    expect(gate.isCurrent(firstToken)).toBe(true);

    gate.lock();
    expect(gate.isLocked()).toBe(true);
    gate.refresh();
    gate.refresh();
    await flush();
    expect(run).toHaveBeenCalledTimes(1);
    expect(gate.isCurrent(firstToken)).toBe(false);

    gate.unlock();
    await flush();
    expect(run).toHaveBeenCalledTimes(2);
    expect(gate.isLocked()).toBe(false);
    expect(gate.token()).not.toBe(firstToken);
  });

  it("discards answers already in flight when a signing prompt locks the gate", async () => {
    const applied: number[] = [];
    let resolveFirst: (() => void) | null = null;
    let calls = 0;
    const gate = createRefreshGate(async (token) => {
      if (calls++ === 0) {
        await new Promise<void>((done) => {
          resolveFirst = done;
        });
      }
      if (gate.isCurrent(token)) {
        applied.push(token);
      }
    });
    gate.refresh();
    await flush();
    expect(resolveFirst).not.toBeNull();
    gate.lock();
    resolveFirst!();
    await flush();
    expect(applied).toEqual([]);
    gate.unlock();
    await flush();
    expect(applied).toHaveLength(1);
  });

  it("resolves refresh only when the refetch settles and drops answers on invalidate", async () => {
    let finish: () => void = () => undefined;
    let current: boolean | null = null;
    const gate = createRefreshGate(async (token) => {
      await new Promise<void>((done) => {
        finish = done;
      });
      current = gate.isCurrent(token);
      throw new Error("a failed refetch never rejects");
    });
    let settled = false;
    void gate.refresh().then(() => {
      settled = true;
    });
    await flush();
    expect(settled).toBe(false);
    gate.invalidate();
    finish();
    await flush();
    expect(settled).toBe(true);
    expect(current).toBe(false);
  });

  it("does not refetch on unlock while an invite is showing", async () => {
    const run = vi.fn();
    let showing = false;
    const gate = createRefreshGate(run, { isInviteShowing: () => showing });
    gate.lock();
    showing = true;
    gate.unlock();
    await flush();
    expect(run).not.toHaveBeenCalled();
    gate.refresh();
    await flush();
    expect(run).not.toHaveBeenCalled();
    showing = false;
    gate.refresh();
    await flush();
    expect(run).toHaveBeenCalledTimes(1);
  });
});
