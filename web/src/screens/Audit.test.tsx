import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { EventRecord } from "../api/client";
import { FlowError, type EventsPageResult } from "../auth/flows";
import { TEST_IDS } from "../testids";
import {
  AUDIT_PAGE_SIZE,
  auditChainStatus,
  AuditScreen,
  CHAIN_INVALID_MESSAGE,
  formatEventPayload,
  handleAuditFailure,
  initialPageQuery,
  maxEventSeq,
  maxHead,
  mergeAuditPage,
  mergeEvents,
  minEventSeq,
  newerPageQuery,
  normalizeHead,
  olderPageQuery,
  PAYLOAD_DISPLAY_LIMIT,
  replaceWithNewestPage,
} from "./Audit";

function event(seq: number, overrides: Partial<EventRecord> = {}): EventRecord {
  return {
    v: 1,
    org: "acme",
    seq,
    at: `2026-12-23T00:00:${String(seq % 60).padStart(2, "0")}Z`,
    type: "decision.recorded",
    actor: "person:alice",
    subject: "pr:acme/app#7",
    writer: "mc_app",
    payload: { decision_id: "d".repeat(64), status: "held" },
    prev_hash: (seq - 1).toString(16).padStart(64, "0"),
    hash: seq.toString(16).padStart(64, "0"),
    ...overrides,
  };
}

function eventsInRange(start: number, end: number): EventRecord[] {
  const out: EventRecord[] = [];
  for (let seq = start; seq <= end; seq += 1) {
    out.push(event(seq));
  }
  return out;
}

function pageFor(events: EventRecord[], head: number, more = false): EventsPageResult {
  return {
    events,
    nextAfter: events.length > 0 ? events[events.length - 1]!.seq : 0,
    head,
    more,
  };
}

describe("S-124-3 Audit screen", () => {
  it("renders a partial page newest-first with every column, payload details and honest partial chain status", () => {
    const rows = eventsInRange(51, 150);
    const html = renderToStaticMarkup(
      <AuditScreen
        events={rows}
        head={150}
        loading={false}
        loadingOlder={false}
        loadingNewer={false}
        error={null}
        chainError={null}
        onRefresh={() => undefined}
        onLoadOlder={() => undefined}
        onLoadNewer={() => undefined}
      />,
    );

    expect(html).toContain(`data-testid="${TEST_IDS.audit}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.auditTable}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.auditChainStatus}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.auditRefreshButton}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.auditLoadOlderButton}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.auditLoadNewerButton}"`);
    expect(html).toContain("Refresh");
    expect(html).toContain("Load older");
    expect(html).toContain("Check for new events");
    expect(html).not.toContain("disabled");
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toContain("href=");

    // Columns and a sample row.
    for (const header of ["Seq", "At", "Type", "Actor", "Subject", "Writer", "Hash", "Payload"]) {
      expect(html).toContain(`>${header}</th>`);
    }
    expect(html).toContain("decision.recorded");
    expect(html).toContain("person:alice");
    expect(html).toContain("pr:acme/app#7");
    expect(html).toContain("mc_app");
    expect(html).toContain("2026-12-23T00:00:30Z");

    // Newest first: seq 150 appears before seq 51.
    expect(html.indexOf(">150</td>")).toBeGreaterThan(-1);
    expect(html.indexOf(">51</td>")).toBeGreaterThan(-1);
    expect(html.indexOf(">150</td>")).toBeLessThan(html.indexOf(">51</td>"));

    // Short hash shown, full hash and prev_hash in the row; native collapsed details.
    const last = event(150);
    expect(html).toContain(last.hash.slice(0, 12));
    expect(html).toContain(`hash: ${last.hash}`);
    expect(html).toContain(`prev_hash: ${last.prev_hash}`);
    expect(html).toContain(`title="hash ${last.hash}\nprev_hash ${last.prev_hash}"`);
    expect(html).toContain("<details");
    expect(html).not.toContain("<details open");
    expect(html).toContain("Payload");
    expect(html).toContain("&quot;status&quot;: &quot;held&quot;");

    // Partial chain indicator reports loaded count/contiguity and points at mc audit verify.
    expect(html).toContain("Rows shown verified by the server against the hash chain");
    expect(html).toContain("loaded rows are contiguous seq 51–150; 100 of head #150 loaded");
    expect(html).toContain("full-log verification: mc audit verify");
    expect(html).not.toContain("Full log loaded");
  });

  it("shows the full chain indicator only when loaded rows are contiguous 1..head", () => {
    const full = [event(3), event(1), event(2)];
    const html = renderToStaticMarkup(
      <AuditScreen
        events={full}
        head={3}
        loading={false}
        loadingOlder={false}
        loadingNewer={false}
        error={null}
        chainError={null}
        onRefresh={() => undefined}
        onLoadOlder={() => undefined}
        onLoadNewer={() => undefined}
      />,
    );
    expect(html).toContain("Full log loaded; every row verified against the hash chain (head #3)");
    expect(html).not.toContain("Rows shown verified by the server");
    expect(html).not.toContain("full-log verification: mc audit verify");
    // Load older is hidden at seq 1; Check for new events stays available.
    expect(html).not.toContain(`data-testid="${TEST_IDS.auditLoadOlderButton}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.auditLoadNewerButton}"`);
    // Display is still newest first.
    expect(html.indexOf(">3</td>")).toBeLessThan(html.indexOf(">1</td>"));

    const gap = renderToStaticMarkup(
      <AuditScreen
        events={[event(1), event(2), event(4)]}
        head={4}
        loading={false}
        loadingOlder={false}
        loadingNewer={false}
        error={null}
        chainError={null}
      />,
    );
    expect(gap).not.toContain("Full log loaded");
    expect(gap).toContain("loaded rows are not contiguous; 3 rows loaded of head #4");
    expect(gap).not.toContain("seq 1–4");
  });

  it("shows busy button states and chain_invalid failure indicator", () => {
    const busy = renderToStaticMarkup(
      <AuditScreen
        events={eventsInRange(51, 52)}
        head={52}
        loading={true}
        loadingOlder={true}
        loadingNewer={true}
        error={null}
        chainError={null}
        onRefresh={() => undefined}
        onLoadOlder={() => undefined}
        onLoadNewer={() => undefined}
      />,
    );
    expect(busy).toContain("Refreshing…");
    expect(busy).toContain("Loading older…");
    expect(busy).toContain("Checking for new events…");
    expect(busy.match(/disabled/g)?.length).toBe(3);

    const failed = renderToStaticMarkup(
      <AuditScreen
        events={eventsInRange(51, 52)}
        head={52}
        loading={false}
        loadingOlder={false}
        loadingNewer={false}
        error={null}
        chainError={CHAIN_INVALID_MESSAGE}
        onRefresh={() => undefined}
        onLoadOlder={() => undefined}
        onLoadNewer={() => undefined}
      />,
    );
    expect(failed).toContain(`data-testid="${TEST_IDS.auditChainStatus}"`);
    expect(failed).toContain("Chain verification failed (chain_invalid)");
    expect(failed).toContain("Full-log verification: mc audit verify.");
    expect(failed).not.toContain("Rows shown verified by the server");
    // Previously verified rows remain visible; the failure adds no new rows.
    expect(failed).toContain(">51</td>");
    expect(failed).toContain(">52</td>");
    expect(failed).toContain('role="alert"');
  });

  it("renders loading, empty and escaped error states", () => {
    const loading = renderToStaticMarkup(
      <AuditScreen
        events={null}
        head={0}
        loading={true}
        loadingOlder={false}
        loadingNewer={false}
        error={null}
        chainError={null}
        onRefresh={() => undefined}
      />,
    );
    expect(loading).toContain(`data-testid="${TEST_IDS.auditLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.audit}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.statusBanner}"`);
    expect(loading).toContain("Loading event log…");
    expect(loading).toContain("Refreshing…");
    expect(loading).not.toContain(`data-testid="${TEST_IDS.auditTable}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.auditChainStatus}"`);

    const empty = renderToStaticMarkup(
      <AuditScreen
        events={[]}
        head={0}
        loading={false}
        loadingOlder={false}
        loadingNewer={false}
        error={null}
        chainError={null}
        onRefresh={() => undefined}
      />,
    );
    expect(empty).toContain(`data-testid="${TEST_IDS.audit}"`);
    expect(empty).toContain(`data-testid="${TEST_IDS.auditEmpty}"`);
    expect(empty).toContain("No events recorded yet.");
    expect(empty).toContain("No events recorded yet; nothing to verify (head #0).");
    expect(empty).not.toContain(`data-testid="${TEST_IDS.auditTable}"`);
    expect(empty).not.toContain(`data-testid="${TEST_IDS.auditLoadOlderButton}"`);
    expect(empty).not.toContain(`data-testid="${TEST_IDS.auditLoadNewerButton}"`);

    const failed = renderToStaticMarkup(
      <AuditScreen
        events={null}
        head={0}
        loading={false}
        loadingOlder={false}
        loadingNewer={false}
        error={'<script>alert("audit")</script>'}
        chainError={null}
      />,
    );
    expect(failed).toContain(`data-testid="${TEST_IDS.errorBanner}"`);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.audit}"`);
    expect(failed).not.toContain("<script>");
    expect(failed).toContain("&lt;script&gt;");
  });

  it("escapes hostile event fields and payloads as text only", () => {
    const hostile = '<script>alert("audit")</script><img src=x onerror=alert(1)>';
    const html = renderToStaticMarkup(
      <AuditScreen
        events={[
          event(7, {
            at: hostile,
            type: hostile,
            actor: hostile,
            subject: hostile,
            writer: hostile,
            hash: hostile,
            prev_hash: hostile,
            payload: { [hostile]: hostile, nested: { html: hostile } },
          }),
        ]}
        head={7}
        loading={false}
        loadingOlder={false}
        loadingNewer={false}
        error={null}
        chainError={null}
      />,
    );
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toContain("href=");
    expect(html).toContain("<details");
  });

  it("truncates long payloads for display with a clear marker", () => {
    const big = "x".repeat(PAYLOAD_DISPLAY_LIMIT + 500);
    const html = renderToStaticMarkup(
      <AuditScreen
        events={[event(9, { payload: { big } })]}
        head={9}
        loading={false}
        loadingOlder={false}
        loadingNewer={false}
        error={null}
        chainError={null}
      />,
    );
    expect(html).toContain("truncated for display");
    expect(html).not.toContain("x".repeat(PAYLOAD_DISPLAY_LIMIT + 100));

    const formatted = formatEventPayload({ big });
    expect(formatted.truncated).toBe(true);
    expect(formatted.text.endsWith("… [truncated for display]")).toBe(true);
    expect(formatted.text.length).toBeLessThanOrEqual(PAYLOAD_DISPLAY_LIMIT + 40);
    expect(formatEventPayload({ status: "held" })).toEqual({
      text: '{\n  "status": "held"\n}',
      truncated: false,
    });
    expect(formatEventPayload(undefined)).toEqual({ text: "—", truncated: false });
  });

  it("caps payload display at 8 KiB of UTF-8 bytes without splitting code points", () => {
    const marker = "\n… [truncated for display]";
    const emoji = formatEventPayload("😀".repeat(PAYLOAD_DISPLAY_LIMIT));
    expect(emoji.truncated).toBe(true);
    expect(emoji.text.endsWith(marker)).toBe(true);
    const emojiBody = emoji.text.slice(0, -marker.length);
    const emojiBytes = new TextEncoder().encode(emojiBody).length;
    expect(emojiBytes).toBeLessThanOrEqual(PAYLOAD_DISPLAY_LIMIT);
    expect(emojiBytes).toBeGreaterThan(PAYLOAD_DISPLAY_LIMIT - 4);
    // No lone surrogate from a split UTF-16 pair.
    expect(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(emojiBody)).toBe(
      false,
    );

    const accent = formatEventPayload({ big: "é".repeat(PAYLOAD_DISPLAY_LIMIT) });
    expect(accent.truncated).toBe(true);
    const accentBody = accent.text.slice(0, -marker.length);
    expect(new TextEncoder().encode(accentBody).length).toBeLessThanOrEqual(
      PAYLOAD_DISPLAY_LIMIT,
    );
    expect(accentBody).not.toContain("\uFFFD");
  });

  it("handles missing or partial event fields without crashing", () => {
    const partial = {
      seq: 4,
      payload: undefined,
    } as unknown as EventRecord;
    const html = renderToStaticMarkup(
      <AuditScreen
        events={[partial]}
        head={4}
        loading={false}
        loadingOlder={false}
        loadingNewer={false}
        error={null}
        chainError={null}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.auditTable}"`);
    expect(html).toContain(">4</td>");
    expect(html).toContain("—");
    expect(html).toContain("loaded rows are contiguous seq 4; 1 of head #4 loaded");
  });

  it("computes newest, older and newer page queries and merges by seq", () => {
    expect(AUDIT_PAGE_SIZE).toBe(100);
    expect(initialPageQuery(0)).toEqual({ after: 0, limit: 100 });
    expect(initialPageQuery(50)).toEqual({ after: 0, limit: 100 });
    expect(initialPageQuery(100)).toEqual({ after: 0, limit: 100 });
    expect(initialPageQuery(150)).toEqual({ after: 50, limit: 100 });
    expect(initialPageQuery(250)).toEqual({ after: 150, limit: 100 });

    expect(olderPageQuery(1)).toBeNull();
    expect(olderPageQuery(0)).toBeNull();
    expect(olderPageQuery(51)).toEqual({ after: 0, limit: 50 });
    expect(olderPageQuery(101)).toEqual({ after: 0, limit: 100 });
    expect(olderPageQuery(251)).toEqual({ after: 150, limit: 100 });

    expect(newerPageQuery(150)).toEqual({ after: 150, limit: 100 });
    expect(newerPageQuery(0)).toEqual({ after: 0, limit: 100 });

    const merged = mergeEvents([event(3), event(1)], [event(2), event(3, { actor: "new" })]);
    expect(merged.map((row) => row.seq)).toEqual([1, 2, 3]);
    expect(merged[2]!.actor).toBe("new");
    expect(minEventSeq(merged)).toBe(1);
    expect(maxEventSeq(merged)).toBe(3);
    expect(minEventSeq([])).toBeNull();
    expect(maxEventSeq([])).toBeNull();

    expect(normalizeHead(Number.NaN)).toBe(0);
    expect(normalizeHead(-4)).toBe(0);
    expect(normalizeHead(12.9)).toBe(12);
    expect(maxHead(0, Number.NaN, 150, 300)).toBe(300);
  });

  it("replaces rows on refresh so >100 new events cannot leave an unfillable gap", () => {
    const previous = { events: eventsInRange(51, 150), head: 150 };
    const refreshed = replaceWithNewestPage(previous, 300, pageFor(eventsInRange(201, 300), 300));
    expect(refreshed.head).toBe(300);
    expect(refreshed.events!.map((row) => row.seq)).toEqual(
      eventsInRange(201, 300).map((row) => row.seq),
    );
    // The old 51–150 rows are replaced, so there is no 151–200 hole inside the rows.
    expect(refreshed.events!.some((row) => row.seq <= 150)).toBe(false);
    expect(auditChainStatus(refreshed.events!, refreshed.head).text).toContain(
      "loaded rows are contiguous seq 201–300; 100 of head #300 loaded",
    );

    // Load older walks below the new first seq and fills toward 1 without a gap.
    const query = olderPageQuery(minEventSeq(refreshed.events!)!);
    expect(query).toEqual({ after: 100, limit: 100 });
    const filled = mergeAuditPage(refreshed, pageFor(eventsInRange(101, 200), 300));
    expect(minEventSeq(filled.events!)).toBe(101);
    expect(maxEventSeq(filled.events!)).toBe(300);
    expect(filled.events!.map((row) => row.seq)).toEqual(
      eventsInRange(101, 300).map((row) => row.seq),
    );
    const complete = mergeAuditPage(filled, pageFor(eventsInRange(1, 100), 300));
    expect(auditChainStatus(complete.events!, complete.head).kind).toBe("full");
  });

  it("merges older/newer pages in seq order, dedupes overlaps and advances head", () => {
    const base = { events: eventsInRange(51, 150), head: 150 };
    const older = mergeAuditPage(base, pageFor(eventsInRange(1, 50), 150));
    expect(older.events!.map((row) => row.seq)).toEqual(
      eventsInRange(1, 150).map((row) => row.seq),
    );

    const newer = mergeAuditPage(older, pageFor(eventsInRange(151, 250), 300, true));
    expect(newer.head).toBe(300);
    expect(newer.events!.map((row) => row.seq)).toEqual(
      eventsInRange(1, 250).map((row) => row.seq),
    );
    const behind = auditChainStatus(newer.events!, newer.head);
    expect(behind.kind).toBe("partial");
    expect(behind.text).toContain("loaded rows are contiguous seq 1–250; 250 of head #300 loaded");

    // Overlapping incoming rows replace/dedupe and keep ascending order.
    const overlap = mergeAuditPage(newer, pageFor(eventsInRange(240, 250), 300));
    expect(overlap.events!.map((row) => row.seq)).toEqual(
      eventsInRange(1, 250).map((row) => row.seq),
    );
    const complete = mergeAuditPage(overlap, pageFor(eventsInRange(251, 300), 300));
    expect(auditChainStatus(complete.events!, complete.head).kind).toBe("full");
  });

  it("routes 401, chain_invalid and other failures to their handlers", () => {
    const calls: string[] = [];
    const handlers = {
      onUnauthorized: () => calls.push("unauthorized"),
      onChainInvalid: () => calls.push("chain-invalid"),
      onError: (message: string) => calls.push(`error:${message}`),
    };
    handleAuditFailure(new FlowError("session expired", 401, "unauthenticated"), handlers);
    handleAuditFailure(new FlowError("tampered row", 500, "chain_invalid"), handlers);
    handleAuditFailure(new FlowError("server broke", 500, "internal"), handlers);
    handleAuditFailure(new Error("network down"), handlers);
    expect(calls).toEqual([
      "unauthorized",
      "chain-invalid",
      "error:server broke",
      "error:network down",
    ]);
  });

  it("derives honest full, partial and empty chain status", () => {
    const full = auditChainStatus(eventsInRange(1, 5), 5);
    expect(full.kind).toBe("full");
    expect(full.text).toBe("Full log loaded; every row verified against the hash chain (head #5)");

    const partial = auditChainStatus(eventsInRange(51, 150), 150);
    expect(partial.kind).toBe("partial");
    expect(partial.text).toContain("Rows shown verified by the server against the hash chain");
    expect(partial.text).toContain(
      "loaded rows are contiguous seq 51–150; 100 of head #150 loaded",
    );
    expect(partial.text).toContain("mc audit verify");

    // Head bigger than loaded rows is not full.
    const behind = auditChainStatus(eventsInRange(1, 5), 8);
    expect(behind.kind).toBe("partial");
    expect(behind.text).toContain("loaded rows are contiguous seq 1–5; 5 of head #8 loaded");

    // Missing rows inside the range are not full and the wording does not imply a contiguous range.
    const gap = auditChainStatus([event(1), event(2), event(4)], 4);
    expect(gap.kind).toBe("partial");
    expect(gap.text).toContain("loaded rows are not contiguous; 3 rows loaded of head #4");
    expect(gap.text).not.toContain("seq 1–4");

    // Duplicate or malformed seqs are never reported as contiguous/full or as undefined–N.
    const malformed = auditChainStatus(
      [event(4), { ...event(4), seq: undefined } as unknown as EventRecord],
      4,
    );
    expect(malformed.kind).toBe("partial");
    expect(malformed.text).toContain("loaded rows are not contiguous; 2 rows loaded of head #4");
    expect(malformed.text).not.toContain("undefined");
    expect(malformed.text).not.toContain("seq 4–");

    const duplicate = auditChainStatus([event(4), event(4)], 4);
    expect(duplicate.kind).toBe("partial");
    expect(duplicate.text).toContain("loaded rows are not contiguous; 2 rows loaded of head #4");
    expect(duplicate.text).not.toContain("seq 4–");

    const noValidSeq = auditChainStatus(
      [{ ...event(1), seq: Number.NaN } as unknown as EventRecord],
      3,
    );
    expect(noValidSeq.kind).toBe("partial");
    expect(noValidSeq.text).toContain("No rows with a valid seq loaded of head #3");
    expect(noValidSeq.text).not.toContain("NaN");

    const empty = auditChainStatus([], 0);
    expect(empty.kind).toBe("empty");
    expect(empty.text).toContain("head #0");

    const emptyWithHead = auditChainStatus([], 3);
    expect(emptyWithHead.kind).toBe("partial");
    expect(emptyWithHead.text).toContain("head #3");
  });

  it("keeps stable audit testids", () => {
    expect(TEST_IDS.audit).toBe("audit");
    expect(TEST_IDS.auditTable).toBe("audit-table");
    expect(TEST_IDS.auditChainStatus).toBe("audit-chain-status");
    expect(TEST_IDS.auditRefreshButton).toBe("audit-refresh-button");
    expect(TEST_IDS.auditLoadOlderButton).toBe("audit-load-older-button");
    expect(TEST_IDS.auditLoadNewerButton).toBe("audit-load-newer-button");
    expect(TEST_IDS.auditEmpty).toBe("audit-empty");
  });
});
