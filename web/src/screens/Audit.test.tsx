import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { EventRecord } from "../api/client";
import { FlowError, type EventsPageResult } from "../auth/flows";
import { TEST_IDS } from "../testids";
import { FakeGate, SESSION } from "../testing/gate";
import { byTestId, click, findAll } from "../testing/miniDom";
import {
  AUDIT_PAGE_SIZE,
  auditChainStatus,
  AuditScreen,
  auditErrorMessage,
  CHAIN_INVALID_MESSAGE,
  EMPTY_AUDIT_MESSAGE,
  formatEventJson,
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
  START_OF_LOG_MESSAGE,
  type AuditAction,
  type AuditScreenProps,
} from "./Audit";

function event(seq: number, overrides: Partial<EventRecord> = {}): EventRecord {
  return {
    v: 1,
    org: "acme",
    seq,
    at: `2026-12-23T00:00:${String(seq % 60).padStart(2, "0")}Z`,
    type: "policy.version",
    actor: "person:alice",
    subject: "subj",
    writer: "mc_app",
    payload: {},
    prev_hash: (seq - 1).toString(16).padStart(64, "0"),
    hash: seq.toString(16).padStart(64, "0"),
    ...overrides,
  };
}

function eventsInRange(start: number, end: number): EventRecord[] {
  const out: EventRecord[] = [];
  for (let seq = start; seq <= end; seq += 1) {
    out.push(event(seq, { type: "policy.version", payload: {} }));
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

function screen(overrides: Partial<AuditScreenProps> = {}): string {
  return renderToStaticMarkup(
    <AuditScreen
      events={eventsInRange(51, 150)}
      head={150}
      loading={false}
      loadingOlder={false}
      loadingNewer={false}
      error={null}
      chainError={null}
      onRefresh={() => undefined}
      onLoadOlder={() => undefined}
      onLoadNewer={() => undefined}
      {...overrides}
    />,
  );
}

function sentenceHtml(html: string): string {
  const match = html.match(/<span class="audit-sentence"[^>]*>([\s\S]*?)<\/span>/);
  return match ? match[1]! : "";
}

describe("S-124-3 Audit screen", () => {
  it("renders a partial page newest-first as a list with plain sentences, collapsed raw JSON and honest partial chain status", () => {
    const rows = eventsInRange(51, 150);
    const html = screen({ events: rows, head: 150 });

    expect(html).toContain(`data-testid="${TEST_IDS.audit}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.auditTable}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.auditChainStatus}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.auditRefreshButton}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.auditLoadOlderButton}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.auditLoadNewerButton}"`);
    expect(html.match(/data-testid="audit-row"/g)?.length).toBe(100);
    expect(html.match(/data-testid="audit-raw-json"/g)?.length).toBe(100);
    expect(html).toContain("Refresh");
    expect(html).toContain("Load older");
    expect(html).toContain("Check for new events");
    expect(html).not.toMatch(/\saria-disabled=/);
    expect(html).not.toMatch(/\sdisabled(?:="[^"]*")?[\s>]/);
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toContain("href=");
    expect(html).toContain('<ul class="audit-list" data-testid="audit-table">');

    // The old table columns are gone; the sentence, time and seq are shown.
    expect(html).not.toContain("<table");
    expect(html).not.toContain(">Payload</summary>");
    expect(html).toContain("New rules took effect");
    expect(html).toContain("2026-12-23T00:00:30Z");

    // Newest first: #150 appears before #51.
    expect(html.indexOf(">#150</span>")).toBeGreaterThan(-1);
    expect(html.indexOf(">#51</span>")).toBeGreaterThan(-1);
    expect(html.indexOf(">#150</span>")).toBeLessThan(html.indexOf(">#51</span>"));

    // Raw JSON is the whole event, collapsed, with its own accessible name.
    const last = event(150, { type: "policy.version", payload: {} });
    expect(html).toContain(`Raw JSON<span class="visually-hidden"> of event 150</span>`);
    expect(html).toContain("<details");
    expect(html).not.toContain("<details open");
    expect(html).toContain(`&quot;hash&quot;: &quot;${last.hash}&quot;`);
    expect(html).toContain(`&quot;prev_hash&quot;: &quot;${last.prev_hash}&quot;`);
    expect(html).toContain(`&quot;type&quot;: &quot;policy.version&quot;`);

    // Partial chain indicator reports the shown range and points at mc audit verify.
    expect(html).toContain(
      "Showing events 51 to 150 of 150. The gate checked these against the hash chain. To check the whole log, run mc audit verify.",
    );
    expect(html).not.toContain("This is the whole log");
  });

  it("shows the full chain indicator only when loaded rows are contiguous 1..head", () => {
    const full = [event(3), event(1), event(2)];
    const html = screen({ events: full, head: 3 });
    expect(html).toContain(
      "This is the whole log: 3 events. The gate checked every one against the hash chain.",
    );
    expect(html).not.toContain("Showing events");
    expect(html).not.toContain("To check the whole log");
    // Load older is hidden at seq 1, replaced by the start-of-log line.
    expect(html).not.toContain(`data-testid="${TEST_IDS.auditLoadOlderButton}"`);
    expect(html.replace(/&#x27;/g, "'")).toContain(START_OF_LOG_MESSAGE);
    expect(html).toContain(`data-testid="${TEST_IDS.auditLoadNewerButton}"`);
    expect(html.indexOf(">#3</span>")).toBeLessThan(html.indexOf(">#1</span>"));

    const gap = screen({ events: [event(1), event(2), event(4)], head: 4 });
    expect(gap).not.toContain("This is the whole log");
    expect(gap.replace(/&#x27;/g, "'")).toContain(
      "Showing 3 of 4 events. Some events between these aren't shown. The gate checked the events shown against the hash chain. To check the whole log, run mc audit verify.",
    );
    expect(gap).not.toContain("1 to 4");
    expect(gap).not.toContain("seq 1–4");
  });

  it("uses aria-disabled while busy instead of disabled, and shows the chain_invalid alert while keeping rows", () => {
    const busy = screen({ loading: true, loadingOlder: true, loadingNewer: true });
    expect(busy).toContain("Refreshing…");
    expect(busy).toContain("Loading older…");
    expect(busy).toContain("Checking for new events…");
    expect(busy.match(/aria-disabled="true"/g)?.length).toBe(3);
    expect(busy).not.toMatch(/\sdisabled(?:="[^"]*")?[\s>]/);

    const failed = screen({ chainError: CHAIN_INVALID_MESSAGE });
    const failedText = failed.replace(/&#x27;/g, "'");
    expect(failed).toContain(`data-testid="${TEST_IDS.auditChainStatus}"`);
    expect(failedText).toContain(
      "The gate's event log failed its check. Don't release anything until an admin has looked at it.",
    );
    expect(failedText).toContain("The requested events aren't shown.");
    expect(failedText).toContain("Run mc audit verify to check the whole log.");
    expect(failed).toContain('role="alert"');
    expect(failed).not.toContain("The gate checked these against the hash chain");
    // Previously verified rows remain visible; the failure adds no new rows.
    expect(failed).toContain(">#51</span>");
    expect(failed).toContain(">#52</span>");
  });

  it("renders loading, empty and escaped error states", () => {
    const loading = screen({ events: null, head: 0, loading: true });
    expect(loading).toContain(`data-testid="${TEST_IDS.auditLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.audit}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.statusBanner}"`);
    expect(loading).toContain("Loading the activity log…");
    expect(loading).toContain("Refreshing…");
    expect(loading).not.toContain(`data-testid="${TEST_IDS.auditTable}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.auditChainStatus}"`);

    const empty = screen({ events: [], head: 0 });
    expect(empty).toContain(`data-testid="${TEST_IDS.audit}"`);
    expect(empty).toContain(`data-testid="${TEST_IDS.auditEmpty}"`);
    expect(empty).toContain(EMPTY_AUDIT_MESSAGE);
    expect(empty).toContain("This is the whole log: 0 events. Nothing to verify.");
    expect(empty).not.toContain(`data-testid="${TEST_IDS.auditTable}"`);
    expect(empty).not.toContain(`data-testid="${TEST_IDS.auditLoadOlderButton}"`);
    expect(empty).not.toContain(`data-testid="${TEST_IDS.auditLoadNewerButton}"`);

    const failed = screen({
      events: null,
      head: 0,
      loading: false,
      error: '<script>alert("audit")</script>',
    });
    expect(failed).toContain(`data-testid="${TEST_IDS.errorBanner}"`);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.audit}"`);
    expect(failed).not.toContain("<script>");
    expect(failed).toContain("&lt;script&gt;");
  });

  it("escapes hostile event fields and payloads as text only", () => {
    const hostile = '<script>alert("audit")</script><img src=x onerror=alert(1)>';
    const html = screen({
      events: [
        event(7, {
          type: hostile,
          at: hostile,
          actor: hostile,
          subject: hostile,
          writer: hostile,
          hash: hostile,
          prev_hash: hostile,
          payload: { [hostile]: hostile, nested: { html: hostile } },
        }),
      ],
      head: 7,
    });
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toContain("href=");
    expect(html).toContain("<details");
    expect(html).toContain(`data-testid="${TEST_IDS.auditUnknownEvent}"`);
  });

  it("truncates long raw JSON for display with a Show all button", () => {
    const big = "x".repeat(PAYLOAD_DISPLAY_LIMIT + 500);
    const bigEvent = event(9, { payload: { big } });
    const html = screen({ events: [bigEvent], head: 9 });
    expect(html).toContain("truncated for display");
    expect(html).toContain("Show all");
    expect(html).not.toContain("x".repeat(PAYLOAD_DISPLAY_LIMIT + 100));

    const formatted = formatEventJson(bigEvent);
    expect(formatted.truncated).toBe(true);
    expect(formatted.shown.endsWith("… [truncated for display]")).toBe(true);
    expect(formatted.full.length).toBeGreaterThan(PAYLOAD_DISPLAY_LIMIT);
    expect(JSON.parse(formatted.full)).toEqual(bigEvent);
    const small = event(10, { payload: { status: "held" } });
    expect(formatEventJson(small).truncated).toBe(false);
    expect(formatEventJson(small).shown).toBe(formatEventJson(small).full);
  });

  it("caps raw JSON display at 8 KiB of UTF-8 bytes without splitting code points", () => {
    const marker = "\n… [truncated for display]";
    const emojiEvent = event(11, { payload: { big: "😀".repeat(PAYLOAD_DISPLAY_LIMIT) } });
    const emoji = formatEventJson(emojiEvent);
    expect(emoji.truncated).toBe(true);
    expect(emoji.shown.endsWith(marker)).toBe(true);
    const emojiBody = emoji.shown.slice(0, -marker.length);
    const emojiBytes = new TextEncoder().encode(emojiBody).length;
    expect(emojiBytes).toBeLessThanOrEqual(PAYLOAD_DISPLAY_LIMIT);
    expect(emojiBytes).toBeGreaterThan(PAYLOAD_DISPLAY_LIMIT - 4);
    expect(
      /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(emojiBody),
    ).toBe(false);

    const accentEvent = event(12, { payload: { big: "é".repeat(PAYLOAD_DISPLAY_LIMIT) } });
    const accent = formatEventJson(accentEvent);
    expect(accent.truncated).toBe(true);
    const accentBody = accent.shown.slice(0, -marker.length);
    expect(new TextEncoder().encode(accentBody).length).toBeLessThanOrEqual(PAYLOAD_DISPLAY_LIMIT);
    expect(accentBody).not.toContain("\uFFFD");
  });

  it("handles missing or partial event fields without crashing", () => {
    const partial = {
      seq: 4,
      payload: undefined,
    } as unknown as EventRecord;
    const html = screen({ events: [partial], head: 4 });
    expect(html).toContain(`data-testid="${TEST_IDS.auditTable}"`);
    expect(html).toContain(">#4</span>");
    expect(html).toContain("—");
    expect(html).toContain(
      "Showing event 4 of 4. The gate checked this against the hash chain. To check the whole log, run mc audit verify.",
    );
    expect(html).not.toContain("Showing events 4 to 4");
    expect(html).not.toContain("undefined");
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
      "Showing events 201 to 300 of 300.",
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
    expect(behind.text).toContain("Showing events 1 to 250 of 300.");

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
    expect(full.text).toBe(
      "This is the whole log: 5 events. The gate checked every one against the hash chain.",
    );

    const one = auditChainStatus([event(1)], 1);
    expect(one.kind).toBe("full");
    expect(one.text).toBe("This is the whole log: 1 event. The gate checked every one against the hash chain.");

    const partial = auditChainStatus(eventsInRange(51, 150), 150);
    expect(partial.kind).toBe("partial");
    expect(partial.text).toBe(
      "Showing events 51 to 150 of 150. The gate checked these against the hash chain. To check the whole log, run mc audit verify.",
    );

    // Head bigger than loaded rows is not full.
    const behind = auditChainStatus(eventsInRange(1, 5), 8);
    expect(behind.kind).toBe("partial");
    expect(behind.text).toContain("Showing events 1 to 5 of 8.");

    // Missing rows inside the range are not full and the wording does not imply a contiguous range.
    const gap = auditChainStatus([event(1), event(2), event(4)], 4);
    expect(gap.kind).toBe("partial");
    expect(gap.text).toContain(
      "Showing 3 of 4 events. Some events between these aren't shown. The gate checked the events shown against the hash chain. To check the whole log, run mc audit verify.",
    );
    expect(gap.text).not.toContain("1 to 4");

    // Duplicate or malformed seqs are never reported as contiguous/full or as undefined–N.
    const malformed = auditChainStatus(
      [event(4), { ...event(4), seq: undefined } as unknown as EventRecord],
      4,
    );
    expect(malformed.kind).toBe("partial");
    expect(malformed.text).toContain("Showing 2 of 4 events. Some events between these aren't shown.");
    expect(malformed.text).not.toContain("undefined");
    expect(malformed.text).not.toContain("4 to 4");

    const duplicate = auditChainStatus([event(4), event(4)], 4);
    expect(duplicate.kind).toBe("partial");
    expect(duplicate.text).toContain("Showing 2 of 4 events. Some events between these aren't shown.");
    expect(duplicate.text).not.toContain("4 to 4");

    const noValidSeq = auditChainStatus(
      [{ ...event(1), seq: Number.NaN } as unknown as EventRecord],
      3,
    );
    expect(noValidSeq.kind).toBe("partial");
    expect(noValidSeq.text).toContain("No events with a valid number are shown of 3.");
    expect(noValidSeq.text).not.toContain("NaN");

    const empty = auditChainStatus([], 0);
    expect(empty.kind).toBe("empty");
    expect(empty.text).toBe("This is the whole log: 0 events. Nothing to verify.");

    const emptyWithHead = auditChainStatus([], 3);
    expect(emptyWithHead.kind).toBe("partial");
    expect(emptyWithHead.text).toContain("No events are shown of this log.");
  });

  it("keeps stable audit testids", () => {
    expect(TEST_IDS.audit).toBe("audit");
    expect(TEST_IDS.auditTable).toBe("audit-table");
    expect(TEST_IDS.auditRow).toBe("audit-row");
    expect(TEST_IDS.auditRawJson).toBe("audit-raw-json");
    expect(TEST_IDS.auditUnknownEvent).toBe("audit-unknown-event");
    expect(TEST_IDS.auditChainStatus).toBe("audit-chain-status");
    expect(TEST_IDS.auditRefreshButton).toBe("audit-refresh-button");
    expect(TEST_IDS.auditLoadOlderButton).toBe("audit-load-older-button");
    expect(TEST_IDS.auditLoadNewerButton).toBe("audit-load-newer-button");
    expect(TEST_IDS.auditEmpty).toBe("audit-empty");
  });
});

describe("S-307-2c S-307-2d Audit rendering of unknown types and hostile text", () => {
  it("shows an unknown type's name as text in code and its JSON, including constructor and __proto__", () => {
    for (const name of ["constructor", "__proto__", "foo.bar"]) {
      const html = screen({ events: [event(5, { type: name, payload: { x: 1 } })], head: 5 });
      expect(html).toContain(`<code>${name}</code>`);
      expect(html).toContain("This page doesn&#x27;t know this event type:");
      expect(html).toContain(`data-testid="${TEST_IDS.auditUnknownEvent}"`);
      expect(html).toContain(`&quot;type&quot;: &quot;${name}&quot;`);
    }
    const bidi = screen({ events: [event(6, { type: "foo.evil\u202Egnp", payload: {} })], head: 6 });
    expect(bidi).not.toContain("\u202E");
    expect(bidi).toContain("<code>foo.evil\\u202egnp</code>");
  });

  it("never turns hostile repo, login, check id, branch or path into markup, a link or sentence text", () => {
    const markup = '<img src=x onerror=alert(1)>';
    const url = "javascript:alert(1)";
    const bidi = "evil\u202Egnp.exe";
    const hostile = [markup, url, bidi];
    const events: EventRecord[] = [
      event(1, {
        type: "decision.opened",
        subject: markup,
        payload: { decision_id: markup, pr: 1, key: { repo: hostile[0] }, checks: [hostile[1]] },
      }),
      event(2, {
        type: "pr.snapshot",
        payload: {
          repo: hostile[1],
          pr: 1,
          head: hostile[2],
          base_ref: hostile[0],
          entries: [{ path: hostile[0], status: "modified" }],
          links: [{ path: hostile[1], target: hostile[2], side: "head" }],
          complete: false,
        },
      }),
      event(3, {
        type: "run.recorded",
        payload: { check: hostile[0], decision: hostile[1], outcome: "pass", error: hostile[2] },
      }),
      event(4, {
        type: "verdict.recorded",
        payload: { check: hostile[1], decision: hostile[2], kind: "deny" },
      }),
      event(5, {
        type: "release.requested",
        payload: { action: { action: "release", repo: hostile[0], pr: 4 } },
      }),
      event(6, {
        type: "credential.asserted",
        payload: { person_id: hostile[1], credential_id: hostile[2], purpose: "sign_in" },
      }),
      event(7, {
        type: "gate.rp_configured",
        payload: { rp_id: url, origin: url },
      }),
      event(8, {
        type: "repo.identified",
        payload: { id: 1, name: hostile[0] },
      }),
      event(9, {
        type: "person.github_linked",
        subject: hostile[1],
        payload: { person_id: hostile[2], github_login: hostile[0] },
      }),
    ];
    for (const item of events) {
      const html = screen({ events: [item], head: item.seq });
      expect(html).not.toMatch(/<img/i);
      expect(html).not.toContain("<a ");
      expect(html).not.toContain("href=");
      expect(html).not.toMatch(/\sstyle=/i);
      const sentence = sentenceHtml(html);
      expect(sentence, `seq ${item.seq}`).not.toContain("img");
      expect(sentence, `seq ${item.seq}`).not.toContain("javascript:");
      expect(sentence, `seq ${item.seq}`).not.toContain("alert");
      expect(sentence, `seq ${item.seq}`).not.toContain("evil");
      expect(sentence, `seq ${item.seq}`).not.toContain("\u202E");
    }
  });

  it("escapes hidden characters in raw JSON and it parses back to the same event", () => {
    const hostile = event(12, {
      type: "pr.snapshot",
      subject: "evil\u202Esubject",
      payload: {
        repo: "app",
        pr: 1,
        head: "a".repeat(40),
        base_ref: "feature\u202Ebranch",
        entries: [{ path: "docs/\u202Epath.md", status: "modified" }],
        links: [],
        complete: true,
      },
    });
    const raw = formatEventJson(hostile);
    expect(raw.full).not.toContain("\u202E");
    expect(raw.full).toContain("\\u202e");
    expect(JSON.parse(raw.full)).toEqual(hostile);

    const html = screen({ events: [hostile], head: 12 });
    expect(html).not.toContain("\u202E");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("href=");
    expect(sentenceHtml(html)).not.toContain("\u202E");
  });
});

function emptyPage(head: number): { events: EventRecord[]; next_after: number; head: number; more: boolean } {
  return { events: [], next_after: 0, head, more: false };
}

function eventsPage(events: EventRecord[], head: number): {
  events: EventRecord[];
  next_after: number;
  head: number;
  more: boolean;
} {
  return {
    events,
    next_after: events.length > 0 ? events[events.length - 1]!.seq : 0,
    head,
    more: false,
  };
}

const PROBE_PATH = "/events?after=0&limit=1";

async function openAudit(gate: FakeGate, rows: EventRecord[], head: number): Promise<void> {
  gate.holdEvents = true;
  gate.holdPeople = true;
  await gate.open("/audit", { session: SESSION });
  await gate.request(PROBE_PATH).json(emptyPage(head));
  const after = Math.max(head - AUDIT_PAGE_SIZE, 0);
  await gate.request(`/events?after=${after}&limit=100`).json(eventsPage(rows, head));
}

async function dropNames(gate: FakeGate): Promise<void> {
  for (const path of ["/people", "/keys"]) {
    for (const request of [...gate.waiting(path)]) {
      await request.drop();
    }
  }
}

async function rejectNames(gate: FakeGate): Promise<void> {
  for (const request of [...gate.waiting("/people")]) {
    await request.problem(401, "unauthenticated");
  }
  for (const request of [...gate.waiting("/keys")]) {
    await request.problem(500, "internal");
  }
}

async function answerNames(gate: FakeGate, names: Array<[string, string]>, keys: Array<[string, string]>): Promise<void> {
  for (const request of [...gate.waiting("/people")]) {
    await request.json({ items: names.map(([person_id, github_login]) => ({ person_id, github_login })) });
  }
  for (const request of [...gate.waiting("/keys")]) {
    await request.json({
      items: keys.map(([credential_id, github_login]) => ({
        credential_id,
        person: { person_id: "per_" + "0".repeat(32), github_login },
      })),
    });
  }
}

const ACTION_PATH: Record<AuditAction, string> = {
  refresh: PROBE_PATH,
  older: "/events?after=0&limit=50",
  newer: "/events?after=150&limit=100",
};

async function clickAction(gate: FakeGate, action: AuditAction): Promise<void> {
  const testId =
    action === "refresh"
      ? TEST_IDS.auditRefreshButton
      : action === "older"
        ? TEST_IDS.auditLoadOlderButton
        : TEST_IDS.auditLoadNewerButton;
  await gate.act(() => click(byTestId(gate.page, testId)));
}

function rowCount(gate: FakeGate): number {
  return findAll(gate.page, (el) => el.getAttribute("data-testid") === TEST_IDS.auditRow).length;
}

function textOf(gate: FakeGate, testId: string): string {
  return byTestId(gate.page, testId)?.textContent ?? "";
}

describe("S-307-5 Audit empty and error next steps", () => {
  it("gives the empty state a next step", async () => {
    const gate = new FakeGate();
    try {
      await openAudit(gate, [], 0);
      await dropNames(gate);
      expect(textOf(gate, TEST_IDS.auditEmpty)).toBe(EMPTY_AUDIT_MESSAGE);
      expect(textOf(gate, TEST_IDS.auditEmpty)).toContain("Choose Refresh");
      expect(byTestId(gate.page, TEST_IDS.errorBanner)).toBeNull();
    } finally {
      await gate.close();
    }
  });

  it("keeps a row's element when Check for new events adds a newer row above it", async () => {
    const gate = new FakeGate();
    try {
      const rows = [event(1), event(2)];
      await openAudit(gate, rows, 2);
      await dropNames(gate);
      const rowElements = () =>
        findAll(gate.page, (el) => el.getAttribute("data-testid") === TEST_IDS.auditRow);
      const rowFor = (seq: number) =>
        rowElements().find((el) => el.textContent.includes(`#${seq}`))!;
      const before = rowFor(2);
      await gate.act(() => click(byTestId(gate.page, TEST_IDS.auditLoadNewerButton)));
      await gate.request("/events?after=2&limit=100").json(eventsPage([event(3)], 3));
      expect(rowElements()).toHaveLength(3);
      expect(rowFor(2)).toBe(before);
    } finally {
      await gate.close();
    }
  });

  it("loads names beside the page and on Refresh, and a failed names read changes nothing else", async () => {
    const ADA = "per_" + "a".repeat(32);
    const rows = [
      event(1, { type: "person.added", subject: ADA, payload: { person_id: ADA } }),
      event(2, {
        type: "credential.revoked",
        subject: "KeyBen",
        payload: { credential_id: "KeyBen" },
      }),
    ];
    const gate = new FakeGate();
    try {
      await openAudit(gate, rows, 2);
      // The page loads before names answer, with the general sentences.
      expect(byTestId(gate.page, TEST_IDS.audit)).not.toBeNull();
      expect(textOf(gate, TEST_IDS.auditTable)).toContain("A person was added");
      expect(textOf(gate, TEST_IDS.auditTable)).toContain("A key was revoked");
      // A failed names read (even a 401) changes nothing else.
      await rejectNames(gate);
      expect(byTestId(gate.page, TEST_IDS.errorBanner)).toBeNull();
      expect(byTestId(gate.page, TEST_IDS.signInButton)).toBeNull();
      expect(rowCount(gate)).toBe(2);
      expect(textOf(gate, TEST_IDS.auditTable)).toContain("A person was added");

      // Refresh reads names again and the named sentences appear.
      await clickAction(gate, "refresh");
      await gate.request(PROBE_PATH).json(emptyPage(2));
      await gate.request("/events?after=0&limit=100").json(eventsPage(rows, 2));
      await answerNames(gate, [[ADA, "ada"]], [["KeyBen", "ben"]]);
      expect(textOf(gate, TEST_IDS.auditTable)).toContain("ada was added");
      expect(textOf(gate, TEST_IDS.auditTable)).toContain("A key of ben was revoked");

      // A later failed names read keeps the names already known.
      await clickAction(gate, "refresh");
      await gate.request(PROBE_PATH).json(emptyPage(2));
      await gate.request("/events?after=0&limit=100").json(eventsPage(rows, 2));
      await rejectNames(gate);
      expect(byTestId(gate.page, TEST_IDS.errorBanner)).toBeNull();
      expect(byTestId(gate.page, TEST_IDS.signInButton)).toBeNull();
      expect(textOf(gate, TEST_IDS.auditTable)).toContain("ada was added");
    } finally {
      await gate.close();
    }
  });

  it("says what to do next for 403, 500, no answer and chain_invalid for each button, and a 401 signs out", async () => {
    const rows = eventsInRange(51, 150);
    const actions: Array<[AuditAction, string]> = [
      ["refresh", "Refresh"],
      ["older", "Load older"],
      ["newer", "Check for new events"],
    ];
    for (const [action, button] of actions) {
      const gate = new FakeGate();
      try {
        await openAudit(gate, rows, 150);
        await answerNames(gate, [], []);
        expect(rowCount(gate)).toBe(100);

        // 403
        await clickAction(gate, action);
        await gate.request(ACTION_PATH[action]).problem(403, "forbidden");
        await answerNames(gate, [], []);
        expect(textOf(gate, TEST_IDS.errorBanner)).toBe("Your role can't see this. Ask an Admin.");
        expect(rowCount(gate)).toBe(100);

        // 500
        await clickAction(gate, action);
        await gate.request(ACTION_PATH[action]).problem(500, "internal");
        await answerNames(gate, [], []);
        expect(textOf(gate, TEST_IDS.errorBanner)).toBe(
          `The gate had an error. Choose ${button} to try again.`,
        );
        expect(rowCount(gate)).toBe(100);

        // No answer
        await clickAction(gate, action);
        await gate.request(ACTION_PATH[action]).drop();
        await answerNames(gate, [], []);
        expect(textOf(gate, TEST_IDS.errorBanner)).toBe(
          `Can't reach the gate. Choose ${button} to try again.`,
        );
        expect(rowCount(gate)).toBe(100);

        // chain_invalid
        await clickAction(gate, action);
        await gate.request(ACTION_PATH[action]).problem(500, "chain_invalid");
        await answerNames(gate, [], []);
        const chain = byTestId(gate.page, TEST_IDS.auditChainStatus);
        expect(chain?.getAttribute("role")).toBe("alert");
        expect(chain?.textContent ?? "").toBe(CHAIN_INVALID_MESSAGE);
        expect(textOf(gate, TEST_IDS.auditChainStatus)).toContain("Run mc audit verify");
        expect(rowCount(gate)).toBe(100);

        // 401 signs out
        await clickAction(gate, action);
        await gate.request(ACTION_PATH[action]).problem(401, "unauthenticated");
        await answerNames(gate, [], []);
        expect(byTestId(gate.page, TEST_IDS.signInButton)).not.toBeNull();
      } finally {
        await gate.close();
      }
    }
  });

  it("S-331-4 keeps the event-log warning until the read that failed succeeds", async () => {
    const rows = eventsInRange(51, 150);
    const warning = (gate: FakeGate) => textOf(gate, TEST_IDS.auditChainStatus);
    for (const action of ["refresh", "older", "newer"] as const) {
      const others = (["refresh", "older", "newer"] as const).filter((other) => other !== action);
      const gate = new FakeGate();
      try {
        await openAudit(gate, rows, 150);
        await answerNames(gate, [], []);
        expect(warning(gate)).toContain("The gate checked");
        await clickAction(gate, action);
        await gate.request(ACTION_PATH[action]).problem(500, "chain_invalid");
        await answerNames(gate, [], []);
        expect(warning(gate), action).toBe(CHAIN_INVALID_MESSAGE);

        // Asking again, or a plain error on any button, takes nothing back.
        for (const next of [action, ...others]) {
          await clickAction(gate, next);
          await answerNames(gate, [], []);
          expect(warning(gate), `${action}, ${next} running`).toBe(CHAIN_INVALID_MESSAGE);
          await gate.request(ACTION_PATH[next]).problem(500, "internal");
          expect(warning(gate), `${action}, ${next} failed`).toBe(CHAIN_INVALID_MESSAGE);
          expect(textOf(gate, TEST_IDS.errorBanner)).toContain("The gate had an error.");
        }

        // The gate checks only the events it returns, so another button's good
        // answer doesn't clear this one's warning.
        const answer = async (which: AuditAction) => {
          await clickAction(gate, which);
          await answerNames(gate, [], []);
          if (which === "refresh") {
            await gate.request(PROBE_PATH).json(emptyPage(150));
            await gate.request("/events?after=50&limit=100").json(eventsPage(rows, 150));
          } else {
            await gate.request(ACTION_PATH[which]).json(eventsPage([], 150));
          }
        };
        for (const other of others) {
          await answer(other);
          expect(warning(gate), `${action}, ${other} answered`).toBe(CHAIN_INVALID_MESSAGE);
        }
        await answer(action);
        expect(warning(gate), `${action} answered`).not.toBe(CHAIN_INVALID_MESSAGE);
      } finally {
        await gate.close();
      }
    }
  });

  it("S-331-4 keeps a plain error, and shows no chain line, until that button or Refresh succeeds", async () => {
    const rows = eventsInRange(51, 150);
    for (const action of ["older", "newer"] as const) {
      const gate = new FakeGate();
      try {
        await openAudit(gate, rows, 150);
        await answerNames(gate, [], []);
        await clickAction(gate, action);
        await gate.request(ACTION_PATH[action]).problem(500, "internal");
        await clickAction(gate, action);
        expect(textOf(gate, TEST_IDS.errorBanner), action).toContain("The gate had an error.");
        expect(gate.text).not.toContain("The gate checked");
        expect(rowCount(gate)).toBe(100);
        await gate.request(ACTION_PATH[action]).json(eventsPage([], 150));
        expect(byTestId(gate.page, TEST_IDS.errorBanner)).toBeNull();
        expect(gate.text).toContain("The gate checked");

        await clickAction(gate, action);
        await gate.request(ACTION_PATH[action]).problem(500, "internal");
        await clickAction(gate, "refresh");
        await gate.request(PROBE_PATH).json(emptyPage(150));
        await gate.request("/events?after=50&limit=100").json(eventsPage(rows, 150));
        expect(byTestId(gate.page, TEST_IDS.errorBanner)).toBeNull();
      } finally {
        await gate.close();
      }
    }
  });

  it("uses overviewErrorMessage plus the failing button in auditErrorMessage", () => {
    const actions: Array<[AuditAction, string]> = [
      ["refresh", "Refresh"],
      ["older", "Load older"],
      ["newer", "Check for new events"],
    ];
    for (const [action, button] of actions) {
      expect(auditErrorMessage(new FlowError("denied", 403, "forbidden"), action)).toBe(
        "Your role can't see this. Ask an Admin.",
      );
      expect(auditErrorMessage(new FlowError("broke", 500, "internal"), action)).toBe(
        `The gate had an error. Choose ${button} to try again.`,
      );
      expect(auditErrorMessage(new FlowError("offline", 0), action)).toBe(
        `Can't reach the gate. Choose ${button} to try again.`,
      );
    }
  });
});
