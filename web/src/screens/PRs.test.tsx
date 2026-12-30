import { byTestId, click } from "../testing/miniDom";
import { FakeGate } from "../testing/gate";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { PRSummary } from "../api/client";
import { TEST_IDS } from "../testids";
import { PRsScreen } from "./PRs";
import { shortId, shortSha } from "./Holds";

function prWithDecision(overrides: Partial<PRSummary> = {}): PRSummary {
  return {
    owner: "acme",
    repo: "app",
    number: 7,
    title: "Edit CI",
    passes: false,
    decision: {
      deny_state: "none",
      decision_id: "d".repeat(64),
      head_sha: "1".repeat(40),
      base_sha: "2".repeat(40),
      base_ref: "main",
      policy_hash: "p".repeat(64),
      class: "ordinary",
      status: "held",
      complete: true,
      valid: true,
      opened_seq: 12,
      recorded_seq: 15,
      verdicts: [{ check: "ci-workflow-edits", kind: "deny" }],
    },
    ...overrides,
  };
}

describe("S-124-1 PRs list screen", () => {
  it("renders pull requests with title, state, reason, review links and paging controls", () => {
    const html = renderToStaticMarkup(
      <PRsScreen
        items={[
          prWithDecision(),
          prWithDecision({
            repo: "other",
            number: 9,
            title: "Update docs",
            passes: true,
            decision: {
              ...prWithDecision().decision,
              decision_id: "e".repeat(64),
              head_sha: "a".repeat(40),
              base_sha: "b".repeat(40),
              base_ref: "main",
              class: "ordinary",
              status: "approved",
              verdicts: [
                { check: "ci-workflow-edits", kind: "pass" },
                { check: "review", kind: "pass" },
              ],
            },
          }),
        ]}
        nextCursor={"cHJzLnYxLjEy"}
        loading={false}
        loadingMore={false}
        error={null}
        onLoadMore={() => undefined}
        onRefresh={() => undefined}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.prs}"`);
    expect(html).toContain("All pull requests that have a gate decision");
    expect(html).toContain("no open or closed state");
    expect(html).toContain("omits pull requests that have no decision");
    expect(html).toContain(`data-testid="${TEST_IDS.prsTable}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.prsRefreshButton}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.prsLoadMoreButton}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.prTabs}"`);
    expect(html).toContain('href="/prs/acme/app/7"');
    expect(html).toContain('href="/prs/acme/other/9"');
    expect(html).toContain("Edit CI");
    expect(html).toContain("Update docs");
    expect(html).toContain("held");
    expect(html).toContain("approved");
    expect(html).toContain("Check <code>ci-workflow-edits</code> objected.");
    expect(html).toContain("Passed its checks.");
    expect(html).toContain("Review and release");
    expect(html).toContain("Load more");
    expect(html).toContain("Refresh");
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("shows loading-more and refresh busy states and hides paging without a cursor", () => {
    const more = renderToStaticMarkup(
      <PRsScreen
        items={[prWithDecision()]}
        nextCursor="next"
        loading={true}
        loadingMore={true}
        error={null}
        onRefresh={() => undefined}
      />,
    );
    expect(more).toContain("Loading more…");
    expect(more).toContain("Refreshing…");
    expect(more).toContain("disabled");

    const lastPage = renderToStaticMarkup(
      <PRsScreen
        items={[prWithDecision()]}
        nextCursor={null}
        loading={false}
        loadingMore={false}
        error={null}
        onRefresh={() => undefined}
      />,
    );
    expect(lastPage).not.toContain(`data-testid="${TEST_IDS.prsLoadMoreButton}"`);
    expect(lastPage).not.toContain("Load more");
  });

  it("renders loading, empty and escaped error states", () => {
    const loading = renderToStaticMarkup(
      <PRsScreen items={null} nextCursor={null} loading={true} loadingMore={false} error={null} />,
    );
    expect(loading).toContain(`data-testid="${TEST_IDS.prsLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.prs}"`);
    expect(loading).not.toContain(TEST_IDS.statusBanner);
    expect(loading).toContain("Loading pull requests");

    const empty = renderToStaticMarkup(
      <PRsScreen items={[]} nextCursor={null} loading={false} loadingMore={false} error={null} />,
    );
    expect(empty).toContain(`data-testid="${TEST_IDS.prs}"`);
    expect(empty).toContain(`data-testid="${TEST_IDS.prsEmpty}"`);
    expect(empty).toContain("No pull requests with a decision yet");
    expect(empty).not.toContain(TEST_IDS.prsTable);

    const failed = renderToStaticMarkup(
      <PRsScreen
        items={null}
        nextCursor={null}
        loading={false}
        loadingMore={false}
        error={'<script>alert("prs")</script>'}
      />,
    );
    expect(failed).toContain(TEST_IDS.errorBanner);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.prs}"`);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.prsLoading}"`);
    expect(failed).not.toContain("<script>");
    expect(failed).toContain("&lt;script&gt;");
  });

  it("escapes hostile PR metadata as text only and handles missing fields", () => {
    const hostile = '<script>alert("x")</script><img src=x onerror=alert(1)>';
    const html = renderToStaticMarkup(
      <PRsScreen
        items={[
          prWithDecision({
            owner: '<img src=x onerror=alert(0)>',
            repo: '<img src=x onerror=alert(1)>',
            title: hostile,
            decision: {
              ...prWithDecision().decision,
              decision_id: '"><script>alert(2)</script>',
              status: "<script>alert(4)</script>" as unknown as PRSummary["decision"]["status"],
              class: "<svg onload=alert(5)>" as unknown as PRSummary["decision"]["class"],
              head_sha: "<b>head</b>",
              verdicts: [{ check: "<svg onload=alert(3)>", kind: "deny" }],
            },
          }),
          {
            owner: "acme",
            repo: "app",
            number: 3,
            title: null,
            passes: null,
            decision: {
              decision_id: "",
              head_sha: "",
              base_sha: "",
              base_ref: "main",
              policy_hash: "p".repeat(64),
              class: "",
              status: "deciding",
              complete: false,
              valid: false,
              opened_seq: 1,
              recorded_seq: null,
              verdicts: [],
            },
          } as unknown as PRSummary,
        ]}
        nextCursor={null}
        loading={false}
        loadingMore={false}
        error={null}
      />,
    );
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain("<script>");
    expect(html).not.toMatch(/<svg[^>]*onload/i);
    expect(html).not.toContain("<b>head</b>");
    expect(html).toContain("&lt;img");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("Pull request #3");
    expect(html).toContain("Checks are still running.");
  });

  it("handles missing or partial decision fields without crashing", () => {
    const partial = {
      owner: "acme",
      repo: "app",
      number: 3,
      decision: {
        decision_id: "",
        head_sha: "",
        base_sha: "",
        base_ref: "main",
        class: "",
        status: "",
        verdicts: undefined,
      },
    } as unknown as PRSummary;
    const list = (item: PRSummary) =>
      renderToStaticMarkup(
        <PRsScreen
          items={[item]}
          nextCursor={null}
          loading={false}
          loadingMore={false}
          error={null}
        />,
      );
    const html = list(partial);
    expect(html).toContain(`data-testid="${TEST_IDS.prsTable}"`);
    expect(html).toContain("unknown");
    expect(html).toContain("Pull request #3");
    expect(html).toContain("Checks are still running.");
    expect(html).toContain('href="/prs/acme/app/3"');
    expect(html).not.toContain("Review and release");

    // Held without verdicts, and with no decision object at all.
    const held = list({
      ...partial,
      passes: false,
      decision: { ...partial.decision, status: "held" },
    });
    expect(held).toContain("Not enough checks approved it.");
    const none = list({ ...partial, decision: undefined } as unknown as PRSummary);
    expect(none).toContain("unknown");
    expect(none).toContain('href="/prs/acme/app/3"');
  });

  it("keeps stable PRs testids and deterministic short helpers", () => {
    expect(TEST_IDS.prsTable).toBe("prs-table");
    expect(TEST_IDS.prsRefreshButton).toBe("prs-refresh-button");
    expect(TEST_IDS.prsLoadMoreButton).toBe("prs-load-more-button");
    expect(TEST_IDS.prsEmpty).toBe("prs-empty");
    expect(shortSha("0123456789abcdef")).toBe("0123456");
    expect(shortId("1234567890abcdef")).toBe("1234567890ab");
  });
});

describe("S-331-4 a failed Load more", () => {
  it("keeps its error until Load more or Refresh succeeds", async () => {
    const gate = new FakeGate();
    const clickId = (id: string) => gate.act(() => click(byTestId(gate.page, id)));
    const error = () => byTestId(gate.page, TEST_IDS.errorBanner)?.textContent ?? null;
    const first = { items: [prWithDecision()], next_cursor: "next" };
    try {
      await gate.open("/prs");
      await gate.request("/prs").json(first);
      await gate.request("/policy").problem(404, "not_found");
      await clickId(TEST_IDS.prsLoadMoreButton);
      await gate.request("/prs?cursor=next").problem(500, "internal");
      expect(error()).toContain("The gate had an error.");

      await clickId(TEST_IDS.prsLoadMoreButton);
      expect(error()).toContain("The gate had an error.");
      await gate.request("/prs?cursor=next").json({ items: [prWithDecision({ number: 6 })], next_cursor: "more" });
      expect(error()).toBeNull();

      await clickId(TEST_IDS.prsLoadMoreButton);
      await gate.request("/prs?cursor=more").problem(500, "internal");
      await clickId(TEST_IDS.prsRefreshButton);
      expect(error()).toContain("The gate had an error.");
      await gate.request("/prs").json(first);
      await gate.request("/policy").problem(404, "not_found");
      expect(error()).toBeNull();
    } finally {
      await gate.close();
    }
  });
});
