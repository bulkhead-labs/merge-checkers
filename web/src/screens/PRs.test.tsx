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
  it("renders PRs with decisions, verdict summaries, detail links and paging controls", () => {
    const html = renderToStaticMarkup(
      <PRsScreen
        items={[
          prWithDecision(),
          prWithDecision({
            repo: "other",
            number: 9,
            decision: {
              ...prWithDecision().decision,
              decision_id: "e".repeat(64),
              head_sha: "a".repeat(40),
              base_sha: "b".repeat(40),
            base_ref: "main",
              class: "privileged",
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
    expect(html).toContain("Pull requests with a decision");
    expect(html).toContain("no open or closed state");
    expect(html).toContain("omits pull requests that have no decision");
    expect(html).toContain(`data-testid="${TEST_IDS.prsTable}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.prsRefreshButton}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.prsLoadMoreButton}"`);
    expect(html).toContain('href="/prs/acme/app/7"');
    expect(html).toContain('href="/prs/acme/other/9"');
    expect(html).toContain("acme/app");
    expect(html).toContain("acme/other");
    expect(html).toContain("#7");
    expect(html).toContain("#9");
    expect(html).toContain("held");
    expect(html).toContain("approved");
    expect(html).toContain("ordinary");
    expect(html).toContain("privileged");
    expect(html).toContain("1111111 / 2222222");
    expect(html).toContain("ci-workflow-edits: deny");
    expect(html).toContain("review: pass");
    expect(html).toContain(shortId("d".repeat(64)));
    expect(html).toContain(shortId("e".repeat(64)));
    expect(html).toContain("Load more");
    expect(html).toContain("Refresh");
    expect(html).not.toContain("disabled");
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
    expect(loading).toContain(TEST_IDS.statusBanner);
    expect(loading).toContain("Loading pull requests");

    const empty = renderToStaticMarkup(
      <PRsScreen items={[]} nextCursor={null} loading={false} loadingMore={false} error={null} />,
    );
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
    expect(failed).not.toContain("<script>");
    expect(failed).toContain("&lt;script&gt;");
  });

  it("escapes hostile PR metadata and verdicts as text only", () => {
    const html = renderToStaticMarkup(
      <PRsScreen
        items={[
          prWithDecision({
            owner: '<img src=x onerror=alert(0)>',
            repo: '<img src=x onerror=alert(1)>',
            decision: {
              ...prWithDecision().decision,
              decision_id: '"><script>alert(2)</script>',
              status: "<script>alert(4)</script>" as unknown as PRSummary["decision"]["status"],
              class: "<svg onload=alert(5)>" as unknown as PRSummary["decision"]["class"],
              head_sha: "<b>head</b>",
              verdicts: [{ check: "<svg onload=alert(3)>", kind: "deny" }],
            },
          }),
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
    expect(html).toContain("&lt;svg");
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
    const html = renderToStaticMarkup(
      <PRsScreen
        items={[partial]}
        nextCursor={null}
        loading={false}
        loadingMore={false}
        error={null}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.prsTable}"`);
    expect(html).toContain("unknown");
    expect(html).toContain("No verdicts recorded");
    expect(html).toContain("—");
    expect(html).toContain('href="/prs/acme/app/3"');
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
