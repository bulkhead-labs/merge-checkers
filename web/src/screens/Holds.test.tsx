import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { PRSummary } from "../api/client";
import { TEST_IDS } from "../testids";
import { HoldsScreen, shortId, shortSha } from "./Holds";

function heldPR(overrides: Partial<PRSummary> = {}): PRSummary {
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

describe("S-59-1 holds list screen", () => {
  it("renders rows with title, repo, state, reason and review link", () => {
    const html = renderToStaticMarkup(
      <HoldsScreen
        items={[
          heldPR(),
          heldPR({
            repo: "other",
            number: 9,
            title: "Docs",
            passes: false,
            decision: {
              ...heldPR().decision,
              decision_id: "e".repeat(64),
              head_sha: "a".repeat(40),
              base_sha: "b".repeat(40),
              base_ref: "main",
              class: "ordinary",
              verdicts: [
                { check: "ci-workflow-edits", kind: "deny" },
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
    expect(html).toContain(`data-testid="${TEST_IDS.holds}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.holdsTable}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.prTabs}"`);
    expect(html).toContain('aria-label="Pull request lists"');
    expect(html).toContain('href="/holds"');
    expect(html).toContain('href="/prs"');
    expect(html).toContain("Needs release");
    expect(html).toContain(">All<");
    expect(html).toContain('href="/prs/acme/app/7"');
    expect(html).toContain('href="/prs/acme/other/9"');
    expect(html).toContain("Edit CI");
    expect(html).toContain("Docs");
    expect(html).toContain("app #7");
    expect(html).toContain("other #9");
    expect(html).toContain("held");
    expect(html).toContain("Check <code>ci-workflow-edits</code> objected.");
    expect(html).toContain(`data-testid="${TEST_IDS.prRowReason}"`);
    expect(html).toContain("Review and release");
    expect(html).toContain('aria-label="Review and release app #7"');
    expect(html).toContain("The gate doesn&#x27;t record when a pull request is closed, so closed ones can stay here.");
    expect(html).toContain("Load more");
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("shows Released instead of held for a released row and no review link", () => {
    const html = renderToStaticMarkup(
      <HoldsScreen
        items={[heldPR({ passes: true })]}
        nextCursor={null}
        loading={false}
        loadingMore={false}
        error={null}
      />,
    );
    expect(html).toContain("Released with a key.");
    expect(html).toContain("status-badge-released");
    expect(html).not.toContain("status-badge-held");
    expect(html).not.toContain("Review and release");
  });

  it("renders loading, empty and escaped error states", () => {
    const loading = renderToStaticMarkup(
      <HoldsScreen items={null} nextCursor={null} loading={true} loadingMore={false} error={null} />,
    );
    expect(loading).toContain(`data-testid="${TEST_IDS.holdsLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.holds}"`);
    expect(loading).not.toContain(TEST_IDS.statusBanner);
    expect(loading).toContain("Loading pull requests that need a release");

    const empty = renderToStaticMarkup(
      <HoldsScreen items={[]} nextCursor={null} loading={false} loadingMore={false} error={null} />,
    );
    expect(empty).toContain(`data-testid="${TEST_IDS.holds}"`);
    expect(empty).toContain(`data-testid="${TEST_IDS.holdsEmpty}"`);
    expect(empty).toContain("Nothing needs a release. New holds appear here.");
    expect(empty).not.toContain(TEST_IDS.holdsTable);

    const failed = renderToStaticMarkup(
      <HoldsScreen
        items={null}
        nextCursor={null}
        loading={false}
        loadingMore={false}
        error={'<script>alert("holds")</script>'}
      />,
    );
    expect(failed).toContain(TEST_IDS.errorBanner);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.holds}"`);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.holdsLoading}"`);
    expect(failed).not.toContain("<script>");
    expect(failed).toContain("&lt;script&gt;");
  });

  it("escapes hostile PR metadata as text only and falls back for a null title", () => {
    const html = renderToStaticMarkup(
      <HoldsScreen
        items={[
          heldPR({
            title: '<img src=x onerror=alert(1)>',
            repo: '<img src=x onerror=alert(12)>',
            decision: {
              ...heldPR().decision,
              decision_id: '"><script>alert(2)</script>',
              verdicts: [{ check: "<script>alert(3)</script>", kind: "deny" }],
            },
          }),
          heldPR({ number: 8, title: null }),
        ]}
        nextCursor={null}
        loading={false}
        loadingMore={false}
        error={null}
      />,
    );
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;img");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("Pull request #8");
  });

  it("shortens SHAs and ids deterministically", () => {
    expect(shortSha("0123456789abcdef")).toBe("0123456");
    expect(shortSha("abc")).toBe("abc");
    expect(shortId("1234567890abcdef")).toBe("1234567890ab");
  });
});
