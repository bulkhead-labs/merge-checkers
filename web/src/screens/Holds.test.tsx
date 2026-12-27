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

describe("S-59-1 holds screen", () => {
  it("renders held rows, links, verdicts and load more", () => {
    const html = renderToStaticMarkup(
      <HoldsScreen
        items={[
          heldPR(),
          heldPR({
            repo: "other",
            number: 9,
            decision: {
              ...heldPR().decision,
              decision_id: "e".repeat(64),
              head_sha: "a".repeat(40),
              base_sha: "b".repeat(40),
            base_ref: "main",
              class: "privileged",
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
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.holdsTable}"`);
    expect(html).toContain('href="/prs/acme/app/7"');
    expect(html).toContain('href="/prs/acme/other/9"');
    expect(html).toContain("held");
    expect(html).toContain("ordinary");
    expect(html).toContain("privileged");
    expect(html).toContain("1111111 / 2222222");
    expect(html).toContain("ci-workflow-edits: deny");
    expect(html).toContain("review: pass");
    expect(html).toContain(shortId("d".repeat(64)));
    expect(html).toContain("Load more");
    expect(html).not.toContain("disabled");
    expect(html).not.toMatch(/\sstyle=/i);

    const more = renderToStaticMarkup(
      <HoldsScreen
        items={[heldPR()]}
        nextCursor="next"
        loading={false}
        loadingMore={true}
        error={null}
      />,
    );
    expect(more).toContain("Loading more…");
    expect(more).toContain("disabled");
  });

  it("renders loading, empty and escaped error states", () => {
    const loading = renderToStaticMarkup(
      <HoldsScreen items={null} nextCursor={null} loading={true} loadingMore={false} error={null} />,
    );
    expect(loading).toContain(TEST_IDS.statusBanner);
    expect(loading).toContain("Loading held pull requests");

    const empty = renderToStaticMarkup(
      <HoldsScreen items={[]} nextCursor={null} loading={false} loadingMore={false} error={null} />,
    );
    expect(empty).toContain(`data-testid="${TEST_IDS.emptyState}"`);
    expect(empty).toContain("No held PRs");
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
    expect(failed).not.toContain("<script>");
    expect(failed).toContain("&lt;script&gt;");
  });

  it("escapes hostile PR metadata as text only", () => {
    const html = renderToStaticMarkup(
      <HoldsScreen
        items={[
          heldPR({
            repo: '<img src=x onerror=alert(1)>',
            decision: {
              ...heldPR().decision,
              decision_id: '"><script>alert(2)</script>',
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
    expect(html).toContain("&lt;img");
    expect(html).toContain("&lt;script&gt;");
  });

  it("shortens SHAs and ids deterministically", () => {
    expect(shortSha("0123456789abcdef")).toBe("0123456");
    expect(shortSha("abc")).toBe("abc");
    expect(shortId("1234567890abcdef")).toBe("1234567890ab");
  });
});
