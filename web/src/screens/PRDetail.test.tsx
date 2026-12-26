import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { Decision, PRContent, PRDetail } from "../api/client";
import { TEST_IDS } from "../testids";
import {
  formatCostMicros,
  PRDetailScreen,
  providerModel,
  releaseAvailability,
} from "./PRDetail";

const DECISION_ID = "d".repeat(64);
const POLICY_HASH = "p".repeat(64);

function decision(overrides: Partial<Decision> = {}): Decision {
  return {
    decision_id: DECISION_ID,
    repo: "app",
    number: 7,
    head_sha: "1".repeat(40),
    base_sha: "2".repeat(40),
            base_ref: "main",
    policy_hash: POLICY_HASH,
    class: "privileged",
    status: "held",
    complete: true,
    valid: true,
    opened_seq: 12,
    recorded_seq: 15,
    input_hash: "f".repeat(64),
    snapshot_seq: 3,
    passes: false,
    reasons: [{ code: "deny_threshold" }, { code: "check_error", subject: "ci-workflow-edits", run: "run-1" }],
    verdicts: [
      {
        check: "ci-workflow-edits",
        kind: "deny",
        at: 100,
        seq: 16,
        run: {
          run_id: "r".repeat(64),
          attempts: 1,
          outcome: "deny",
          error: "",
          provider: "",
          model: "",
          output_digest: "o".repeat(64),
          cost_micros: 12,
          tokens_in: 3,
          tokens_out: 4,
          latency_ms: 56,
        },
      },
    ],
    settlement: null,
    ...overrides,
  };
}

function detail(overrides: Partial<PRDetail> = {}): PRDetail {
  return {
    owner: "acme",
    repo: "app",
    number: 7,
    snapshot: { seq: 3, head_sha: "1".repeat(40), base_sha: "2".repeat(40), base_ref: "main", complete: true },
    input: { input_hash: "f".repeat(64), readable: true, reasons: [] },
    current: true,
    decision: decision(),
    history: [
      {
        decision_id: DECISION_ID,
        head_sha: "1".repeat(40),
        base_sha: "2".repeat(40),
            base_ref: "main",
        policy_hash: POLICY_HASH,
        class: "privileged",
        status: "held",
        complete: true,
        valid: true,
        opened_seq: 12,
        recorded_seq: 15,
        verdicts: [{ check: "ci-workflow-edits", kind: "deny" }],
      },
      {
        decision_id: "a".repeat(64),
        head_sha: "3".repeat(40),
        base_sha: "2".repeat(40),
            base_ref: "main",
        policy_hash: POLICY_HASH,
        class: "ordinary",
        status: "approved",
        complete: true,
        valid: true,
        opened_seq: 4,
        recorded_seq: 5,
        verdicts: [{ check: "ci-workflow-edits", kind: "pass" }],
      },
    ],
    history_truncated: true,
    ...overrides,
  };
}

function content(overrides: Partial<PRContent> = {}): PRContent {
  return {
    owner: "acme",
    repo: "app",
    number: 7,
    input_hash: "f".repeat(64),
    head: "1".repeat(40),
    base: "2".repeat(40),
    title: "Add workflow",
    body: "Body text",
    title_truncated: false,
    body_truncated: false,
    diff: {
      state: "ok",
      text: "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n+run: evil\n",
      truncated: false,
    },
    runs: [
      {
        check: "ci-workflow-edits",
        run_id: "r".repeat(64),
        output: '{"Outcome":"deny","Findings":[]}',
        truncated: false,
        findings: [
          {
            check: "ci-workflow-edits",
            kind: "protected-path",
            side: "new",
            status: "modified",
            path: ".github/workflows/ci.yml",
            normalized: ".github/workflows/ci.yml",
            protected: ".github/workflows",
            line: 0,
            message: "path matches protected path",
          },
        ],
        findings_truncated: false,
      },
    ],
    ...overrides,
  };
}

describe("S-59-1 PR detail screen", () => {
  it("renders metadata, untrusted text, diff, verdicts, findings, reasons and history", () => {
    const html = renderToStaticMarkup(
      <PRDetailScreen
        view={{ kind: "loaded", detail: detail(), content: content() }}
        onStartRelease={() => undefined}
        onRefresh={() => undefined}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.prDetail}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.prDiff}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.prVerdicts}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.releaseStartButton}"`);
    expect(html).toContain("Release this commit…");
    expect(html).toContain("Add workflow");
    expect(html).toContain("Body text");
    expect(html).toContain("diff --git a/.github/workflows/ci.yml");
    expect(html).toContain("privileged");
    expect(html).toContain("Current");
    expect(html).toContain(DECISION_ID);
    expect(html).toContain(POLICY_HASH);
    expect(html).toContain("deny_threshold");
    expect(html).toContain("check_error");
    expect(html).toContain("rule");
    expect(html).toContain("$0.000012");
    expect(html).toContain("3 in / 4 out");
    expect(html).toContain("56 ms");
    expect(html).toContain("protected-path");
    expect(html).toContain(".github/workflows/ci.yml");
    expect(html).toContain("path matches protected path");
    expect(html).toContain("Raw output");
    expect(html).toContain("Showing the newest 20 decisions");
    expect(html).toContain("current");
    expect(html).toContain("older");
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("escapes hostile title, body, diff, finding, reason and problem text as text only", () => {
    const hostile = '<script>alert("x")</script><img src=x onerror=alert(1)>';
    const html = renderToStaticMarkup(
      <PRDetailScreen
        view={{
          kind: "loaded",
          detail: detail({
            decision: decision({
              reasons: [{ code: hostile, subject: hostile, run: hostile }],
              verdicts: [
                {
                  ...decision().verdicts[0]!,
                  check: hostile,
                  run: { ...decision().verdicts[0]!.run!, provider: "p", model: hostile, error: hostile },
                },
              ],
            }),
          }),
          content: content({
            title: hostile,
            body: hostile,
            diff: { state: "ok", text: hostile, truncated: true },
            runs: [
              {
                check: hostile,
                run_id: "r".repeat(64),
                output: hostile,
                truncated: true,
                findings: [
                  {
                    check: hostile,
                    kind: hostile,
                    side: hostile,
                    status: hostile,
                    path: hostile,
                    normalized: hostile,
                    protected: hostile,
                    line: 0,
                    message: hostile,
                  },
                ],
                findings_truncated: true,
              },
            ],
          }),
        }}
        releaseError={hostile}
        onStartRelease={() => undefined}
      />,
    );
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
    expect(html).toContain("truncated for display");
    expect(html).toContain("Findings were capped");
  });

  it("shows state messages for binary, too_large and unavailable diffs and missing content", () => {
    for (const [state, needle] of [
      ["binary", "binary"],
      ["too_large", "too large"],
      ["unavailable", "unavailable"],
    ] as const) {
      const html = renderToStaticMarkup(
        <PRDetailScreen
          view={{
            kind: "loaded",
            detail: detail(),
            content: content({ diff: { state, text: "hidden", truncated: false } }),
          }}
        />,
      );
      expect(html).toContain(needle);
      expect(html).not.toContain(`data-testid="${TEST_IDS.prDiff}"`);
    }
    const missing = renderToStaticMarkup(
      <PRDetailScreen view={{ kind: "loaded", detail: detail(), content: null }} />,
    );
    expect(missing).toContain("No recorded input");
    expect(missing).toContain(TEST_IDS.prVerdicts);
  });

  it("hides release start when stale, passing, deciding, incomplete, invalid or not held/pending", () => {
    const cases: Array<[string, PRDetail, boolean]> = [
      ["current held", detail(), true],
      [
        "current pending",
        detail({ decision: decision({ status: "pending", passes: false }) }),
        true,
      ],
      ["stale", detail({ current: false }), false],
      [
        "passing",
        detail({ decision: decision({ status: "approved", passes: true }) }),
        false,
      ],
      [
        "deciding",
        detail({
          decision: decision({ status: "deciding", recorded_seq: null, passes: null }),
        }),
        false,
      ],
      [
        "incomplete",
        detail({ decision: decision({ complete: false }) }),
        false,
      ],
      [
        "invalid",
        detail({ decision: decision({ valid: false }) }),
        false,
      ],
      ["no decision", detail({ decision: null, history: [], current: false }), false],
    ];
    for (const [name, d, want] of cases) {
      const avail = releaseAvailability(d);
      expect(avail.canStart, name).toBe(want);
      const html = renderToStaticMarkup(
        <PRDetailScreen view={{ kind: "loaded", detail: d, content: content() }} />,
      );
      expect(html.includes(`data-testid="${TEST_IDS.releaseStartButton}"`), name).toBe(want);
    }
    const stale = renderToStaticMarkup(
      <PRDetailScreen view={{ kind: "loaded", detail: detail({ current: false }), content: content() }} />,
    );
    expect(stale).toContain("stale");
    const passing = renderToStaticMarkup(
      <PRDetailScreen
        view={{
          kind: "loaded",
          detail: detail({ decision: decision({ status: "approved", passes: true }) }),
          content: content(),
        }}
      />,
    );
    expect(passing).toContain("passes");
  });

  it("renders loading/error states and formats cost and provider model", () => {
    const loading = renderToStaticMarkup(<PRDetailScreen view={{ kind: "loading" }} />);
    expect(loading).toContain(TEST_IDS.statusBanner);
    expect(loading).toContain("Loading pull request");
    const error = renderToStaticMarkup(
      <PRDetailScreen view={{ kind: "error", message: '<script>alert("e")</script>' }} />,
    );
    expect(error).not.toContain("<script>");
    expect(error).toContain("&lt;script&gt;");
    expect(formatCostMicros(12)).toBe("$0.000012");
    expect(formatCostMicros(0)).toBe("$0.000000");
    expect(providerModel(null)).toBe("No run recorded");
    expect(providerModel(decision().verdicts[0]!.run)).toBe("rule");
    expect(
      providerModel({ ...decision().verdicts[0]!.run!, provider: "anthropic", model: "claude" }),
    ).toBe("anthropic / claude");
  });

  it("marks pending, deciding and pass statuses explicitly", () => {
    const pending = releaseAvailability(detail({ decision: decision({ status: "pending" }) }));
    expect(pending.canStart).toBe(true);
    const deciding = releaseAvailability(
      detail({ decision: decision({ status: "deciding", recorded_seq: null }) }),
    );
    expect(deciding.message).toContain("deciding");
    const stale = releaseAvailability(detail({ current: false }));
    expect(stale.message).toContain("stale");
    const invalid = releaseAvailability(detail({ decision: decision({ valid: false }) }));
    expect(invalid.message).toContain("incomplete or invalid");
  });
});
