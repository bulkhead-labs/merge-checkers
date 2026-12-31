import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { PolicyView, ProposalSummary } from "../api/client";
import { firstInstallPolicy } from "../policy/setup";
import { FakeGate } from "../testing/gate";
import { byTestId, click } from "../testing/miniDom";
import { TEST_IDS } from "../testids";
import {
  effectiveClassWeight,
  formatAdminQuorum,
  formatChangeDelay,
  formatClassWeights,
  formatEnrollmentDelay,
  formatRequestTtl,
  POLICY_CLASSES,
  PolicyScreen,
  requiredWeightTotal,
} from "./Policy";

const POLICY_HASH = "a".repeat(64);
const PERSON_ALICE = "per_" + "1".repeat(32);
const PROPOSAL_ID = "prp_" + "b".repeat(32);
const PROPOSAL_ID_2 = "prp_" + "c".repeat(32);

function policyView(overrides: Partial<PolicyView> = {}): PolicyView {
  return {
    policy_hash: POLICY_HASH,
    policy_seq: 7,
    policy: {
      checks: [
        { id: "ci-workflow-edits", mode: "required", weight: 2, class_weights: null },
        {
          id: "llm-review",
          mode: "required",
          weight: 1,
          class_weights: { privileged: 4 },
          kind: "llm",
          llm: {
            prompt: "Review this diff.\n<script>alert(1)</script>",
            model: "m",
            max_input_bytes: 4096,
            max_output_tokens: 512,
            max_cost_micros: 5000,
            timeout_seconds: 30,
            rate_limit: { runs: 2, window_seconds: 60 },
            spend_cap: { micros: 100000, window_seconds: 3600 },
            fallback: true,
          },
        },
        {
          id: "style",
          mode: "advisory",
          weight: 5,
          class_weights: { ordinary: 2 },
        },
      ],
      thresholds: {
        ordinary: { hold: 1, pass: 3 },
        sensitive: { hold: 1, pass: 3 },
        privileged: { hold: 1, pass: 6 },
      },
      release: {
        required: 1,
        approvers: [PERSON_ALICE],
        allow_initiators: false,
        allow_synced_passkeys: true,
        aaguids: null,
      },
      class_paths: {
        privileged: [".github/workflows"],
        sensitive: ["payments/"],
      },
      repos: ["acme/app"],
      governance: {
        admins: [PERSON_ALICE],
        admin_quorum: 1,
        enrollment_delay_seconds: 3600,
        change_delay_seconds: 0,
        person_add_rounds: 2,
      },
      models: {
        m: {
          provider: "anthropic",
          model: "claude-example",
          base_url: "https://api.example.com/v1",
          key_name: "worker_key",
          price: { input_micros_per_mtok: 3, output_micros_per_mtok: 15 },
          limits: { context_tokens: 200000, max_output_tokens: 8192 },
          capability: {
            v: 1,
            structured_output_tier: 2,
            reasoning_output: { think_tags: true, reasoning_content: false },
            refusals: "error",
          },
        },
      },
    },
    ...overrides,
  };
}

function proposalSummary(overrides: Partial<ProposalSummary> = {}): ProposalSummary {
  return {
    proposal_id: PROPOSAL_ID,
    action: {
      action: "policy.change",
      org: "acme",
      base_policy_hash: POLICY_HASH,
      applies_at: 1800000000,
      nonce: "n".repeat(43),
      expires: 1800086400,
      policy_hash: "d".repeat(64),
    },
    digest: "A".repeat(43),
    display: "Changes the policy.",
    base_policy_hash: POLICY_HASH,
    applies_at: "2027-01-15T08:00:00Z",
    expires_at: "2027-01-16T08:00:00Z",
    created_at: "2026-12-21T12:00:00Z",
    status: "pending",
    quorum: { required_people: 1, approved_people: 0, satisfied: false },
    approve_url: `/proposals/${PROPOSAL_ID}`,
    effect: { kind: "tightening", egress: false, waits: false, delay_seconds: 0 },
    ...overrides,
  };
}

describe("S-125-2 policy read view", () => {
  it("renders every policy section, hash/seq, defaults and proposals list", () => {
    const html = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view: policyView() }}
        proposals={[proposalSummary(), proposalSummary({ proposal_id: PROPOSAL_ID_2, status: "applied" })]}
        proposalsNextCursor="cur1"
        proposalsLoading={false}
        proposalsLoadingMore={false}
        proposalsError={null}
        onRefresh={() => undefined}
        onLoadMore={() => undefined}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.policy}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.policyHash}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.policySeq}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.policyRefreshButton}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.policyEditLink}"`);
    expect(html).toContain('href="/policy/edit"');
    expect(html).toContain("Edit rules");
    expect(html).toContain(POLICY_HASH);
    expect(html).toContain(">7<");

    for (const testId of [
      TEST_IDS.policyChecks,
      TEST_IDS.policyModels,
      TEST_IDS.policyThresholds,
      TEST_IDS.policyClassPaths,
      TEST_IDS.policyRepos,
      TEST_IDS.policyGovernance,
      TEST_IDS.policyRelease,
      TEST_IDS.policyProposals,
      TEST_IDS.policyProposalsTable,
    ]) {
      expect(html).toContain(`data-testid="${testId}"`);
    }

    // Checks, including the LLM prompt as escaped text inside <pre>.
    expect(html).toContain("ci-workflow-edits");
    expect(html).toContain("llm-review");
    expect(html).toContain("style");
    expect(html).toContain("privileged: 4");
    expect(html).toContain("ordinary: 2");
    expect(html).toContain("<pre class=\"text-block\"");
    expect(html).toContain("Review this diff.");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).not.toContain("<script>alert(1)");
    expect(html).toContain("4096");
    expect(html).toContain("512");
    expect(html).toContain("5000");
    expect(html).toContain("2 runs / 60s");
    expect(html).toContain("100000 micros / 3600s");
    expect(html).toContain("true");

    // Model endpoint details (key_name only, never a secret value).
    expect(html).toContain("https://api.example.com/v1");
    expect(html).toContain("claude-example");
    expect(html).toContain("worker_key");
    expect(html).toContain("input 3, output 15");
    expect(html).toContain("context 200000 tokens, max output 8192 tokens");
    expect(html).toContain("v1, structured output tier 2, refusals error, think tags true, reasoning content false");

    // Threshold effective ranges exclude advisory checks and honor class weights.
    expect(html).toContain(">1..3<");
    expect(html).toContain(">1..6<");

    // Class paths, repos, governance and release rules.
    expect(html).toContain(".github/workflows");
    expect(html).toContain("payments/");
    expect(html).toContain("acme/app");
    expect(html).toContain(PERSON_ALICE);
    expect(html).toContain("3600s");
    expect(html).toContain("0s (no delay)");
    expect(html).toContain("Approval rounds to add someone");
    expect(html).toContain("2 rounds");
    expect(html).toContain("None (no AAGUID allowlist)");
    expect(html).toContain("Default (3600s / 1h)");
    expect(html).toContain("Allow synced passkeys");

    // Proposals link to the existing /proposals/{id} approval page.
    expect(html).toContain(`href="/proposals/${PROPOSAL_ID}"`);
    expect(html).toContain(`href="/proposals/${PROPOSAL_ID_2}"`);
    expect(html).toContain("<th scope=\"col\">Effect</th>");
    expect(html).toContain("policy.change");
    expect(html).toContain("tightening");
    expect(html).toContain("pending");
    expect(html).toContain("applied");
    expect(html).toContain("Load more");
    expect(html).not.toContain("disabled");
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("renders rule configuration on check cards", () => {
    const view = policyView();
    view.policy.checks[0] = {
      ...view.policy.checks[0]!,
      rule: { type: "protected_paths", classes: ["privileged", "sensitive"] },
    };
    const html = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view }}
        proposals={[]}
        proposalsLoading={false}
        proposalsLoadingMore={false}
        proposalsError={null}
      />,
    );
    expect(html).toContain("Rule");
    expect(html).toContain("protected_paths (privileged, sensitive)");
    expect(html).toContain("None (legacy default)");
  });

  it("shows effective defaults when governance and release fields are omitted", () => {
    const view = policyView();
    view.policy.checks = [view.policy.checks[0]!];
    view.policy.models = undefined;
    view.policy.class_paths = undefined;
    view.policy.repos = undefined;
    view.policy.governance = undefined;
    view.policy.release = {
      required: 1,
      approvers: [],
      allow_initiators: true,
      allow_synced_passkeys: false,
      aaguids: null,
    };
    view.policy.thresholds = {
      ordinary: { hold: 1, pass: 2 },
      sensitive: { hold: 1, pass: 2 },
      privileged: { hold: 1, pass: 2 },
    };
    const html = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view }}
        proposals={[]}
        proposalsLoading={false}
        proposalsLoadingMore={false}
        proposalsError={null}
      />,
    );
    expect(html).toContain("No model endpoints configured.");
    expect(html).toContain("No class paths configured.");
    expect(html).toContain("No gated repositories configured.");
    expect(html).toContain("Not set (people with the admin role)");
    expect(html).toContain("Default (0 — all effective admins)");
    expect(html).toContain("Default (86400s / 24h)");
    expect(html).toContain("Default (0s / no delay)");
    expect(html).toContain("None (no AAGUID allowlist)");
    expect(html).toContain("Default (3600s / 1h)");
    expect(html).toContain("None");
    expect(html).toContain(`data-testid="${TEST_IDS.policyProposalsEmpty}"`);
    expect(html).toContain("No proposals recorded yet.");
    expect(html).not.toContain("Load more");
  });

  it("renders loading, empty and escaped error states", () => {
    const loading = renderToStaticMarkup(
      <PolicyScreen view={{ kind: "loading" }} onRefresh={() => undefined} />,
    );
    expect(loading).toContain(`data-testid="${TEST_IDS.policyLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.policy}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.statusBanner}"`);
    expect(loading).toContain("Loading rules…");
    expect(loading).toContain("Refreshing…");

    const empty = renderToStaticMarkup(<PolicyScreen view={{ kind: "empty" }} />);
    expect(empty).toContain(`data-testid="${TEST_IDS.policy}"`);
    expect(empty).toContain(`data-testid="${TEST_IDS.policyEmpty}"`);
    expect(empty).toContain("No rules have been recorded");
    expect(empty).not.toContain(`data-testid="${TEST_IDS.policyChecks}"`);
    expect(empty).not.toContain(`data-testid="${TEST_IDS.policyEditLink}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.policyEditLink}"`);

    const failed = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "error", message: '<script>alert("policy")</script>' }}
        proposalsError={'<img src=x onerror=alert(1)>'}
        proposals={[]}
      />,
    );
    expect(failed).toContain(`data-testid="${TEST_IDS.errorBanner}"`);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.policy}"`);
    expect(failed).not.toContain("<script>");
    expect(failed).not.toContain("<img src=x");
    expect(failed).toContain("&lt;script&gt;");
    expect(failed).toContain("&lt;img");
  });

  it("renders loading and load-more states for the proposals list", () => {
    const loading = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view: policyView() }}
        proposals={null}
        proposalsLoading={true}
      />,
    );
    expect(loading).toContain("Loading proposals…");

    const more = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view: policyView() }}
        proposals={[proposalSummary()]}
        proposalsNextCursor="cur1"
        proposalsLoading={false}
        proposalsLoadingMore={true}
        proposalsError={null}
        onLoadMore={() => undefined}
      />,
    );
    expect(more).toContain(`data-testid="${TEST_IDS.policyProposalsLoadMore}"`);
    expect(more).toContain("Loading more…");
    expect(more).toContain("disabled");
  });

  it("escapes hostile policy text as text only", () => {
    const hostile = '<script>alert("policy")</script><img src=x onerror=alert(1)>';
    const view = policyView();
    view.policy.release.approvers = [hostile];
    view.policy.release.aaguids = [hostile];
    view.policy.repos = [hostile];
    view.policy.class_paths = { privileged: [hostile] };
    view.policy.governance = {
      admins: [hostile],
      admin_quorum: 1,
      enrollment_delay_seconds: 1,
      change_delay_seconds: 1,
    };
    view.policy.models = {
      hostile: {
        ...view.policy.models!.m!,
        base_url: hostile,
        key_name: "worker_key",
      },
    };
    const html = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view }}
        proposals={[proposalSummary({ display: hostile })]}
        proposalsLoading={false}
        proposalsLoadingMore={false}
        proposalsError={null}
      />,
    );
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
    expect(html).not.toMatch(/\sstyle=/i);
  });

  it("computes class weight helpers and formats defaults", () => {
    const view = policyView();
    const [ruleCheck, llmCheck, advisoryCheck] = view.policy.checks;
    expect(POLICY_CLASSES).toEqual(["ordinary", "sensitive", "privileged"]);
    expect(effectiveClassWeight(ruleCheck!, "ordinary")).toBe(2);
    expect(effectiveClassWeight(llmCheck!, "privileged")).toBe(4);
    expect(effectiveClassWeight(llmCheck!, "ordinary")).toBe(1);
    expect(formatClassWeights(ruleCheck!)).toBe("None (uses weight)");
    expect(formatClassWeights(llmCheck!)).toBe("privileged: 4");
    expect(formatClassWeights(advisoryCheck!)).toBe("ordinary: 2");
    expect(requiredWeightTotal(view.policy, "ordinary")).toBe(3);
    expect(requiredWeightTotal(view.policy, "sensitive")).toBe(3);
    expect(requiredWeightTotal(view.policy, "privileged")).toBe(6);

    expect(formatAdminQuorum(undefined)).toBe("Default (0 — all effective admins)");
    expect(formatAdminQuorum(0)).toBe("0 (all effective admins)");
    expect(formatAdminQuorum(2)).toBe("2");
    expect(formatEnrollmentDelay(undefined)).toBe("Default (86400s / 24h)");
    expect(formatEnrollmentDelay(0)).toBe("0s (disabled)");
    expect(formatEnrollmentDelay(90)).toBe("90s");
    expect(formatChangeDelay(undefined)).toBe("Default (0s / no delay)");
    expect(formatChangeDelay(0)).toBe("0s (no delay)");
    expect(formatChangeDelay(30)).toBe("30s");
    expect(formatRequestTtl(undefined)).toBe("Default (3600s / 1h)");
    expect(formatRequestTtl(0)).toBe("Default (3600s / 1h)");
    expect(formatRequestTtl(120)).toBe("120s");
  });
});


describe("S-195-10 policy proposals effect column", () => {
  it("renders effect kind and egress in the proposals table", () => {
    const html = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view: policyView() }}
        proposals={[
          proposalSummary({
            effect: { kind: "loosening", egress: true, waits: false, delay_seconds: 0 },
          }),
        ]}
        proposalsLoading={false}
        proposalsLoadingMore={false}
        proposalsError={null}
      />,
    );
    expect(html).toContain("<th scope=\"col\">Effect</th>");
    expect(html).toContain("loosening (egress)");
  });
});

describe("S-261-6 Policy summary on screen", () => {
  const PERSON = "per_" + "4".repeat(32);

  it("shows the summary before the details and keeps every old test id", () => {
    const policy = firstInstallPolicy(PERSON);
    policy.repos = ["acme/app"];
    const view: PolicyView = { policy_hash: POLICY_HASH, policy_seq: 7, policy };
    const html = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view }}
        names={{ [PERSON]: "alice" }}
        proposals={[]}
        proposalsLoading={false}
        proposalsLoadingMore={false}
        proposalsError={null}
        onRefresh={() => undefined}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.policySummary}"`);
    expect(html).toContain("Rules in plain words");
    expect(html).toContain("1 person is on the release list: alice.");
    expect(html.indexOf(`data-testid="${TEST_IDS.policySummary}"`)).toBeLessThan(
      html.indexOf(`data-testid="${TEST_IDS.policyHash}"`),
    );
    expect(html.indexOf(`data-testid="${TEST_IDS.policySummary}"`)).toBeLessThan(
      html.indexOf(`data-testid="${TEST_IDS.policyChecks}"`),
    );
    for (const testId of [
      TEST_IDS.policy,
      TEST_IDS.policyHash,
      TEST_IDS.policySeq,
      TEST_IDS.policyChecks,
      TEST_IDS.policyModels,
      TEST_IDS.policyThresholds,
      TEST_IDS.policyClassPaths,
      TEST_IDS.policyRepos,
      TEST_IDS.policyGovernance,
      TEST_IDS.policyRelease,
      TEST_IDS.policyProposals,
      TEST_IDS.policyEditLink,
      TEST_IDS.policyRefreshButton,
    ]) {
      expect(html, testId).toContain(`data-testid="${testId}"`);
    }

    const withoutNames = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view }}
        names={null}
        proposals={[]}
        proposalsLoading={false}
        proposalsLoadingMore={false}
        proposalsError={null}
      />,
    );
    expect(withoutNames).toContain("1 person is on the release list.");
    expect(withoutNames).not.toContain("is on the release list: alice.");
  });

  it("shows the warning callout for a policy it cannot put in plain words", () => {
    const view = policyView();
    view.policy.checks[0] = { ...view.policy.checks[0]!, mode: "sometimes" as never };
    const html = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view }}
        proposals={[]}
        proposalsLoading={false}
        proposalsLoadingMore={false}
        proposalsError={null}
      />,
    );
    expect(html).toContain(`data-testid="${TEST_IDS.policySummary}"`);
    expect(html).toContain(
      "This page can&#x27;t put these rules in plain words. Read the details below.",
    );
    expect(html).toContain("Rules in plain words");
    expect(html).toContain(`data-testid="${TEST_IDS.policyChecks}"`);
    expect(html).not.toContain("Releasing a pull request");
  });

  it("keeps hostile summary text as text and preserves backticks in paths", () => {
    const hostile = '<script>alert("summary")</script><img src=x onerror=alert(1)>';
    const policy = firstInstallPolicy(PERSON);
    policy.repos = ["acme/app"];
    policy.checks[0] = {
      id: "ci-workflow-edits",
      mode: "required",
      weight: 1,
      class_weights: null,
      rule: { type: "protected_paths", classes: ["privileged"] },
    };
    policy.class_paths = { privileged: ["a`b/c"] };
    const view: PolicyView = { policy_hash: POLICY_HASH, policy_seq: 7, policy };
    const html = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view }}
        names={{ [PERSON]: hostile }}
        proposals={[]}
        proposalsLoading={false}
        proposalsLoadingMore={false}
        proposalsError={null}
      />,
    );
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).toContain("1 person is on the release list: &lt;script&gt;");
    expect(html).toContain("<code>a`b/c</code>");
  });

  it("shows the empty, error and proposals states with their next step", () => {
    const empty = renderToStaticMarkup(<PolicyScreen view={{ kind: "empty" }} />);
    expect(empty).toContain("No rules have been recorded for this organization yet.");
    expect(empty).toContain('href="/setup"');
    expect(empty).toContain("Open Setup");
    expect(empty).toContain("to see what&#x27;s left to do.");

    const failed = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "error", message: "The gate had an error." }}
        proposals={[]}
        proposalsLoading={false}
        proposalsLoadingMore={false}
        proposalsError={null}
      />,
    );
    expect(failed).toContain("The gate had an error.");
    expect(failed).toContain("Choose Refresh to try again.");
    expect(failed).not.toContain(`data-testid="${TEST_IDS.policy}"`);

    const proposalsFailed = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view: policyView() }}
        proposals={[]}
        proposalsLoading={false}
        proposalsLoadingMore={false}
        proposalsError="The gate had an error."
      />,
    );
    expect(proposalsFailed).toContain("The gate had an error.");
    expect(proposalsFailed).toContain("Choose Refresh to try again.");
    expect(proposalsFailed).not.toContain("No proposals recorded yet.");

    const noProposals = renderToStaticMarkup(
      <PolicyScreen
        view={{ kind: "loaded", view: policyView() }}
        proposals={[]}
        proposalsLoading={false}
        proposalsLoadingMore={false}
        proposalsError={null}
      />,
    );
    expect(noProposals).toContain("No proposals recorded yet.");
    expect(noProposals).toContain("Changes made with Edit rules appear here.");
  });
});

describe("S-261-6 Policy proposals retry after a failed read", () => {
  let gate: FakeGate;

  beforeEach(() => {
    gate = new FakeGate();
  });

  afterEach(async () => {
    await gate.close();
  });

  it("shows loading, not an empty list, while retrying a failed proposals read", async () => {
    const view = policyView();
    const refresh = () =>
      gate.act(() => click(byTestId(gate.page, TEST_IDS.policyRefreshButton)));
    await gate.open("/policy");
    await gate.request("/policy").json(view);
    await gate.request("/proposals").problem(500, "internal");
    expect(gate.text).toContain("The gate had an error.");
    expect(gate.text).toContain("Choose Refresh to try again.");
    expect(gate.text).not.toContain("No proposals recorded yet.");
    expect(gate.text).not.toContain("Loading proposals…");

    // Choosing Refresh leaves the failed read "not known" until the retry answers.
    await refresh();
    expect(gate.text).toContain("Loading proposals…");
    expect(gate.text).not.toContain("No proposals recorded yet.");
    expect(byTestId(gate.page, TEST_IDS.errorBanner)).toBeNull();
    expect(byTestId(gate.page, TEST_IDS.policyProposalsEmpty)).toBeNull();
    await gate.request("/policy").json(view);
    expect(gate.text).toContain("Loading proposals…");
    expect(gate.text).not.toContain("No proposals recorded yet.");

    // A failed retry shows the error and the hint, never the empty text.
    await gate.request("/proposals").problem(500, "internal");
    expect(gate.text).toContain("The gate had an error.");
    expect(gate.text).toContain("Choose Refresh to try again.");
    expect(gate.text).not.toContain("Loading proposals…");
    expect(gate.text).not.toContain("No proposals recorded yet.");
    expect(byTestId(gate.page, TEST_IDS.policyProposalsEmpty)).toBeNull();

    // A successful retry shows the empty text only once the read answered.
    await refresh();
    expect(gate.text).toContain("Loading proposals…");
    expect(gate.text).not.toContain("No proposals recorded yet.");
    await gate.request("/policy").json(view);
    await gate.request("/proposals").json({ items: [], next_cursor: null });
    expect(gate.text).not.toContain("Loading proposals…");
    expect(gate.text).toContain("No proposals recorded yet.");
    expect(gate.text).toContain("Changes made with Edit rules appear here.");
  });
});

describe("S-377-1 a rejected change in the Rules page table", () => {
  let gate: FakeGate;

  beforeEach(() => {
    gate = new FakeGate();
  });

  afterEach(async () => {
    await gate.close();
  });

  it("shows the status the gate last answered, and the new one after Refresh", async () => {
    const view = policyView();
    const row = (status: string) => ({
      items: [
        {
          proposal_id: "prp_" + "a".repeat(32),
          action: { action: "policy.change" },
          effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
          status,
          created_at: "2026-12-26T12:00:00Z",
          applies_at: "2026-12-26T12:00:00Z",
        },
      ],
      next_cursor: null,
    });
    const table = () => byTestId(gate.page, TEST_IDS.policyProposalsTable)?.textContent ?? "";
    const refresh = () => gate.act(() => click(byTestId(gate.page, TEST_IDS.policyRefreshButton)));
    await gate.open("/policy");
    await gate.request("/policy").json(view);
    await gate.request("/proposals").json(row("pending"));
    expect(table()).toContain("pending");

    await refresh();
    await gate.request("/policy").json(view);
    await gate.request("/proposals").problem(500, "internal");
    expect(gate.text).toContain("Choose Refresh to try again.");
    expect(table()).not.toContain("rejected");

    await refresh();
    await gate.request("/policy").json(view);
    await gate.request("/proposals").json(row("rejected"));
    expect(table()).toContain("rejected");
    expect(table()).not.toContain("pending");
  });
});
