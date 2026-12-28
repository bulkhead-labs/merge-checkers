import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { PolicyView } from "../api/client";
import { TEST_IDS } from "../testids";
import { endpointHost, PostureScreen, UNPARSEABLE_ENDPOINT_HOST } from "./Posture";

const POLICY_HASH = "a".repeat(64);
const PERSON_ALICE = "per_" + "1".repeat(32);
const PERSON_BOB = "per_" + "2".repeat(32);
const AAGUID = "0".repeat(32);

function policyView(overrides: Partial<PolicyView> = {}): PolicyView {
  return {
    policy_hash: POLICY_HASH,
    policy_seq: 7,
    policy: {
      checks: [
        { id: "ci-workflow-edits", mode: "required", weight: 2, class_weights: null },
        {
          id: "first-check",
          mode: "required",
          weight: 1,
          class_weights: { privileged: 4 },
          kind: "llm",
          llm: {
            prompt: "Review this diff.\n<script>alert(1)</script>",
            model: "a-model",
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
        sensitive: { hold: 2, pass: 5 },
        privileged: { hold: 4, pass: 9 },
      },
      release: {
        required: 2,
        approvers: [PERSON_ALICE, PERSON_BOB],
        allow_initiators: false,
        allow_synced_passkeys: true,
        aaguids: [AAGUID],
        request_ttl_seconds: 120,
      },
      class_paths: {
        privileged: [".github/workflows"],
        sensitive: ["payments/"],
      },
      repos: ["acme/app", "acme/api"],
      governance: {
        admins: [PERSON_ALICE],
        admin_quorum: 2,
        enrollment_delay_seconds: 3600,
        change_delay_seconds: 0,
        person_add_rounds: 2,
      },
      models: {
        "z-model": {
          provider: "openai-compatible",
          model: "vendor-open-model",
          base_url: "http://127.0.0.1:4010/v1",
          key_name: "other_key",
          price: { input_micros_per_mtok: 1, output_micros_per_mtok: 2 },
          limits: { context_tokens: 32000, max_output_tokens: 4096 },
          capability: {
            v: 1,
            structured_output_tier: 3,
            reasoning_output: { think_tags: false, reasoning_content: false },
            refusals: "error",
          },
        },
        "a-model": {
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

describe("S-124-2 Posture screen", () => {
  it("renders gated repos, checks, models/vendors, thresholds, release/governance and unavailable notes", () => {
    const html = renderToStaticMarkup(
      <PostureScreen
        view={{ kind: "loaded", view: policyView() }}
        onRefresh={() => undefined}
      />,
    );

    expect(html).toContain(`data-testid="${TEST_IDS.posture}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.postureRefreshButton}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.posturePolicyVersion}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.postureGatedRepos}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.postureChecks}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.postureModels}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.postureDriftStatus}"`);
    expect(html).toContain("Refresh");
    expect(html).not.toContain("disabled");
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toContain("href=");

    // Policy identity.
    expect(html).toContain(POLICY_HASH);
    expect(html).toContain(">7<");

    // Gated/not-gated note and repo list.
    expect(html).toContain("Only repositories listed here are gated by this policy");
    expect(html).toContain("repositories not listed are not gated by it");
    expect(html).toContain("full repository inventory is not available yet");
    expect(html).toContain("acme/app");
    expect(html).toContain("acme/api");

    // Checks: modes, kinds, weights, class weights, model/vendor mapping and prompt text.
    expect(html).toContain("ci-workflow-edits");
    expect(html).toContain("first-check");
    expect(html).toContain("style");
    expect(html).toContain("required");
    expect(html).toContain("advisory");
    expect(html).toContain("None (rule check)");
    expect(html).toContain("None (uses weight)");
    expect(html).toContain("privileged: 4");
    expect(html).toContain("ordinary: 2");
    expect(html).toContain("anthropic");
    expect(html).toContain("api.example.com");
    expect(html).toContain("<pre class=\"text-block\"");
    expect(html).toContain("Review this diff.");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).not.toContain("<script>alert(1)");

    // Thresholds table.
    expect(html).toContain("<td>ordinary</td><td>1</td><td>3</td>");
    expect(html).toContain("<td>sensitive</td><td>2</td><td>5</td>");
    expect(html).toContain("<td>privileged</td><td>4</td><td>9</td>");

    // Class paths.
    expect(html).toContain(".github/workflows");
    expect(html).toContain("payments/");

    // Raw release and governance values.
    expect(html).toContain("Required people (release quorum)");
    expect(html).toContain(PERSON_ALICE);
    expect(html).toContain(PERSON_BOB);
    expect(html).toContain("Allow initiators");
    expect(html).toContain("Allow synced passkeys");
    expect(html).toContain(AAGUID);
    expect(html).toContain("120s");
    expect(html).toContain("Admin quorum");
    expect(html).toContain("3600s");
    expect(html).toContain("0s");
    expect(html).toContain("Approval rounds to add someone");
    expect(html).toContain("2");

    // Model cards sorted by key, with provider/model/host/key name but never a key value.
    const modelsSection = html.slice(html.indexOf(`data-testid="${TEST_IDS.postureModels}"`));
    expect(modelsSection.indexOf(">a-model<")).toBeGreaterThan(-1);
    expect(modelsSection.indexOf(">z-model<")).toBeGreaterThan(modelsSection.indexOf(">a-model<"));
    expect(modelsSection).toContain("claude-example");
    expect(modelsSection).toContain("api.example.com");
    expect(modelsSection).toContain("worker_key");
    expect(modelsSection).toContain("vendor-open-model");
    expect(modelsSection).toContain("127.0.0.1:4010");
    expect(modelsSection).toContain("other_key");
    expect(modelsSection).toContain("input 3, output 15");
    expect(modelsSection).toContain("context 200000 tokens, max output 8192 tokens");
    expect(modelsSection).toContain(
      "v1, structured output tier 2, refusals error, think tags true, reasoning content false",
    );
    expect(modelsSection).toContain("Used by checks");
    expect(modelsSection).toContain("first-check");
    expect(modelsSection).toContain("No checks reference this model");

    // Explicit unavailable notes; never fake OK.
    expect(html).toContain("Not available yet");
    expect(html).toContain("unavailable and not yet implemented (follow-up #127)");
    expect(html).toContain("None of them is reported as OK here");
    expect(html).toContain("Drift:");
    expect(html).toContain("Doctor host findings:");
    expect(html).toContain("Jurisdiction / compliance provider checks:");
    expect(html.match(/not yet implemented \(follow-up #127\)/g)?.length).toBeGreaterThanOrEqual(4);
  });

  it("shows honest empty sections and the not-gated note when policy lists are empty", () => {
    const view = policyView();
    view.policy.checks = [];
    view.policy.repos = [];
    view.policy.class_paths = undefined;
    view.policy.models = undefined;
    view.policy.governance = undefined;
    view.policy.release = {
      required: 1,
      approvers: [],
      allow_initiators: true,
      allow_synced_passkeys: false,
      aaguids: null,
    };
    const html = renderToStaticMarkup(
      <PostureScreen view={{ kind: "loaded", view }} onRefresh={() => undefined} />,
    );
    expect(html).toContain("Only repositories listed here are gated by this policy");
    expect(html).toContain("No repositories are listed in this policy; none are gated by it.");
    expect(html).toContain("No checks are configured in this policy.");
    expect(html).toContain("No class paths are configured in this policy.");
    expect(html).toContain("No model endpoints are configured in this policy.");
    expect(html).toContain(`data-testid="${TEST_IDS.postureDriftStatus}"`);
    expect(html).not.toContain("href=");
  });

  it("renders raw omitted release and governance values without inventing defaults", () => {
    const view = policyView();
    view.policy.governance = undefined;
    view.policy.release = {
      required: 1,
      approvers: [],
      allow_initiators: true,
      allow_synced_passkeys: false,
      aaguids: null,
    };
    const html = renderToStaticMarkup(
      <PostureScreen view={{ kind: "loaded", view }} onRefresh={() => undefined} />,
    );
    expect(html).toContain("Not set");
    expect(html).not.toContain("Default (");
    expect(html).not.toContain("3600s / 1h");
    expect(html).not.toContain("86400");
    expect(html).not.toContain("all effective admins");
    expect(html).toContain("Approvers");
    expect(html).toContain("AAGUID allowlist");
  });

  it("renders loading, no-policy empty and escaped error states", () => {
    const loading = renderToStaticMarkup(
      <PostureScreen view={{ kind: "loading" }} onRefresh={() => undefined} />,
    );
    expect(loading).toContain(`data-testid="${TEST_IDS.postureLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.posture}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.statusBanner}"`);
    expect(loading).toContain("Loading posture…");
    expect(loading).toContain("Refreshing…");
    expect(loading).toContain("disabled");
    expect(loading).not.toContain(`data-testid="${TEST_IDS.postureChecks}"`);

    const empty = renderToStaticMarkup(<PostureScreen view={{ kind: "empty" }} />);
    expect(empty).toContain(`data-testid="${TEST_IDS.posture}"`);
    expect(empty).toContain(`data-testid="${TEST_IDS.postureEmpty}"`);
    expect(empty).toContain("No policy version has been recorded yet");
    expect(empty).not.toContain(`data-testid="${TEST_IDS.postureChecks}"`);
    expect(empty).not.toContain(`data-testid="${TEST_IDS.postureModels}"`);

    const failed = renderToStaticMarkup(
      <PostureScreen view={{ kind: "error", message: '<script>alert("posture")</script>' }} />,
    );
    expect(failed).toContain(`data-testid="${TEST_IDS.errorBanner}"`);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.posture}"`);
    expect(failed).not.toContain("<script>");
    expect(failed).toContain("&lt;script&gt;");
  });

  it("maps unknown models and malformed base URLs to safe fallbacks", () => {
    const view = policyView();
    view.policy.checks = [
      {
        id: "orphan-check",
        mode: "required",
        weight: 1,
        class_weights: null,
        kind: "llm",
        llm: {
          prompt: "Check.",
          model: "missing-model",
          max_input_bytes: 1024,
          max_output_tokens: 128,
          max_cost_micros: 1000,
          timeout_seconds: 10,
          rate_limit: { runs: 1, window_seconds: 60 },
          spend_cap: { micros: 1000, window_seconds: 3600 },
        },
      },
      {
        id: "llm-without-config",
        mode: "advisory",
        weight: 1,
        class_weights: null,
        kind: "llm",
      },
    ];
    view.policy.models = {
      weird: {
        provider: "openai-compatible",
        model: "weird-model",
        base_url: "not a url",
        key_name: "weird_key",
        price: { input_micros_per_mtok: 1, output_micros_per_mtok: 1 },
        limits: { context_tokens: 100, max_output_tokens: 10 },
        capability: {
          v: 1,
          structured_output_tier: 3,
          reasoning_output: { think_tags: false, reasoning_content: false },
          refusals: "error",
        },
      },
      "javascript-url": {
        provider: "anthropic",
        model: "js-model",
        base_url: "javascript:alert(1)",
        key_name: "js_key",
        price: { input_micros_per_mtok: 1, output_micros_per_mtok: 1 },
        limits: { context_tokens: 100, max_output_tokens: 10 },
        capability: {
          v: 1,
          structured_output_tier: 2,
          reasoning_output: { think_tags: false, reasoning_content: false },
          refusals: "error",
        },
      },
    };
    const html = renderToStaticMarkup(
      <PostureScreen view={{ kind: "loaded", view }} onRefresh={() => undefined} />,
    );
    expect(html).toContain("Unknown vendor (model not listed in policy models)");
    expect(html).toContain("Unknown endpoint host (model not listed in policy models)");
    expect(html).toContain("Missing LLM configuration");
    expect(html).toContain(UNPARSEABLE_ENDPOINT_HOST);
    expect(html).not.toContain("javascript:alert");
    expect(html).not.toContain("not a url");
  });

  it("escapes hostile policy strings as text only and keeps stable testids", () => {
    const hostile = '<script>alert("posture")</script><img src=x onerror=alert(1)>';
    const view = policyView();
    view.policy.repos = [hostile];
    view.policy.checks = [
      {
        id: hostile,
        mode: "required",
        weight: 1,
        class_weights: { privileged: 2 },
        kind: "llm",
        llm: {
          prompt: hostile,
          model: "hostile",
          max_input_bytes: 1024,
          max_output_tokens: 128,
          max_cost_micros: 1000,
          timeout_seconds: 10,
          rate_limit: { runs: 1, window_seconds: 60 },
          spend_cap: { micros: 1000, window_seconds: 3600 },
        },
      },
    ];
    view.policy.class_paths = { privileged: [hostile] };
    view.policy.release = {
      required: 1,
      approvers: [hostile],
      allow_initiators: false,
      allow_synced_passkeys: true,
      aaguids: [hostile],
    };
    view.policy.governance = {
      admins: [hostile],
      admin_quorum: 1,
      enrollment_delay_seconds: 1,
      change_delay_seconds: 1,
    };
    view.policy.models = {
      hostile: {
        provider: "anthropic",
        model: hostile,
        base_url: hostile,
        key_name: hostile,
        price: { input_micros_per_mtok: 1, output_micros_per_mtok: 1 },
        limits: { context_tokens: 100, max_output_tokens: 10 },
        capability: {
          v: 1,
          structured_output_tier: 2,
          reasoning_output: { think_tags: false, reasoning_content: false },
          refusals: "error",
        },
      },
    };
    const html = renderToStaticMarkup(
      <PostureScreen view={{ kind: "loaded", view }} onRefresh={() => undefined} />,
    );
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toContain("href=");

    expect(TEST_IDS.posture).toBe("posture");
    expect(TEST_IDS.postureRefreshButton).toBe("posture-refresh-button");
    expect(TEST_IDS.posturePolicyVersion).toBe("posture-policy-version");
    expect(TEST_IDS.postureGatedRepos).toBe("posture-gated-repos");
    expect(TEST_IDS.postureChecks).toBe("posture-checks");
    expect(TEST_IDS.postureModels).toBe("posture-models");
    expect(TEST_IDS.postureDriftStatus).toBe("posture-drift-status");
    expect(TEST_IDS.postureEmpty).toBe("posture-empty");
  });

  it("parses only http(s) endpoint hosts with a safe fallback", () => {
    expect(endpointHost("https://api.example.com/v1")).toBe("api.example.com");
    expect(endpointHost("http://127.0.0.1:4010/v1")).toBe("127.0.0.1:4010");
    expect(endpointHost("https://user:pass@api.example.com:8443/v1?q=1")).toBe(
      "api.example.com:8443",
    );
    expect(endpointHost("javascript:alert(1)")).toBe(UNPARSEABLE_ENDPOINT_HOST);
    expect(endpointHost("not a url")).toBe(UNPARSEABLE_ENDPOINT_HOST);
    expect(endpointHost("")).toBe(UNPARSEABLE_ENDPOINT_HOST);
  });
});
