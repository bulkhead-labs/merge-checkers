import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { DoctorFinding, DoctorReport, PolicyView } from "../api/client";
import type { DoctorRead } from "../lib/overview";
import { SETUP_COPY } from "../setup/enforce";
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

    // The Posture results section comes first and says what it does not check.
    expect(html).toContain("Does GitHub enforce the gate?");
    expect(html).toContain("What this page doesn&#x27;t check");
    expect(html).toContain("Branches other than the default one.");
    expect(html).toContain("mc doctor --org ORG --repo OWNER/REPO --branch NAME");
    expect(html).toContain("The event-log mirror.");
    expect(html).toContain("mc doctor --host");
    expect(html).toContain("Deploy keys, other Apps with write access, and org owners.");
    expect(html).toContain("Where models run and what rules they meet.");
    expect(html).not.toContain("Not available yet");
    expect(html.indexOf(`data-testid="${TEST_IDS.postureDriftStatus}"`)).toBeLessThan(
      html.indexOf(`data-testid="${TEST_IDS.posturePolicyVersion}"`),
    );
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
    expect(html).toContain("No repos are connected, so there is nothing to check on GitHub.");
    const hrefs = html.match(/href="[^"]*"/g) ?? [];
    expect(hrefs).toEqual(['href="/setup"']);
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
    expect(loading).toContain("Loading status…");
    expect(loading).toContain("Refreshing…");
    expect(loading).toContain("disabled");
    expect(loading).not.toContain(`data-testid="${TEST_IDS.postureChecks}"`);

    const empty = renderToStaticMarkup(<PostureScreen view={{ kind: "empty" }} />);
    expect(empty).toContain(`data-testid="${TEST_IDS.posture}"`);
    expect(empty).toContain(`data-testid="${TEST_IDS.postureEmpty}"`);
    expect(empty).toContain("No rules have been recorded for this organization yet");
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


function doctorFinding(
  id: string,
  repo: string,
  overrides: Partial<DoctorFinding> = {},
): DoctorFinding {
  if (id === "MC-D-010" || id === "MC-D-011") {
    return {
      id,
      scope: "repo",
      target: repo,
      severity: "high",
      status: "ok",
      evidence: "",
      expected: "",
      fix: "",
      person_only: false,
      ...overrides,
    };
  }
  if (id === "MC-D-012") {
    return {
      id,
      scope: "org",
      target: repo.split("/")[0] ?? "acme",
      severity: "low",
      status: "ok",
      evidence: "",
      expected: "",
      fix: "",
      person_only: false,
      ...overrides,
    };
  }
  return {
    id,
    scope: "repo",
    target: `${repo}@main`,
    severity: "high",
    status: "ok",
    evidence: "",
    expected: "",
    fix: "",
    person_only: false,
    ...overrides,
  };
}

const TEN_PROBES = [
  "MC-D-001",
  "MC-D-002",
  "MC-D-003",
  "MC-D-004",
  "MC-D-005",
  "MC-D-010",
  "MC-D-011",
  "MC-D-012",
  "MC-D-013",
  "MC-D-014",
];

function postureReport(
  repo: string,
  overrides: Record<string, Partial<DoctorFinding> | null> = {},
): DoctorReport {
  const findings: DoctorFinding[] = [];
  for (const id of TEN_PROBES) {
    if (id in overrides) {
      const override = overrides[id];
      if (override === null) {
        continue;
      }
      findings.push(doctorFinding(id, repo, override));
    } else {
      findings.push(doctorFinding(id, repo));
    }
  }
  return { schema: "mc-doctor-report-v1", findings };
}

function repoView(repos: string[]): PolicyView {
  const view = policyView();
  view.policy.repos = repos;
  return view;
}

function renderPosture(
  doctorStates: Record<string, DoctorRead>,
  repos: string[] = ["acme/app"],
): string {
  return renderToStaticMarkup(
    <PostureScreen
      view={{ kind: "loaded", view: repoView(repos) }}
      doctorStates={doctorStates}
      onRefresh={() => undefined}
      onCheckRepo={() => undefined}
    />,
  );
}

function doneState(report: DoctorReport, checkedAt = Date.UTC(2026, 11, 28, 12, 0)): DoctorRead {
  return { kind: "done", report, checkedAt };
}

describe("S-261-9 Posture cards", () => {
  it("shows every card state", () => {
    const checking = renderPosture({ "acme/app": { kind: "checking" } });
    expect(checking).toContain(`data-testid="${TEST_IDS.postureRepo}"`);
    expect(checking).toContain(`data-testid="${TEST_IDS.postureRepoStatus}"`);
    expect(checking).toContain(`data-testid="${TEST_IDS.postureRepoCheckButton}"`);
    expect(checking).toContain("Checking GitHub…");
    expect(checking).toMatch(/<button[^>]*data-testid="posture-repo-check-button"[^>]*disabled/);

    const idle = renderPosture({ "acme/app": { kind: "idle" } });
    expect(idle).toContain("Not checked yet. This page checks the first 10 repos by itself.");
    expect(idle).toContain("Check now");
    expect(idle).not.toContain("disabled");

    const failed = renderPosture({
      "acme/app": { kind: "error", message: "The gate had an error.", forbidden: false },
    });
    expect(failed).toContain("Couldn&#x27;t check");
    expect(failed).toContain("The gate had an error.");
    expect(failed).toContain(
      "Choose Check again. If it keeps failing, check that the gate and its signer are running.",
    );
    expect(failed).not.toContain("GitHub didn&#x27;t answer");
    expect(failed).toContain("Check again");

    const forbidden = renderPosture({
      "acme/app": {
        kind: "error",
        message: "Your role can't see this.",
        forbidden: true,
      },
    });
    expect(forbidden).toContain("Your role can&#x27;t see this. Ask an Admin.");
    expect(forbidden).not.toContain("Choose Check again.");

    const done = renderPosture({
      "acme/app": doneState(postureReport("acme/app")),
    });
    expect(done).toContain(SETUP_COPY.done);
    expect(done).toContain("Checked 2026-12-28 12:00 UTC.");
    expect(done).toContain("Only the default branch, <code>main</code>, was checked.");
    expect(done).toContain("10 settings are OK");
    expect(done).toContain("Check again");

    const noBranch = renderPosture({
      "acme/app": doneState({
        schema: "mc-doctor-report-v1",
        findings: [],
      }),
    });
    expect(noBranch).toContain("Couldn&#x27;t check whether GitHub enforces the gate here.");
    expect(noBranch).not.toContain("Only the default branch");
    expect(noBranch).not.toContain("settings are OK");
  });

  it("shows problems, couldn't-check rows, person_only and passing rows closed", () => {
    const report = postureReport("acme/app", {
      "MC-D-001": { status: "unknown", evidence: "read gap" },
      "MC-D-005": {
        status: "finding",
        person_only: true,
        evidence: "force pushes allowed",
        fix: "run mc enforce",
      },
    });
    const html = renderPosture({ "acme/app": doneState(report) });
    expect(html).toContain("The check is required on GitHub, but this repo has 1 problem to fix.");
    expect(html).toContain("Problem");
    expect(html).toContain("Force pushes and branch deletion");
    expect(html).toContain("force pushes allowed");
    expect(html).toContain("Fix: run mc enforce");
    expect(html).toContain("Only a person can fix this.");
    expect(html).toContain("Couldn&#x27;t check");
    expect(html).toContain("Branch protection");
    expect(html).toContain("read gap");
    expect(html).toContain("8 settings are OK");
    expect(html).toMatch(/<details class="details">/);
    expect(html).not.toMatch(/<details class="details" open/);
    expect(html.indexOf("Force pushes and branch deletion")).toBeLessThan(
      html.indexOf("8 settings are OK"),
    );
  });

  it("shows the enforce command only when the check is not enforcing or not pinned", () => {
    const notEnforcing = renderPosture({
      "acme/app": doneState(
        postureReport("acme/app", { "MC-D-002": { status: "finding" } }),
      ),
    });
    expect(notEnforcing).toContain("Not enforcing yet: holds warn but don&#x27;t block");
    expect(notEnforcing).toContain("mc enforce --org acme acme/app");
    expect(notEnforcing).toContain("It only prints <code>gh api</code> commands, which a GitHub admin then runs.");

    const notPinned = renderPosture({
      "acme/app": doneState(
        postureReport("acme/app", { "MC-D-003": { status: "finding" } }),
      ),
    });
    expect(notPinned).toContain("Not enforcing yet: the check is required but not pinned to this App");
    expect(notPinned).toContain("mc enforce --org acme acme/app");

    const done = renderPosture({ "acme/app": doneState(postureReport("acme/app")) });
    expect(done).not.toContain("mc enforce --org");
    expect(done).not.toContain("It only prints");
  });

  it("shows one card per repo and only links to /setup in the empty states", () => {
    const html = renderPosture(
      {
        "acme/app": doneState(postureReport("acme/app")),
        "acme/api": { kind: "checking" },
      },
      ["acme/app", "acme/api"],
    );
    expect(html.match(/data-testid="posture-repo"/g)).toHaveLength(2);
    expect(html).toContain("acme/app");
    expect(html).toContain("acme/api");
    expect(html).toContain("Checking GitHub…");

    const noRepos = renderPosture({}, []);
    expect(noRepos.match(/href="[^"]*"/g) ?? []).toEqual(['href="/setup"']);
    expect(noRepos).toContain("No repos are connected, so there is nothing to check on GitHub.");
    expect(noRepos).toContain("Open Setup");

    const empty = renderToStaticMarkup(<PostureScreen view={{ kind: "empty" }} />);
    expect(empty.match(/href="[^"]*"/g) ?? []).toEqual(['href="/setup"']);
    expect(empty).toContain("No rules have been recorded for this organization yet");
    expect(empty).toContain("Open Setup");

    const error = renderToStaticMarkup(
      <PostureScreen view={{ kind: "error", message: "The gate had an error." }} />,
    );
    expect(error).toContain("The gate had an error.");
    expect(error).toContain("Choose Refresh to try again.");
    expect(error).not.toContain(`data-testid="${TEST_IDS.posture}"`);
  });

  it("keeps hostile evidence as text only", () => {
    const hostile = '<script>alert("posture")</script><img src=x onerror=alert(1)>';
    const report = postureReport("acme/app", {
      "MC-D-005": { status: "finding", evidence: hostile, fix: hostile },
    });
    const html = renderPosture({ "acme/app": doneState(report) });
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toContain("href=");
  });
});
