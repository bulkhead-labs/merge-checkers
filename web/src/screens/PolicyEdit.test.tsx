import { byTestId, click, findAll, submit, typeInto } from "../testing/miniDom";
import { FakeGate } from "../testing/gate";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient, type PolicyDocument, type PolicyView, type Proposal } from "../api/client";
import { FlowError } from "../auth/flows";
import { policyToForm, type PolicyFormState } from "../policy/form";
import { TEST_IDS } from "../testids";
import {
  classifyPolicySubmitFailure,
  describePolicySubmitFailure,
  PolicyEditScreen,
  stalePolicyMessage,
  submitPolicyChange,
} from "./PolicyEdit";

const PERSON_A = "per_" + "a".repeat(32);
const PROPOSAL_ID = "prp_" + "b".repeat(32);
const POLICY_HASH = "a".repeat(64);
const NEW_HASH = "c".repeat(64);

function policy(): PolicyDocument {
  return {
    checks: [
      { id: "ci-workflow-edits", mode: "required", weight: 1, class_weights: null },
      {
        id: "first-check",
        mode: "required",
        weight: 1,
        class_weights: { privileged: 2 },
        kind: "llm",
        llm: {
          prompt: "Review this diff.",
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
    ],
    thresholds: {
      ordinary: { hold: 1, pass: 2 },
      sensitive: { hold: 1, pass: 2 },
      privileged: { hold: 1, pass: 4 },
    },
    release: {
      required: 1,
      approvers: [PERSON_A],
      allow_initiators: true,
      allow_synced_passkeys: true,
      aaguids: null,
    },
    class_paths: {
      sensitive: ["payments"],
      privileged: [".github/workflows"],
    },
    repos: ["acme/app"],
    governance: {
      admins: [PERSON_A],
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
  };
}

function view(overrides: Partial<PolicyView> = {}): PolicyView {
  return {
    policy: policy(),
    policy_hash: POLICY_HASH,
    policy_seq: 7,
    ...overrides,
  };
}

function proposal(overrides: Partial<Proposal> = {}): Proposal {
  return {
    proposal_id: PROPOSAL_ID,
    action: {
      action: "policy.change",
      org: "acme",
      base_policy_hash: POLICY_HASH,
      applies_at: 1800000000,
      nonce: "n".repeat(43),
      expires: 1800086400,
      policy_hash: NEW_HASH,
    },
    digest: "A".repeat(43),
    display: "Changes the policy.",
    base_policy_hash: POLICY_HASH,
    applies_at: "2027-01-15T08:00:00Z",
    expires_at: "2027-01-16T08:00:00Z",
    created_at: "2026-12-21T12:00:00Z",
    status: "pending",
    approvals: [],
    quorum: { required_people: 1, approved_people: 0, satisfied: false },
    approve_url: `/proposals/${PROPOSAL_ID}`,
    effect: { kind: "loosening", egress: false, waits: false, delay_seconds: 0 },
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function problemResponse(status: number, code: string, detail?: string): Response {
  return new Response(
    JSON.stringify({
      type: "about:blank",
      title: "Error",
      status,
      code,
      ...(detail ? { detail } : {}),
    }),
    { status, headers: { "Content-Type": "application/problem+json" } },
  );
}

function renderedLoaded(overrides: Partial<Parameters<typeof PolicyEditScreen>[0]> = {}) {
  const form = policyToForm(policy());
  return renderToStaticMarkup(
    <PolicyEditScreen
      view={{ kind: "loaded", base: view() }}
      form={form}
      issues={[]}
      showErrors={false}
      busy={false}
      error={null}
      stale={null}
      canSubmit={true}
      onChange={() => undefined}
      onSubmit={() => undefined}
      onReload={() => undefined}
      {...overrides}
    />,
  );
}

describe("S-125-3 policy editor screen", () => {
  it("renders every policy section, prefilled fields, labels and stable testids", () => {
    const html = renderedLoaded();
    for (const testId of [
      TEST_IDS.policyEdit,
      TEST_IDS.policyEditForm,
      TEST_IDS.policyEditBaseHash,
      TEST_IDS.policyEditBaseSeq,
      TEST_IDS.policyEditReloadButton,
      TEST_IDS.policyEditSubmitButton,
      TEST_IDS.policyEditChecks,
      TEST_IDS.policyEditCheck,
      TEST_IDS.policyEditCheckId,
      TEST_IDS.policyEditCheckMode,
      TEST_IDS.policyEditCheckWeight,
      TEST_IDS.policyEditCheckClassWeightOrdinary,
      TEST_IDS.policyEditCheckClassWeightSensitive,
      TEST_IDS.policyEditCheckClassWeightPrivileged,
      TEST_IDS.policyEditCheckKind,
      TEST_IDS.policyEditLLMPrompt,
      TEST_IDS.policyEditLLMModel,
      TEST_IDS.policyEditLLMMaxInputBytes,
      TEST_IDS.policyEditLLMMaxOutputTokens,
      TEST_IDS.policyEditLLMMaxCostMicros,
      TEST_IDS.policyEditLLMTimeoutSeconds,
      TEST_IDS.policyEditLLMRateRuns,
      TEST_IDS.policyEditLLMRateWindowSeconds,
      TEST_IDS.policyEditLLMSpendMicros,
      TEST_IDS.policyEditLLMSpendWindowSeconds,
      TEST_IDS.policyEditLLMFallback,
      TEST_IDS.policyEditAddCheck,
      TEST_IDS.policyEditRemoveCheck,
      TEST_IDS.policyEditModels,
      TEST_IDS.policyEditModel,
      TEST_IDS.policyEditModelRef,
      TEST_IDS.policyEditModelProvider,
      TEST_IDS.policyEditModelName,
      TEST_IDS.policyEditModelBaseUrl,
      TEST_IDS.policyEditModelKeyName,
      TEST_IDS.policyEditModelPriceInput,
      TEST_IDS.policyEditModelPriceOutput,
      TEST_IDS.policyEditModelContextTokens,
      TEST_IDS.policyEditModelMaxOutputTokens,
      TEST_IDS.policyEditModelCapabilityV,
      TEST_IDS.policyEditModelStructuredOutputTier,
      TEST_IDS.policyEditModelRefusals,
      TEST_IDS.policyEditModelThinkTags,
      TEST_IDS.policyEditModelReasoningContent,
      TEST_IDS.policyEditAddModel,
      TEST_IDS.policyEditRemoveModel,
      TEST_IDS.policyEditThresholds,
      TEST_IDS.policyEditThresholdOrdinaryHold,
      TEST_IDS.policyEditThresholdOrdinaryPass,
      TEST_IDS.policyEditThresholdSensitiveHold,
      TEST_IDS.policyEditThresholdSensitivePass,
      TEST_IDS.policyEditThresholdPrivilegedHold,
      TEST_IDS.policyEditThresholdPrivilegedPass,
      TEST_IDS.policyEditClassPaths,
      TEST_IDS.policyEditClassPathsSensitive,
      TEST_IDS.policyEditClassPathsPrivileged,
      TEST_IDS.policyEditRepos,
      TEST_IDS.policyEditReposText,
      TEST_IDS.policyEditGovernance,
      TEST_IDS.policyEditGovernanceAdmins,
      TEST_IDS.policyEditGovernanceAdminQuorum,
      TEST_IDS.policyEditGovernanceEnrollmentDelay,
      TEST_IDS.policyEditGovernanceChangeDelay,
      TEST_IDS.policyEditRelease,
      TEST_IDS.policyEditReleaseRequired,
      TEST_IDS.policyEditReleaseApprovers,
      TEST_IDS.policyEditReleaseAllowInitiators,
      TEST_IDS.policyEditReleaseAllowSyncedPasskeys,
      TEST_IDS.policyEditReleaseAaguids,
      TEST_IDS.policyEditReleaseRequestTtl,
    ]) {
      expect(html, testId).toContain(`data-testid="${testId}"`);
    }
    expect(html).toContain(POLICY_HASH);
    expect(html).toContain(">7<");
    expect(html).toContain('value="ci-workflow-edits"');
    expect(html).toContain('value="first-check"');
    expect(html).toContain("Review this diff.");
    expect(html).toContain('value="https://api.example.com/v1"');
    expect(html).toContain('value="worker_key"');
    expect(html).toContain(PERSON_A);
    expect(html).toContain(".github/workflows");
    expect(html).toContain("acme/app");
    expect(html).toContain("Create policy change proposal");
    expect(html).toContain(
      "The person who starts a change counts towards this number. Set 2 to always need a second person.",
    );
    expect(html).toContain("Allow PR authors, pushers and approvers to release their own PR");
    expect(html).toMatch(/The person who starts a\s+change counts towards the admin quorum/);
    expect(html).not.toContain("Allow initiators to approve their own proposal");
    expect(html).not.toContain("another admin must approve");
    expect(html).not.toContain('value="m" aria'); // model ref is a value attribute, not a secret
    // Checkbox states are rendered from the loaded policy.
    expect(html).toMatch(/data-testid="policy-edit-release-allow-initiators"[^>]*checked=""/);
    expect(html).toMatch(/data-testid="policy-edit-llm-fallback"[^>]*checked=""/);
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toContain("<script");
  });

  it("renders rule type and class coverage fields for rule checks", () => {
    const base = policy();
    base.checks[0] = {
      ...base.checks[0]!,
      rule: { type: "protected_paths", classes: ["privileged"] },
    };
    const html = renderedLoaded({ form: policyToForm(base) });
    expect(html).toContain(`data-testid="${TEST_IDS.policyEditCheckRuleType}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.policyEditCheckRulePrivileged}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.policyEditCheckRuleSensitive}"`);
    expect(html).toContain('value="protected_paths"');
    expect(html).toMatch(/data-testid="policy-edit-check-rule-privileged"[^>]*checked=""/);
    expect(html).not.toMatch(/data-testid="policy-edit-check-rule-sensitive"[^>]*checked=""/);
  });

  it("hides LLM fields for rule checks and shows them for llm checks", () => {
    const form = policyToForm(policy());
    const ruleForm: PolicyFormState = {
      ...form,
      checks: form.checks.map((check, index) =>
        index === 1 ? { ...check, kind: "rule" } : check,
      ),
    };
    const html = renderedLoaded({ form: ruleForm });
    expect(html).toContain(`data-testid="${TEST_IDS.policyEditCheckKind}"`);
    expect(html).not.toContain(`data-testid="${TEST_IDS.policyEditLLMPrompt}"`);
    expect(html).not.toContain(`data-testid="${TEST_IDS.policyEditLLMFallback}"`);
  });

  it("renders loading, empty and escaped error states", () => {
    const base = {
      form: null,
      issues: [],
      showErrors: false,
      busy: false,
      error: null,
      stale: null,
      canSubmit: false,
    };
    const loading = renderToStaticMarkup(
      <PolicyEditScreen {...base} view={{ kind: "loading" }} />,
    );
    expect(loading).toContain(`data-testid="${TEST_IDS.policyEditLoading}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.policyEdit}"`);
    expect(loading).not.toContain(`data-testid="${TEST_IDS.statusBanner}"`);
    expect(loading).toContain("Loading the rules editor");
    expect(loading).not.toContain(`data-testid="${TEST_IDS.policyEditForm}"`);

    const empty = renderToStaticMarkup(
      <PolicyEditScreen {...base} view={{ kind: "empty" }} />,
    );
    expect(empty).toContain(`data-testid="${TEST_IDS.policyEdit}"`);
    expect(empty).toContain(`data-testid="${TEST_IDS.policyEditEmpty}"`);
    expect(empty).toContain('href="/policy"');
    expect(empty).not.toContain(`data-testid="${TEST_IDS.policyEditForm}"`);

    const failed = renderToStaticMarkup(
      <PolicyEditScreen
        {...base}
        view={{ kind: "error", message: '<script>alert("edit")</script>' }}
      />,
    );
    expect(failed).toContain(`data-testid="${TEST_IDS.errorBanner}"`);
    expect(failed).not.toContain(`data-testid="${TEST_IDS.policyEdit}"`);
    expect(failed).not.toContain("<script>");
    expect(failed).toContain("&lt;script&gt;");
  });

  it("renders client validation errors, field aria-invalid and stale prompt as text", () => {
    const html = renderedLoaded({
      showErrors: true,
      canSubmit: false,
      issues: [
        { path: "repos", message: 'policy repo "<img src=x onerror=1>" must be owner/name' },
        { path: "checks[0].id", message: "malformed check id" },
      ],
      stale: {
        message:
          "The policy changed since this editor loaded. <script>alert(2)</script>",
      },
      error: '<b>server said no</b>',
    });
    expect(html).toContain(`data-testid="${TEST_IDS.policyEditErrorSummary}"`);
    expect(html).toContain("Fix 2 validation issues before submitting");
    expect(html).toContain(`data-testid="${TEST_IDS.policyEditStale}"`);
    expect(html).toContain(`data-testid="${TEST_IDS.policyEditFieldError}"`);
    expect(html).toContain("malformed check id");
    expect(html).toContain("&lt;img src=x");
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;b&gt;server said no&lt;/b&gt;");
    expect(html).toMatch(/data-testid="policy-edit-repos-text"[^>]*aria-invalid="true"/);
    expect(html).toMatch(/data-testid="policy-edit-check-id"[^>]*aria-invalid="true"/);
    expect(html).toMatch(/data-testid="policy-edit-submit-button"[^>]*disabled=""/);
    // The summary lists issue paths and messages as text only.
    expect(html).toContain("repos: policy repo");
  });
});

describe("S-125-3 policy change submission flow", () => {
  it("classifies submit failures by status and problem code", () => {
    expect(classifyPolicySubmitFailure(new FlowError("x", 401))).toBe("unauthorized");
    expect(classifyPolicySubmitFailure(new FlowError("x", 403))).toBe("refused");
    expect(classifyPolicySubmitFailure(new FlowError("x", 404))).toBe("not-found");
    expect(classifyPolicySubmitFailure(new FlowError("x", 409, "invalid_state"))).toBe("invalid-state");
    expect(classifyPolicySubmitFailure(new FlowError("x", 409))).toBe("invalid-state");
    expect(classifyPolicySubmitFailure(new FlowError("x", 409, "conflict"))).toBe("conflict");
    expect(classifyPolicySubmitFailure(new FlowError("x", 400, "invalid_parameter"))).toBe("invalid-policy");
    expect(classifyPolicySubmitFailure(new FlowError("x", 422))).toBe("invalid-policy");
    expect(classifyPolicySubmitFailure(new FlowError("x", 500))).toBe("error");
    expect(classifyPolicySubmitFailure(new Error("network"))).toBe("error");

    expect(describePolicySubmitFailure("refused", "no")).toContain("not allowed");
    expect(describePolicySubmitFailure("invalid-policy", "bad")).toContain("server rejected");
    expect(describePolicySubmitFailure("invalid-state", "conflict")).toContain("cannot be installed");
    expect(describePolicySubmitFailure("conflict", "dup")).toContain("conflicted");
    expect(stalePolicyMessage({ policy_hash: POLICY_HASH, policy_seq: 7 }, null)).toContain(
      "No policy version is currently available",
    );
    expect(
      stalePolicyMessage(
        { policy_hash: POLICY_HASH, policy_seq: 7 },
        view({ policy_hash: NEW_HASH, policy_seq: 8 }),
      ),
    ).toContain(NEW_HASH);
  });

  it("checks freshness, posts the exact policy.change body and navigates to the sanitized approve_url", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/v1/policy") {
        return jsonResponse(view({ policy_hash: POLICY_HASH, policy_seq: 7 }), 200);
      }
      if (url === "/v1/proposals" && init?.method === "POST") {
        return jsonResponse(proposal(), 201);
      }
      throw new Error(`unexpected request ${url}`);
    });
    const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
    const navigate = vi.fn();
    const next = policy();
    next.repos = ["acme/app", "acme/staging"];

    const outcome = await submitPolicyChange(
      next,
      { policy_hash: POLICY_HASH, policy_seq: 7 },
      { client, navigate },
    );
    expect(outcome.kind).toBe("submitted");
    expect(navigate).toHaveBeenCalledWith(`/proposals/${PROPOSAL_ID}`);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    const [, policyInit] = fetchMock.mock.calls[0]!;
    expect(policyInit?.method).toBe("GET");
    expect(policyInit?.credentials).toBe("same-origin");

    const [url, init] = fetchMock.mock.calls[1]!;
    expect(url).toBe("/v1/proposals");
    expect(init?.method).toBe("POST");
    expect(init?.credentials).toBe("same-origin");
    const headers = init?.headers as Record<string, string>;
    expect(headers["Content-Type"]).toBe("application/json");
    expect(headers["Accept"]).toBe("application/json");
    expect(headers["Authorization"]).toBeUndefined();
    expect(headers["Idempotency-Key"]).toBeUndefined();
    expect(JSON.parse(String(init?.body))).toEqual({
      action: { type: "policy.change", policy: next },
    });
  });

  it("accepts 200 for an existing open proposal and resolves only safe approve paths", async () => {
    const cases: Array<[string, string]> = [
      [`/proposals/${PROPOSAL_ID}`, `/proposals/${PROPOSAL_ID}`],
      [
        `https://gate.example/proposals/${PROPOSAL_ID}`,
        `/proposals/${PROPOSAL_ID}`,
      ],
      [`https://evil.example/proposals/${PROPOSAL_ID}`, `/proposals/${PROPOSAL_ID}`],
      [`/proposals/${PROPOSAL_ID}?next=x`, `/proposals/${PROPOSAL_ID}`],
      ["javascript:alert(1)", `/proposals/${PROPOSAL_ID}`],
    ];
    for (const [approveUrl, expected] of cases) {
      const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === "/v1/policy") {
          return jsonResponse(view(), 200);
        }
        if (url === "/v1/proposals" && init?.method === "POST") {
          return jsonResponse(proposal({ approve_url: approveUrl }), 200);
        }
        throw new Error(`unexpected ${url}`);
      });
      const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
      const navigate = vi.fn();
      const outcome = await submitPolicyChange(
        policy(),
        { policy_hash: POLICY_HASH, policy_seq: 7 },
        { client, navigate },
      );
      expect(outcome.kind, approveUrl).toBe("submitted");
      expect(navigate, approveUrl).toHaveBeenCalledWith(expected);
    }
  });

  it("stops on a stale or missing base policy before posting", async () => {
    for (const [response, expectedFresh] of [
      [jsonResponse(view({ policy_hash: NEW_HASH, policy_seq: 8 }), 200), "fresh"],
      [problemResponse(404, "not_found"), "null"],
    ] as const) {
      const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
        if (String(input) === "/v1/policy") {
          return response;
        }
        throw new Error("must not post a stale proposal");
      });
      const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
      const navigate = vi.fn();
      const outcome = await submitPolicyChange(
        policy(),
        { policy_hash: POLICY_HASH, policy_seq: 7 },
        { client, navigate },
      );
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(navigate).not.toHaveBeenCalled();
      if (expectedFresh === "fresh") {
        expect(outcome).toEqual({
          kind: "stale",
          fresh: view({ policy_hash: NEW_HASH, policy_seq: 8 }),
        });
      } else {
        expect(outcome).toEqual({ kind: "stale", fresh: null });
      }
    }
  });

  it("maps 401/403/404/409/400/422/500/network and getPolicy failures without submitting", async () => {
    const cases: Array<{
      name: string;
      policyResponse?: Response;
      proposalResponse?: Response;
      networkError?: boolean;
      expected: { kind: string; failure?: string; status?: number };
    }> = [
      { name: "getPolicy 401", policyResponse: problemResponse(401, "unauthenticated"), expected: { kind: "unauthorized" } },
      { name: "getPolicy 500", policyResponse: problemResponse(500, "internal"), expected: { kind: "failed", failure: "error" } },
      { name: "submit 401", proposalResponse: problemResponse(401, "unauthenticated"), expected: { kind: "unauthorized" } },
      { name: "submit 403", proposalResponse: problemResponse(403, "forbidden"), expected: { kind: "failed", failure: "refused" } },
      { name: "submit 404", proposalResponse: problemResponse(404, "not_found"), expected: { kind: "failed", failure: "not-found" } },
      { name: "submit 409 invalid_state", proposalResponse: problemResponse(409, "invalid_state"), expected: { kind: "failed", failure: "invalid-state" } },
      { name: "submit 409 conflict", proposalResponse: problemResponse(409, "conflict"), expected: { kind: "failed", failure: "conflict" } },
      { name: "submit 400 invalid_parameter", proposalResponse: problemResponse(400, "invalid_parameter", "invalid request parameter"), expected: { kind: "failed", failure: "invalid-policy" } },
      { name: "submit 422", proposalResponse: problemResponse(422, "invalid_parameter"), expected: { kind: "failed", failure: "invalid-policy" } },
      { name: "submit 500", proposalResponse: problemResponse(500, "chain_invalid"), expected: { kind: "failed", failure: "error" } },
      { name: "submit network", networkError: true, expected: { kind: "failed", failure: "error" } },
    ];
    for (const tc of cases) {
      let posted = false;
      const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === "/v1/policy") {
          return tc.policyResponse ?? jsonResponse(view(), 200);
        }
        if (url === "/v1/proposals" && init?.method === "POST") {
          posted = true;
          if (tc.networkError) {
            throw new TypeError("fetch failed");
          }
          return tc.proposalResponse ?? jsonResponse(proposal(), 201);
        }
        throw new Error(`unexpected ${url}`);
      });
      const client = new ApiClient({ fetch: fetchMock as unknown as typeof fetch });
      const navigate = vi.fn();
      const outcome = await submitPolicyChange(
        policy(),
        { policy_hash: POLICY_HASH, policy_seq: 7 },
        { client, navigate },
      );
      expect(navigate, tc.name).not.toHaveBeenCalled();
      if (tc.expected.kind === "unauthorized") {
        expect(outcome.kind, tc.name).toBe("unauthorized");
      } else if (tc.expected.failure === "error" && tc.name === "getPolicy 500") {
        expect(posted, tc.name).toBe(false);
        expect(outcome.kind, tc.name).toBe("failed");
      } else {
        expect(posted, tc.name).toBe(true);
        expect(outcome.kind, tc.name).toBe("failed");
        if (outcome.kind === "failed") {
          expect(outcome.failure, tc.name).toBe(tc.expected.failure);
        }
      }
    }
  });
});

describe("S-276-4 people pickers in the policy editor", () => {
  const BOB = "per_" + "b".repeat(32);
  const GONE = "per_" + "9".repeat(32);
  const people = [
    { person_id: PERSON_A, github_login: "alice", roles: ["admin"] },
    { person_id: BOB, github_login: "bob", roles: ["member"] },
  ];
  const base = view();
  base.policy.release.approvers = [GONE, PERSON_A];
  let gate: FakeGate;

  beforeEach(() => {
    gate = new FakeGate();
    gate.holdPeople = true;
  });
  afterEach(() => gate.close());

  const boxes = (testId: string) =>
    findAll(byTestId(gate.page, testId)!, (el) => el.tagName === "INPUT");
  const rawText = (testId: string) => byTestId(gate.page, testId)!.value;
  const option = (testId: string, id: string) => boxes(testId).find((el) => el.value === id)!;
  const labels = (testId: string) =>
    findAll(byTestId(gate.page, testId)!, (el) => el.tagName === "LABEL").map((el) => el.textContent);

  async function open(peopleWork: boolean, keysWork = true) {
    await gate.open("/policy/edit");
    await gate.request("/policy").json(base);
    if (peopleWork) {
      await gate.request("/people").json({ items: people });
    } else {
      await gate.request("/people").problem(500, "internal");
    }
    if (keysWork) {
      await gate.request("/keys").json({ items: [] });
    } else {
      await gate.request("/keys").problem(500, "internal");
    }
  }

  it("ticks people by login, keeps unknown ids and the order", async () => {
    await open(true);
    const picker = TEST_IDS.policyEditApproversPicker;
    expect(labels(picker)).toEqual([
      "alice Admin · no usable key yet",
      "bob Member · no usable key yet",
      "Unknown person (per_9999…) not on the People list",
    ]);
    await gate.act(() => click(option(picker, BOB)));
    expect(rawText(TEST_IDS.policyEditReleaseApprovers)).toBe([GONE, PERSON_A, BOB].join("\n"));
    await gate.act(() => click(option(picker, GONE)));
    await gate.act(() => click(option(picker, BOB)));
    expect(rawText(TEST_IDS.policyEditReleaseApprovers)).toBe(PERSON_A);
    expect(option(picker, GONE)).toBeDefined();
    await gate.act(() => click(option(picker, GONE)));
    expect(rawText(TEST_IDS.policyEditReleaseApprovers)).toBe([GONE, PERSON_A].join("\n"));
    // Back where it started: nothing to submit.
    expect(byTestId(gate.page, TEST_IDS.policyEditSubmitButton)!.hasAttribute("disabled")).toBe(true);
  });

  it("offers only Admins as admins and says what ticking nobody means", async () => {
    await open(true, false);
    const picker = TEST_IDS.policyEditAdminsPicker;
    expect(labels(picker)).toEqual(["alice Admin"]);
    expect(byTestId(gate.page, picker)!.textContent).toContain("Tick nobody to let every Admin approve");
    await gate.act(() => click(option(picker, PERSON_A)));
    expect(rawText(TEST_IDS.policyEditGovernanceAdmins)).toBe("");
  });

  it("keeps the ids open and the field in place while a mistake is fixed", async () => {
    await open(true);
    const field = () => byTestId(gate.page, TEST_IDS.policyEditReleaseApprovers)!;
    const isOpen = () =>
      findAll(gate.page, (el) => el.tagName === "DETAILS").some(
        (el) => el.contains(field()) && el.hasAttribute("open"),
      );
    const before = field();
    expect(isOpen()).toBe(false);
    await gate.act(() => typeInto(field(), `${PERSON_A}\n${PERSON_A}`));
    await gate.act(() => submit(findAll(gate.page, (el) => el.tagName === "FORM")[0]!));
    expect(isOpen()).toBe(true);
    await gate.act(() => typeInto(field(), PERSON_A));
    expect(isOpen()).toBe(true);
    // The same element, so the cursor stays in it.
    expect(field()).toBe(before);
  });

  it("falls back to the id boxes when the People list fails", async () => {
    await open(false);
    expect(byTestId(gate.page, TEST_IDS.policyEditApproversPicker)).toBeNull();
    expect(gate.text).toContain("The People list didn't load");
    expect(rawText(TEST_IDS.policyEditReleaseApprovers)).toBe([GONE, PERSON_A].join("\n"));
    expect(findAll(gate.page, (el) => el.tagName === "DETAILS" && el.textContent.includes("Person ids"))).toEqual([]);
  });
});
