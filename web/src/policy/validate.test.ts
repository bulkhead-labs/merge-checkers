import { describe, expect, it } from "vitest";
import type { PolicyDocument } from "../api/client";
import {
  validateModelID,
  validatePolicyBaseURL,
  validatePolicyDocument,
  type PolicyIssue,
} from "./validate";

const PERSON_A = "per_" + "a".repeat(32);
const PERSON_B = "per_" + "b".repeat(32);

function validPolicy(): PolicyDocument {
  return {
    checks: [
      { id: "ci-workflow-edits", mode: "required", weight: 2, class_weights: null },
      { id: "style", mode: "advisory", weight: 1, class_weights: { ordinary: 3 } },
    ],
    thresholds: {
      ordinary: { hold: 1, pass: 2 },
      sensitive: { hold: 1, pass: 2 },
      privileged: { hold: 1, pass: 2 },
    },
    release: {
      required: 1,
      approvers: [PERSON_A],
      allow_initiators: false,
      allow_synced_passkeys: false,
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
      enrollment_delay_seconds: 0,
      change_delay_seconds: 3600,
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

function validLLMPolicy(): PolicyDocument {
  const policy = validPolicy();
  policy.checks = [
    {
      id: "first-check",
      mode: "required",
      weight: 1,
      class_weights: null,
      kind: "llm",
      llm: {
        prompt: "Review the diff and answer pass or deny.",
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
    { id: "style", mode: "advisory", weight: 1, class_weights: null },
  ];
  policy.thresholds = {
    ordinary: { hold: 1, pass: 1 },
    sensitive: { hold: 1, pass: 1 },
    privileged: { hold: 1, pass: 1 },
  };
  return policy;
}

function expectIssue(issues: PolicyIssue[], path: string, substring: string): void {
  const match = issues.find((issue) => issue.path === path && issue.message.includes(substring));
  expect(match, `expected issue at ${path} containing ${JSON.stringify(substring)}; got ${JSON.stringify(issues)}`).toBeDefined();
}

describe("S-125-3 policy validation parity: checks", () => {
  it("accepts valid rule-only and LLM policies", () => {
    expect(validatePolicyDocument(validPolicy())).toEqual([]);
    expect(validatePolicyDocument(validLLMPolicy())).toEqual([]);
  });

  it("mirrors check count, id, mode, weight and class weight rules", () => {
    const empty = validPolicy();
    empty.checks = [];
    expectIssue(validatePolicyDocument(empty), "checks", "policy has no checks");

    const tooMany = validPolicy();
    tooMany.checks = Array.from({ length: 257 }, (_, i) => ({
      id: `check-${i}`,
      mode: "required" as const,
      weight: 1,
      class_weights: null,
    }));
    expectIssue(validatePolicyDocument(tooMany), "checks", "more than 256");

    const malformed = validPolicy();
    malformed.checks[0]!.id = "Bad_ID";
    expectIssue(validatePolicyDocument(malformed), "checks[0].id", "malformed check id");

    const duplicate = validPolicy();
    duplicate.checks[1]!.id = "ci-workflow-edits";
    expectIssue(validatePolicyDocument(duplicate), "checks[1].id", "duplicate check id");

    const badMode = validPolicy();
    (badMode.checks[0] as { mode: string }).mode = "optional";
    expectIssue(validatePolicyDocument(badMode), "checks[0].mode", "invalid mode");

    const weightLow = validPolicy();
    weightLow.checks[0]!.weight = 0;
    expectIssue(validatePolicyDocument(weightLow), "checks[0].weight", "weight 0 out of range");

    const weightHigh = validPolicy();
    weightHigh.checks[0]!.weight = 1001;
    expectIssue(validatePolicyDocument(weightHigh), "checks[0].weight", "weight 1001 out of range");

    const badClassWeight = validPolicy();
    (badClassWeight.checks[0] as { class_weights: Record<string, number> }).class_weights = {
      ordinary: 1001,
    };
    expectIssue(
      validatePolicyDocument(badClassWeight),
      "checks[0].class_weights.ordinary",
      "class weight for ordinary is 1001",
    );

    const unknownClass = validPolicy();
    (unknownClass.checks[0] as { class_weights: Record<string, number> }).class_weights = {
      urgent: 2,
    };
    expectIssue(
      validatePolicyDocument(unknownClass),
      "checks[0].class_weights.urgent",
      "unknown class",
    );

    const noRequired = validPolicy();
    noRequired.checks[0]!.mode = "advisory";
    expectIssue(validatePolicyDocument(noRequired), "checks", "policy has no required check");

    const noRequiredBadThresholds = validPolicy();
    noRequiredBadThresholds.checks[0]!.mode = "advisory";
    (noRequiredBadThresholds.thresholds.ordinary as { hold?: number }).hold = undefined;
    delete (noRequiredBadThresholds.thresholds.sensitive as { pass?: number }).pass;
    const noRequiredIssues = validatePolicyDocument(noRequiredBadThresholds);
    expectIssue(noRequiredIssues, "checks", "policy has no required check");
    expect(noRequiredIssues.map((issue) => issue.path)).not.toContain("thresholds.ordinary.hold");
    expect(noRequiredIssues.map((issue) => issue.path)).not.toContain("thresholds.sensitive.pass");
    expect(
      noRequiredIssues.some((issue) => issue.message.includes("out of range 1..0")),
    ).toBe(false);
  });

  it("mirrors rule/llm kind and config rules", () => {
    const ruleWithLLM = validPolicy();
    (ruleWithLLM.checks[0] as { llm?: unknown }).llm = validLLMPolicy().checks[0]!.llm;
    expectIssue(validatePolicyDocument(ruleWithLLM), "checks[0].llm", "must not have llm config");

    const llmMissing = validLLMPolicy();
    delete llmMissing.checks[0]!.llm;
    expectIssue(validatePolicyDocument(llmMissing), "checks[0].llm", "missing llm config");

    const badKind = validPolicy();
    (badKind.checks[0] as { kind: string }).kind = "script";
    expectIssue(validatePolicyDocument(badKind), "checks[0].kind", "invalid kind");

    const emptyPrompt = validLLMPolicy();
    emptyPrompt.checks[0]!.llm!.prompt = "";
    expectIssue(validatePolicyDocument(emptyPrompt), "checks[0].llm.prompt", "prompt is empty");

    const longPrompt = validLLMPolicy();
    longPrompt.checks[0]!.llm!.prompt = "a".repeat(16 * 1024 + 1);
    expectIssue(validatePolicyDocument(longPrompt), "checks[0].llm.prompt", "exceeds 16384 bytes");

    const nulPrompt = validLLMPolicy();
    nulPrompt.checks[0]!.llm!.prompt = "review\u0000diff";
    expectIssue(validatePolicyDocument(nulPrompt), "checks[0].llm.prompt", "valid UTF-8 or contains NUL");

    const loneSurrogate = validLLMPolicy();
    loneSurrogate.checks[0]!.llm!.prompt = "review \ud800 diff";
    expectIssue(validatePolicyDocument(loneSurrogate), "checks[0].llm.prompt", "not valid UTF-8");

    const badModelRef = validLLMPolicy();
    badModelRef.checks[0]!.llm!.model = "Bad_Ref";
    expectIssue(validatePolicyDocument(badModelRef), "checks[0].llm.model", "malformed model ref");

    const unknownModel = validLLMPolicy();
    unknownModel.checks[0]!.llm!.model = "missing";
    expectIssue(validatePolicyDocument(unknownModel), "checks[0].llm.model", "unknown model");

    const cases: Array<[string, (llm: NonNullable<PolicyDocument["checks"][number]["llm"]>) => void, string, string]> = [
      ["max_input_bytes", (llm) => (llm.max_input_bytes = 0), "checks[0].llm.max_input_bytes", "out of range"],
      ["max_output_tokens low", (llm) => (llm.max_output_tokens = 0), "checks[0].llm.max_output_tokens", "out of range"],
      ["max_output_tokens over endpoint", (llm) => (llm.max_output_tokens = 8193), "checks[0].llm.max_output_tokens", "out of range"],
      ["max_cost_micros", (llm) => (llm.max_cost_micros = 1_000_000_001), "checks[0].llm.max_cost_micros", "out of range"],
      ["timeout low", (llm) => (llm.timeout_seconds = 0), "checks[0].llm.timeout_seconds", "out of range"],
      ["timeout high", (llm) => (llm.timeout_seconds = 121), "checks[0].llm.timeout_seconds", "out of range"],
      ["rate runs", (llm) => (llm.rate_limit.runs = 0), "checks[0].llm.rate_limit.runs", "out of range"],
      ["rate window", (llm) => (llm.rate_limit.window_seconds = 604801), "checks[0].llm.rate_limit.window_seconds", "out of range"],
      ["spend micros", (llm) => (llm.spend_cap.micros = 1_000_000_000_001), "checks[0].llm.spend_cap.micros", "out of range"],
      ["spend window", (llm) => (llm.spend_cap.window_seconds = 2_592_001), "checks[0].llm.spend_cap.window_seconds", "out of range"],
    ];
    for (const [, mutate, path, message] of cases) {
      const policy = validLLMPolicy();
      mutate(policy.checks[0]!.llm!);
      expectIssue(validatePolicyDocument(policy), path, message);
    }

    const atEndpointLimit = validLLMPolicy();
    atEndpointLimit.models!.m!.limits.max_output_tokens = 1_000_000;
    atEndpointLimit.checks[0]!.llm!.max_output_tokens = 1_000_000;
    expect(validatePolicyDocument(atEndpointLimit)).toEqual([]);

    const overEndpointLimit = validLLMPolicy();
    overEndpointLimit.models!.m!.limits.max_output_tokens = 1_000_000;
    overEndpointLimit.checks[0]!.llm!.max_output_tokens = 1_000_001;
    expectIssue(
      validatePolicyDocument(overEndpointLimit),
      "checks[0].llm.max_output_tokens",
      "out of range",
    );

    const fallbackOpenAI = validLLMPolicy();
    fallbackOpenAI.models!.m!.provider = "openai-compatible";
    expectIssue(validatePolicyDocument(fallbackOpenAI), "checks[0].llm.fallback", "fallback is not supported");

    const totalPrompt = validLLMPolicy();
    totalPrompt.checks = Array.from({ length: 17 }, (_, i) => ({
      id: `llm-${i}`,
      mode: "required" as const,
      weight: 1,
      class_weights: null,
      kind: "llm" as const,
      llm: { ...validLLMPolicy().checks[0]!.llm!, prompt: "a".repeat(16 * 1024) },
    }));
    totalPrompt.thresholds = {
      ordinary: { hold: 1, pass: 17 },
      sensitive: { hold: 1, pass: 17 },
      privileged: { hold: 1, pass: 17 },
    };
    totalPrompt.models!.m!.limits.max_output_tokens = 8192;
    expectIssue(validatePolicyDocument(totalPrompt), "checks", "total policy prompt bytes exceed limit");
  });
});

describe("S-125-3 policy validation parity: model endpoints", () => {
  it("mirrors model map count, refs, endpoint fields and ranges", () => {
    const tooMany = validPolicy();
    tooMany.models = {};
    for (let i = 0; i < 65; i += 1) {
      tooMany.models[`m-${i}`] = { ...validPolicy().models!.m! };
    }
    expectIssue(validatePolicyDocument(tooMany), "models", "more than 64");

    const malformedRef = validPolicy();
    malformedRef.models = { Bad_Ref: malformedRef.models!.m! };
    expectIssue(validatePolicyDocument(malformedRef), "models.Bad_Ref.ref", "malformed model ref");

    const badProvider = validPolicy();
    (badProvider.models!.m as { provider: string }).provider = "other";
    expectIssue(validatePolicyDocument(badProvider), "models.m.provider", "invalid provider");

    const badModel = validPolicy();
    badModel.models!.m!.model = "-bad";
    expectIssue(validatePolicyDocument(badModel), "models.m.model", "must start with a letter or digit");

    const badKey = validPolicy();
    badKey.models!.m!.key_name = "BadKey";
    expectIssue(validatePolicyDocument(badKey), "models.m.key_name", "invalid key_name");

    const badPrice = validPolicy();
    badPrice.models!.m!.price.input_micros_per_mtok = -1;
    badPrice.models!.m!.price.output_micros_per_mtok = 1_000_000_001;
    const priceIssues = validatePolicyDocument(badPrice);
    expectIssue(priceIssues, "models.m.price.input_micros_per_mtok", "price out of range");
    expectIssue(priceIssues, "models.m.price.output_micros_per_mtok", "price out of range");

    const badLimits = validPolicy();
    badLimits.models!.m!.limits.context_tokens = 0;
    badLimits.models!.m!.limits.max_output_tokens = 1_000_001;
    const limitIssues = validatePolicyDocument(badLimits);
    expectIssue(limitIssues, "models.m.limits.context_tokens", "out of range");
    expectIssue(limitIssues, "models.m.limits.max_output_tokens", "out of range");

    const badCapability = validPolicy();
    badCapability.models!.m!.capability.v = 2;
    badCapability.models!.m!.capability.structured_output_tier = 4;
    (badCapability.models!.m!.capability as { refusals: string }).refusals = "pass";
    const capIssues = validatePolicyDocument(badCapability);
    expectIssue(capIssues, "models.m.capability.v", "capability.v must be 1");
    expectIssue(capIssues, "models.m.capability.structured_output_tier", "must be 1..3");
    expectIssue(capIssues, "models.m.capability.refusals", "must be error");
  });

  it("mirrors model id and base URL validation", () => {
    expect(validateModelID("org/model-v1.2_x:y")).toBeNull();
    expect(validateModelID("")).toContain("empty or too long");
    expect(validateModelID("a".repeat(129))).toContain("empty or too long");
    expect(validateModelID("-model")).toContain("must start with a letter or digit");
    expect(validateModelID("model//part")).toContain("empty segment");
    expect(validateModelID("model/")).toContain("empty segment");
    expect(validateModelID("model id")).toContain("invalid character");

    expect(validatePolicyBaseURL("https://api.example.com/v1")).toBeNull();
    expect(validatePolicyBaseURL("http://127.0.0.1:8080/v1")).toBeNull();
    expect(validatePolicyBaseURL("http://localhost:8080/v1")).toBeNull();
    expect(validatePolicyBaseURL("http://[::1]:8080/v1")).toBeNull();
    expect(validatePolicyBaseURL("https://[2001:db8::1]/v1")).toBeNull();
    expect(validatePolicyBaseURL("https://example.com:443/")).toBeNull();

    const invalid: Array<[string, string]> = [
      ["", "empty or too long"],
      [`https://example.com/${"a".repeat(1025)}`, "empty or too long"],
      ["https://example.com/a b", "whitespace or a control character"],
      ["https://example.com/v1?x=1", "query, fragment or backslash"],
      ["https://example.com/v1#frag", "query, fragment or backslash"],
      ["https://example.com\\v1", "query, fragment or backslash"],
      ["example.com/v1", "not an absolute URL"],
      ["ftp://example.com/v1", "scheme must be https"],
      ["http://example.com/v1", "plain http is allowed only for loopback"],
      ["https://user:pass@example.com/v1", "userinfo"],
      ["https://example.com:99999/v1", "invalid port"],
      ["https://example.com:0/v1", "invalid port"],
      ["https://metadata.google.internal/", "metadata endpoint"],
      ["https://169.254.169.254/", "link-local, metadata or unspecified"],
      ["https://0.0.0.0/", "link-local, metadata or unspecified"],
      ["https://224.0.0.1/", "link-local, metadata or unspecified"],
      ["https://255.255.255.255/", "link-local, metadata or unspecified"],
      ["https://[fe80::1]/", "link-local, metadata or unspecified"],
      ["https://[::]/", "link-local, metadata or unspecified"],
      ["https://[::1%25lo]/", "link-local, metadata or unspecified"],
      ["https://example.com/a/../b", "dot segment"],
      ["https://example.com/a/./b", "dot segment"],
    ];
    for (const [raw, substring] of invalid) {
      expect(validatePolicyBaseURL(raw), raw).toContain(substring);
    }
  });
});

describe("S-125-3 policy validation parity: thresholds, release, paths, repos, governance", () => {
  it("mirrors threshold class and range rules including class weights", () => {
    const unknownClass = validPolicy();
    (unknownClass.thresholds as Record<string, unknown>).urgent = { hold: 1, pass: 1 };
    expectIssue(validatePolicyDocument(unknownClass), "thresholds.urgent", "unknown change class");

    const holdLow = validPolicy();
    holdLow.thresholds.ordinary.hold = 0;
    expectIssue(validatePolicyDocument(holdLow), "thresholds.ordinary.hold", "out of range 1..2");

    const passHigh = validPolicy();
    passHigh.thresholds.ordinary.pass = 3;
    expectIssue(validatePolicyDocument(passHigh), "thresholds.ordinary.pass", "out of range 1..2");

    // required check ordinary class weight 5 makes the ordinary total 5 even
    // though the advisory check's class weight 3 is excluded.
    const classWeighted = validPolicy();
    classWeighted.checks[0]!.class_weights = { ordinary: 5 };
    expect(validatePolicyDocument(classWeighted)).toEqual([]);
    classWeighted.thresholds.ordinary.pass = 6;
    expectIssue(validatePolicyDocument(classWeighted), "thresholds.ordinary.pass", "out of range 1..5");
  });

  it("flags undefined threshold hold and pass and missing threshold blocks", () => {
    const missingHold = validPolicy();
    (missingHold.thresholds.ordinary as { hold?: number }).hold = undefined;
    expectIssue(
      validatePolicyDocument(missingHold),
      "thresholds.ordinary.hold",
      "out of range 1..2",
    );

    const missingPass = validPolicy();
    delete (missingPass.thresholds.sensitive as { pass?: number }).pass;
    expectIssue(
      validatePolicyDocument(missingPass),
      "thresholds.sensitive.pass",
      "out of range 1..2",
    );

    const emptyBlock = validPolicy();
    emptyBlock.thresholds.privileged = {} as unknown as PolicyDocument["thresholds"]["privileged"];
    const blockIssues = validatePolicyDocument(emptyBlock);
    expectIssue(blockIssues, "thresholds.privileged.hold", "out of range 1..2");
    expectIssue(blockIssues, "thresholds.privileged.pass", "out of range 1..2");

    const noThresholds = validPolicy() as unknown as { thresholds?: unknown };
    delete noThresholds.thresholds;
    const noThresholdsIssues = validatePolicyDocument(noThresholds as PolicyDocument);
    expectIssue(noThresholdsIssues, "thresholds.ordinary", "missing thresholds for ordinary");
    expectIssue(noThresholdsIssues, "thresholds.sensitive", "missing thresholds for sensitive");
    expectIssue(noThresholdsIssues, "thresholds.privileged", "missing thresholds for privileged");
  });

  it("mirrors release rules and aaguids", () => {
    const emptyApprover = validPolicy();
    emptyApprover.release.approvers = [""];
    expectIssue(validatePolicyDocument(emptyApprover), "release.approvers", "approver id is empty");

    const duplicateApprover = validPolicy();
    duplicateApprover.release.approvers = [PERSON_A, PERSON_A];
    expectIssue(validatePolicyDocument(duplicateApprover), "release.approvers", "duplicate release approver");

    const badApprover = validPolicy();
    badApprover.release.approvers = ["bad\ud800"];
    expectIssue(validatePolicyDocument(badApprover), "release.approvers", "not valid UTF-8");

    const requiredLow = validPolicy();
    requiredLow.release.required = 0;
    expectIssue(validatePolicyDocument(requiredLow), "release.required", "out of range 1..1");

    const requiredHigh = validPolicy();
    requiredHigh.release.required = 2;
    expectIssue(validatePolicyDocument(requiredHigh), "release.required", "out of range 1..1");

    const badAaguid = validPolicy();
    badAaguid.release.aaguids = [""];
    expectIssue(validatePolicyDocument(badAaguid), "release.aaguids", "contains empty value");
    badAaguid.release.aaguids = ["bad\ud800"];
    expectIssue(validatePolicyDocument(badAaguid), "release.aaguids", "invalid UTF-8");

    const emptyArray = validPolicy();
    emptyArray.release.aaguids = [];
    expect(validatePolicyDocument(emptyArray)).toEqual([]);

    const badTTL = validPolicy();
    badTTL.release.request_ttl_seconds = 7 * 24 * 60 * 60 + 1;
    expectIssue(validatePolicyDocument(badTTL), "release.request_ttl_seconds", "out of range");

    const zeroTTL = validPolicy();
    zeroTTL.release.request_ttl_seconds = 0;
    expect(validatePolicyDocument(zeroTTL)).toEqual([]);
    const maxTTL = validPolicy();
    maxTTL.release.request_ttl_seconds = 7 * 24 * 60 * 60;
    expect(validatePolicyDocument(maxTTL)).toEqual([]);
  });

  it("S-356-19 refuses more denies than there are people to deny", () => {
    const policy = validPolicy();
    policy.release.denies_required = policy.release.approvers.length;
    expect(validatePolicyDocument(policy)).toEqual([]);
    policy.release.denies_required = policy.release.approvers.length + 1;
    expectIssue(validatePolicyDocument(policy), "release.denies_required", "out of range");
  });

  it("mirrors class path normalization and duplicate rules", () => {
    const cases: Array<[string[], string, string]> = [
      [["/leading"], "class_paths.sensitive", "not root-anchored"],
      [["Upper"], "class_paths.sensitive", "not normalized"],
      [["back\\slash"], "class_paths.sensitive", "not normalized"],
      [["percent%20"], "class_paths.sensitive", "not normalized"],
      [["a//b"], "class_paths.sensitive", "empty or dot segment"],
      [["a/./b"], "class_paths.sensitive", "empty or dot segment"],
      [["a/../b"], "class_paths.sensitive", "empty or dot segment"],
      [["a", "a"], "class_paths.sensitive", "duplicated"],
      [[""], "class_paths.sensitive", "class path is empty"],
      [["a\u0000b"], "class_paths.sensitive", "contains NUL"],
      [["a\u0001b"], "class_paths.sensitive", "control character"],
      [["a".repeat(64 * 1024 + 1)], "class_paths.sensitive", "exceeds maximum length"],
    ];
    for (const [paths, path, substring] of cases) {
      const policy = validPolicy();
      policy.class_paths = { sensitive: paths };
      expectIssue(validatePolicyDocument(policy), path, substring);
    }
    const ordinary = validPolicy();
    ordinary.class_paths = { ordinary: ["x"] };
    expectIssue(validatePolicyDocument(ordinary), "class_paths.ordinary", "unknown or invalid class");
    const valid = validPolicy();
    valid.class_paths = { sensitive: ["src/payments"], privileged: [".github/workflows", "deploy"] };
    expect(validatePolicyDocument(valid)).toEqual([]);
  });

  it("mirrors repository owner/name and uniqueness rules", () => {
    const cases: Array<[string, string]> = [
      ["noslash", "must be owner/name"],
      ["a/b/c", "must be owner/name"],
      ["a/..", "must be owner/name"],
      ["../a", "must be owner/name"],
      ["a/b c", "whitespace or a control character"],
      ["a/b\u0000", "whitespace or a control character"],
      ["a/b\u0001", "whitespace or a control character"],
      ["", "empty or too long"],
    ];
    for (const [repo, substring] of cases) {
      const policy = validPolicy();
      policy.repos = [repo];
      expectIssue(validatePolicyDocument(policy), "repos", substring);
    }
    const longRepo = validPolicy();
    longRepo.repos = [`a/${"b".repeat(255)}`];
    expectIssue(validatePolicyDocument(longRepo), "repos", "empty or too long");
    const duplicate = validPolicy();
    duplicate.repos = ["Acme/App", "acme/app"];
    expectIssue(validatePolicyDocument(duplicate), "repos", "duplicate policy repo");
    const invalidUnicode = validPolicy();
    invalidUnicode.repos = ["acme/app\ud800"];
    expectIssue(validatePolicyDocument(invalidUnicode), "repos", "not valid UTF-8");
  });

  it("mirrors governance admins, quorum and delay rules", () => {
    const emptyAdmin = validPolicy();
    emptyAdmin.governance!.admins = [""];
    expectIssue(validatePolicyDocument(emptyAdmin), "governance.admins", "admin id is empty");

    const badAdmin = validPolicy();
    badAdmin.governance!.admins = ["alice"];
    expectIssue(validatePolicyDocument(badAdmin), "governance.admins", "not a person id");

    const badUtf8 = validPolicy();
    badUtf8.governance!.admins = ["per_\ud800"];
    expectIssue(validatePolicyDocument(badUtf8), "governance.admins", "not valid UTF-8");

    const unsorted = validPolicy();
    unsorted.governance!.admins = [PERSON_B, PERSON_A];
    expectIssue(validatePolicyDocument(unsorted), "governance.admins", "sorted and unique");

    const duplicate = validPolicy();
    duplicate.governance!.admins = [PERSON_A, PERSON_A];
    expectIssue(validatePolicyDocument(duplicate), "governance.admins", "sorted and unique");

    const negativeQuorum = validPolicy();
    negativeQuorum.governance!.admin_quorum = -1;
    expectIssue(validatePolicyDocument(negativeQuorum), "governance.admin_quorum", "negative");

    const highQuorum = validPolicy();
    highQuorum.governance!.admin_quorum = 2;
    expectIssue(validatePolicyDocument(highQuorum), "governance.admin_quorum", "out of range 1..1");

    const quorumNoAdmins = validPolicy();
    quorumNoAdmins.governance = { admin_quorum: 1 };
    expectIssue(validatePolicyDocument(quorumNoAdmins), "governance.admin_quorum", "out of range 1..0");

    const zeroQuorum = validPolicy();
    zeroQuorum.governance = { admin_quorum: 0 };
    expect(validatePolicyDocument(zeroQuorum)).toEqual([]);

    const badEnrollDelay = validPolicy();
    badEnrollDelay.governance!.enrollment_delay_seconds = 30 * 24 * 60 * 60 + 1;
    expectIssue(validatePolicyDocument(badEnrollDelay), "governance.enrollment_delay_seconds", "out of range");

    const badChangeDelay = validPolicy();
    badChangeDelay.governance!.change_delay_seconds = -1;
    expectIssue(validatePolicyDocument(badChangeDelay), "governance.change_delay_seconds", "out of range");

    const maxDelays = validPolicy();
    maxDelays.governance = {
      enrollment_delay_seconds: 30 * 24 * 60 * 60,
      change_delay_seconds: 0,
    };
    expect(validatePolicyDocument(maxDelays)).toEqual([]);

    for (const bad of [0, 3, -1]) {
      const rounds = validPolicy();
      rounds.governance = { person_add_rounds: bad };
      expectIssue(validatePolicyDocument(rounds), "governance.person_add_rounds", "must be 1 or 2");
    }
    for (const good of [1, 2]) {
      const rounds = validPolicy();
      rounds.governance = { person_add_rounds: good };
      expect(validatePolicyDocument(rounds)).toEqual([]);
    }
  });
});
