import { describe, expect, it } from "vitest";
import type { PolicyDocument } from "../api/client";
import {
  addCheck,
  addModel,
  newCheckForm,
  newModelForm,
  parseAdminIds,
  parseLines,
  policyDocumentsEqual,
  policyToForm,
  removeCheck,
  removeModel,
  validatePolicyForm,
  withCheck,
  withCheckLLM,
  withModel,
  withThreshold,
} from "./form";

const PERSON_A = "per_" + "a".repeat(32);
const PERSON_B = "per_" + "b".repeat(32);
const AAGUID = "01020304050607080102030405060708";

function fullPolicy(): PolicyDocument {
  return {
    checks: [
      { id: "ci-workflow-edits", mode: "required", weight: 2, class_weights: null },
      {
        id: "first-check",
        mode: "required",
        weight: 1,
        class_weights: { privileged: 4 },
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
      {
        id: "style",
        mode: "advisory",
        weight: 5,
        class_weights: { ordinary: 2 },
        rule: { type: "protected_paths", classes: ["sensitive"] },
      },
    ],
    thresholds: {
      ordinary: { hold: 1, pass: 3 },
      sensitive: { hold: 1, pass: 3 },
      privileged: { hold: 1, pass: 6 },
    },
    release: {
      required: 1,
      approvers: [PERSON_A],
      allow_initiators: false,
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

function minimalPolicy(): PolicyDocument {
  return {
    checks: [{ id: "ci-workflow-edits", mode: "required", weight: 1, class_weights: null }],
    thresholds: {
      ordinary: { hold: 1, pass: 1 },
      sensitive: { hold: 1, pass: 1 },
      privileged: { hold: 1, pass: 1 },
    },
    release: {
      required: 1,
      approvers: [PERSON_A],
      allow_initiators: false,
      allow_synced_passkeys: false,
      aaguids: null,
    },
  };
}

describe("S-125-3 policy form mapping round-trip and omission semantics", () => {
  it("round-trips a full policy document without changing bytes", () => {
    const policy = fullPolicy();
    const form = policyToForm(policy);
    const result = validatePolicyForm(form);
    expect(result.issues).toEqual([]);
    expect(result.policy).toEqual(policy);
    expect(policyDocumentsEqual(result.policy!, policy)).toBe(true);
  });

  it("round-trips minimal policies and omits untouched optional fields", () => {
    const policy = minimalPolicy();
    const form = policyToForm(policy);
    expect(form.models).toEqual([]);
    expect(form.class_paths).toEqual({ sensitive: "", privileged: "" });
    expect(form.repos).toBe("");
    expect(form.governance).toEqual({
      admins: "",
      admin_quorum: "",
      enrollment_delay_seconds: "",
      change_delay_seconds: "",
      person_add_rounds: "",
    });
    expect(form.release.aaguids_null).toBe(true);
    const result = validatePolicyForm(form);
    expect(result.issues).toEqual([]);
    expect(result.policy).toEqual(policy);
    expect("models" in result.policy!).toBe(false);
    expect("class_paths" in result.policy!).toBe(false);
    expect("repos" in result.policy!).toBe(false);
    expect("governance" in result.policy!).toBe(false);
    expect("kind" in result.policy!.checks[0]!).toBe(false);
    expect("llm" in result.policy!.checks[0]!).toBe(false);
    expect("request_ttl_seconds" in result.policy!.release).toBe(false);
    expect(result.policy!.release.aaguids).toBeNull();
    expect(result.policy!.checks[0]!.class_weights).toBeNull();
  });

  it("preserves explicit rule kind, empty governance, empty class path arrays and untrimmed approvers", () => {
    const policy = minimalPolicy();
    policy.checks[0] = { ...policy.checks[0]!, kind: "rule" };
    policy.governance = {};
    policy.class_paths = { sensitive: [] };
    policy.release.approvers = [` ${PERSON_A} `];

    const form = policyToForm(policy);
    expect(form.checks[0]!.kind).toBe("rule");
    expect(form.checks[0]!.kind_explicit).toBe(true);
    expect(form.governance_present).toBe(true);
    expect(form.class_paths_present).toEqual({ sensitive: true, privileged: false });
    expect(form.release.approvers_loaded).toEqual([` ${PERSON_A} `]);

    const result = validatePolicyForm(form);
    expect(result.issues).toEqual([]);
    expect(result.policy).toEqual(policy);
    expect(policyDocumentsEqual(result.policy!, policy)).toBe(true);
    expect(result.policy!.checks[0]!.kind).toBe("rule");
    expect("governance" in result.policy!).toBe(true);
    expect(result.policy!.governance).toEqual({});
    expect(result.policy!.class_paths).toEqual({ sensitive: [] });
    expect(result.policy!.release.approvers).toEqual([` ${PERSON_A} `]);

    const editedApprovers = validatePolicyForm({
      ...form,
      release: { ...form.release, approvers: `  ${PERSON_A}  \n ${PERSON_B} ` },
    });
    expect(editedApprovers.issues).toEqual([]);
    expect(editedApprovers.policy!.release.approvers).toEqual([PERSON_A, PERSON_B]);
  });

  it("preserves untouched leading-whitespace class-path entries and trims edited ones", () => {
    const policy = minimalPolicy();
    policy.class_paths = { sensitive: [" foo"], privileged: ["bar"] };
    const form = policyToForm(policy);
    expect(form.class_paths_loaded).toEqual({
      sensitive: [" foo"],
      privileged: ["bar"],
    });
    expect(form.class_paths).toEqual({ sensitive: " foo", privileged: "bar" });

    const untouched = validatePolicyForm(form);
    expect(untouched.issues).toEqual([]);
    expect(untouched.policy!.class_paths).toEqual({ sensitive: [" foo"], privileged: ["bar"] });
    expect(policyDocumentsEqual(untouched.policy!, policy)).toBe(true);

    const repeated = validatePolicyForm(policyToForm(untouched.policy!));
    expect(repeated.issues).toEqual([]);
    expect(repeated.policy!.class_paths).toEqual({ sensitive: [" foo"], privileged: ["bar"] });

    const edited = validatePolicyForm({
      ...form,
      class_paths: { sensitive: ` ${PERSON_A} \n`, privileged: "bar" },
    });
    expect(edited.issues).toEqual([]);
    expect(edited.policy!.class_paths).toEqual({ sensitive: [PERSON_A], privileged: ["bar"] });
  });

  it("rejects class paths the path matcher refuses on new proposals", () => {
    const policy = minimalPolicy();
    policy.class_paths = { sensitive: [" foo "], privileged: ["deploy.", "straße"] };
    const issues = validatePolicyForm(policyToForm(policy)).issues;
    expect(issues.some((issue) => issue.path === "class_paths.sensitive" && issue.message.includes("not normalized"))).toBe(true);
    expect(issues.some((issue) => issue.path === "class_paths.privileged" && issue.message.includes("deploy."))).toBe(true);
    expect(issues.some((issue) => issue.path === "class_paths.privileged" && issue.message.includes("straße"))).toBe(true);
  });

  it("preserves aaguids [] vs null and allows editing to an array", () => {
    const emptyArray = minimalPolicy();
    emptyArray.release.aaguids = [];
    const roundTrip = validatePolicyForm(policyToForm(emptyArray));
    expect(roundTrip.issues).toEqual([]);
    expect(roundTrip.policy!.release.aaguids).toEqual([]);

    const form = policyToForm(emptyArray);
    expect(form.release.aaguids_null).toBe(false);
    const withValue = validatePolicyForm({
      ...form,
      release: { ...form.release, aaguids: ` ${AAGUID}\n\n` },
    });
    expect(withValue.issues).toEqual([]);
    expect(withValue.policy!.release.aaguids).toEqual([AAGUID]);

    const nullBase = policyToForm(minimalPolicy());
    expect(nullBase.release.aaguids_null).toBe(true);
    expect(validatePolicyForm(nullBase).policy!.release.aaguids).toBeNull();
    const typed = validatePolicyForm({
      ...nullBase,
      release: { ...nullBase.release, aaguids: AAGUID },
    });
    expect(typed.policy!.release.aaguids).toEqual([AAGUID]);
  });

  it("distinguishes omitted governance fields from explicit zero", () => {
    const form = policyToForm(minimalPolicy());
    const omitted = validatePolicyForm(form);
    expect("governance" in omitted.policy!).toBe(false);

    const zeros = {
      ...form,
      governance: {
        admins: "",
        admin_quorum: "0",
        enrollment_delay_seconds: "0",
        change_delay_seconds: "0",
        person_add_rounds: "",
      },
    };
    const zeroPolicy = validatePolicyForm(zeros);
    expect(zeroPolicy.issues).toEqual([]);
    expect(zeroPolicy.policy!.governance).toEqual({
      admin_quorum: 0,
      enrollment_delay_seconds: 0,
      change_delay_seconds: 0,
    });

    const partial = {
      ...form,
      governance: {
        admins: "",
        admin_quorum: "",
        enrollment_delay_seconds: "3600",
        change_delay_seconds: "",
        person_add_rounds: "",
      },
    };
    const partialPolicy = validatePolicyForm(partial);
    expect(partialPolicy.issues).toEqual([]);
    expect(partialPolicy.policy!.governance).toEqual({ enrollment_delay_seconds: 3600 });
  });

  it("keeps two approval rounds for adding someone after an unrelated edit and refuses other values", () => {
    const policy = fullPolicy();
    policy.governance = { ...policy.governance!, person_add_rounds: 2 };
    const form = policyToForm(policy);
    expect(form.governance.person_add_rounds).toBe("2");

    const unrelated = validatePolicyForm({
      ...form,
      repos: "acme/other",
    });
    expect(unrelated.issues).toEqual([]);
    expect(unrelated.policy!.governance!.person_add_rounds).toBe(2);
    expect(unrelated.policy!.repos).toEqual(["acme/other"]);

    for (const bad of ["0", "3", "-1"]) {
      const invalid = validatePolicyForm({
        ...form,
        governance: { ...form.governance, person_add_rounds: bad },
      });
      expect(
        invalid.issues.some((issue) => issue.path === "governance.person_add_rounds"),
        bad,
      ).toBe(true);
      expect(invalid.policy!.governance!.person_add_rounds, bad).toBe(Number(bad));
    }
  });

  it("omits blank/false optional LLM, TTL and capability fields", () => {
    const policy = fullPolicy();
    const form = policyToForm(policy);
    const formNoFallback = withCheckLLM(form, 1, { fallback: false });
    const result = validatePolicyForm(formNoFallback);
    expect(result.issues).toEqual([]);
    const llm = result.policy!.checks[1]!.llm!;
    expect("fallback" in llm).toBe(false);
    expect(result.policy!.checks[1]!.class_weights).toEqual({ privileged: 4 });

    const llmNoFallback = minimalPolicy();
    const form2 = withCheckLLM(
      { ...policyToForm(llmNoFallback), models: policyToForm(policy).models },
      0,
      {},
    );
    expect(form2.checks[0]!.kind).toBe("rule");
    expect(result.policy!.checks[0]!.kind).toBeUndefined();

    const ttlBlank = validatePolicyForm({
      ...policyToForm(minimalPolicy()),
      release: { ...policyToForm(minimalPolicy()).release, request_ttl_seconds: "" },
    });
    expect("request_ttl_seconds" in ttlBlank.policy!.release).toBe(false);
    const ttlZero = validatePolicyForm({
      ...policyToForm(minimalPolicy()),
      release: { ...policyToForm(minimalPolicy()).release, request_ttl_seconds: "0" },
    });
    expect("request_ttl_seconds" in ttlZero.policy!.release).toBe(false);
    const ttlSet = validatePolicyForm({
      ...policyToForm(minimalPolicy()),
      release: { ...policyToForm(minimalPolicy()).release, request_ttl_seconds: "3600" },
    });
    expect(ttlSet.policy!.release.request_ttl_seconds).toBe(3600);
  });

  it("S-356-19 keeps the number of denies when another rule is edited", () => {
    const policy = { ...minimalPolicy() };
    policy.release = { ...policy.release, approvers: ["ada", "ben"], denies_required: 2 };
    const form = policyToForm(policy);
    const edited = validatePolicyForm({ ...form, release: { ...form.release, allow_initiators: true } });
    expect(edited.issues).toEqual([]);
    expect(edited.policy!.release.denies_required).toBe(2);
    const unset = validatePolicyForm(policyToForm(minimalPolicy()));
    expect("denies_required" in unset.policy!.release).toBe(false);
  });

  it("does not send unknown fields from loaded documents", () => {
    const policy = fullPolicy() as PolicyDocument & {
      extra?: string;
      checks: Array<PolicyDocument["checks"][number] & { extra?: string }>;
    };
    policy.extra = "ignore me";
    policy.checks[0]!.extra = "ignore me";
    (policy.models!.m as { extra?: string }).extra = "ignore me";
    const result = validatePolicyForm(policyToForm(policy));
    expect(result.issues).toEqual([]);
    expect("extra" in result.policy!).toBe(false);
    expect("extra" in result.policy!.checks[0]!).toBe(false);
    expect("extra" in result.policy!.models!.m!).toBe(false);
  });
});

describe("S-125-3 policy form person ids, parsing and paths", () => {
  it("canonicalizes governance admins (sorted unique) and trims raw approvers", () => {
    const form = policyToForm(minimalPolicy());
    const canonical = validatePolicyForm({
      ...form,
      governance: {
        ...form.governance,
        admins: `  ${PERSON_B}\n\n${PERSON_A}\n${PERSON_B}  `,
      },
    });
    expect(canonical.issues).toEqual([]);
    expect(canonical.policy!.governance!.admins).toEqual([PERSON_A, PERSON_B]);

    const approvers = validatePolicyForm({
      ...form,
      release: {
        ...form.release,
        approvers: `  ${PERSON_B}  \n${PERSON_A}\n${PERSON_A}`,
      },
    });
    expect(approvers.policy!.release.approvers).toEqual([PERSON_B, PERSON_A, PERSON_A]);
    expect(
      approvers.issues.some(
        (issue) =>
          issue.path === "release.approvers" &&
          issue.message.includes("duplicate release approver"),
      ),
    ).toBe(true);

    expect(parseLines(" a \n\n b\r\n")).toEqual(["a", "b"]);
    expect(parseAdminIds("b\na\nb")).toEqual(["a", "b"]);
  });

  it("reports parse errors on the matching form paths", () => {
    const form = policyToForm(fullPolicy());
    const bad = validatePolicyForm({
      ...withCheck(form, 0, { weight: "abc" }),
      release: { ...form.release, required: "" },
    });
    expect(bad.policy).toBeNull();
    expect(bad.issues).toContainEqual({
      path: "checks[0].weight",
      message: "Must be a whole number",
    });
    expect(bad.issues).toContainEqual({ path: "release.required", message: "Required" });

    const badOptional = validatePolicyForm({
      ...withCheck(form, 0, {
        class_weights: { ordinary: "1.5", sensitive: "", privileged: "" },
      }),
      governance: { ...form.governance, admin_quorum: "many" },
      release: { ...form.release, request_ttl_seconds: "1e3" },
    });
    expect(badOptional.issues).toContainEqual({
      path: "checks[0].class_weights.ordinary",
      message: "Must be a whole number",
    });
    expect(badOptional.issues).toContainEqual({
      path: "governance.admin_quorum",
      message: "Must be a whole number",
    });
    expect(badOptional.issues).toContainEqual({
      path: "release.request_ttl_seconds",
      message: "Must be a whole number",
    });

    const badModel = validatePolicyForm({
      ...form,
      models: [{ ...form.models[0]!, limits: { context_tokens: "", max_output_tokens: "8192" } }],
    });
    expect(badModel.issues).toContainEqual({
      path: "models.m.limits.context_tokens",
      message: "Required",
    });
  });

  it("reports duplicate model refs and maps semantic errors to form paths", () => {
    const form = policyToForm(fullPolicy());
    const duplicate = validatePolicyForm({
      ...form,
      models: [...form.models, { ...newModelForm(), ref: "m" }],
    });
    expect(duplicate.policy).toBeNull();
    expect(duplicate.issues).toContainEqual({
      path: "models.m.ref",
      message: 'duplicate model ref "m"',
    });

    const badBaseUrl = validatePolicyForm({
      ...form,
      models: [{ ...form.models[0]!, base_url: "http://example.com/v1" }],
    });
    expect(
      badBaseUrl.issues.some(
        (issue) =>
          issue.path === "models.m.base_url" &&
          issue.message.includes("plain http is allowed only for loopback"),
      ),
    ).toBe(true);

    const badThreshold = validatePolicyForm({
      ...form,
      thresholds: {
        ...form.thresholds,
        ordinary: { ...form.thresholds.ordinary, pass: "99" },
      },
    });
    expect(badThreshold.policy).not.toBeNull();
    expect(
      badThreshold.issues.some(
        (issue) =>
          issue.path === "thresholds.ordinary.pass" &&
          issue.message.includes("out of range 1..3"),
      ),
    ).toBe(true);

    const emptyCheckId = validatePolicyForm(withCheck(form, 0, { id: "" }));
    expect(
      emptyCheckId.issues.some(
        (issue) => issue.path === "checks[0].id" && issue.message.includes("malformed check id"),
      ),
    ).toBe(true);
  });

  it("compares policy documents structurally and updates form state immutably", () => {
    const policy = fullPolicy();
    const reordered = JSON.parse(JSON.stringify(policy)) as PolicyDocument;
    expect(policyDocumentsEqual(policy, reordered)).toBe(true);
    const changed = fullPolicy();
    changed.checks[0]!.weight = 3;
    expect(policyDocumentsEqual(policy, changed)).toBe(false);
    const reorderedChecks = fullPolicy();
    reorderedChecks.checks.reverse();
    expect(policyDocumentsEqual(policy, reorderedChecks)).toBe(false);

    const form = policyToForm(minimalPolicy());
    const added = addCheck(form);
    expect(added.checks).toHaveLength(2);
    expect(form.checks).toHaveLength(1);
    expect(added.checks[1]).toEqual(newCheckForm());
    const updated = withCheck(added, 1, { id: "second" });
    expect(updated.checks[1]!.id).toBe("second");
    expect(added.checks[1]!.id).toBe("");
    const removed = removeCheck(updated, 0);
    expect(removed.checks.map((check) => check.id)).toEqual(["second"]);

    const withModels = addModel(form);
    expect(withModels.models).toEqual([newModelForm()]);
    const modelUpdated = withModel(withModels, 0, { ref: "m2" });
    expect(modelUpdated.models[0]!.ref).toBe("m2");
    const modelRemoved = removeModel(modelUpdated, 0);
    expect(modelRemoved.models).toEqual([]);

    const threshold = withThreshold(form, "ordinary", { pass: "9" });
    expect(threshold.thresholds.ordinary).toEqual({ hold: "1", pass: "9" });
    expect(form.thresholds.ordinary.pass).toBe("1");
  });
});
