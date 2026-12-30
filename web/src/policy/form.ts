import type {
  PolicyCheck,
  PolicyDocument,
  PolicyGovernance,
  PolicyLLMCheck,
  PolicyModelEndpoint,
  PolicyReleaseRule,
  PolicyRuleCheck,
  PolicyThresholds,
} from "../api/client";
import { validateNewPolicyDocument, type PolicyIssue } from "./validate";

/**
 * Structured form state for the /policy/edit screen, plus a pure mapping to
 * the exact PolicyDocument the API expects.
 *
 * Form values are strings; numeric fields are parsed strictly. Optional fields
 * are omitted when untouched/empty so canonical policy bytes and hashes are
 * preserved: models, governance (and each of its fields), class_paths, repos,
 * check kind "rule", llm for rule checks, fallback false and
 * request_ttl_seconds blank/zero. Loaded explicit representations round-trip
 * unchanged: an explicit check kind "rule", an empty governance {} block,
 * class_paths entries with empty arrays (e.g. {"sensitive": []}) and untouched
 * class-path lines (including surrounding whitespace) and approver lines (no
 * silent trimming) are preserved. release.approvers is always an array and
 * release.aaguids preserves the loaded empty form:
 * null/omitted stays null, [] stays [], and a non-empty list is an array.
 */

export interface PolicyFormLLM {
  prompt: string;
  model: string;
  max_input_bytes: string;
  max_output_tokens: string;
  max_cost_micros: string;
  timeout_seconds: string;
  rate_limit: { runs: string; window_seconds: string };
  spend_cap: { micros: string; window_seconds: string };
  fallback: boolean;
}

export interface PolicyFormRule {
  type: "protected_paths";
  classes: { sensitive: boolean; privileged: boolean };
}

export interface PolicyFormCheck {
  id: string;
  mode: "required" | "advisory";
  weight: string;
  class_weights: { ordinary: string; sensitive: string; privileged: string };
  kind: "rule" | "llm";
  /** True when the loaded check had an explicit kind (including "rule"). */
  kind_explicit?: boolean;
  /** Optional rule-check configuration; null means no rule (legacy default). */
  rule: PolicyFormRule | null;
  llm: PolicyFormLLM;
}

export interface PolicyFormModel {
  ref: string;
  provider: "openai-compatible" | "anthropic";
  model: string;
  base_url: string;
  key_name: string;
  price: { input_micros_per_mtok: string; output_micros_per_mtok: string };
  limits: { context_tokens: string; max_output_tokens: string };
  capability: {
    v: string;
    structured_output_tier: string;
    refusals: "error";
    reasoning_output: { think_tags: boolean; reasoning_content: boolean };
  };
}

export interface PolicyFormThresholds {
  hold: string;
  pass: string;
}

export interface PolicyFormState {
  checks: PolicyFormCheck[];
  models: PolicyFormModel[];
  thresholds: {
    ordinary: PolicyFormThresholds;
    sensitive: PolicyFormThresholds;
    privileged: PolicyFormThresholds;
  };
  class_paths: { sensitive: string; privileged: string };
  /** Class path entries present in the loaded policy, including empty arrays. */
  class_paths_present?: { sensitive: boolean; privileged: boolean };
  /** Loaded class path values, so an untouched textarea round-trips exactly. */
  class_paths_loaded?: { sensitive: string[]; privileged: string[] };
  repos: string;
  /** True when the loaded policy had a governance block, including an empty {}. */
  governance_present?: boolean;
  governance: {
    admins: string;
    admin_quorum: string;
    enrollment_delay_seconds: string;
    change_delay_seconds: string;
    person_add_rounds: string;
  };
  release: {
    required: string;
    approvers: string;
    /** Loaded approver values, so an untouched textarea round-trips exactly. */
    approvers_loaded?: string[];
    allow_initiators: boolean;
    allow_synced_passkeys: boolean;
    aaguids: string;
    /** True when the loaded base policy stored aaguids as null/omitted. */
    aaguids_null: boolean;
    request_ttl_seconds: string;
    /** No editor field yet: kept so saving another edit does not drop it. */
    denies_required?: number;
  };
}

export interface PolicyFormValidation {
  policy: PolicyDocument | null;
  issues: PolicyIssue[];
}

export function emptyLLMForm(): PolicyFormLLM {
  return {
    prompt: "",
    model: "",
    max_input_bytes: "",
    max_output_tokens: "",
    max_cost_micros: "",
    timeout_seconds: "",
    rate_limit: { runs: "", window_seconds: "" },
    spend_cap: { micros: "", window_seconds: "" },
    fallback: false,
  };
}

export function newCheckForm(): PolicyFormCheck {
  return {
    id: "",
    mode: "required",
    weight: "1",
    class_weights: { ordinary: "", sensitive: "", privileged: "" },
    kind: "rule",
    kind_explicit: false,
    rule: null,
    llm: emptyLLMForm(),
  };
}

function ruleToForm(rule: PolicyRuleCheck | undefined): PolicyFormRule | null {
  if (!rule) {
    return null;
  }
  return {
    type: rule.type,
    classes: {
      sensitive: rule.classes.includes("sensitive"),
      privileged: rule.classes.includes("privileged"),
    },
  };
}

export function newModelForm(): PolicyFormModel {
  return {
    ref: "",
    provider: "openai-compatible",
    model: "",
    base_url: "",
    key_name: "",
    price: { input_micros_per_mtok: "", output_micros_per_mtok: "" },
    limits: { context_tokens: "", max_output_tokens: "" },
    capability: {
      v: "1",
      structured_output_tier: "1",
      refusals: "error",
      reasoning_output: { think_tags: false, reasoning_content: false },
    },
  };
}

function llmToForm(llm: PolicyLLMCheck | undefined): PolicyFormLLM {
  if (!llm) {
    return emptyLLMForm();
  }
  return {
    prompt: llm.prompt,
    model: llm.model,
    max_input_bytes: String(llm.max_input_bytes),
    max_output_tokens: String(llm.max_output_tokens),
    max_cost_micros: String(llm.max_cost_micros),
    timeout_seconds: String(llm.timeout_seconds),
    rate_limit: {
      runs: String(llm.rate_limit.runs),
      window_seconds: String(llm.rate_limit.window_seconds),
    },
    spend_cap: {
      micros: String(llm.spend_cap.micros),
      window_seconds: String(llm.spend_cap.window_seconds),
    },
    fallback: Boolean(llm.fallback),
  };
}

/** Initializes the editor form from a verified PolicyDocument. */
export function policyToForm(policy: PolicyDocument): PolicyFormState {
  const checks: PolicyFormCheck[] = policy.checks.map((check) => {
    const overrides = check.class_weights ?? {};
    return {
      id: check.id,
      mode: check.mode,
      weight: String(check.weight),
      class_weights: {
        ordinary: overrides.ordinary !== undefined ? String(overrides.ordinary) : "",
        sensitive: overrides.sensitive !== undefined ? String(overrides.sensitive) : "",
        privileged: overrides.privileged !== undefined ? String(overrides.privileged) : "",
      },
      kind: check.kind === "llm" ? "llm" : "rule",
      kind_explicit: check.kind !== undefined,
      rule: ruleToForm(check.rule),
      llm: llmToForm(check.llm),
    };
  });
  const models: PolicyFormModel[] = Object.entries(policy.models ?? {})
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([ref, endpoint]) => ({
      ref,
      provider: endpoint.provider,
      model: endpoint.model,
      base_url: endpoint.base_url,
      key_name: endpoint.key_name,
      price: {
        input_micros_per_mtok: String(endpoint.price.input_micros_per_mtok),
        output_micros_per_mtok: String(endpoint.price.output_micros_per_mtok),
      },
      limits: {
        context_tokens: String(endpoint.limits.context_tokens),
        max_output_tokens: String(endpoint.limits.max_output_tokens),
      },
      capability: {
        v: String(endpoint.capability.v),
        structured_output_tier: String(endpoint.capability.structured_output_tier),
        refusals: endpoint.capability.refusals,
        reasoning_output: {
          think_tags: endpoint.capability.reasoning_output.think_tags,
          reasoning_content: endpoint.capability.reasoning_output.reasoning_content,
        },
      },
    }));
  const thresholds = policy.thresholds;
  const governance = policy.governance;
  const release = policy.release;
  return {
    checks,
    models,
    thresholds: {
      ordinary: { hold: String(thresholds.ordinary.hold), pass: String(thresholds.ordinary.pass) },
      sensitive: {
        hold: String(thresholds.sensitive.hold),
        pass: String(thresholds.sensitive.pass),
      },
      privileged: {
        hold: String(thresholds.privileged.hold),
        pass: String(thresholds.privileged.pass),
      },
    },
    class_paths: {
      sensitive: (policy.class_paths?.sensitive ?? []).join("\n"),
      privileged: (policy.class_paths?.privileged ?? []).join("\n"),
    },
    class_paths_present: {
      sensitive: policy.class_paths?.sensitive !== undefined,
      privileged: policy.class_paths?.privileged !== undefined,
    },
    class_paths_loaded: {
      sensitive: [...(policy.class_paths?.sensitive ?? [])],
      privileged: [...(policy.class_paths?.privileged ?? [])],
    },
    repos: (policy.repos ?? []).join("\n"),
    governance_present: governance !== undefined && governance !== null,
    governance: {
      admins: (governance?.admins ?? []).join("\n"),
      admin_quorum:
        governance?.admin_quorum !== undefined ? String(governance.admin_quorum) : "",
      enrollment_delay_seconds:
        governance?.enrollment_delay_seconds !== undefined
          ? String(governance.enrollment_delay_seconds)
          : "",
      change_delay_seconds:
        governance?.change_delay_seconds !== undefined
          ? String(governance.change_delay_seconds)
          : "",
      person_add_rounds:
        governance?.person_add_rounds !== undefined
          ? String(governance.person_add_rounds)
          : "",
    },
    release: {
      required: String(release.required),
      approvers: release.approvers.join("\n"),
      approvers_loaded: [...release.approvers],
      allow_initiators: release.allow_initiators,
      allow_synced_passkeys: release.allow_synced_passkeys,
      aaguids: (release.aaguids ?? []).join("\n"),
      aaguids_null: release.aaguids === null || release.aaguids === undefined,
      request_ttl_seconds:
        release.request_ttl_seconds !== undefined && release.request_ttl_seconds !== 0
          ? String(release.request_ttl_seconds)
          : "",
      denies_required: release.denies_required,
    },
  };
}

/** Splits a textarea into trimmed, non-empty lines. */
export function parseLines(value: string): string[] {
  const out: string[] = [];
  for (const raw of value.split(/\r?\n/)) {
    const line = raw.trim();
    if (line !== "") {
      out.push(line);
    }
  }
  return out;
}

/** Canonical governance admins: trimmed, sorted and de-duplicated. */
export function parseAdminIds(value: string): string[] {
  const sorted = parseLines(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const out: string[] = [];
  for (const id of sorted) {
    if (out.length === 0 || out[out.length - 1] !== id) {
      out.push(id);
    }
  }
  return out;
}

function parseInteger(trimmed: string, path: string, issues: PolicyIssue[]): number | undefined {
  if (!/^-?\d+$/.test(trimmed)) {
    issues.push({ path, message: "Must be a whole number" });
    return undefined;
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value)) {
    issues.push({ path, message: "Must be a whole number" });
    return undefined;
  }
  return value;
}

function parseRequiredInteger(
  raw: string,
  path: string,
  issues: PolicyIssue[],
): number | undefined {
  const trimmed = raw.trim();
  if (trimmed === "") {
    issues.push({ path, message: "Required" });
    return undefined;
  }
  return parseInteger(trimmed, path, issues);
}

function parseOptionalInteger(
  raw: string,
  path: string,
  issues: PolicyIssue[],
): number | undefined {
  const trimmed = raw.trim();
  if (trimmed === "") {
    return undefined;
  }
  return parseInteger(trimmed, path, issues);
}

function buildCheck(
  check: PolicyFormCheck,
  index: number,
  issues: PolicyIssue[],
): PolicyCheck {
  const prefix = `checks[${index}]`;
  const weight = parseRequiredInteger(check.weight, `${prefix}.weight`, issues) ?? 0;
  const overrides: Record<string, number> = {};
  for (const cls of ["ordinary", "sensitive", "privileged"] as const) {
    const parsed = parseOptionalInteger(
      check.class_weights[cls],
      `${prefix}.class_weights.${cls}`,
      issues,
    );
    if (parsed !== undefined) {
      overrides[cls] = parsed;
    }
  }
  const classWeights = Object.keys(overrides).length === 0 ? null : overrides;
  if (check.kind === "llm") {
    const lp = `${prefix}.llm`;
    const llm: PolicyLLMCheck = {
      prompt: check.llm.prompt,
      model: check.llm.model,
      max_input_bytes: parseRequiredInteger(check.llm.max_input_bytes, `${lp}.max_input_bytes`, issues) ?? 0,
      max_output_tokens:
        parseRequiredInteger(check.llm.max_output_tokens, `${lp}.max_output_tokens`, issues) ?? 0,
      max_cost_micros:
        parseRequiredInteger(check.llm.max_cost_micros, `${lp}.max_cost_micros`, issues) ?? 0,
      timeout_seconds:
        parseRequiredInteger(check.llm.timeout_seconds, `${lp}.timeout_seconds`, issues) ?? 0,
      rate_limit: {
        runs: parseRequiredInteger(check.llm.rate_limit.runs, `${lp}.rate_limit.runs`, issues) ?? 0,
        window_seconds:
          parseRequiredInteger(
            check.llm.rate_limit.window_seconds,
            `${lp}.rate_limit.window_seconds`,
            issues,
          ) ?? 0,
      },
      spend_cap: {
        micros:
          parseRequiredInteger(check.llm.spend_cap.micros, `${lp}.spend_cap.micros`, issues) ?? 0,
        window_seconds:
          parseRequiredInteger(
            check.llm.spend_cap.window_seconds,
            `${lp}.spend_cap.window_seconds`,
            issues,
          ) ?? 0,
      },
    };
    if (check.llm.fallback) {
      llm.fallback = true;
    }
    return {
      id: check.id,
      mode: check.mode,
      weight,
      class_weights: classWeights,
      kind: "llm",
      llm,
    };
  }
  const rule: PolicyCheck = {
    id: check.id,
    mode: check.mode,
    weight,
    class_weights: classWeights,
  };
  if (check.kind_explicit) {
    rule.kind = "rule";
  }
  if (check.rule) {
    const classes: Array<"sensitive" | "privileged"> = [];
    if (check.rule.classes.privileged) {
      classes.push("privileged");
    }
    if (check.rule.classes.sensitive) {
      classes.push("sensitive");
    }
    rule.rule = { type: check.rule.type, classes };
  }
  return rule;
}

function buildModel(
  model: PolicyFormModel,
  issues: PolicyIssue[],
): PolicyModelEndpoint {
  const prefix = `models.${model.ref}`;
  return {
    provider: model.provider,
    model: model.model,
    base_url: model.base_url,
    key_name: model.key_name,
    price: {
      input_micros_per_mtok:
        parseRequiredInteger(
          model.price.input_micros_per_mtok,
          `${prefix}.price.input_micros_per_mtok`,
          issues,
        ) ?? 0,
      output_micros_per_mtok:
        parseRequiredInteger(
          model.price.output_micros_per_mtok,
          `${prefix}.price.output_micros_per_mtok`,
          issues,
        ) ?? 0,
    },
    limits: {
      context_tokens:
        parseRequiredInteger(
          model.limits.context_tokens,
          `${prefix}.limits.context_tokens`,
          issues,
        ) ?? 0,
      max_output_tokens:
        parseRequiredInteger(
          model.limits.max_output_tokens,
          `${prefix}.limits.max_output_tokens`,
          issues,
        ) ?? 0,
    },
    capability: {
      v: parseRequiredInteger(model.capability.v, `${prefix}.capability.v`, issues) ?? 0,
      structured_output_tier:
        parseRequiredInteger(
          model.capability.structured_output_tier,
          `${prefix}.capability.structured_output_tier`,
          issues,
        ) ?? 0,
      reasoning_output: {
        think_tags: model.capability.reasoning_output.think_tags,
        reasoning_content: model.capability.reasoning_output.reasoning_content,
      },
      refusals: model.capability.refusals,
    },
  };
}

function buildThreshold(
  form: PolicyFormThresholds,
  cls: string,
  issues: PolicyIssue[],
): PolicyThresholds {
  return {
    hold: parseRequiredInteger(form.hold, `thresholds.${cls}.hold`, issues) ?? 0,
    pass: parseRequiredInteger(form.pass, `thresholds.${cls}.pass`, issues) ?? 0,
  };
}

function buildPolicy(
  form: PolicyFormState,
  issues: PolicyIssue[],
): PolicyDocument {
  const checks = form.checks.map((check, index) => buildCheck(check, index, issues));

  const policy: PolicyDocument = {
    checks,
    thresholds: {
      ordinary: buildThreshold(form.thresholds.ordinary, "ordinary", issues),
      sensitive: buildThreshold(form.thresholds.sensitive, "sensitive", issues),
      privileged: buildThreshold(form.thresholds.privileged, "privileged", issues),
    },
    release: buildRelease(form, issues),
  };

  if (form.models.length > 0) {
    const models: Record<string, PolicyModelEndpoint> = {};
    for (const model of form.models) {
      if (!(model.ref in models)) {
        models[model.ref] = buildModel(model, issues);
      }
    }
    policy.models = models;
  }

  const sensitivePaths = classPathLines(form, "sensitive");
  const privilegedPaths = classPathLines(form, "privileged");
  const classPaths: Record<string, string[]> = {};
  if (sensitivePaths.length > 0 || form.class_paths_present?.sensitive) {
    classPaths.sensitive = sensitivePaths;
  }
  if (privilegedPaths.length > 0 || form.class_paths_present?.privileged) {
    classPaths.privileged = privilegedPaths;
  }
  if (Object.keys(classPaths).length > 0) {
    policy.class_paths = classPaths;
  }

  const repos = parseLines(form.repos);
  if (repos.length > 0) {
    policy.repos = repos;
  }

  const governance = buildGovernance(form, issues);
  if (governance) {
    policy.governance = governance;
  }

  return policy;
}

function buildGovernance(
  form: PolicyFormState,
  issues: PolicyIssue[],
): PolicyGovernance | undefined {
  const governance: PolicyGovernance = {};
  const admins = parseAdminIds(form.governance.admins);
  if (admins.length > 0) {
    governance.admins = admins;
  }
  const quorum = parseOptionalInteger(
    form.governance.admin_quorum,
    "governance.admin_quorum",
    issues,
  );
  if (quorum !== undefined) {
    governance.admin_quorum = quorum;
  }
  const enrollmentDelay = parseOptionalInteger(
    form.governance.enrollment_delay_seconds,
    "governance.enrollment_delay_seconds",
    issues,
  );
  if (enrollmentDelay !== undefined) {
    governance.enrollment_delay_seconds = enrollmentDelay;
  }
  const changeDelay = parseOptionalInteger(
    form.governance.change_delay_seconds,
    "governance.change_delay_seconds",
    issues,
  );
  if (changeDelay !== undefined) {
    governance.change_delay_seconds = changeDelay;
  }
  const addRounds = parseOptionalInteger(
    form.governance.person_add_rounds,
    "governance.person_add_rounds",
    issues,
  );
  if (addRounds !== undefined) {
    governance.person_add_rounds = addRounds;
  }
  if (Object.keys(governance).length === 0 && !form.governance_present) {
    return undefined;
  }
  return governance;
}

function classPathLines(form: PolicyFormState, cls: "sensitive" | "privileged"): string[] {
  const loaded = form.class_paths_loaded?.[cls];
  if (loaded && form.class_paths[cls] === loaded.join("\n")) {
    return [...loaded];
  }
  return parseLines(form.class_paths[cls]);
}

function approverLines(form: PolicyFormState): string[] {
  const loaded = form.release.approvers_loaded;
  if (loaded && form.release.approvers === loaded.join("\n")) {
    return [...loaded];
  }
  return parseLines(form.release.approvers);
}

function buildRelease(form: PolicyFormState, issues: PolicyIssue[]): PolicyReleaseRule {
  const approvers = approverLines(form);
  const aaguids = parseLines(form.release.aaguids);
  const release: PolicyReleaseRule = {
    required: parseRequiredInteger(form.release.required, "release.required", issues) ?? 0,
    approvers,
    allow_initiators: form.release.allow_initiators,
    allow_synced_passkeys: form.release.allow_synced_passkeys,
    aaguids: aaguids.length > 0 ? aaguids : form.release.aaguids_null ? null : [],
  };
  const ttl = parseOptionalInteger(
    form.release.request_ttl_seconds,
    "release.request_ttl_seconds",
    issues,
  );
  if (ttl !== undefined && ttl !== 0) {
    release.request_ttl_seconds = ttl;
  }
  if (form.release.denies_required) {
    release.denies_required = form.release.denies_required;
  }
  return release;
}

/**
 * Parses the form into a PolicyDocument and validates it with the engine
 * mirror. Parse errors (not a whole number, required blank) are returned
 * together with duplicate model refs before any semantic validation; when
 * there are no parse errors the semantic issues from validateNewPolicyDocument
 * are returned with the candidate policy.
 */
export function validatePolicyForm(form: PolicyFormState): PolicyFormValidation {
  const issues: PolicyIssue[] = [];
  const seenRefs = new Set<string>();
  for (const model of form.models) {
    if (seenRefs.has(model.ref)) {
      issues.push({
        path: `models.${model.ref}.ref`,
        message: `duplicate model ref "${model.ref}"`,
      });
    }
    seenRefs.add(model.ref);
  }
  if (issues.length > 0) {
    return { policy: null, issues };
  }
  const policy = buildPolicy(form, issues);
  if (issues.length > 0) {
    return { policy: null, issues };
  }
  return { policy, issues: validateNewPolicyDocument(policy) };
}

function stableValue(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map(stableValue).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${stableValue(record[key])}`)
    .join(",")}}`;
}

/** Canonical structural equality for policy documents (key order and undefined ignored). */
export function policyDocumentsEqual(a: PolicyDocument, b: PolicyDocument): boolean {
  return stableValue(a) === stableValue(b);
}

export function withCheck(
  form: PolicyFormState,
  index: number,
  patch: Partial<PolicyFormCheck>,
): PolicyFormState {
  return {
    ...form,
    checks: form.checks.map((check, i) => (i === index ? { ...check, ...patch } : check)),
  };
}

export function withCheckLLM(
  form: PolicyFormState,
  index: number,
  patch: Partial<PolicyFormLLM>,
): PolicyFormState {
  return {
    ...form,
    checks: form.checks.map((check, i) =>
      i === index ? { ...check, llm: { ...check.llm, ...patch } } : check,
    ),
  };
}

export function addCheck(form: PolicyFormState): PolicyFormState {
  return { ...form, checks: [...form.checks, newCheckForm()] };
}

export function removeCheck(form: PolicyFormState, index: number): PolicyFormState {
  return { ...form, checks: form.checks.filter((_, i) => i !== index) };
}

export function withModel(
  form: PolicyFormState,
  index: number,
  patch: Partial<PolicyFormModel>,
): PolicyFormState {
  return {
    ...form,
    models: form.models.map((model, i) => (i === index ? { ...model, ...patch } : model)),
  };
}

export function addModel(form: PolicyFormState): PolicyFormState {
  return { ...form, models: [...form.models, newModelForm()] };
}

export function removeModel(form: PolicyFormState, index: number): PolicyFormState {
  return { ...form, models: form.models.filter((_, i) => i !== index) };
}

export function withThreshold(
  form: PolicyFormState,
  cls: "ordinary" | "sensitive" | "privileged",
  patch: Partial<PolicyFormThresholds>,
): PolicyFormState {
  return {
    ...form,
    thresholds: {
      ...form.thresholds,
      [cls]: { ...form.thresholds[cls], ...patch },
    },
  };
}
