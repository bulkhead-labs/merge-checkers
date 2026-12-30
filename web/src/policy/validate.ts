import type { PolicyDocument } from "../api/client";

/**
 * Client-side mirror of engine.ValidatePolicy and its helpers
 * (internal/engine/policy.go, internal/engine/policy_llm.go).
 *
 * This is UX only: the server validates every proposal again and stays
 * authoritative. Keep the constants, regexes and bounds in step with the
 * engine; the S-125-3 tests cover the rules for every policy section.
 */

export interface PolicyIssue {
  /** Field path in the policy document (also the form field path). */
  path: string;
  message: string;
}

export const MAX_CHECKS = 256;
export const CHECK_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const PERSON_ID_PATTERN = /^per_[0-9a-f]{32}$/;
export const MODEL_REF_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const KEY_NAME_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;

export const MAX_DELAY_SECONDS = 30 * 24 * 60 * 60;
export const DEFAULT_ENROLLMENT_DELAY_SECONDS = 24 * 60 * 60;
export const DEFAULT_RELEASE_REQUEST_TTL_SECONDS = 60 * 60;
export const MAX_RELEASE_REQUEST_TTL_SECONDS = 7 * 24 * 60 * 60;

export const MAX_POLICY_MODELS = 64;
export const MAX_PROMPT_BYTES = 16 * 1024;
export const MAX_TOTAL_PROMPT_BYTES = 256 * 1024;
export const MAX_INPUT_BYTES = 4 * 1024 * 1024;
export const MAX_LLM_OUTPUT_TOKENS = 1_000_000;
export const MAX_LLM_COST_MICROS = 1_000_000_000;
export const MAX_LLM_SPEND_CAP_MICROS = 1_000_000_000_000;
export const MAX_PROMPT_PROVIDER_BYTES = 1024;

export const MIN_LLM_TIMEOUT_SECONDS = 1;
export const MAX_LLM_TIMEOUT_SECONDS = 120;
export const MIN_RATE_LIMIT_RUNS = 1;
export const MAX_RATE_LIMIT_RUNS = 1000;
export const MIN_RATE_WINDOW_SECONDS = 1;
export const MAX_RATE_WINDOW_SECONDS = 7 * 24 * 60 * 60;
export const MIN_SPEND_CAP_MICROS = 1;
export const MIN_SPEND_WINDOW_SECONDS = 1;
export const MAX_SPEND_WINDOW_SECONDS = 30 * 24 * 60 * 60;
export const MAX_PRICE_MICROS = 1_000_000_000;
export const MAX_CONTEXT_TOKENS = 10_000_000;
export const MAX_OUTPUT_TOKENS_LIMIT = 1_000_000;

export const MAX_CLASS_PATHS = 256;
export const LEGACY_RULE_CHECK_ID = "ci-workflow-edits";
export const PROTECTED_PATHS_RULE_TYPE = "protected_paths";
export const MAX_PROTECTED_PREFIX_BYTES = 64 * 1024;

const CLASSES = ["ordinary", "sensitive", "privileged"] as const;
type PolicyClass = (typeof CLASSES)[number];

function isPolicyClass(value: string): value is PolicyClass {
  return (CLASSES as readonly string[]).includes(value);
}

export function utf8Bytes(value: string): number {
  return new TextEncoder().encode(value).length;
}

/** True when the string has no lone UTF-16 surrogates (valid UTF-8 in Go). */
export function isValidUnicode(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return false;
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function lessThan(a: string, b: string): boolean {
  return a < b;
}

function sortStrings(values: string[]): string[] {
  return [...values].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

const SLASH_LIKE = new Set([
  "\\",
  "/",
  "\uFF0F",
  "\u2215",
  "\u2044",
  "\u29F8",
  "\uFE68",
  "\uFF3C",
]);

function replaceSlashes(value: string): string {
  let out = "";
  for (const ch of value) {
    out += SLASH_LIKE.has(ch) ? "/" : ch;
  }
  return out;
}

function isIgnorableCodePoint(cp: number): boolean {
  if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) {
    return true;
  }
  // Most format characters (Unicode Cf) are ignorable; cover the explicit
  // ranges the server removes as well.
  if (
    cp === 0x00ad ||
    cp === 0x034f ||
    cp === 0x115f ||
    cp === 0x1160 ||
    cp === 0x17b4 ||
    cp === 0x17b5 ||
    cp === 0x3164 ||
    cp === 0xffa0 ||
    (cp >= 0x180b && cp <= 0x180f) ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x206f) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    (cp >= 0xfff0 && cp <= 0xfff8) ||
    (cp >= 0x1bca0 && cp <= 0x1bca3) ||
    (cp >= 0x1d173 && cp <= 0x1d17a) ||
    cp === 0xfeff ||
    (cp >= 0xe0000 && cp <= 0xe0fff)
  ) {
    return true;
  }
  return false;
}

function removeIgnorables(value: string): string {
  let out = "";
  for (const ch of value) {
    const cp = ch.codePointAt(0) ?? 0;
    if (!isIgnorableCodePoint(cp)) {
      out += ch;
    }
  }
  return out;
}

function foldCase(value: string): string {
  // Go uses golang.org/x/text/cases.Fold; the upper-then-lower round trip
  // covers the common full-fold cases such as ß -> ss.
  return value.toUpperCase().toLowerCase();
}

function trimWinSegment(seg: string): string {
  if (seg === "." || seg === "..") {
    return seg;
  }
  let t = seg.replace(/[ ]+$/u, "");
  if (t === "." || t === "..") {
    return t;
  }
  return t.replace(/[. ]+$/u, "");
}

/** Mirrors pathrule.normalizePath: folded, root-anchored matching form. */
export function normalizeProtectedPath(value: string): string {
  let s = replaceSlashes(value);
  s = s.normalize("NFKC");
  s = replaceSlashes(s);
  s = foldCase(s);
  s = removeIgnorables(s);
  const segs = s.split("/").map(trimWinSegment);
  const stack: string[] = [];
  for (const seg of segs) {
    if (seg === "" || seg === ".") {
      continue;
    }
    if (seg === "..") {
      stack.pop();
      continue;
    }
    stack.push(seg);
  }
  return stack.join("/");
}

/** Mirrors pathrule.ValidateProtectedPrefix. Returns null when valid. */
export function validateProtectedPrefix(prefix: string): string | null {
  const quoted = JSON.stringify(prefix);
  if (prefix === "") {
    return "empty protected prefix";
  }
  if (utf8Bytes(prefix) > MAX_PROTECTED_PREFIX_BYTES) {
    return `protected prefix ${quoted} exceeds maximum length`;
  }
  if (prefix.includes("\0")) {
    return `protected prefix ${quoted} contains NUL`;
  }
  for (const seg of prefix.split("/")) {
    if (seg === "" || seg === "." || seg === "..") {
      return `protected prefix ${quoted} has an empty or dot segment`;
    }
  }
  if (prefix.startsWith("/")) {
    return `protected prefix ${quoted} is not root-anchored`;
  }
  if (normalizeProtectedPath(prefix) !== prefix) {
    return `protected prefix ${quoted} is not normalized`;
  }
  return null;
}

function validateRuleCheck(
  check: PolicyDocument["checks"][number],
  policy: PolicyDocument,
  prefix: string,
  issues: PolicyIssue[],
): void {
  const rule = check.rule;
  if (!rule) {
    return;
  }
  const rulePath = `${prefix}.rule`;
  if (rule.type !== PROTECTED_PATHS_RULE_TYPE) {
    issues.push({
      path: `${rulePath}.type`,
      message: `check "${check.id}" has unknown rule type "${String(rule.type)}"`,
    });
    return;
  }
  const classes = rule.classes;
  if (!Array.isArray(classes) || classes.length === 0) {
    issues.push({
      path: `${rulePath}.classes`,
      message: `check "${check.id}" rule has no classes`,
    });
    return;
  }
  for (let i = 0; i < classes.length; i += 1) {
    const cls = classes[i];
    if (cls !== "sensitive" && cls !== "privileged") {
      issues.push({
        path: `${rulePath}.classes`,
        message: `check "${check.id}" rule has unknown or invalid class "${String(cls)}"`,
      });
      return;
    }
    const prev = classes[i - 1];
    if (i > 0 && prev !== undefined && !lessThan(prev, cls)) {
      issues.push({
        path: `${rulePath}.classes`,
        message: `check "${check.id}" rule classes must be sorted and unique`,
      });
      return;
    }
  }
  const hasPaths = classes.some((cls) => (policy.class_paths?.[cls]?.length ?? 0) > 0);
  if (!hasPaths) {
    issues.push({
      path: `${rulePath}.classes`,
      message: `check "${check.id}" rule has no class_paths in its classes`,
    });
  }
}

/** Mirrors checks.ValidateNewPolicy for the policy editor's client checks. */
export function validateNewPolicyDocument(policy: PolicyDocument): PolicyIssue[] {
  const issues = validatePolicyDocument(policy);
  for (let i = 0; i < policy.checks.length; i += 1) {
    const check = policy.checks[i];
    if (!check) {
      continue;
    }
    const kind = check.kind ?? "rule";
    if (kind === "llm") {
      continue;
    }
    const runnable =
      check.rule !== undefined
        ? check.rule.type === PROTECTED_PATHS_RULE_TYPE
        : check.id === LEGACY_RULE_CHECK_ID;
    if (!runnable) {
      issues.push({
        path: `checks[${i}]`,
        message: `rule check "${check.id}" has no implementation`,
      });
    }
  }
  let total = 0;
  for (const cls of ["sensitive", "privileged"] as const) {
    for (const prefix of policy.class_paths?.[cls] ?? []) {
      total += 1;
      const error = validateProtectedPrefix(prefix);
      if (error) {
        issues.push({
          path: `class_paths.${cls}`,
          message: `${cls} class path is rejected by the path matcher: ${error}`,
        });
      }
    }
  }
  if (total > MAX_CLASS_PATHS) {
    issues.push({
      path: "class_paths",
      message: `policy has ${total} class paths, more than ${MAX_CLASS_PATHS}`,
    });
  }
  return issues;
}

function isURLSpaceOrControl(r: number): boolean {
  if (r < 0x20 || (r >= 0x7f && r <= 0x9f)) {
    return true;
  }
  switch (r) {
    case 0x20:
    case 0x85:
    case 0xa0:
    case 0x1680:
    case 0x2028:
    case 0x2029:
    case 0x202f:
    case 0x205f:
    case 0x3000:
      return true;
    default:
      return r >= 0x2000 && r <= 0x200a;
  }
}

function validPort(port: string): boolean {
  if (port === "" || port.length > 5) {
    return false;
  }
  if (!/^[+-]?\d+$/.test(port)) {
    return false;
  }
  const n = Number(port);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

function isIPv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) {
    return false;
  }
  for (const part of parts) {
    if (part === "" || part.length > 3 || !/^\d+$/.test(part)) {
      return false;
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      return false;
    }
  }
  return true;
}

function v4LinkLocalOrUnspecified(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) {
    return true;
  }
  const octets = parts.map((part) => Number(part));
  const [a = -1, b = -1, c = -1, d = -1] = octets;
  if (a === 169 && b === 254) {
    return true;
  }
  if (a === 0 && b === 0 && c === 0 && d === 0) {
    return true;
  }
  if (a === 255 && b === 255 && c === 255 && d === 255) {
    return true;
  }
  return a >= 224 && a <= 239;
}

function v6Refused(host: string): boolean {
  const h = host.toLowerCase();
  if (h.includes("%")) {
    return true;
  }
  if (h === "::" || h === "0:0:0:0:0:0:0:0") {
    return true;
  }
  if (h.startsWith("::ffff:169.254.") || h.startsWith("::ffff:a9fe:")) {
    return true;
  }
  if (
    h.startsWith("fe8") ||
    h.startsWith("fe9") ||
    h.startsWith("fea") ||
    h.startsWith("feb")
  ) {
    return true;
  }
  return h.startsWith("ff");
}

function isLoopbackPolicyHost(host: string, isIP: boolean): boolean {
  if (!isIP) {
    return host.toLowerCase() === "localhost";
  }
  if (host === "::1" || host === "0:0:0:0:0:0:0:1") {
    return true;
  }
  if (isIPv4(host)) {
    const first = Number(host.split(".")[0]);
    return first === 127;
  }
  return false;
}

/** Mirrors engine.validatePolicyBaseURL (pure string checks, no network). */
export function validatePolicyBaseURL(raw: string): string | null {
  if (raw === "" || utf8Bytes(raw) > MAX_PROMPT_PROVIDER_BYTES) {
    return "base_url is empty or too long";
  }
  if (!isValidUnicode(raw)) {
    return "base_url is not valid UTF-8";
  }
  for (const ch of raw) {
    if (isURLSpaceOrControl(ch.codePointAt(0) ?? 0)) {
      return "base_url contains whitespace or a control character";
    }
  }
  if (/[?#\\]/.test(raw)) {
    return "base_url must not contain a query, fragment or backslash";
  }
  const sep = raw.indexOf("://");
  if (sep <= 0) {
    return "base_url is not an absolute URL";
  }
  const schemeRaw = raw.slice(0, sep);
  const rest = raw.slice(sep + 3);
  if (rest === "") {
    return "base_url is not an absolute URL";
  }
  const scheme = schemeRaw.toLowerCase();
  if (scheme !== "https" && scheme !== "http") {
    return "base_url scheme must be https";
  }
  let authority = rest;
  let path = "";
  const slash = rest.indexOf("/");
  if (slash >= 0) {
    authority = rest.slice(0, slash);
    path = rest.slice(slash);
  }
  if (authority === "" || authority.includes("@")) {
    return "base_url must not contain userinfo or an empty host";
  }
  let host = authority;
  if (authority.startsWith("[")) {
    const end = authority.indexOf("]");
    if (end < 0) {
      return "base_url has an invalid host";
    }
    host = authority.slice(1, end);
    const portPart = authority.slice(end + 1);
    if (portPart !== "") {
      if (!portPart.startsWith(":") || !validPort(portPart.slice(1))) {
        return "base_url has an invalid port";
      }
    }
  } else if (authority.includes(":")) {
    const colon = authority.indexOf(":");
    const h = authority.slice(0, colon);
    const p = authority.slice(colon + 1);
    if (p.includes(":") || !validPort(p)) {
      return "base_url has an invalid port";
    }
    host = h;
  }
  if (host === "") {
    return "base_url host is empty";
  }
  const canonical = host.toLowerCase().replace(/\.+$/, "");
  if (canonical === "") {
    return "base_url host is invalid";
  }
  if (
    canonical === "metadata.google.internal" ||
    canonical === "metadata.goog" ||
    canonical === "metadata"
  ) {
    return "base_url host is a metadata endpoint";
  }
  let isIP = false;
  if (isIPv4(canonical)) {
    isIP = true;
    if (v4LinkLocalOrUnspecified(canonical)) {
      return "base_url host must not be link-local, metadata or unspecified";
    }
  } else if (canonical.includes(":")) {
    isIP = true;
    if (v6Refused(canonical)) {
      return "base_url host must not be link-local, metadata or unspecified";
    }
  }
  if (scheme === "http" && !isLoopbackPolicyHost(canonical, isIP)) {
    return "base_url must use https (plain http is allowed only for loopback)";
  }
  if (path !== "") {
    for (const ch of path) {
      if (isURLSpaceOrControl(ch.codePointAt(0) ?? 0)) {
        return "base_url path contains whitespace or a control character";
      }
    }
    for (const seg of path.split("/")) {
      if (seg === "." || seg === "..") {
        return "base_url path has a dot segment";
      }
    }
  }
  return null;
}

export function validateModelID(id: string): string | null {
  if (id.length === 0 || utf8Bytes(id) > 128) {
    return "model id is empty or too long";
  }
  for (let i = 0; i < id.length; i += 1) {
    const c = id[i] ?? "";
    const code = id.charCodeAt(i);
    const alnum =
      (code >= 0x61 && code <= 0x7a) ||
      (code >= 0x41 && code <= 0x5a) ||
      (code >= 0x30 && code <= 0x39);
    if (i === 0) {
      if (!alnum) {
        return "model id must start with a letter or digit";
      }
      continue;
    }
    if (alnum || c === "." || c === "_" || c === ":" || c === "-") {
      continue;
    }
    if (c === "/") {
      if (i === id.length - 1 || id[i + 1] === "/") {
        return "model id contains an empty segment";
      }
      continue;
    }
    return "model id contains an invalid character";
  }
  return null;
}

function validateModels(
  models: PolicyDocument["models"],
  issues: PolicyIssue[],
): void {
  if (!models) {
    return;
  }
  const refs = sortStrings(Object.keys(models));
  if (refs.length === 0) {
    return;
  }
  if (refs.length > MAX_POLICY_MODELS) {
    issues.push({
      path: "models",
      message: `policy has ${refs.length} models, more than ${MAX_POLICY_MODELS}`,
    });
    return;
  }
  for (const ref of refs) {
    const endpoint = models[ref];
    if (!endpoint) {
      continue;
    }
    const prefix = `models.${ref}`;
    if (!MODEL_REF_PATTERN.test(ref)) {
      issues.push({ path: `${prefix}.ref`, message: `malformed model ref "${ref}"` });
    }
    if (endpoint.provider !== "openai-compatible" && endpoint.provider !== "anthropic") {
      issues.push({
        path: `${prefix}.provider`,
        message: `invalid provider "${String(endpoint.provider)}"`,
      });
    }
    const modelIDError = validateModelID(endpoint.model);
    if (modelIDError) {
      issues.push({ path: `${prefix}.model`, message: modelIDError });
    }
    const baseURLError = validatePolicyBaseURL(endpoint.base_url);
    if (baseURLError) {
      issues.push({ path: `${prefix}.base_url`, message: baseURLError });
    }
    if (!KEY_NAME_PATTERN.test(endpoint.key_name)) {
      issues.push({ path: `${prefix}.key_name`, message: "invalid key_name" });
    }
    if (
      endpoint.price.input_micros_per_mtok < 0 ||
      endpoint.price.input_micros_per_mtok > MAX_PRICE_MICROS
    ) {
      issues.push({
        path: `${prefix}.price.input_micros_per_mtok`,
        message: "price out of range",
      });
    }
    if (
      endpoint.price.output_micros_per_mtok < 0 ||
      endpoint.price.output_micros_per_mtok > MAX_PRICE_MICROS
    ) {
      issues.push({
        path: `${prefix}.price.output_micros_per_mtok`,
        message: "price out of range",
      });
    }
    if (endpoint.limits.context_tokens < 1 || endpoint.limits.context_tokens > MAX_CONTEXT_TOKENS) {
      issues.push({
        path: `${prefix}.limits.context_tokens`,
        message: "limits.context_tokens out of range",
      });
    }
    if (
      endpoint.limits.max_output_tokens < 1 ||
      endpoint.limits.max_output_tokens > MAX_OUTPUT_TOKENS_LIMIT
    ) {
      issues.push({
        path: `${prefix}.limits.max_output_tokens`,
        message: "limits.max_output_tokens out of range",
      });
    }
    if (endpoint.capability.v !== 1) {
      issues.push({ path: `${prefix}.capability.v`, message: "capability.v must be 1" });
    }
    if (
      endpoint.capability.structured_output_tier < 1 ||
      endpoint.capability.structured_output_tier > 3
    ) {
      issues.push({
        path: `${prefix}.capability.structured_output_tier`,
        message: "capability.structured_output_tier must be 1..3",
      });
    }
    if (endpoint.capability.refusals !== "error") {
      issues.push({
        path: `${prefix}.capability.refusals`,
        message: "capability.refusals must be error",
      });
    }
  }
}

function validateLLMCheck(
  id: string,
  llm: NonNullable<PolicyDocument["checks"][number]["llm"]>,
  models: PolicyDocument["models"],
  prefix: string,
  issues: PolicyIssue[],
): void {
  if (llm.prompt === "") {
    issues.push({ path: `${prefix}.prompt`, message: `llm check "${id}" prompt is empty` });
  } else if (utf8Bytes(llm.prompt) > MAX_PROMPT_BYTES) {
    issues.push({
      path: `${prefix}.prompt`,
      message: `llm check "${id}" prompt exceeds ${MAX_PROMPT_BYTES} bytes`,
    });
  } else if (!isValidUnicode(llm.prompt) || llm.prompt.includes("\0")) {
    issues.push({
      path: `${prefix}.prompt`,
      message: `llm check "${id}" prompt is not valid UTF-8 or contains NUL`,
    });
  }
  if (!MODEL_REF_PATTERN.test(llm.model)) {
    issues.push({
      path: `${prefix}.model`,
      message: `llm check "${id}" uses malformed model ref`,
    });
  }
  const endpoint = MODEL_REF_PATTERN.test(llm.model) ? models?.[llm.model] : undefined;
  if (MODEL_REF_PATTERN.test(llm.model) && !endpoint) {
    issues.push({
      path: `${prefix}.model`,
      message: `llm check "${id}" references unknown model "${llm.model}"`,
    });
  }
  if (llm.max_input_bytes < 1 || llm.max_input_bytes > MAX_INPUT_BYTES) {
    issues.push({
      path: `${prefix}.max_input_bytes`,
      message: `llm check "${id}" max_input_bytes out of range`,
    });
  }
  if (
    llm.max_output_tokens < 1 ||
    (endpoint && llm.max_output_tokens > endpoint.limits.max_output_tokens)
  ) {
    issues.push({
      path: `${prefix}.max_output_tokens`,
      message: `llm check "${id}" max_output_tokens out of range`,
    });
  }
  if (llm.max_cost_micros < 1 || llm.max_cost_micros > MAX_LLM_COST_MICROS) {
    issues.push({
      path: `${prefix}.max_cost_micros`,
      message: `llm check "${id}" max_cost_micros out of range`,
    });
  }
  if (
    llm.timeout_seconds < MIN_LLM_TIMEOUT_SECONDS ||
    llm.timeout_seconds > MAX_LLM_TIMEOUT_SECONDS
  ) {
    issues.push({
      path: `${prefix}.timeout_seconds`,
      message: `llm check "${id}" timeout_seconds out of range`,
    });
  }
  if (llm.rate_limit.runs < MIN_RATE_LIMIT_RUNS || llm.rate_limit.runs > MAX_RATE_LIMIT_RUNS) {
    issues.push({
      path: `${prefix}.rate_limit.runs`,
      message: `llm check "${id}" rate_limit.runs out of range`,
    });
  }
  if (
    llm.rate_limit.window_seconds < MIN_RATE_WINDOW_SECONDS ||
    llm.rate_limit.window_seconds > MAX_RATE_WINDOW_SECONDS
  ) {
    issues.push({
      path: `${prefix}.rate_limit.window_seconds`,
      message: `llm check "${id}" rate_limit.window_seconds out of range`,
    });
  }
  if (llm.spend_cap.micros < MIN_SPEND_CAP_MICROS || llm.spend_cap.micros > MAX_LLM_SPEND_CAP_MICROS) {
    issues.push({
      path: `${prefix}.spend_cap.micros`,
      message: `llm check "${id}" spend_cap.micros out of range`,
    });
  }
  if (
    llm.spend_cap.window_seconds < MIN_SPEND_WINDOW_SECONDS ||
    llm.spend_cap.window_seconds > MAX_SPEND_WINDOW_SECONDS
  ) {
    issues.push({
      path: `${prefix}.spend_cap.window_seconds`,
      message: `llm check "${id}" spend_cap.window_seconds out of range`,
    });
  }
  if ((llm.fallback ?? false) && endpoint?.provider === "openai-compatible") {
    issues.push({
      path: `${prefix}.fallback`,
      message: `llm check "${id}" fallback is not supported by openai-compatible`,
    });
  }
}

function validateClassPaths(
  classPaths: PolicyDocument["class_paths"],
  issues: PolicyIssue[],
): void {
  if (!classPaths) {
    return;
  }
  for (const raw of sortStrings(Object.keys(classPaths))) {
    const path = `class_paths.${raw}`;
    if (raw !== "sensitive" && raw !== "privileged") {
      issues.push({
        path,
        message: `class paths has unknown or invalid class "${raw}"`,
      });
      continue;
    }
    const prefixes = classPaths[raw] ?? [];
    const seen = new Set<string>();
    for (const prefix of prefixes) {
      if (!isValidUnicode(prefix)) {
        issues.push({ path, message: `${raw} class path is not valid UTF-8` });
        continue;
      }
      if (prefix === "") {
        issues.push({ path, message: `${raw} class path is empty` });
        continue;
      }
      if (utf8Bytes(prefix) > 64 * 1024) {
        issues.push({ path, message: `${raw} class path exceeds maximum length` });
        continue;
      }
      if (prefix.includes("\0")) {
        issues.push({ path, message: `${raw} class path contains NUL` });
        continue;
      }
      let control = false;
      for (const ch of prefix) {
        const cp = ch.codePointAt(0) ?? 0;
        if (cp < 0x20 || cp === 0x7f) {
          control = true;
          break;
        }
      }
      if (control) {
        issues.push({ path, message: `${raw} class path contains a control character` });
        continue;
      }
      if (prefix.startsWith("/")) {
        issues.push({ path, message: `${raw} class path is not root-anchored` });
        continue;
      }
      if (prefix.includes("\\") || prefix.includes("%")) {
        issues.push({ path, message: `${raw} class path is not normalized` });
        continue;
      }
      if (prefix.toLowerCase() !== prefix) {
        issues.push({
          path,
          message: `${raw} class path is not normalized; write paths in lowercase (matching ignores case)`,
        });
        continue;
      }
      const segments = prefix.split("/");
      if (segments.some((seg) => seg === "" || seg === "." || seg === "..")) {
        issues.push({ path, message: `${raw} class path has an empty or dot segment` });
        continue;
      }
      if (seen.has(prefix)) {
        issues.push({ path, message: `${raw} class path "${prefix}" is duplicated` });
        continue;
      }
      seen.add(prefix);
    }
  }
}

function validateRepos(repos: PolicyDocument["repos"], issues: PolicyIssue[]): void {
  if (!repos) {
    return;
  }
  const seen = new Set<string>();
  for (const full of repos) {
    if (!isValidUnicode(full)) {
      issues.push({ path: "repos", message: "policy repo is not valid UTF-8" });
      continue;
    }
    if (full === "" || utf8Bytes(full) > 255) {
      issues.push({ path: "repos", message: "policy repo is empty or too long" });
      continue;
    }
    const slash = full.indexOf("/");
    const owner = slash >= 0 ? full.slice(0, slash) : "";
    const name = slash >= 0 ? full.slice(slash + 1) : "";
    if (
      slash < 0 ||
      owner === "" ||
      name === "" ||
      name.includes("/") ||
      owner === "." ||
      owner === ".." ||
      name === "." ||
      name === ".."
    ) {
      issues.push({ path: "repos", message: `policy repo "${full}" must be owner/name` });
      continue;
    }
    let badWhitespace = false;
    for (const ch of full) {
      const cp = ch.codePointAt(0) ?? 0;
      if (cp <= 0x20 || cp === 0x7f) {
        badWhitespace = true;
        break;
      }
    }
    if (badWhitespace) {
      issues.push({
        path: "repos",
        message: `policy repo "${full}" contains whitespace or a control character`,
      });
      continue;
    }
    const key = full.toLowerCase();
    if (seen.has(key)) {
      issues.push({ path: "repos", message: `duplicate policy repo "${full}"` });
      continue;
    }
    seen.add(key);
  }
}

function validateGovernance(
  governance: PolicyDocument["governance"],
  issues: PolicyIssue[],
): void {
  if (!governance) {
    return;
  }
  const admins = governance.admins ?? [];
  admins.forEach((admin, index) => {
    if (admin === "") {
      issues.push({ path: "governance.admins", message: "governance admin id is empty" });
      return;
    }
    if (!isValidUnicode(admin)) {
      issues.push({
        path: "governance.admins",
        message: "governance admin id is not valid UTF-8",
      });
      return;
    }
    if (!PERSON_ID_PATTERN.test(admin)) {
      issues.push({
        path: "governance.admins",
        message: `governance admin id "${admin}" is not a person id`,
      });
      return;
    }
    const prev = admins[index - 1];
    if (index > 0 && prev !== undefined && !lessThan(prev, admin)) {
      issues.push({
        path: "governance.admins",
        message: "governance admins must be sorted and unique",
      });
    }
  });
  if (governance.admin_quorum !== undefined) {
    const q = governance.admin_quorum;
    if (q < 0) {
      issues.push({
        path: "governance.admin_quorum",
        message: "governance admin_quorum is negative",
      });
    } else if (q > 0 && (admins.length === 0 || q > admins.length)) {
      issues.push({
        path: "governance.admin_quorum",
        message: `governance admin_quorum ${q} out of range 1..${admins.length} admins`,
      });
    }
  }
  if (governance.enrollment_delay_seconds !== undefined) {
    const seconds = governance.enrollment_delay_seconds;
    if (seconds < 0 || seconds > MAX_DELAY_SECONDS) {
      issues.push({
        path: "governance.enrollment_delay_seconds",
        message: `governance enrollment_delay_seconds ${seconds} out of range 0..${MAX_DELAY_SECONDS}`,
      });
    }
  }
  if (governance.change_delay_seconds !== undefined) {
    const seconds = governance.change_delay_seconds;
    if (seconds < 0 || seconds > MAX_DELAY_SECONDS) {
      issues.push({
        path: "governance.change_delay_seconds",
        message: `governance change_delay_seconds ${seconds} out of range 0..${MAX_DELAY_SECONDS}`,
      });
    }
  }
  if (governance.person_add_rounds !== undefined) {
    const rounds = governance.person_add_rounds;
    if (rounds !== 1 && rounds !== 2) {
      issues.push({
        path: "governance.person_add_rounds",
        message: `governance person_add_rounds ${rounds} must be 1 or 2`,
      });
    }
  }
}

function effectiveClassWeight(
  check: PolicyDocument["checks"][number],
  cls: PolicyClass,
): number {
  const overrides = check.class_weights;
  if (overrides) {
    const value = overrides[cls];
    if (value !== undefined) {
      return value;
    }
  }
  return check.weight;
}

function requiredWeightTotal(policy: PolicyDocument, cls: PolicyClass): number {
  let total = 0;
  for (const check of policy.checks) {
    if (check.mode === "required") {
      total += effectiveClassWeight(check, cls);
    }
  }
  return total;
}

/** Validates a PolicyDocument with the same rules as engine.ValidatePolicy. */
export function validatePolicyDocument(policy: PolicyDocument): PolicyIssue[] {
  const issues: PolicyIssue[] = [];

  if (policy.checks.length === 0) {
    issues.push({ path: "checks", message: "policy has no checks" });
  } else if (policy.checks.length > MAX_CHECKS) {
    issues.push({
      path: "checks",
      message: `policy has ${policy.checks.length} checks, more than ${MAX_CHECKS}`,
    });
  }
  const seenCheckIds = new Set<string>();
  let requiredCount = 0;
  policy.checks.forEach((check, index) => {
    const prefix = `checks[${index}]`;
    if (!CHECK_ID_PATTERN.test(check.id)) {
      issues.push({ path: `${prefix}.id`, message: `malformed check id "${check.id}"` });
    }
    if (seenCheckIds.has(check.id)) {
      issues.push({ path: `${prefix}.id`, message: `duplicate check id "${check.id}"` });
    }
    seenCheckIds.add(check.id);
    if (check.mode !== "required" && check.mode !== "advisory") {
      issues.push({
        path: `${prefix}.mode`,
        message: `check "${check.id}" has invalid mode`,
      });
    }
    if (check.weight < 1 || check.weight > 1000) {
      issues.push({
        path: `${prefix}.weight`,
        message: `check "${check.id}" weight ${check.weight} out of range`,
      });
    }
    if (check.class_weights) {
      for (const raw of sortStrings(Object.keys(check.class_weights))) {
        const path = `${prefix}.class_weights.${raw}`;
        if (!isPolicyClass(raw)) {
          issues.push({
            path,
            message: `check "${check.id}" has unknown class "${raw}"`,
          });
          continue;
        }
        const w = check.class_weights[raw] ?? 0;
        if (w < 1 || w > 1000) {
          issues.push({
            path,
            message: `check "${check.id}" class weight for ${raw} is ${w}, out of range`,
          });
        }
      }
    }
    if (check.mode === "required") {
      requiredCount += 1;
    }
  });
  if (policy.checks.length > 0 && requiredCount === 0) {
    issues.push({ path: "checks", message: "policy has no required check" });
  }

  validateModels(policy.models, issues);

  let totalPromptBytes = 0;
  policy.checks.forEach((check, index) => {
    const prefix = `checks[${index}]`;
    const kind = check.kind ?? "";
    if (kind === "" || kind === "rule") {
      if (check.llm !== undefined) {
        issues.push({
          path: `${prefix}.llm`,
          message: `rule check "${check.id}" must not have llm config`,
        });
      }
      validateRuleCheck(check, policy, prefix, issues);
      return;
    }
    if (kind === "llm") {
      if (check.rule !== undefined) {
        issues.push({
          path: `${prefix}.rule`,
          message: `llm check "${check.id}" must not have rule config`,
        });
      }
      if (!check.llm) {
        issues.push({
          path: `${prefix}.llm`,
          message: `llm check "${check.id}" is missing llm config`,
        });
        return;
      }
      const before = issues.length;
      validateLLMCheck(check.id, check.llm, policy.models, `${prefix}.llm`, issues);
      if (issues.length === before) {
        totalPromptBytes += utf8Bytes(check.llm.prompt);
        if (totalPromptBytes > MAX_TOTAL_PROMPT_BYTES) {
          issues.push({
            path: "checks",
            message: "total policy prompt bytes exceed limit",
          });
        }
      }
      return;
    }
    issues.push({
      path: `${prefix}.kind`,
      message: `check "${check.id}" has invalid kind "${String(check.kind)}"`,
    });
  });

  // The engine returns early when there is no required check, so threshold
  // diagnostics are skipped in that case instead of adding noise like "out of
  // range 1..0" beside the already-fatal "policy has no required check".
  if (requiredCount > 0) {
    const thresholds = policy.thresholds as unknown as
      | Record<string, { hold?: number; pass?: number }>
      | undefined;
    for (const raw of sortStrings(Object.keys(thresholds ?? {}))) {
      if (!isPolicyClass(raw)) {
        issues.push({
          path: `thresholds.${raw}`,
          message: `policy has unknown change class "${raw}"`,
        });
      }
    }
    for (const cls of CLASSES) {
      const th = thresholds?.[cls];
      if (!th) {
        issues.push({
          path: `thresholds.${cls}`,
          message: `policy is missing thresholds for ${cls}`,
        });
        continue;
      }
      const total = requiredWeightTotal(policy, cls);
      const holdMissing = typeof th.hold !== "number" || !Number.isFinite(th.hold);
      const passMissing = typeof th.pass !== "number" || !Number.isFinite(th.pass);
      const hold = typeof th.hold === "number" && Number.isFinite(th.hold) ? th.hold : 0;
      const pass = typeof th.pass === "number" && Number.isFinite(th.pass) ? th.pass : 0;
      if (holdMissing || hold < 1 || hold > total) {
        issues.push({
          path: `thresholds.${cls}.hold`,
          message: `${cls} hold threshold ${hold} out of range 1..${total}`,
        });
      }
      if (passMissing || pass < 1 || pass > total) {
        issues.push({
          path: `thresholds.${cls}.pass`,
          message: `${cls} pass threshold ${pass} out of range 1..${total}`,
        });
      }
    }
  }

  const approvers = new Set<string>();
  for (const approver of policy.release.approvers) {
    if (approver === "") {
      issues.push({ path: "release.approvers", message: "release approver id is empty" });
      continue;
    }
    if (!isValidUnicode(approver)) {
      issues.push({
        path: "release.approvers",
        message: "release approver id is not valid UTF-8",
      });
      continue;
    }
    if (approvers.has(approver)) {
      issues.push({
        path: "release.approvers",
        message: `duplicate release approver "${approver}"`,
      });
      continue;
    }
    approvers.add(approver);
  }
  if (
    policy.release.required < 1 ||
    policy.release.required > policy.release.approvers.length
  ) {
    issues.push({
      path: "release.required",
      message: `release requires ${policy.release.required} people, out of range 1..${policy.release.approvers.length}`,
    });
  }
  for (const aaguid of policy.release.aaguids ?? []) {
    if (aaguid === "") {
      issues.push({
        path: "release.aaguids",
        message: "release AAGUID allowlist contains empty value",
      });
      continue;
    }
    if (!isValidUnicode(aaguid)) {
      issues.push({
        path: "release.aaguids",
        message: "release AAGUID allowlist contains invalid UTF-8",
      });
    }
  }
  const ttl = policy.release.request_ttl_seconds;
  if (ttl !== undefined && ttl !== 0 && (ttl < 1 || ttl > MAX_RELEASE_REQUEST_TTL_SECONDS)) {
    issues.push({
      path: "release.request_ttl_seconds",
      message: `release request_ttl_seconds ${ttl} out of range 0..${MAX_RELEASE_REQUEST_TTL_SECONDS}`,
    });
  }
  const denies = policy.release.denies_required ?? 0;
  if (denies < 0 || denies > policy.release.approvers.length) {
    issues.push({
      path: "release.denies_required",
      message: `release denies_required ${denies} out of range 0..${policy.release.approvers.length}`,
    });
  }

  validateClassPaths(policy.class_paths, issues);
  validateRepos(policy.repos, issues);
  validateGovernance(policy.governance, issues);
  return issues;
}
