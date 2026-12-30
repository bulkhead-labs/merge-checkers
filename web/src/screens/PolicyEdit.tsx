import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import type {
  ApiClient,
  CredentialSummary,
  PersonEntry,
  PolicyDocument,
  PolicyView,
  Proposal,
} from "../api/client";
import {
  errorMessage,
  FlowError,
  loadKeys,
  loadPeople,
  loadPolicy,
  policyChangeStartPath,
  submitPolicyChangeFlow,
} from "../auth/flows";
import { Details } from "../components/Details";
import { FieldList } from "../components/FieldList";
import { Link } from "../components/Link";
import { PersonPicker } from "../components/PersonPicker";
import { ProblemBanner } from "../components/ProblemBanner";
import { TechnicalDetails } from "../components/TechnicalDetails";
import {
  addCheck,
  addModel,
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
  type PolicyFormCheck,
  type PolicyFormLLM,
  type PolicyFormModel,
  type PolicyFormState,
} from "../policy/form";
import type { PolicyIssue } from "../policy/validate";
import { screenTestId, TEST_IDS } from "../testids";

export type PolicySubmitFailure =
  | "unauthorized"
  | "refused"
  | "not-found"
  | "invalid-state"
  | "conflict"
  | "invalid-policy"
  | "error";

export function classifyPolicySubmitFailure(error: unknown): PolicySubmitFailure {
  if (error instanceof FlowError) {
    if (error.status === 401) {
      return "unauthorized";
    }
    if (error.status === 403) {
      return "refused";
    }
    if (error.status === 404) {
      return "not-found";
    }
    if (error.status === 409) {
      return error.code === "conflict" ? "conflict" : "invalid-state";
    }
    if (error.status === 400 || error.status === 422) {
      return "invalid-policy";
    }
  }
  return "error";
}

export type PolicySubmitOutcome =
  | { kind: "submitted"; proposal: Proposal; path: string }
  | { kind: "unauthorized" }
  | { kind: "stale"; fresh: PolicyView | null }
  | { kind: "failed"; failure: PolicySubmitFailure; message: string };

/**
 * Submits a policy.change proposal without ever silently proposing against a
 * newer policy: getPolicy is re-read first and compared with the loaded base
 * hash/seq. On success the server approve_url is resolved to a same-origin
 * known UI path (/proposals/{id} fallback) before navigating.
 */
export async function submitPolicyChange(
  policy: PolicyDocument,
  base: { policy_hash: string; policy_seq: number },
  deps: { client: ApiClient; navigate: (path: string) => void },
): Promise<PolicySubmitOutcome> {
  try {
    const fresh = await loadPolicy(deps.client);
    if (!fresh) {
      return { kind: "stale", fresh: null };
    }
    if (fresh.policy_hash !== base.policy_hash || fresh.policy_seq !== base.policy_seq) {
      return { kind: "stale", fresh };
    }
    const proposal = await submitPolicyChangeFlow(policy, { client: deps.client });
    const path = policyChangeStartPath(proposal);
    deps.navigate(path);
    return { kind: "submitted", proposal, path };
  } catch (error) {
    if (error instanceof FlowError && error.status === 401) {
      return { kind: "unauthorized" };
    }
    return {
      kind: "failed",
      failure: classifyPolicySubmitFailure(error),
      message: errorMessage(error),
    };
  }
}

export function stalePolicyMessage(
  base: { policy_hash: string; policy_seq: number },
  fresh: PolicyView | null,
): string {
  if (!fresh) {
    return "No policy version is currently available for the base this editor loaded. Reload the policy to see the current state; your edits stay in the form until you reload.";
  }
  return `The policy changed since this editor loaded: the current policy is ${fresh.policy_hash} (seq ${fresh.policy_seq}), but this form is based on ${base.policy_hash} (seq ${base.policy_seq}). Reload the policy to edit the current version; your edits stay in the form until you reload.`;
}

export function describePolicySubmitFailure(
  failure: PolicySubmitFailure,
  message: string,
): string {
  switch (failure) {
    case "refused":
      return `Your account is not allowed to create proposals, or the request was refused. ${message}`;
    case "not-found":
      return `The policy or proposal endpoint was not found. ${message}`;
    case "invalid-state":
      return `The proposal was refused because the policy state changed or this policy cannot be installed (unchanged policy, a previously used policy hash, or governance admins that are not admin people). ${message}`;
    case "conflict":
      return `The proposal conflicted with an existing request. ${message}`;
    case "invalid-policy":
      return `The server rejected the policy: ${message}`;
    case "unauthorized":
      return message;
    default:
      return message;
  }
}

export type PolicyEditLoadState =
  | { kind: "loading" }
  | { kind: "empty" }
  | { kind: "error"; message: string }
  | { kind: "loaded"; base: PolicyView };

export interface StaleNotice {
  message: string;
}

/** People for the pickers. Null keys means they didn't load. */
export interface PolicyEditRoster {
  people: PersonEntry[];
  keys: CredentialSummary[] | null;
}

export interface PolicyEditScreenProps {
  /** Undefined while loading, null when the People list failed: raw ids only. */
  roster?: PolicyEditRoster | null;
  now?: number;
  view: PolicyEditLoadState;
  form: PolicyFormState | null;
  issues: PolicyIssue[];
  showErrors: boolean;
  busy: boolean;
  error: string | null;
  stale: StaleNotice | null;
  canSubmit: boolean;
  onChange?: (form: PolicyFormState) => void;
  onSubmit?: () => void;
  onReload?: () => void;
}

function fieldId(path: string): string {
  return `policy-field-${path.replace(/[^A-Za-z0-9_-]/g, "-")}`;
}

function errorId(path: string): string {
  return `${fieldId(path)}-error`;
}

function issuesAt(issues: PolicyIssue[], path: string): PolicyIssue[] {
  return issues.filter((issue) => issue.path === path);
}

function FieldErrors({ path, issues }: { path: string; issues: PolicyIssue[] }) {
  if (issues.length === 0) {
    return null;
  }
  return (
    <div
      className="field-errors"
      id={errorId(path)}
      data-testid={TEST_IDS.policyEditFieldError}
    >
      {issues.map((issue, index) => (
        <p className="field-error" key={`${issue.message}-${index}`}>
          {issue.message}
        </p>
      ))}
    </div>
  );
}

interface TextFieldProps {
  label: string;
  path: string;
  value: string;
  onChange?: (value: string) => void;
  testId: string;
  issues: PolicyIssue[];
  showErrors: boolean;
  hint?: string;
  placeholder?: string;
  mono?: boolean;
  disabled?: boolean;
  inputMode?: "numeric" | "text";
}

function TextField({
  label,
  path,
  value,
  onChange,
  testId,
  issues,
  showErrors,
  hint,
  placeholder,
  mono,
  disabled,
  inputMode,
}: TextFieldProps) {
  const id = fieldId(path);
  const errors = showErrors ? issuesAt(issues, path) : [];
  const describedBy =
    [hint ? `${id}-hint` : null, errors.length > 0 ? errorId(path) : null]
      .filter(Boolean)
      .join(" ") || undefined;
  return (
    <div className="form-field">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <input
        id={id}
        className={mono ? "mono" : undefined}
        type="text"
        inputMode={inputMode}
        value={value}
        placeholder={placeholder}
        data-testid={testId}
        disabled={disabled}
        onChange={(event) => onChange?.(event.target.value)}
        aria-invalid={errors.length > 0 ? true : undefined}
        aria-describedby={describedBy}
      />
      {hint ? (
        <p className="hint" id={`${id}-hint`}>
          {hint}
        </p>
      ) : null}
      <FieldErrors path={path} issues={errors} />
    </div>
  );
}

interface TextAreaFieldProps {
  label: string;
  path: string;
  value: string;
  onChange?: (value: string) => void;
  testId: string;
  issues: PolicyIssue[];
  showErrors: boolean;
  hint?: string;
  rows?: number;
  mono?: boolean;
  disabled?: boolean;
}

function TextAreaField({
  label,
  path,
  value,
  onChange,
  testId,
  issues,
  showErrors,
  hint,
  rows = 4,
  mono,
  disabled,
}: TextAreaFieldProps) {
  const id = fieldId(path);
  const errors = showErrors ? issuesAt(issues, path) : [];
  const describedBy =
    [hint ? `${id}-hint` : null, errors.length > 0 ? errorId(path) : null]
      .filter(Boolean)
      .join(" ") || undefined;
  return (
    <div className="form-field">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <textarea
        id={id}
        className={mono ? "mono" : undefined}
        rows={rows}
        value={value}
        data-testid={testId}
        disabled={disabled}
        onChange={(event) => onChange?.(event.target.value)}
        aria-invalid={errors.length > 0 ? true : undefined}
        aria-describedby={describedBy}
      />
      {hint ? (
        <p className="hint" id={`${id}-hint`}>
          {hint}
        </p>
      ) : null}
      <FieldErrors path={path} issues={errors} />
    </div>
  );
}

interface SelectFieldProps {
  label: string;
  path: string;
  value: string;
  options: Array<{ value: string; label: string }>;
  onChange?: (value: string) => void;
  testId: string;
  issues: PolicyIssue[];
  showErrors: boolean;
  hint?: string;
  disabled?: boolean;
}

function SelectField({
  label,
  path,
  value,
  options,
  onChange,
  testId,
  issues,
  showErrors,
  hint,
  disabled,
}: SelectFieldProps) {
  const id = fieldId(path);
  const errors = showErrors ? issuesAt(issues, path) : [];
  const describedBy =
    [hint ? `${id}-hint` : null, errors.length > 0 ? errorId(path) : null]
      .filter(Boolean)
      .join(" ") || undefined;
  return (
    <div className="form-field">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <select
        id={id}
        value={value}
        data-testid={testId}
        disabled={disabled}
        onChange={(event) => onChange?.(event.target.value)}
        aria-invalid={errors.length > 0 ? true : undefined}
        aria-describedby={describedBy}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
      {hint ? (
        <p className="hint" id={`${id}-hint`}>
          {hint}
        </p>
      ) : null}
      <FieldErrors path={path} issues={errors} />
    </div>
  );
}

interface CheckboxFieldProps {
  label: string;
  path: string;
  checked: boolean;
  onChange?: (checked: boolean) => void;
  testId: string;
  issues: PolicyIssue[];
  showErrors: boolean;
  hint?: string;
  disabled?: boolean;
}

function CheckboxField({
  label,
  path,
  checked,
  onChange,
  testId,
  issues,
  showErrors,
  hint,
  disabled,
}: CheckboxFieldProps) {
  const id = fieldId(path);
  const errors = showErrors ? issuesAt(issues, path) : [];
  return (
    <div className="form-field form-checkbox">
      <input
        id={id}
        type="checkbox"
        checked={checked}
        data-testid={testId}
        disabled={disabled}
        onChange={(event) => onChange?.(event.target.checked)}
        aria-invalid={errors.length > 0 ? true : undefined}
        aria-describedby={hint ? `${id}-hint` : undefined}
      />
      <label htmlFor={id}>{label}</label>
      {hint ? (
        <p className="hint" id={`${id}-hint`}>
          {hint}
        </p>
      ) : null}
      <FieldErrors path={path} issues={errors} />
    </div>
  );
}

function CheckEditor({
  index,
  check,
  form,
  issues,
  showErrors,
  busy,
  onChange,
}: {
  index: number;
  check: PolicyFormCheck;
  form: PolicyFormState;
  issues: PolicyIssue[];
  showErrors: boolean;
  busy: boolean;
  onChange?: (form: PolicyFormState) => void;
}) {
  const prefix = `checks[${index}]`;
  const setCheck = (patch: Partial<PolicyFormCheck>) =>
    onChange?.(withCheck(form, index, patch));
  const setLLM = (patch: Partial<PolicyFormLLM>) =>
    onChange?.(withCheckLLM(form, index, patch));
  const classes: Array<{
    cls: "ordinary" | "sensitive" | "privileged";
    testId: string;
  }> = [
    { cls: "ordinary", testId: TEST_IDS.policyEditCheckClassWeightOrdinary },
    { cls: "sensitive", testId: TEST_IDS.policyEditCheckClassWeightSensitive },
    { cls: "privileged", testId: TEST_IDS.policyEditCheckClassWeightPrivileged },
  ];
  return (
    <fieldset
      className="check-card"
      data-testid={TEST_IDS.policyEditCheck}
      aria-label={`Check ${index + 1}`}
    >
      <div className="check-card-heading">
        <h4>Check {index + 1}</h4>
        <button
          type="button"
          className="button-secondary"
          data-testid={TEST_IDS.policyEditRemoveCheck}
          aria-label={`Remove check ${index + 1}`}
          onClick={() => onChange?.(removeCheck(form, index))}
          disabled={busy}
        >
          Remove check
        </button>
      </div>
      <TextField
        label="Check id"
        path={`${prefix}.id`}
        value={check.id}
        onChange={(value) => setCheck({ id: value })}
        testId={TEST_IDS.policyEditCheckId}
        issues={issues}
        showErrors={showErrors}
        disabled={busy}
        mono
        hint="Lowercase letters, digits and hyphens; starts with a letter or digit; max 63 characters."
      />
      <div className="form-grid">
        <SelectField
          label="Mode"
          path={`${prefix}.mode`}
          value={check.mode}
          options={[
            { value: "required", label: "required" },
            { value: "advisory", label: "advisory" },
          ]}
          onChange={(value) => setCheck({ mode: value === "advisory" ? "advisory" : "required" })}
          testId={TEST_IDS.policyEditCheckMode}
          issues={issues}
          showErrors={showErrors}
          disabled={busy}
        />
        <TextField
          label="Weight (1–1000)"
          path={`${prefix}.weight`}
          value={check.weight}
          onChange={(value) => setCheck({ weight: value })}
          testId={TEST_IDS.policyEditCheckWeight}
          issues={issues}
          showErrors={showErrors}
          disabled={busy}
          inputMode="numeric"
        />
        <SelectField
          label="Kind"
          path={`${prefix}.kind`}
          value={check.kind}
          options={[
            { value: "rule", label: "rule" },
            { value: "llm", label: "llm" },
          ]}
          onChange={(value) => setCheck({ kind: value === "llm" ? "llm" : "rule" })}
          testId={TEST_IDS.policyEditCheckKind}
          issues={issues}
          showErrors={showErrors}
          disabled={busy}
        />
      </div>
      <div className="form-grid">
        {classes.map(({ cls, testId }) => (
          <TextField
            key={cls}
            label={`Class weight — ${cls} (blank inherits weight)`}
            path={`${prefix}.class_weights.${cls}`}
            value={check.class_weights[cls]}
            onChange={(value) =>
              setCheck({ class_weights: { ...check.class_weights, [cls]: value } })
            }
            testId={testId}
            issues={issues}
            showErrors={showErrors}
            disabled={busy}
            inputMode="numeric"
          />
        ))}
      </div>
      {check.kind !== "llm" ? (
        <fieldset className="check-card nested" aria-label={`Check ${index + 1} rule config`}>
          <legend>Rule check</legend>
          <SelectField
            label="Rule type"
            path={`${prefix}.rule.type`}
            value={check.rule ? check.rule.type : "none"}
            options={[
              { value: "none", label: "none (legacy default)" },
              { value: "protected_paths", label: "protected_paths" },
            ]}
            onChange={(value) =>
              setCheck({
                rule:
                  value === "protected_paths"
                    ? {
                        type: "protected_paths",
                        classes: check.rule?.classes ?? { sensitive: false, privileged: true },
                      }
                    : null,
              })
            }
            testId={TEST_IDS.policyEditCheckRuleType}
            issues={issues}
            showErrors={showErrors}
            disabled={busy}
            hint="protected_paths protects every class_paths entry in the selected classes. A legacy ci-workflow-edits check without a rule keeps its original .github/workflows behavior."
          />
          {check.rule ? (
            <>
              <CheckboxField
                label="Covers privileged class paths"
                path={`${prefix}.rule.classes.privileged`}
                checked={check.rule.classes.privileged}
                onChange={(checked) =>
                  setCheck({
                    rule: {
                      ...check.rule!,
                      classes: { ...check.rule!.classes, privileged: checked },
                    },
                  })
                }
                testId={TEST_IDS.policyEditCheckRulePrivileged}
                issues={issues}
                showErrors={showErrors}
                disabled={busy}
              />
              <CheckboxField
                label="Covers sensitive class paths"
                path={`${prefix}.rule.classes.sensitive`}
                checked={check.rule.classes.sensitive}
                onChange={(checked) =>
                  setCheck({
                    rule: {
                      ...check.rule!,
                      classes: { ...check.rule!.classes, sensitive: checked },
                    },
                  })
                }
                testId={TEST_IDS.policyEditCheckRuleSensitive}
                issues={issues}
                showErrors={showErrors}
                disabled={busy}
              />
            </>
          ) : null}
        </fieldset>
      ) : null}
      {check.kind === "llm" ? (
        <fieldset className="check-card nested" aria-label={`Check ${index + 1} model config`}>
          <legend>Model check (LLM)</legend>
          <TextAreaField
            label="Prompt (plain text)"
            path={`${prefix}.llm.prompt`}
            value={check.llm.prompt}
            onChange={(value) => setLLM({ prompt: value })}
            testId={TEST_IDS.policyEditLLMPrompt}
            issues={issues}
            showErrors={showErrors}
            disabled={busy}
            rows={6}
            mono
            hint="Exact instruction text; valid UTF-8, no NUL, at most 16 KiB; all prompts together at most 256 KiB."
          />
          <TextField
            label="Model ref"
            path={`${prefix}.llm.model`}
            value={check.llm.model}
            onChange={(value) => setLLM({ model: value })}
            testId={TEST_IDS.policyEditLLMModel}
            issues={issues}
            showErrors={showErrors}
            disabled={busy}
            mono
            hint="A model endpoint ref defined in the Models section."
          />
          <div className="form-grid">
            <TextField
              label="Max input bytes (1–4194304)"
              path={`${prefix}.llm.max_input_bytes`}
              value={check.llm.max_input_bytes}
              onChange={(value) => setLLM({ max_input_bytes: value })}
              testId={TEST_IDS.policyEditLLMMaxInputBytes}
              issues={issues}
              showErrors={showErrors}
              disabled={busy}
              inputMode="numeric"
            />
            <TextField
              label="Max output tokens (1–endpoint limit)"
              path={`${prefix}.llm.max_output_tokens`}
              value={check.llm.max_output_tokens}
              onChange={(value) => setLLM({ max_output_tokens: value })}
              testId={TEST_IDS.policyEditLLMMaxOutputTokens}
              issues={issues}
              showErrors={showErrors}
              disabled={busy}
              inputMode="numeric"
            />
            <TextField
              label="Max cost micros (1–1000000000)"
              path={`${prefix}.llm.max_cost_micros`}
              value={check.llm.max_cost_micros}
              onChange={(value) => setLLM({ max_cost_micros: value })}
              testId={TEST_IDS.policyEditLLMMaxCostMicros}
              issues={issues}
              showErrors={showErrors}
              disabled={busy}
              inputMode="numeric"
            />
            <TextField
              label="Timeout seconds (1–120)"
              path={`${prefix}.llm.timeout_seconds`}
              value={check.llm.timeout_seconds}
              onChange={(value) => setLLM({ timeout_seconds: value })}
              testId={TEST_IDS.policyEditLLMTimeoutSeconds}
              issues={issues}
              showErrors={showErrors}
              disabled={busy}
              inputMode="numeric"
            />
            <TextField
              label="Rate limit runs (1–1000)"
              path={`${prefix}.llm.rate_limit.runs`}
              value={check.llm.rate_limit.runs}
              onChange={(value) =>
                setLLM({ rate_limit: { ...check.llm.rate_limit, runs: value } })
              }
              testId={TEST_IDS.policyEditLLMRateRuns}
              issues={issues}
              showErrors={showErrors}
              disabled={busy}
              inputMode="numeric"
            />
            <TextField
              label="Rate limit window seconds (1–604800)"
              path={`${prefix}.llm.rate_limit.window_seconds`}
              value={check.llm.rate_limit.window_seconds}
              onChange={(value) =>
                setLLM({ rate_limit: { ...check.llm.rate_limit, window_seconds: value } })
              }
              testId={TEST_IDS.policyEditLLMRateWindowSeconds}
              issues={issues}
              showErrors={showErrors}
              disabled={busy}
              inputMode="numeric"
            />
            <TextField
              label="Spend cap micros (1–1000000000000)"
              path={`${prefix}.llm.spend_cap.micros`}
              value={check.llm.spend_cap.micros}
              onChange={(value) =>
                setLLM({ spend_cap: { ...check.llm.spend_cap, micros: value } })
              }
              testId={TEST_IDS.policyEditLLMSpendMicros}
              issues={issues}
              showErrors={showErrors}
              disabled={busy}
              inputMode="numeric"
            />
            <TextField
              label="Spend cap window seconds (1–2592000)"
              path={`${prefix}.llm.spend_cap.window_seconds`}
              value={check.llm.spend_cap.window_seconds}
              onChange={(value) =>
                setLLM({ spend_cap: { ...check.llm.spend_cap, window_seconds: value } })
              }
              testId={TEST_IDS.policyEditLLMSpendWindowSeconds}
              issues={issues}
              showErrors={showErrors}
              disabled={busy}
              inputMode="numeric"
            />
          </div>
          <CheckboxField
            label="Allow Anthropic server-side fallback"
            path={`${prefix}.llm.fallback`}
            checked={check.llm.fallback}
            onChange={(checked) => setLLM({ fallback: checked })}
            testId={TEST_IDS.policyEditLLMFallback}
            issues={issues}
            showErrors={showErrors}
            disabled={busy}
            hint="Only supported by anthropic endpoints; refused for openai-compatible."
          />
        </fieldset>
      ) : null}
    </fieldset>
  );
}

function ModelEditor({
  index,
  model,
  form,
  issues,
  showErrors,
  busy,
  onChange,
}: {
  index: number;
  model: PolicyFormModel;
  form: PolicyFormState;
  issues: PolicyIssue[];
  showErrors: boolean;
  busy: boolean;
  onChange?: (form: PolicyFormState) => void;
}) {
  const prefix = `models.${model.ref}`;
  const setModel = (patch: Partial<PolicyFormModel>) =>
    onChange?.(withModel(form, index, patch));
  const setPrice = (patch: Partial<PolicyFormModel["price"]>) =>
    setModel({ price: { ...model.price, ...patch } });
  const setLimits = (patch: Partial<PolicyFormModel["limits"]>) =>
    setModel({ limits: { ...model.limits, ...patch } });
  const setCapability = (patch: Partial<PolicyFormModel["capability"]>) =>
    setModel({ capability: { ...model.capability, ...patch } });
  return (
    <fieldset
      className="check-card"
      data-testid={TEST_IDS.policyEditModel}
      aria-label={`Model endpoint ${index + 1}`}
    >
      <div className="check-card-heading">
        <h4>Model endpoint {index + 1}</h4>
        <button
          type="button"
          className="button-secondary"
          data-testid={TEST_IDS.policyEditRemoveModel}
          aria-label={`Remove model endpoint ${index + 1}`}
          onClick={() => onChange?.(removeModel(form, index))}
          disabled={busy}
        >
          Remove model
        </button>
      </div>
      <div className="form-grid">
        <TextField
          label="Model ref (map key)"
          path={`${prefix}.ref`}
          value={model.ref}
          onChange={(value) => setModel({ ref: value })}
          testId={TEST_IDS.policyEditModelRef}
          issues={issues}
          showErrors={showErrors}
          disabled={busy}
          mono
          hint="Lowercase letters, digits and hyphens; starts with a letter or digit; max 63 characters."
        />
        <SelectField
          label="Provider"
          path={`${prefix}.provider`}
          value={model.provider}
          options={[
            { value: "openai-compatible", label: "openai-compatible" },
            { value: "anthropic", label: "anthropic" },
          ]}
          onChange={(value) =>
            setModel({
              provider: value === "anthropic" ? "anthropic" : "openai-compatible",
            })
          }
          testId={TEST_IDS.policyEditModelProvider}
          issues={issues}
          showErrors={showErrors}
          disabled={busy}
        />
      </div>
      <TextField
        label="Provider model id"
        path={`${prefix}.model`}
        value={model.model}
        onChange={(value) => setModel({ model: value })}
        testId={TEST_IDS.policyEditModelName}
        issues={issues}
        showErrors={showErrors}
        disabled={busy}
        mono
        hint="Starts with a letter or digit; letters, digits, '.', '_', ':', '-', '/'; max 128 characters."
      />
      <TextField
        label="Base URL"
        path={`${prefix}.base_url`}
        value={model.base_url}
        onChange={(value) => setModel({ base_url: value })}
        testId={TEST_IDS.policyEditModelBaseUrl}
        issues={issues}
        showErrors={showErrors}
        disabled={busy}
        mono
        hint="HTTPS, or loopback HTTP only; no userinfo, query, fragment, backslash, metadata/link-local/unspecified host or dot segments."
      />
      <TextField
        label="Worker key name (never the secret value)"
        path={`${prefix}.key_name`}
        value={model.key_name}
        onChange={(value) => setModel({ key_name: value })}
        testId={TEST_IDS.policyEditModelKeyName}
        issues={issues}
        showErrors={showErrors}
        disabled={busy}
        mono
        hint="Lowercase letters, digits and underscores; starts with a letter; max 64 characters."
      />
      <div className="form-grid">
        <TextField
          label="Price input micros per million tokens (0–1000000000)"
          path={`${prefix}.price.input_micros_per_mtok`}
          value={model.price.input_micros_per_mtok}
          onChange={(value) => setPrice({ input_micros_per_mtok: value })}
          testId={TEST_IDS.policyEditModelPriceInput}
          issues={issues}
          showErrors={showErrors}
          disabled={busy}
          inputMode="numeric"
        />
        <TextField
          label="Price output micros per million tokens (0–1000000000)"
          path={`${prefix}.price.output_micros_per_mtok`}
          value={model.price.output_micros_per_mtok}
          onChange={(value) => setPrice({ output_micros_per_mtok: value })}
          testId={TEST_IDS.policyEditModelPriceOutput}
          issues={issues}
          showErrors={showErrors}
          disabled={busy}
          inputMode="numeric"
        />
        <TextField
          label="Context tokens limit (1–10000000)"
          path={`${prefix}.limits.context_tokens`}
          value={model.limits.context_tokens}
          onChange={(value) => setLimits({ context_tokens: value })}
          testId={TEST_IDS.policyEditModelContextTokens}
          issues={issues}
          showErrors={showErrors}
          disabled={busy}
          inputMode="numeric"
        />
        <TextField
          label="Max output tokens limit (1–1000000)"
          path={`${prefix}.limits.max_output_tokens`}
          value={model.limits.max_output_tokens}
          onChange={(value) => setLimits({ max_output_tokens: value })}
          testId={TEST_IDS.policyEditModelMaxOutputTokens}
          issues={issues}
          showErrors={showErrors}
          disabled={busy}
          inputMode="numeric"
        />
        <TextField
          label="Capability v (must be 1)"
          path={`${prefix}.capability.v`}
          value={model.capability.v}
          onChange={(value) => setCapability({ v: value })}
          testId={TEST_IDS.policyEditModelCapabilityV}
          issues={issues}
          showErrors={showErrors}
          disabled={busy}
          inputMode="numeric"
        />
        <TextField
          label="Structured output tier (1–3)"
          path={`${prefix}.capability.structured_output_tier`}
          value={model.capability.structured_output_tier}
          onChange={(value) => setCapability({ structured_output_tier: value })}
          testId={TEST_IDS.policyEditModelStructuredOutputTier}
          issues={issues}
          showErrors={showErrors}
          disabled={busy}
          inputMode="numeric"
        />
        <SelectField
          label="Refusals contract"
          path={`${prefix}.capability.refusals`}
          value={model.capability.refusals}
          options={[{ value: "error", label: "error" }]}
          onChange={() => undefined}
          testId={TEST_IDS.policyEditModelRefusals}
          issues={issues}
          showErrors={showErrors}
          disabled={busy}
        />
      </div>
      <CheckboxField
        label="Reasoning output uses think tags"
        path={`${prefix}.capability.reasoning_output.think_tags`}
        checked={model.capability.reasoning_output.think_tags}
        onChange={(checked) =>
          setCapability({
            reasoning_output: {
              ...model.capability.reasoning_output,
              think_tags: checked,
            },
          })
        }
        testId={TEST_IDS.policyEditModelThinkTags}
        issues={issues}
        showErrors={showErrors}
        disabled={busy}
      />
      <CheckboxField
        label="Reasoning output uses reasoning content"
        path={`${prefix}.capability.reasoning_output.reasoning_content`}
        checked={model.capability.reasoning_output.reasoning_content}
        onChange={(checked) =>
          setCapability({
            reasoning_output: {
              ...model.capability.reasoning_output,
              reasoning_content: checked,
            },
          })
        }
        testId={TEST_IDS.policyEditModelReasoningContent}
        issues={issues}
        showErrors={showErrors}
        disabled={busy}
      />
    </fieldset>
  );
}

/**
 * The exact ids behind a picker. They stay out of the way while the picker
 * works, open when they hold a mistake, and stand alone when it has no people.
 */
function RawIds({
  roster,
  hasErrors,
  children,
}: {
  roster: PolicyEditRoster | null | undefined;
  hasErrors: boolean;
  children: ReactNode;
}) {
  if (roster === null) {
    return (
      <>
        <p className="hint">The People list didn&apos;t load, so enter person ids here.</p>
        {children}
      </>
    );
  }
  return (
    <>
      {roster === undefined ? <p className="hint">Loading people…</p> : null}
      <Details summary="Person ids" className="raw-ids" defaultOpen={hasErrors}>
        {children}
      </Details>
    </>
  );
}

export function PolicyEditScreen({
  view,
  form,
  issues,
  showErrors,
  busy,
  error,
  stale,
  canSubmit,
  onChange,
  onSubmit,
  onReload,
  roster,
  now = Date.now(),
}: PolicyEditScreenProps) {
  const setAdmins = (admins: string) => {
    if (form) {
      onChange?.({ ...form, governance: { ...form.governance, admins } });
    }
  };
  const setApprovers = (approvers: string) => {
    if (form) {
      onChange?.({ ...form, release: { ...form.release, approvers } });
    }
  };
  return (
    <section
      className="screen policy-edit-screen"
      data-testid={screenTestId(TEST_IDS.policyEdit, view.kind === "loaded" || view.kind === "empty")}
      aria-labelledby="policy-edit-title"
    >
      <div className="screen-heading">
        <div>
          <h2 id="policy-edit-title">Edit rules</h2>
          <p>
            Changes are submitted as a policy.change proposal and take effect only after admin-quorum
            approval with fresh keys. Nothing is changed directly.
          </p>
        </div>
        {view.kind === "loaded" ? (
          <button
            type="button"
            className="button-secondary"
            data-testid={TEST_IDS.policyEditReloadButton}
            onClick={onReload}
            disabled={busy}
          >
            Reload policy
          </button>
        ) : null}
      </div>

      {view.kind === "loading" ? (
        <p className="status-text" role="status" data-testid={TEST_IDS.policyEditLoading}>
          Loading the rules editor…
        </p>
      ) : null}
      {view.kind === "error" ? <ProblemBanner message={view.message} /> : null}
      {view.kind === "empty" ? (
        <div className="empty-state" data-testid={TEST_IDS.policyEditEmpty}>
          No rules have been recorded for this organization yet, so there is nothing to edit.{" "}
          <Link to="/policy">Back to Rules</Link>
        </div>
      ) : null}

      {view.kind === "loaded" && form ? (
        <>
          {stale ? (
            <div className="warning-banner" role="alert" data-testid={TEST_IDS.policyEditStale}>
              {stale.message}
            </div>
          ) : null}
          <ProblemBanner message={error} />
          {showErrors && issues.length > 0 ? (
            <div
              className="problem-banner"
              role="alert"
              data-testid={TEST_IDS.policyEditErrorSummary}
            >
              <p>
                {`Fix ${issues.length} validation issue${issues.length === 1 ? "" : "s"} before submitting. Nothing was sent to the server.`}
              </p>
              <ul className="plain-list">
                {issues.map((issue, index) => (
                  <li className="mono break-all" key={`${issue.path}-${index}`}>
                    {issue.path}: {issue.message}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          <form
            data-testid={TEST_IDS.policyEditForm}
            onSubmit={(event) => {
              event.preventDefault();
              onSubmit?.();
            }}
            noValidate
          >
            <section
              className="detail-section"
              data-testid={TEST_IDS.policyEditChecks}
              aria-labelledby="policy-edit-checks-title"
            >
              <h3 id="policy-edit-checks-title">Checks</h3>
              <p className="hint">
                Required and advisory checks with weights and optional per-class weight overrides.
                Blank class weights inherit the check weight. LLM checks reference a model endpoint
                by ref.
              </p>
              <FieldErrors
                path="checks"
                issues={showErrors ? issuesAt(issues, "checks") : []}
              />
              {form.checks.map((check, index) => (
                <CheckEditor
                  key={index}
                  index={index}
                  check={check}
                  form={form}
                  issues={issues}
                  showErrors={showErrors}
                  busy={busy}
                  onChange={onChange}
                />
              ))}
              <button
                type="button"
                className="button-secondary"
                data-testid={TEST_IDS.policyEditAddCheck}
                onClick={() => onChange?.(addCheck(form))}
                disabled={busy}
              >
                Add check
              </button>
            </section>

            <section
              className="detail-section"
              data-testid={TEST_IDS.policyEditModels}
              aria-labelledby="policy-edit-models-title"
            >
              <h3 id="policy-edit-models-title">Model endpoints</h3>
              <p className="hint">
                Worker key names only — never enter a secret key value here. Leaving this list
                empty omits models from the policy.
              </p>
              <FieldErrors
                path="models"
                issues={showErrors ? issuesAt(issues, "models") : []}
              />
              {form.models.map((model, index) => (
                <ModelEditor
                  key={index}
                  index={index}
                  model={model}
                  form={form}
                  issues={issues}
                  showErrors={showErrors}
                  busy={busy}
                  onChange={onChange}
                />
              ))}
              <button
                type="button"
                className="button-secondary"
                data-testid={TEST_IDS.policyEditAddModel}
                onClick={() => onChange?.(addModel(form))}
                disabled={busy}
              >
                Add model endpoint
              </button>
            </section>

            <section
              className="detail-section"
              data-testid={TEST_IDS.policyEditThresholds}
              aria-labelledby="policy-edit-thresholds-title"
            >
              <h3 id="policy-edit-thresholds-title">Thresholds</h3>
              <p className="hint">
                Hold and pass thresholds must be between 1 and the total required weight for the
                class (required checks only, honoring class weights).
              </p>
              <div className="form-grid">
                <TextField
                  label="Ordinary hold"
                  path="thresholds.ordinary.hold"
                  value={form.thresholds.ordinary.hold}
                  onChange={(value) =>
                    onChange?.(withThreshold(form, "ordinary", { hold: value }))
                  }
                  testId={TEST_IDS.policyEditThresholdOrdinaryHold}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  inputMode="numeric"
                />
                <TextField
                  label="Ordinary pass"
                  path="thresholds.ordinary.pass"
                  value={form.thresholds.ordinary.pass}
                  onChange={(value) =>
                    onChange?.(withThreshold(form, "ordinary", { pass: value }))
                  }
                  testId={TEST_IDS.policyEditThresholdOrdinaryPass}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  inputMode="numeric"
                />
                <TextField
                  label="Sensitive hold"
                  path="thresholds.sensitive.hold"
                  value={form.thresholds.sensitive.hold}
                  onChange={(value) =>
                    onChange?.(withThreshold(form, "sensitive", { hold: value }))
                  }
                  testId={TEST_IDS.policyEditThresholdSensitiveHold}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  inputMode="numeric"
                />
                <TextField
                  label="Sensitive pass"
                  path="thresholds.sensitive.pass"
                  value={form.thresholds.sensitive.pass}
                  onChange={(value) =>
                    onChange?.(withThreshold(form, "sensitive", { pass: value }))
                  }
                  testId={TEST_IDS.policyEditThresholdSensitivePass}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  inputMode="numeric"
                />
                <TextField
                  label="Privileged hold"
                  path="thresholds.privileged.hold"
                  value={form.thresholds.privileged.hold}
                  onChange={(value) =>
                    onChange?.(withThreshold(form, "privileged", { hold: value }))
                  }
                  testId={TEST_IDS.policyEditThresholdPrivilegedHold}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  inputMode="numeric"
                />
                <TextField
                  label="Privileged pass"
                  path="thresholds.privileged.pass"
                  value={form.thresholds.privileged.pass}
                  onChange={(value) =>
                    onChange?.(withThreshold(form, "privileged", { pass: value }))
                  }
                  testId={TEST_IDS.policyEditThresholdPrivilegedPass}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  inputMode="numeric"
                />
              </div>
            </section>

            <section
              className="detail-section"
              data-testid={TEST_IDS.policyEditClassPaths}
              aria-labelledby="policy-edit-class-paths-title"
            >
              <h3 id="policy-edit-class-paths-title">Class paths</h3>
              <p className="hint">
                One root-anchored, lowercase, normalized path prefix per line (no leading slash, dot
                or empty segments, backslash or percent). Ordinary is the absence of a match.
              </p>
              <TextAreaField
                label="Sensitive class paths (one per line)"
                path="class_paths.sensitive"
                value={form.class_paths.sensitive}
                onChange={(value) =>
                  onChange?.({ ...form, class_paths: { ...form.class_paths, sensitive: value } })
                }
                testId={TEST_IDS.policyEditClassPathsSensitive}
                issues={issues}
                showErrors={showErrors}
                disabled={busy}
                mono
              />
              <TextAreaField
                label="Privileged class paths (one per line)"
                path="class_paths.privileged"
                value={form.class_paths.privileged}
                onChange={(value) =>
                  onChange?.({ ...form, class_paths: { ...form.class_paths, privileged: value } })
                }
                testId={TEST_IDS.policyEditClassPathsPrivileged}
                issues={issues}
                showErrors={showErrors}
                disabled={busy}
                mono
              />
            </section>

            <section
              className="detail-section"
              data-testid={TEST_IDS.policyEditRepos}
              aria-labelledby="policy-edit-repos-title"
            >
              <h3 id="policy-edit-repos-title">Repositories</h3>
              <TextAreaField
                label="Gated repositories (owner/name, one per line)"
                path="repos"
                value={form.repos}
                onChange={(value) => onChange?.({ ...form, repos: value })}
                testId={TEST_IDS.policyEditReposText}
                issues={issues}
                showErrors={showErrors}
                disabled={busy}
                mono
                hint="Duplicates are rejected case-insensitively; leave empty to omit the repo list."
              />
            </section>

            <section
              className="detail-section"
              data-testid={TEST_IDS.policyEditGovernance}
              aria-labelledby="policy-edit-governance-title"
            >
              <h3 id="policy-edit-governance-title">Governance</h3>
              <p className="hint">
                Leave a field blank to omit it and use the default; enter 0 explicitly to send 0.
                Omitted admin_quorum or 0 means all effective admins.
              </p>
              {roster ? (
                <PersonPicker
                  legend="Admins who approve changes"
                  hint="Tick nobody to let every Admin approve. Only people with the Admin role are listed."
                  people={roster.people}
                  keys={roster.keys}
                  release={view.base.policy.release}
                  now={now}
                  selected={parseLines(form.governance.admins)}
                  loaded={view.base.policy.governance?.admins ?? []}
                  adminsOnly
                  disabled={busy}
                  testId={TEST_IDS.policyEditAdminsPicker}
                  onChange={(ids) => setAdmins(ids.join("\n"))}
                />
              ) : null}
              <RawIds roster={roster} hasErrors={showErrors && issuesAt(issues, "governance.admins").length > 0}>
                <TextAreaField
                  label="Admins (person ids, one per line; blank uses people with the admin role)"
                  path="governance.admins"
                  value={form.governance.admins}
                  onChange={setAdmins}
                  testId={TEST_IDS.policyEditGovernanceAdmins}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  mono
                  hint="Raw person ids (per_…), sorted and de-duplicated on submit."
                />
              </RawIds>
              <div className="form-grid">
                <TextField
                  label="Admin quorum"
                  path="governance.admin_quorum"
                  value={form.governance.admin_quorum}
                  onChange={(value) =>
                    onChange?.({
                      ...form,
                      governance: { ...form.governance, admin_quorum: value },
                    })
                  }
                  testId={TEST_IDS.policyEditGovernanceAdminQuorum}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  placeholder="Use default (0 — all effective admins)"
                  hint="The person who starts a change counts towards this number. Set 2 to always need a second person."
                  inputMode="numeric"
                />
                <TextField
                  label="Enrollment delay seconds"
                  path="governance.enrollment_delay_seconds"
                  value={form.governance.enrollment_delay_seconds}
                  onChange={(value) =>
                    onChange?.({
                      ...form,
                      governance: { ...form.governance, enrollment_delay_seconds: value },
                    })
                  }
                  testId={TEST_IDS.policyEditGovernanceEnrollmentDelay}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  placeholder="Use default (86400s / 24h)"
                  inputMode="numeric"
                />
                <TextField
                  label="Change delay seconds"
                  path="governance.change_delay_seconds"
                  value={form.governance.change_delay_seconds}
                  onChange={(value) =>
                    onChange?.({
                      ...form,
                      governance: { ...form.governance, change_delay_seconds: value },
                    })
                  }
                  testId={TEST_IDS.policyEditGovernanceChangeDelay}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  placeholder="Use default (0s / no delay)"
                  inputMode="numeric"
                />
                <TextField
                  label="Approval rounds to add someone"
                  path="governance.person_add_rounds"
                  value={form.governance.person_add_rounds}
                  onChange={(value) =>
                    onChange?.({
                      ...form,
                      governance: { ...form.governance, person_add_rounds: value },
                    })
                  }
                  testId={TEST_IDS.policyEditGovernancePersonAddRounds}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  placeholder="Use default (1 round; 2 adds key.enroll)"
                  inputMode="numeric"
                  hint="1 (default) covers the person, roles and one first-key invite in one approval round; 2 requires a separate key.enroll approval. Values other than 1 or 2 are refused."
                />
              </div>
            </section>

            <section
              className="detail-section"
              data-testid={TEST_IDS.policyEditRelease}
              aria-labelledby="policy-edit-release-title"
            >
              <h3 id="policy-edit-release-title">Release rules</h3>
              <div className="form-grid">
                <TextField
                  label="Required people"
                  path="release.required"
                  value={form.release.required}
                  onChange={(value) =>
                    onChange?.({ ...form, release: { ...form.release, required: value } })
                  }
                  testId={TEST_IDS.policyEditReleaseRequired}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  inputMode="numeric"
                />
                <TextField
                  label="Release request TTL seconds"
                  path="release.request_ttl_seconds"
                  value={form.release.request_ttl_seconds}
                  onChange={(value) =>
                    onChange?.({
                      ...form,
                      release: { ...form.release, request_ttl_seconds: value },
                    })
                  }
                  testId={TEST_IDS.policyEditReleaseRequestTtl}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  placeholder="Use default (3600s / 1h)"
                  hint="Leave blank (or 0) for the 3600s default; otherwise 1–604800 seconds (7 days)."
                  inputMode="numeric"
                />
              </div>
              {roster ? (
                <PersonPicker
                  legend="People who can release"
                  hint="Someone without a usable key can be ticked, but can't release until they have one."
                  people={roster.people}
                  keys={roster.keys}
                  release={view.base.policy.release}
                  now={now}
                  selected={parseLines(form.release.approvers)}
                  loaded={view.base.policy.release.approvers}
                  disabled={busy}
                  testId={TEST_IDS.policyEditApproversPicker}
                  onChange={(ids) => setApprovers(ids.join("\n"))}
                />
              ) : null}
              <RawIds roster={roster} hasErrors={showErrors && issuesAt(issues, "release.approvers").length > 0}>
                <TextAreaField
                  label="Approvers (person ids, one per line)"
                  path="release.approvers"
                  value={form.release.approvers}
                  onChange={setApprovers}
                  testId={TEST_IDS.policyEditReleaseApprovers}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                  mono
                  hint="Raw person ids; order preserved; duplicates are rejected."
                />
              </RawIds>
              <div className="form-grid">
                <CheckboxField
                  label="Allow PR authors, pushers and approvers to release their own PR"
                  path="release.allow_initiators"
                  checked={form.release.allow_initiators}
                  onChange={(checked) =>
                    onChange?.({
                      ...form,
                      release: { ...form.release, allow_initiators: checked },
                    })
                  }
                  testId={TEST_IDS.policyEditReleaseAllowInitiators}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                />
                <CheckboxField
                  label="Allow synced passkeys"
                  path="release.allow_synced_passkeys"
                  checked={form.release.allow_synced_passkeys}
                  onChange={(checked) =>
                    onChange?.({
                      ...form,
                      release: { ...form.release, allow_synced_passkeys: checked },
                    })
                  }
                  testId={TEST_IDS.policyEditReleaseAllowSyncedPasskeys}
                  issues={issues}
                  showErrors={showErrors}
                  disabled={busy}
                />
              </div>
              <TextAreaField
                label="AAGUID allowlist (one per line; blank means no allowlist)"
                path="release.aaguids"
                value={form.release.aaguids}
                onChange={(value) =>
                  onChange?.({ ...form, release: { ...form.release, aaguids: value } })
                }
                testId={TEST_IDS.policyEditReleaseAaguids}
                issues={issues}
                showErrors={showErrors}
                disabled={busy}
                mono
                hint="Exact 32-lowercase-hex credential AAGUIDs; blank keeps the base policy's empty form (null or [])."
              />
            </section>

            <div className="form-actions">
              <button
                type="submit"
                className="button-primary"
                data-testid={TEST_IDS.policyEditSubmitButton}
                disabled={!canSubmit || busy}
              >
                {busy ? "Submitting proposal…" : "Create policy change proposal"}
              </button>
              <p className="hint">
                Submitting creates a policy.change proposal for admin-quorum approval with fresh
                keys (plus any change delay); it does not apply the policy. The person who starts a
                change counts towards the admin quorum, so the quorum decides how many people must
                sign. The server validates the policy again and stays authoritative.
              </p>
            </div>
          </form>

          <TechnicalDetails>
            <FieldList
              fields={[
                {
                  label: "Based on fingerprint",
                  value: view.base.policy_hash,
                  mono: true,
                  testId: TEST_IDS.policyEditBaseHash,
                },
                {
                  label: "Based on version",
                  value: String(view.base.policy_seq),
                  mono: true,
                  testId: TEST_IDS.policyEditBaseSeq,
                },
              ]}
            />
          </TechnicalDetails>
        </>
      ) : null}
    </section>
  );
}

export interface PolicyEditPageProps {
  client: ApiClient;
  onUnauthorized: () => void;
  navigate: (path: string) => void;
}

export function PolicyEditPage({ client, onUnauthorized, navigate }: PolicyEditPageProps) {
  const [view, setView] = useState<PolicyEditLoadState>({ kind: "loading" });
  const [form, setForm] = useState<PolicyFormState | null>(null);
  const [showErrors, setShowErrors] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [stale, setStale] = useState<StaleNotice | null>(null);
  const [roster, setRoster] = useState<PolicyEditRoster | null | undefined>(undefined);
  const rosterSeq = useRef(0);

  // People and keys only label the pickers; the editor never waits for them.
  const loadRoster = useCallback(async () => {
    const seq = ++rosterSeq.current;
    setRoster(undefined);
    const [people, keys] = await Promise.allSettled([loadPeople(client), loadKeys(client)]);
    if (seq !== rosterSeq.current) {
      return;
    }
    setRoster(
      people.status === "fulfilled"
        ? { people: people.value, keys: keys.status === "fulfilled" ? keys.value : null }
        : null,
    );
  }, [client]);

  const load = useCallback(async () => {
    void loadRoster();
    setView({ kind: "loading" });
    setForm(null);
    setShowErrors(false);
    setError(null);
    setStale(null);
    try {
      const loaded = await loadPolicy(client);
      if (!loaded) {
        setView({ kind: "empty" });
        return;
      }
      setForm(policyToForm(loaded.policy));
      setView({ kind: "loaded", base: loaded });
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setView({ kind: "error", message: errorMessage(err) });
    }
  }, [client, onUnauthorized, loadRoster]);

  useEffect(() => {
    void load();
  }, [load]);

  const validation = useMemo(() => (form ? validatePolicyForm(form) : null), [form]);
  const issues = validation?.issues ?? [];
  const candidate = validation?.policy ?? null;
  const changed =
    view.kind === "loaded" && form
      ? candidate === null || !policyDocumentsEqual(candidate, view.base.policy)
      : false;
  const canSubmit = view.kind === "loaded" && form !== null && !busy && changed;

  const onReload = useCallback(() => {
    if (busy) {
      return;
    }
    void load();
  }, [busy, load]);

  const onSubmit = useCallback(async () => {
    if (busy || view.kind !== "loaded" || !form) {
      return;
    }
    const result = validatePolicyForm(form);
    if (!result.policy || result.issues.length > 0) {
      setShowErrors(true);
      setError(null);
      setStale(null);
      return;
    }
    if (policyDocumentsEqual(result.policy, view.base.policy)) {
      setError("No changes to submit.");
      return;
    }
    setBusy(true);
    setError(null);
    setStale(null);
    try {
      const outcome = await submitPolicyChange(result.policy, view.base, { client, navigate });
      if (outcome.kind === "unauthorized") {
        onUnauthorized();
      } else if (outcome.kind === "stale") {
        setStale({ message: stalePolicyMessage(view.base, outcome.fresh) });
      } else if (outcome.kind === "failed") {
        if (outcome.failure === "invalid-state" || outcome.failure === "conflict") {
          setStale({ message: describePolicySubmitFailure(outcome.failure, outcome.message) });
        } else {
          setError(describePolicySubmitFailure(outcome.failure, outcome.message));
        }
      }
    } finally {
      setBusy(false);
    }
  }, [busy, view, form, client, navigate, onUnauthorized]);

  return (
    <PolicyEditScreen
      view={view}
      form={form}
      issues={issues}
      showErrors={showErrors}
      busy={busy}
      error={error}
      stale={stale}
      canSubmit={canSubmit}
      roster={roster}
      onChange={(next) => {
        setForm(next);
        setError(null);
      }}
      onSubmit={() => void onSubmit()}
      onReload={onReload}
    />
  );
}
