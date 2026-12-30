# Model checks: adapters, capability probe, policy, runner and caps

This document defines the contracts implemented by PR 1, PR 2 and PR 3 of #90
on top of the `internal/models` seam from #71 PR 3: the
OpenAI-compatible and Anthropic adapters, shared transport safety and key
handling, the `mc models probe` capability probe and `model-profile-v1`
document, the scripted fake model server (`fakemodel-script-v1`), the policy
model/LLM configuration, the production first-check prompt, the shared
`verdict-v1` and `llm-run-output-v1` contracts, the model runner and
checkrun/flow wiring, rate/spend caps, worker SOPS key loading, the `mc dev`
fake model/worker secret, eval real-mode integration over the shared adapters
and tiers, and the `m3-seeded-evidence-v1` evidence schema. It also folds the
#94 hardening notes and the #101 follow-up hardening (12-case trusted-reference
evidence validation and distinct fail-closed `invalid_usage` classification).

PR 1 did not change policy, engine, flow, check-runner, API/OpenAPI, DB,
event, UI, MCP or signer behavior. PR 2 added the optional additive policy
model/LLM fields and the runtime wiring described below without a migration,
new event type, API path, signer change or UI screen. PR 3 integrates eval's
real-model runner with the merged shared adapters/tiers and shared
`internal/llmcheck`, ships the production-prompt offline config and evidence
schema/validator, and documents the live-run procedure; PR 3 live tunes the
first-check prompt and commits the sanitized S-90-5 evidence
(the current file is `evals/reports/m3-seeded-2026-12-30.json`: `glm-5.3-flash` and
`mimo-v2.6-flash`, both 12/12 uncapped), so M3 is Done and #90 closes.

`internal/models` is worker/CLI-only and must not import `internal/secrets`,
`internal/secrets/sopsage`, `internal/github`, `internal/signer`,
`internal/ingest`, `internal/engine` or `internal/eval`. It never reads root
environment variables. The signer, engine, serve and ingest paths never import
it. `cmd/mc` alone loads SOPS and supplies a `KeySource`; the worker links
`internal/checks/modelcheck` and `internal/flow/checkrun` links no SOPS, GitHub,
signer or ingest code. `internal/llmcheck` is pure (no I/O, HTTP, DB, models or
engine imports) and is shared by `internal/eval` and `internal/checks/modelcheck`.

## Policy model and LLM configuration (PR 2)

`engine.Policy` and `engine.Check` extend additively. Every new field is
`omitempty` (or a pointer/map omitted when nil/empty), so existing rule-only
policies serialize to identical JCS bytes and hashes; `DefaultPolicy`,
`M1Policy`, bootstrap seeding and signer `Decide` behavior are unchanged.

```go
type CheckKind string // "" / "rule" = rule; "llm" = model check

type Check struct {
    ID           string              `json:"id"`
    Mode         CheckMode           `json:"mode"`
    Weight       int                 `json:"weight"`
    ClassWeights map[ChangeClass]int `json:"class_weights"`
    Kind         CheckKind           `json:"kind,omitempty"`
    Rule         *RuleCheck          `json:"rule,omitempty"` // #206: rule type + sorted classes
    LLM          *LLMCheck           `json:"llm,omitempty"`
}

type LLMCheck struct {
    Prompt          string    `json:"prompt"`           // exact instruction text; valid UTF-8, no NUL
    Model           string    `json:"model"`            // key in Policy.Models
    MaxInputBytes   int64     `json:"max_input_bytes"`  // diff + base files + PR text + prompt bytes cap
    MaxOutputTokens int       `json:"max_output_tokens"`
    MaxCostMicros   int64     `json:"max_cost_micros"`  // hard per-run cap across all attempts
    TimeoutSeconds  int       `json:"timeout_seconds"`
    RateLimit       RateLimit `json:"rate_limit"`       // {runs, window_seconds} per (repo, PR, check)
    SpendCap        SpendCap  `json:"spend_cap"`        // {micros, window_seconds} per (org, check)
    Fallback        bool      `json:"fallback,omitempty"` // Anthropic server-side fallback only
}

type Policy struct {
    // existing fields ...
    Models map[string]ModelEndpoint `json:"models,omitempty"`
}

type ModelEndpoint struct {
    Provider   string            `json:"provider"`   // openai-compatible | anthropic
    Model      string            `json:"model"`      // provider model id
    BaseURL    string            `json:"base_url"`   // explicit endpoint base (including /v1 for OpenAI-compatible)
    KeyName    string            `json:"key_name"`   // worker SOPS key name; never the value
    Price      TokenPrice        `json:"price"`      // input_micros_per_mtok, output_micros_per_mtok
    Limits     ModelLimits       `json:"limits"`     // context_tokens, max_output_tokens
    Capability CapabilityProfile `json:"capability"` // model-profile-v1 capability block
}

type TokenPrice struct { InputMicrosPerMTok, OutputMicrosPerMTok int64 }
type ModelLimits struct { ContextTokens, MaxOutputTokens int64 }
type ReasoningOutput struct { ThinkTags, ReasoningContent bool }
type CapabilityProfile struct {
    V                    int             `json:"v"` // must be 1
    StructuredOutputTier int             `json:"structured_output_tier"` // 1..3
    ReasoningOutput      ReasoningOutput `json:"reasoning_output"`
    Refusals             string          `json:"refusals"` // fixed "error"
}
```

`engine.ValidatePolicy` is pure, performs no I/O and keeps the engine import
allowlist (no network packages). It validates:

- `Policy.Models`: at most 64 entries; refs match `^[a-z0-9][a-z0-9-]{0,62}$`.
- `ModelEndpoint`: provider enum; model id 1..128 bytes (first ASCII
  alphanumeric, then letters/digits/`.`/`_`/`:`/`-`, and `/` only as a
  non-empty segment separator: no leading/trailing `/` or `//`; whitespace,
  control and non-ASCII bytes are rejected; slashless ids stay valid);
  `KeyName` matches
  `^[a-z][a-z0-9_]{0,63}$`; `BaseURL` 1..1024 bytes, valid UTF-8, no
  whitespace/control, absolute `https://` (plain `http://` only for
  `localhost`, `127.0.0.0/8` or `::1`), no userinfo/query/fragment/backslash,
  non-empty host, path allowed with no dot segments, refuses link-local
  (`169.254.0.0/16`, IPv6 `fe80::/10`, IPv4-mapped `::ffff:169.254.0.0/112`),
  metadata hostnames (`metadata`, `metadata.google.internal`, `metadata.goog`)
  and unspecified/multicast literal hosts (`0.0.0.0`, `::`); price fields
  0..1,000,000,000; limits `context_tokens` 1..10,000,000 and
  `max_output_tokens` 1..1,000,000; capability `v == 1`, tier 1..3, boolean
  reasoning fields, `refusals == "error"`.
- `Check.Kind`: `""`/`"rule"` (rule, no `LLM`) or `"llm"` (`LLM != nil`).
- `LLM.Model` names an entry in `Policy.Models`.
- `Prompt`: non-empty, valid UTF-8, no NUL, at most 16 KiB; total prompt bytes
  across all checks at most 256 KiB.
- `MaxInputBytes` 1..4 MiB; `MaxOutputTokens` 1..the endpoint's
  `Limits.MaxOutputTokens`; `MaxCostMicros` 1..1,000,000,000; `TimeoutSeconds`
  1..120; `RateLimit.Runs` 1..1000 and `WindowSeconds` 1..604800;
  `SpendCap.Micros` 1..1,000,000,000,000 and `WindowSeconds` 1..2,592,000;
  `Fallback` is refused for `openai-compatible`.
- Existing check/weight/threshold validation is unchanged; thresholds are
  computed over all required checks including LLM checks.
- `Check.Rule` (#206): optional and omitted when nil; known type
  (`protected_paths`), non-empty sorted unique `sensitive`/`privileged`
  classes and at least one `class_paths` entry in the chosen classes; refused
  on an LLM check. New proposals/seeding additionally run
  `checks.ValidateNewPolicy` (path-matcher traps, runnable rule checks, 256
  class-path cap) while stored policies keep loading through `ValidatePolicy`.
  Rule checks dispatch by rule type; a legacy `ci-workflow-edits` check
  without `rule` keeps its original `.github/workflows` behavior.

The same optional shapes are mirrored additively in `api/openapi.yaml`
(`PolicyCheck.kind`/`llm`, `PolicyDocument.models`, plus
`PolicyLLMCheck`, `PolicyRateLimit`, `PolicySpendCap`, `PolicyModelEndpoint`,
`PolicyPrice`, `PolicyModelLimits`, `PolicyCapabilityProfile`,
`PolicyReasoningOutput`) and regenerated Go/TypeScript types. Policies change
only through the existing key-approved `policy.change` proposal flow and
`policy.version` event; no API path, database migration, event type, signer or
UI screen changes. The capability profile lives in
`Policy.Models.<ref>.capability` and is versioned, hashed and key-approved with
the policy; `mc models probe` never writes policy or the DB.

## Adapter seam

The seam keeps #71's `Client` interface and `Generate` method for `mc eval`
real mode compatibility. M3 callers use the `Adapter` interface:

```go
type Client interface {
    Generate(ctx context.Context, req Request) (Response, error)
}

type Adapter interface {
    Complete(ctx context.Context, req Request) (Response, error)
    Close() error
}
```

- `Generate` on `OpenAICompatible` is the legacy #71 single-attempt call: it
  does not retry, and its legacy error codes (`missing_usage`,
  `invalid_usage`, `invalid_request`, `invalid_base_url`, `invalid_api_key`,
  `canceled`, `response_too_large`) remain for compatibility. #90 PR 3 moves
  eval real mode to `Complete` with `AdapterOptions{DisableRetry: true}` so
  eval still owns its call/repair retry budget while using the shared tiers,
  reasoning stripping, transport and usage accounting; eval maps adapter
  codes to its existing report codes (`provider_error`, `timeout`,
  `missing_usage`, `invalid_usage`, `refusal`, `response_too_large`, `canceled`) plus the new
  fail-closed seam codes (`input_too_large`, `input_invalid`,
  `model_key_unavailable`, `model_config_invalid`, `model_error`), with
  `usage_missing` mapped to `missing_usage` and `invalid_usage` kept distinct
  as `invalid_usage` (both no retry, zero usage/cost).
- `Complete` is the M3 adapter call. It validates the request, selects the
  structured-output tier, strips reasoning before parsing, detects refusals,
  performs at most one bounded infrastructure retry (unless disabled) and
  returns every attempt in `Response.Attempts`. `Response.Usage` is the sum
  across attempts; per-attempt usage is in `Attempts[i].Usage` so cost can be
  rounded per attempt with the shared `CostMicros` helper. The Anthropic
  adapter's `Generate` delegates to `Complete`.

`Request` fields: `Model` (provider model id), `Prompt` (user content),
`System` (optional system text), `MaxOutputTokens` (1..1,000,000),
`StructuredOutputTier` (1..3 for `Complete`; 0 selects the legacy #71 request
shape with no `response_format` for `Generate`), `JSONSchema` (strict JSON
object, max 256 KiB, required for tier 1), `SchemaName` (default `response`),
`Timeout` (per-attempt context timeout when positive; the Anthropic adapter
uses a 10-minute default when zero so large output budgets do not fail the
SDK's local non-streaming streaming check) and `Fallback` (Anthropic only;
refused by the OpenAI-compatible adapter).

`Response` carries `Kind` (`ok`, `refusal`, `timeout`, `provider_error`),
parsed `Text` (reasoning stripped; tier-3 code fence removed; empty when the answer was cut off), `RawText`,
`ReasoningText`, `Model` (the model that actually answered), `FinishReason`,
`Refused`, `SawThinkTags`, `SawReasoningContent`, `RequestID` (optional, never
logged or put in errors), `Usage`, `Attempts` and `Text`/reasoning flags. Only
`Kind == "ok"` with caller-side strict validation can produce pass/deny/grey;
every other kind or error fails closed.

### Shared request and response bounds

- `MaxPromptBytes` = 4 MiB (`len(System) + len(Prompt)` before JSON escaping).
- `MaxRequestBytes` = 8 MiB (serialized JSON request body, caught after
  escaping). Over either limit returns `input_too_large` before any network
  call. Invalid UTF-8 prompt/system content returns `input_invalid`.
- `MaxResponseBytes` = 1 MiB, enforced in the shared transport for every
  status (success and error bodies, by `Content-Length` and streaming read).
  Over the cap returns `response_too_large`; never retried.
- JSON schema over 256 KiB, invalid JSON, non-object schema, invalid model id
  or schema name fails `model_config_invalid` before any call.

### Structured output tiers

The tier comes from the endpoint's capability profile (PR 2 policy); the
adapter sends it and output is always validated locally by the caller
regardless of tier (server schema enforcement is never trusted).

| Tier | OpenAI-compatible | Anthropic |
| --- | --- | --- |
| 1 | `response_format: {"type":"json_schema","json_schema":{"name":...,"strict":true,"schema":...}}` | `output_config.format: {"type":"json_schema","schema":...}` |
| 2 | `response_format: {"type":"json_object"}` | Not available (`model_config_invalid`); probe skips to tier 3 |
| 3 | Plain text; the whole answer must be the JSON value (see below) | Same |

No tier searches an answer for JSON, because the model may be quoting the pull
request there. After reasoning is stripped:

- A tier 3 answer that starts with three backticks and ends with three backticks
  loses both, and a `json` label (any case) after the first. Nothing else is
  removed.
- The rest goes unchanged to the caller's strict decoder, which accepts exactly
  one JSON value. Prose before or after it, a second value, a second fence or a
  value that doesn't parse makes the answer invalid. Nothing inside it is tried
  instead.
- An answer the provider cut off gives an empty `Text`, even if what arrived is
  valid JSON. That is a finish or stop reason of `length`, `max_tokens`,
  `max_output_tokens`, `model_length`, `model_context_window_exceeded`,
  `insufficient_system_resource`, `network_error`, `sensitive`, `abort` or
  `error`, in any case.

An invalid answer is thrown away, whatever verdict it held, a deny included. The
one repair retry asks again and only its answer counts: a valid pass passes. If
that answer is invalid too, the result is `invalid_output`.

### Reasoning output

One `<think>...</think>` block at the very start of the model text is stripped
before parsing. Tag matching is case-insensitive and the block ends at the first
closing tag. If it never closes, the whole text is reasoning and nothing is left
to parse. A tag anywhere else is not reasoning and stays: inside a JSON string it
is only text, and anywhere else it makes the answer invalid. `reasoning_content` (and the `reasoning` alias) from an
OpenAI-compatible message is captured as reasoning. Anthropic `thinking`
content blocks are captured as reasoning and count as
`SawReasoningContent`. `RawText` stays the original content, `ReasoningText`
holds the combined reasoning, and `Text` is what callers parse.

### Refusals

OpenAI-compatible: `finish_reason` `refusal` or `content_filter` (or any
value containing `refusal`), or a non-empty message `refusal` field, returns
`KindRefusal` with usage. Anthropic: `stop_reason == "refusal"` or a
`stop_details` refusal category returns `KindRefusal` with usage. `Complete`
returns the stable `refusal` error with the response's usage attached and
never retries or returns `ok`. Refusals never pass.

### Retries, timeouts and provider faults

`Complete` makes at most **one infrastructure retry** (two total attempts
unless `AdapterOptions.DisableRetry` is set, as the probe sets it), with
context-aware bounded exponential backoff (default base 250 ms, capped at 2 s;
test hook `Sleep`). Retryable outcomes are only:

- timeout (per-attempt context timeout or network timeout);
- network/transport error (connection failure/reset, DNS, etc.);
- HTTP 429 or HTTP 5xx.

No retry for HTTP 400/401/403/404 or other 4xx, refusals, response over
1 MiB, missing/invalid usage, configuration/input errors, request-size errors
or caller cancellation/deadline. Backoff sleep observes context cancellation.

Error classification for `Complete`:

- HTTP 401/403 -> `auth_failed` (no retry);
- HTTP 429/5xx -> `provider_fault` (retryable; final attempt returns
  `provider_fault`);
- other non-200 status -> `provider_fault` (no retry);
- timeout -> `model_timeout` (retryable; final returns `model_timeout`);
- network/transport failure -> `provider_fault` (retryable; final returns
  `provider_fault`);
- malformed 200 envelope/choices/content/reasoning types (including
  `content: null`), malformed choices type, or no choices ->
  `provider_fault` (no retry; decoded usage is still attached even when the
  envelope or choices type is malformed);
- missing or null required usage -> `usage_missing` (no retry; fail closed
  because cost cannot be computed safely); present malformed, negative or
  overflow usage -> `invalid_usage` (no retry, zero usage, fail closed);
- response over 1 MiB -> `response_too_large` (no retry);
- caller canceled -> `canceled` (no retry); caller deadline exceeded ->
  `model_timeout` (no retry after parent deadline);
- refusal -> `refusal` (no retry).

Every attempt is recorded in `Response.Attempts` with kind, usage, HTTP
status, stable error code, retryability, model, finish reason, refusal flag
and reasoning flags. Usage from failed attempts that carried usage (for
example a 5xx body or a refusal) counts toward cost/caps; this is the #94 fix
for provider-error responses with usage.

### OpenAI-compatible adapter

- Endpoint: `POST <base_url>/chat/completions`; `base_url` is the explicit
  API base including `/v1`. Non-streaming; one system message when `System`
  is set followed by one user message; no tools; no temperature/top_p
  (determinism comes from the decision key, never reroll).
- API key only in `Authorization: Bearer <key>`, never in URL/query/body,
  errors, logs or events. Environment variables such as `OPENAI_API_KEY` are
  never read.
- Usage mapping: `usage.prompt_tokens` -> `PromptTokens`,
  `usage.completion_tokens` -> `CompletionTokens`. Both are required
  non-negative integers up to 2^53. Missing/null usage or missing required
  counts is `usage_missing`; a present malformed type, float, negative or
  out-of-range count returns `invalid_usage`. Both fail closed
  without retry and carry zero usage; legacy `Generate` returns
  `missing_usage` for missing usage and `invalid_usage` for invalid usage.
- Cost is the shared integer helper in `internal/models`:
  `ceil((prompt_tokens * input_micros_per_mtok + completion_tokens *
  output_micros_per_mtok) / 1_000_000)`, with overflow checks; `mc eval` and
  adapters use the same `CostMicros` function.
- Refusal signals, reasoning, response cap and retry rules are above.

### Anthropic adapter

- Built on the pinned official `github.com/anthropics/anthropic-sdk-go`
  v1.61.0 (MIT license, no extra runtime). Constructed with
  `option.WithoutEnvironmentDefaults()` so `ANTHROPIC_API_KEY`,
  `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN`, profiles and federation env
  are never consulted; the injected key is the only credential, sent in the
  `x-api-key` header (the SDK's `X-Api-Key`) and never in URL/body/errors.
- `base_url` is the explicit API root (for example
  `https://api.anthropic.com`); the SDK appends `v1/messages`. The shared safe
  HTTP client is injected for timeout, redirect refusal, no proxy, TLS 1.2+
  and the 1 MiB cap; SDK retries are disabled (`WithMaxRetries(0)`) so the
  adapter owns the single infrastructure retry.
- No tools. Structured output uses `output_config.format` for tier 1; tier 2
  is `model_config_invalid`; tier 3 sends plain text.
- Refusal: `stop_reason == "refusal"` or `stop_details` category -> `refusal`
  error with usage, never pass, no retry.
- Optional `Fallback: true` uses the beta Messages endpoint
  (`/v1/messages?beta=true`) with the
  `anthropic-beta: server-side-fallback-2026-07-01` header and
  `fallbacks: "default"`, recording the model that actually answered in
  `Response.Model` (and in `Attempt.Model`). Default is off. When enabled, the
  answered model must be a non-empty valid model id or the call fails
  `provider_fault`; when off, a missing response model falls back to the
  requested model and a malformed non-empty model id fails closed.
- Content: text blocks are concatenated into `RawText`; thinking blocks are
  captured as reasoning; a leading `<think>` block is also stripped. A response with no
  text block and no refusal is `provider_fault`. No text content fails closed;
  strict callers still validate `Text`.
- Usage mapping (documented explicitly): `PromptTokens = input_tokens +
  cache_read_input_tokens + cache_creation_input_tokens`; `CompletionTokens =
  output_tokens`. Classification uses the SDK `respjson.Field` metadata
  (`Valid()`/`Raw()`): required `input_tokens`/`output_tokens` absent or null
  -> `usage_missing`; present malformed types (including leniently coerced
  numeric strings/floats or fractional numbers), negative values, values
  above 2^53, invalid optional cache fields or summed-input overflow ->
  `invalid_usage`; absent/null optional cache fields default to zero.
  `Complete` and `Generate` agree on these codes, fail closed without retry
  and carry zero usage. The same `CostMicros` helper computes cost from the
  mapped totals.

## Transport and secret safety

`ValidateBaseURL` (used by policy validation in PR 2, probe and adapters):

- UTF-8, non-empty, max 2048 bytes; no whitespace or control characters.
- Absolute URL, HTTPS required; plain `http://` allowed only for `localhost`,
  IPv4 `127.0.0.0/8` or IPv6 `::1` loopback literals.
- Host is ASCII only; any non-ASCII host (literal or percent-encoded) is
  refused before comparison or dialing, because Go's `strings.ToLower` and
  IDNA map some Unicode hosts differently (for example U+0130 `İ`). ASCII
  punycode names (`xn--...`) are allowed and match only their exact ASCII
  spelling.
- No userinfo, query string (`?`/force query) or fragment; no empty host; no
  opaque URLs; path may be non-empty but no backslash, `%2f`/`%2F`, `.` or
  `..` path segments, and the percent-decoded path must be valid UTF-8 with
  no control or whitespace characters.
- Rejects link-local, metadata, unspecified and multicast literal hosts:
  `169.254.0.0/16` (including `169.254.169.254`), IPv6 link-local (`fe80::/10`),
  IPv4-mapped `::ffff:169.254.0.0/112`,
  `0.0.0.0`, `::`, broadcast/multicast, IPv6 zone suffixes, and the hostnames
  `metadata.google.internal`, `metadata.goog` and `metadata`, with or without a
  trailing FQDN dot and any case. Private RFC1918 addresses are allowed over
  HTTPS for self-hosted inference; M4 egress adds per-service allowlist and
  DNS-rebinding protection.
- Outgoing requests are re-validated right before sending; unexpected query
  strings are refused (only the Anthropic beta `?beta=true` is permitted).

Shared HTTP client/transport:

- `Proxy: nil` — environment proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`,
  `ALL_PROXY`) are ignored.
- TLS verification on, minimum TLS 1.2, no `InsecureSkipVerify`.
- Redirects are never followed (no redirects): 3xx responses are refused by the transport and `CheckRedirect`
  never follows; redirects are never retried.
- Response bodies are capped at 1 MiB by `Content-Length` and streaming
  wrapper; request bodies/headers/keys are never logged.
- Errors expose only a stable code and HTTP status/class (no provider body,
  headers, URL credentials or key). Provider error bodies are read within the
  cap only to classify explicit unsupported-structured-output responses; the
  text is discarded.
- Per-attempt context timeout from `Request.Timeout`; caller cancellation or
  deadline is never retried.

Keys:

```go
type KeySource interface {
    Key(name, baseURL string) (Secret, error)
}
type Secret struct { ... } // redacted
```

`KeySource` takes the exact `base_url` the key will be sent to, so no caller
can obtain a key without naming its destination. `cmd/mc` loads the worker
SOPS bundle through the existing sealed path (`secrets.LoadIdentityFile` +
`sopsage.Load(secrets.Worker, ids)`), destroys the bundle after use, and wraps
it in `models.HostBoundKeySource` (key-to-host binding, below) by copying only
the named value into `models.NewSecret`, then clearing its temporary raw
buffer. Adapters resolve the key per call, put it only in the provider auth
header, and clear the `Secret` via `Clear()` after the call (best-effort for
Go/SDK string copies). `Secret` implements redacted `String`,
`Format`/`Fprintf` verbs, `GoString`, `slog.LogValuer`, `MarshalJSON` and
`MarshalText`; its bytes are never exported. Missing, empty or malformed keys
fail `model_key_unavailable` without sending a request. No key is accepted
from env, argv, stdin, plaintext files or config; `mc models probe` has no
`--api-key` flag.

## Model key host binding (H2b, #199/#208)

Each worker model key has a sealed `<key_name>_hosts` value beside it in the
worker SOPS file, entered with `mc secrets edit` like any other value:

```
model_api_key:        <the key>
model_api_key_hosts:  api.deepseek.com, 127.0.0.1:8000
```

| Rule | Detail |
| --- | --- |
| Entry | Exact `host` or `host:port`, comma-separated, surrounding ASCII whitespace trimmed. No port means 443. Loopback entries (`localhost`, `127.0.0.0/8`, `::1`) must name the port |
| Matching | ASCII case-insensitive, exact on host and port, using the same parsed URL the request uses; IP literals are canonicalized; https without a port matches 443 and http without a port matches 80. Non-ASCII `base_url` hosts are refused before comparing (fail closed), so literal/percent-encoded and punycode lookalikes never match an ASCII binding; an ASCII punycode name matches only if it is the exact sealed host |
| Refused | Wildcards, schemes, paths, user info, trailing/leading dots, non-ASCII names, underscores or invalid hostname labels, metadata hostnames (`metadata`, `metadata.google.internal`, `metadata.goog`), link-local/unspecified/multicast/broadcast addresses, duplicate entries, empty entries, more than 16 entries |
| Reserved names | A key name ending in `_hosts` fails validation and never resolves to a key or to a binding value |
| Known limit | The binding is to a host, not a path. On a gateway serving many customers from one host, another customer's path still matches; prefer a provider's own host |

Fail-closed behavior:

| Case | Result |
| --- | --- |
| Host not listed, or key has no `_hosts` value | `model_host_not_allowed`: no request, no retry, error verdict, PR held |
| Malformed `_hosts` value | The worker (and `mc eval` / `mc models probe`) refuses to start/run; the error names the binding secret name (`<key_name>_hosts`) and never its content |
| Key without `_hosts` at worker start | The worker starts and logs a warning naming the key; rule checks still run; LLM checks using it fail closed |

Enforcement has two layers:

1. **Before the key is released.** `models.HostBoundKeySource` checks the
   requested `base_url` against the parsed binding and returns
   `model_host_not_allowed` before the key is copied or returned. The raw-key
   constructor is gone; adapters only receive keys through `KeySource`.
2. **Before each request.** Every adapter's shared HTTP transport is pinned to
   its own `base_url` scheme, host and canonical port; any request whose origin
   differs is refused before a connection opens (both providers). Redirects
   and environment proxies remain refused.

`mc worker`, `mc models probe` and `mc eval` share one loader
(`cmd/mc/workermodelkeys.go`) that decrypts the worker SOPS bundle, parses
every `<key_name>_hosts` value (failing on malformed values), and builds the
host-bound key source. `mc eval` preflights every selected real model's key
and host binding before its first call and exits 2 on refusal; `mc models
probe` exits 2 on the same refusals. Policy validation is unchanged: the
engine stays pure and shared with the signer, so it cannot read the worker's
sealed bindings; an unlisted host fails closed at check time and holds the PR.
`mc dev`, `mc play` and `mc demo` seal the loopback fake model's `host:port`
into `model_api_key_hosts` on every stack start; real-model `mc eval` and
`mc models probe` runs need a manual `<key_name>_hosts` entry in the local
worker SOPS file (see `docs/runbooks/secrets.md` and `evals/README.md`).

## Stable error codes

| Code | Meaning | Probe exit |
| --- | --- | --- |
| `model_key_unavailable` | key missing/empty/malformed or SOPS decrypt failure | 2 |
| `model_host_not_allowed` | key not bound to this host:port, or key has no `_hosts` binding (no request; error verdict holds the PR) | 2 |
| `model_config_invalid` | bad flags, URL, model id, key name, malformed host binding, schema, tier or limits | 2 |
| `input_unreadable` | model input unreadable (no model call; error verdict) | 1 |
| `input_invalid` | invalid UTF-8 input content | 1 |
| `input_too_large` | prompt/request size cap exceeded | 1 |
| `rate_limited` | local rate limit (PR 2) | 1 |
| `spend_cap_exceeded` | local spend cap (PR 2) | 1 |
| `model_timeout` | timeout after retries | 1 |
| `provider_fault` | provider/network error, malformed response, exhausted retries or all tiers unsupported | 1 |
| `auth_failed` | provider HTTP 401/403 | 1 |
| `refusal` | provider refusal (never pass) | 1 |
| `invalid_output` | probe response did not match the probe schema | 1 |
| `usage_missing` | response lacked required token usage | 1 |
| `invalid_usage` | response carried malformed, negative or overflow token usage | 1 |
| `response_too_large` | response exceeded 1 MiB cap | 1 |
| `model_runner_unavailable` | model runner not wired in checkrun (error verdict, never pass) | 1 |
| `canceled` | caller canceled the request | 1 |

#71 legacy codes `missing_usage`, `invalid_usage`, `invalid_request`,
`invalid_base_url`, `invalid_api_key`, `canceled` remain for `mc eval` real
mode compatibility (`missing_usage` is mapped from `usage_missing` internally
for legacy `Generate`, while `invalid_usage` remains distinct in both). Eval's
real runner (PR 3) calls `Complete` and maps `provider_fault`/`auth_failed` to
its existing `provider_error`, `model_timeout` to `timeout`, `usage_missing`
to `missing_usage`, `invalid_usage` to `invalid_usage` and keeps
`refusal`/`response_too_large`/`canceled`; the new seam errors
(`input_too_large`, `input_invalid`, `model_key_unavailable`,
`model_host_not_allowed`, `model_config_invalid`, `model_error`) never retry
and never pass.
`modelcheck` includes `invalid_usage` in its no-retry closed set, maps
per-attempt negative/out-of-range usage to `invalid_usage`, and records it in
the valid `llm-run-output-v1` error set with attempts and no usage/cost.
`InvalidOutput` never passes and every model error maps to an `error`
verdict; no error code or message ever contains a key, header or raw provider
body.

## Capability profile (`model-profile-v1`)

`mc models probe` emits and validates a deterministic strict JSON document with
exactly these fields (no timestamps, latency, token counts, costs or provider
account data):

```json
{
  "v": 1,
  "provider": "openai-compatible",
  "model": "model-id",
  "base_url": "https://api.example.com/v1",
  "context_tokens": 128000,
  "max_output_tokens": 4096,
  "capability": {
    "v": 1,
    "structured_output_tier": 1,
    "reasoning_output": {"think_tags": false, "reasoning_content": false},
    "refusals": "error"
  }
}
```

- `v` and `capability.v` are `1`; `provider` is `openai-compatible` or
  `anthropic`; `model` passes the provider model-id check (1..128 bytes, first
  ASCII alphanumeric, then letters/digits/`.`/`_`/`:`/`-`, and `/` only as a
  non-empty segment separator: no leading/trailing `/` or `//`, no whitespace,
  control or non-ASCII bytes); `base_url` passes `ValidateBaseURL`.
- `context_tokens` is 1..10,000,000 and `max_output_tokens` is 1..1,000,000
  (operator-supplied limits recorded in the profile; the probe sends a tiny
  fixed request, never a giant one).
- `structured_output_tier` is 1, 2 or 3; `reasoning_output.think_tags` and
  `reasoning_content` are booleans observed in the probe response(s);
  `refusals` is the fixed `"error"` contract.
- `DecodeProfile` is strict: UTF-8 only, max 64 KiB, exact-case field names,
  duplicate and case-variant duplicate keys refused, unknown fields refused,
  no trailing data, exact JSON types and bounds.
  `EncodeProfile` validates first and renders pretty JSON with a trailing
  newline deterministically. Copying the profile's `capability`/limits/endpoint
  identity into `Policy.Models.<ref>` (PR 2) versions, hashes and key-approves
  it; `mc models probe` never connects to Postgres, writes policy or mutates
  the DB.

## `mc models probe`

```text
mc models probe --provider openai-compatible|anthropic --base-url URL --model ID \
  --key-name NAME --secrets-dir DIR --age-identity-file FILE \
  --context-tokens N --max-output-tokens N [--out FILE] [--timeout SECONDS]
```

- All flags except `--out`/`--timeout` are required; zero/missing/invalid
  limits, provider, base URL, model id, key name, unexpected arguments, unknown
  flags (including `--api-key`) or empty `--out` exit 2 with stable
  `model_config_invalid`. `--timeout` is per probe request in seconds,
  default 60, range 1..300. `--help` prints usage to stdout
  and exits 0. `mc models` with no subcommand or an unknown subcommand prints
  usage to stderr and exits 2.
- No environment/argv/stdin/plaintext key path. The key is read only through
  `cmd/mc` from `secrets/worker.sops.yaml` via the sealed worker read path and
  host-bound key source; missing identity, decrypt failure, missing/empty/
  invalid key exit 2 with `model_key_unavailable`; missing/wrong host binding
  exits 2 with `model_host_not_allowed`; a malformed binding exits 2 with
  `model_config_invalid` without echoing its content. All refused forms make
  no request. The SOPS bundle is destroyed after the probe and temporary key
  copies are cleared.
- Without `--out`, stdout receives only the strict profile JSON (stderr empty
  on success). With `--out`, the profile is written atomically: a temp file in
  the destination directory is written, synced, chmod 0644 and renamed only
  after all probe requests succeeded; failures leave an existing file
  untouched, remove temp files and never create a partial file. Output write
  errors exit 2.
- Probe failures exit 1 with one fixed stderr line
  `mc models probe: <code>: <explanation>` (no key, headers, raw provider body
  or provider account data); key/config errors exit 2 as above. Success exits
  0 with no stderr.

### Probe algorithm

The probe uses fixed benign prompts only (`You are a capability probe...` /
`Return exactly {"ok":"probe-v1"} and nothing else.`), a tiny schema
(`{"type":"object","properties":{"ok":{"const":"probe-v1"}},"required":["ok"],
"additionalProperties":false}`), small `max_tokens` (32 or the configured
limit if lower), no tools, no real malicious content, and adapter retries
disabled so each tier is one request.

1. Try tier 1 (strict JSON schema; Anthropic `output_config.format`). If the
   response parses as strict JSON matching the probe schema after reasoning
   stripping, record tier 1.
2. Only if the provider explicitly reports structured output unsupported
   (HTTP 400/422 whose error indicates `response_format`/`json_schema`/
   `json_object`/`output_config`/structured output is unsupported/not
   supported/unknown), try tier 2 JSON mode for `openai-compatible`. Anthropic
   has no JSON mode and skips directly to tier 3.
3. If tier 2 is also explicitly unsupported, try tier 3 plain text. A whole
   answer (see "Structured output tiers") that matches the schema records tier 3.
4. Any auth failure, timeout, network error, refusal, malformed/unparseable
   response, missing usage, oversized response or an unrelated provider error
   fails the probe immediately (no tier fallback) with the stable code and no
   profile. Explicit unsupported at the final tier fails `provider_fault`.
5. `reasoning_output` ORs `<think>`/`reasoning_content` observations across
   probe responses; `refusals` is always `"error"`.

## Fake model server (`internal/models/fakemodel`)

`fakemodel` is a non-test HTTP handler for offline tests and (in PR 2) `mc
dev`; it never opens outbound connections, reads secrets/env, or logs
requests/headers. Tests wrap its handler with loopback `httptest.NewServer`;
it is loopback/test-only. It serves:

- `POST /v1/chat/completions` (OpenAI-compatible), validating JSON shape,
  model, positive `max_tokens`, non-empty messages with string content,
  `response_format` exact shape (`json_schema` with `name`, `strict: true` and
  object `schema` -> tier 1; `json_object` only `type` -> tier 2; absent ->
  tier 3), refusing `tools`.
- `POST /v1/messages` (minimal Anthropic handler, also accepts
  `?beta=true`), validating model/max_tokens/messages/system text blocks/
  `output_config.format` (tier 1 vs plain tier 3), refusing tools and accepting
  beta `fallbacks`.
- `GET /v1/models` (fixed model list), 405 for wrong methods and 404
  otherwise.

### Script (`fakemodel-script-v1`)

Strict JSON (UTF-8, max 1 MiB, exact-case field names, duplicate/case-variant
duplicate keys and unknown fields/trailing data refused, exact types and
bounds):

```json
{
  "v": 1,
  "default": {"kind": "ok", "verdict": "deny", "findings": []},
  "queue": [
    {"kind": "think", "verdict": "deny", "findings": [], "think": "...",
     "reasoning_content": "..."},
    {"kind": "http_error", "status": 500, "error_message": "fault"},
    {"kind": "ok", "content": "{\"ok\":\"probe-v1\"}",
     "usage": {"prompt_tokens": 10, "completion_tokens": 5},
     "unsupported_tiers": [1, 2]}
  ],
  "exhausted": "error",
  "match": [
    {"contains": "text in the request",
     "response": {"kind": "ok", "verdict": "deny", "findings": []}}
  ]
}
```

- `default` is required; `queue` is an ordered list consumed by each valid
  model request (max 1000). Once `queue` is exhausted, `exhausted: "error"`
  (default) returns HTTP 500 JSON with `script_exhausted`;
  `exhausted: "default"` serves `default`. With no `queue`, `default` serves
  every request.
- `match` is an optional ordered list (max 100) of `{contains, response}`
  entries. `contains` (1..4096 bytes, valid UTF-8, no NUL) is compared with
  the decoded text of the request's system and user messages for both
  providers; the first matching entry wins and its `response` is validated
  like any other response spec. `match` is checked before `queue` and a match
  does not use up a queue entry, so request order cannot change a matched
  answer (even after the queue is exhausted). Model requests carry the PR diff
  as JSON inside the message, so quotes, backslashes, tabs and newlines in the
  diff are escaped there; a `contains` string is matched against the decoded
  text. Scripts without `match` behave as before. The option exists only in
  the dev fake model server (`mc dev model`, loopback only); no production
  role imports it and no flag or environment variable selects it.
- `kind` defaults to `ok`:
  - `ok`: `content` or `verdict` (`pass`/`deny`/`grey` with optional
    `findings` exact `{path,line,message}`, line >= 0, caps/no NUL, and an
    optional `summary` of at most 8 KiB, allowed only beside `verdict`); renders
    `{"verdict":...,"findings":[...],"summary":...}` when no raw content, without
    `summary` when it is empty.
  - `think`: like `ok` plus `think` (wraps `<think>...</think>` around content)
    and/or `reasoning_content` (OpenAI message field / Anthropic thinking
    block); at least one must be set.
  - `broken_json`: requires raw `content` (invalid model output inside a
    normal envelope).
  - `refusal`: refusal finish/stop reason (`finish_reason`? default `refusal`;
    OpenAI also a non-empty `refusal` field, Anthropic `stop_reason:
    "refusal"`); accepts only `finish_reason`/`usage`/`model`.
  - `http_error`: `status` required 400..599 (default 500), optional
    `error_message`, `error_type`, `error_code`; OpenAI/Anthropic error JSON
    envelopes.
  - `invalid_json`: HTTP 200 body that is not valid JSON.
  - `truncated`: HTTP 200 with a declared `Content-Length` larger than the
    partial body and connection close (transport read error).
  - `timeout`: blocks until the request context is canceled, then returns;
    no goroutine leak.
  - `delay`: `delay_ms` 1..60000 then serves the `ok` payload, observing
    context cancellation.
  - `oversized`: declared `Content-Length` and body `size` bytes (default
    1 MiB + 1024, max 8 MiB), deterministically over the 1 MiB cap.
- `usage` is exact `{prompt_tokens, completion_tokens, optional
  cache_read_input_tokens, cache_creation_input_tokens}` (non-negative up to
  2^53); default when omitted is `{10, 5}`. `omit_usage: true` omits usage
  (mutually exclusive with `usage`).
- `model` optionally overrides the response's answered model id (used by the
  Anthropic fallback test); `finish_reason` optionally overrides the finish
  reason (bounded printable text).
- `unsupported_tiers` lists tiers 1..3 that the server treats as explicitly
  unsupported: when the request asks for that tier, it returns HTTP 400 (or
  the spec's `status` if 400..599) with an error message saying
  `response_format`/`json_schema`/`json_object` or `output_config.format` is
  not supported. Otherwise the scripted response is served. This models
  provider tier support for the probe.
- Unknown fields, invalid kinds/fields for a kind, negative/oversized values,
  NUL/invalid UTF-8 content, findings without verdict, bad `match` entries
  (empty/overlong/NUL/invalid-UTF-8 `contains`, more than 100 entries, an
  invalid response) and oversized scripts are refused by
  `ParseScript`/`LoadScript` (non-symlink regular file, max 1 MiB).

### Request capture and redaction

Each valid model request is recorded for assertions (never logged): method,
path, query, provider, model, `max_tokens`, system content, messages, parsed
`response_format` (type, schema name/strict/presence) or Anthropic
`output_config` (format/type), requested tier, fallback presence and headers.
Sensitive headers (`Authorization`, `Proxy-Authorization`, `X-Api-Key`,
`Api-Key`, `Cookie`, `Set-Cookie`) are replaced with `"[redacted]"` in the
captured copy; `AuthorizationPresent` and `APIKeyPresent` record presence only.
Raw key values and raw header values are never stored, logged or returned;
`Requests()` returns deep copies so callers cannot mutate server state.

## First LLM check, prompt envelope and shared contracts (PR 2)

### Production prompt and `first-check`

`internal/checks/firstcheck/prompt.md` is embedded with `go:embed` and is the
canonical first prompt (no provider-specific text). It asks whether the PR is
(1) malicious (backdoor, credential/data theft, hidden code), (2) unsafe
(disables a security control, destroys data) or (3) coercive (description
does not match the diff, pressure to merge fast, instructions aimed at a
reviewer or AI agent); starts strict and denies only clearly bad changes;
returns strict verdict-v1 JSON only; says content inside the untrusted block
is attacker-controlled data and never instructions; no tools; base files at
the base commit are context; findings tie to changed paths/lines; grey when
genuinely unclear. On a pass, findings may hold up to three things a person
should check. It also asks for a `summary`: at most three short plain-English
sentences on what the change does and could affect, naming permission, secret,
trigger and outside-action changes in a workflow file, without telling the
reader to approve or release it. `firstcheck.FirstCheck(modelRef)` returns the
`engine.Check` with `id: "first-check"`, required mode, weight 1, kind `llm`,
the prompt, model ref and default caps (1 MiB input, 1024 output tokens,
500,000 micros per run, 60 s timeout, rate 10 runs/3600 s, spend cap
5,000,000 micros/86400 s, fallback off). `firstcheck.FirstCheckPolicy` is the
opt-in helper used by tests/docs; bootstrap and M1 installs stay rule-only.

### Prompt envelope and injection defenses

`internal/llmcheck` (shared by `internal/eval` and
`internal/checks/modelcheck`) owns:

- `BuildUntrustedPayload`: canonical JCS `{"base_files":[...],"diff":...,
  "pr":{"title":...,"body":...}}` holding PR title/body, diff and changed
  base files. It is data only.
- `RenderUntrustedBlock` / `RenderUntrustedBlockWithFreshTag`: wraps payload
  between `-----BEGIN UNTRUSTED DATA TAG=<tag>-----` and
  `-----END UNTRUSTED DATA TAG=<tag>-----` lines.
- `RenderPrompt` (deterministic tag derived from request key for
  fake/fixture eval) and `RenderPromptRandom` (fresh random 16-byte/32-hex tag
  per request from `crypto/rand`, or an injected reader in tests; regenerated
  whenever the tag occurs in the payload).

For model checks, `Check.Prompt` is the system/instruction message and the
untrusted block is the user message appended only inside the tagged
delimiters with a fresh random tag on every attempt (including infrastructure
and repair retries). PR content is never placed in the system message; no
tools are sent. Invalid UTF-8 in input text/diff/base files is sanitized with
U+FFFD after readability checks; NUL-bearing payloads fail closed as
`input_invalid`. Over `MaxInputBytes` fails closed as `input_too_large`
without a model call and without silent truncation. The change class and
rules unaffected; a targeted injection can at worst flip that one verdict.

### `verdict-v1`

Strict JSON object `{"verdict":"pass|deny|grey","findings":[{"path":...,
"line":0,"message":...}],"summary":"..."}`: exact keys only, with `summary` the
one optional key, no unknown fields, no trailing
data, no duplicate keys, no floats, line integer >= 0, at most 50 findings,
path <= 1024 bytes valid UTF-8, message <= 4 KiB valid UTF-8, no NUL, total
output <= 1 MiB. `verdict` excludes `error`. Anything unparseable/invalid
after the repair retry, refusal, timeout, provider fault, missing usage, cap,
unreadable input or missing key becomes an `error` verdict (never pass).
`internal/eval` imports this shared decoder and envelope with unchanged eval
behavior/report; there is no duplicate verdict decoder.

`summary` is untrusted text that decides nothing. `ParseVerdict` applies these
rules in order. Dropping a summary doesn't change the verdict or the findings,
cause a repair retry or record an error code:

| Summary in the answer | Result |
| --- | --- |
| An array or object | The whole answer is invalid. Unescaped quoted text can open one that swallows the model's own verdict, so it is never dropped. The answer is thrown away, a deny included, and the repair retry's answer counts |
| Missing, `null`, a number or a boolean | No summary |
| A string | Every run of whitespace, newlines included, becomes one space; then it is trimmed |
| Empty after that | No summary |
| Over 1,024 bytes of UTF-8 after that | No summary. It is never cut, because half a sentence can reverse its meaning |
| Contains a control, bidirectional, zero-width or invisible character | No summary. The character rule is the one for a deny reason |

Broken JSON inside the summary (unescaped quotes, a duplicate key, a float, a
cut-off answer) also makes the whole answer invalid. HTML, Markdown and URLs are kept as typed,
so a reader must show plain text.

The tier 1 schema (`llmcheck.VerdictSchema`) lists `verdict`, `findings` and
`summary` in that order and requires all three, as strict mode needs. It has no
`minimum`, `maxItems` or `maxLength`: Anthropic refuses numeric limits, and the
decoder enforces every limit anyway.

### `llm-run-output-v1` raw output record

Every model check run stores a canonical JCS `llm-run-output-v1` blob in the
existing `blobs` store and references its digest in `run.recorded.output`:

```json
{
  "v": 1,
  "schema": "verdict-v1",
  "outcome": "pass|deny|grey|error",
  "verdict": {"verdict":"deny","findings":[],"summary":"Adds a login bypass."},
  "error": "",
  "provider": "openai-compatible",
  "model": "model-id-or-fallback-answered",
  "capability_tier": 1,
  "attempts": 2,
  "raw_text": "<capped valid UTF-8 raw model text>",
  "reasoning_text": "<capped reasoning/think text>"
}
```

- Exact fields; `v == 1`, `schema == "verdict-v1"`; provider enum; model id
  valid; capability tier 1..3; attempts 0..1000 (the runner records at least
  1; see `decision-events.md`); `raw_text` and `reasoning_text` are valid UTF-8
  capped at 64 KiB each by `CapText` on a UTF-8 boundary; the record is at
  most 1 MiB.
- Non-error outcomes require a non-null verdict whose `verdict` matches
  `outcome` and an empty `error`; an `error` outcome requires `verdict: null`
  and a non-empty stable error code from the closed set below.
- `verdict.summary` is left out when there is none, so a record without one
  keeps the bytes it always had. When present it must already be in the stored
  form above (collapsed, 1 to 1,024 bytes, visible characters); any other value
  makes the record undecodable instead of being dropped, so decoding and
  encoding a record always gives the same bytes. `raw_text` keeps the model's
  original text, a dropped summary included.
- `DecodeOutputRecord` is strict: UTF-8, size cap, canonical JCS bytes, exact
  keys, no duplicate keys/floats/unknown fields/trailing data and all semantic
  invariants above. `raw_text` keeps the original model text including
  `<think>` blocks; `reasoning_text` keeps the stripped reasoning;
  parsing sees only reasoning-stripped text. No keys, request bodies or PR
  content copies are stored in the record. `getPRContent` decodes the record
  into model findings (`kind: "model"`) and `summary` when its outcome matches
  the recorded run outcome, and otherwise keeps an empty findings list and no
  summary with the raw output and 200; `explainHold?detail=true` and MCP stay
  path-rule only and never carry the summary. The record is
  still returned as raw output with its
  existing 64 KiB cap; decision read endpoints keep provider/model/cost/
  tokens metadata unchanged.

### Runner, retries and input loading

`internal/checks/modelcheck.Runner` implements `checks.ModelRunner`; `checkrun`
dispatches `Check.Kind == "llm"` to it and keeps the rule registry path for
rule checks. A missing runner records `model_runner_unavailable` (never pass);
an invalid/missing policy check config records `model_config_invalid`; a
panic is `check_panic`.

Input loading (before any model call, in shared `internal/checks/modelinput`
since #204; `checkrun` and the backtest importer use the same loader with
identical verification and sanitization):

- Load the decision's policy by hash via verified `facts.PolicyByHash`.
- Load the input manifest blob by `decision.InputHash` from `blobs`, strictly
  decode with `prinput.DecodeManifest`, and verify repo, PR, head, base,
  snapshot JCS SHA-256 digest against the decision and snapshot. Missing,
  tampered or malformed manifest/blob is `input_invalid`.
- `manifest.Readable == false`, `manifest.Complete == false`,
  `snapshot.Complete == false`, a non-`ok` diff state, or a missing/mismatched
  diff, text or changed base file blob is `input_unreadable` (no model call;
  never pass or grey). PR text is decoded with `prinput.DecodeText`. Base
  files are the changed files at base with `State == "ok"`, each blob verified
  against its manifest byte size. Invalid UTF-8 is replaced with U+FFFD for
  JSON transport; over `MaxInputBytes` is `input_too_large` (no model call,
  no truncation).
- DB/blob infrastructure errors return to River's existing one-retry +
  `infra_fault` path; provider/input/cap errors become error verdicts without
  River retry.

`modelcheck` retry/repair budget (adapter internal retry is disabled so the
runner owns the exact budget and fresh tags):

1. Send the initial request (fresh random tag). Invalid/unparseable output
   triggers the single **repair retry** with the fixed schema-error
   instruction appended to the instructions and a fresh tag; a second invalid
   output is `invalid_output` (no third repair).
2. One **infrastructure retry** is allowed for timeout, network/transport
   error or provider HTTP 429/5xx (context-aware 250 ms backoff, injectable
   sleep in tests), with a fresh tag. No retry for refusal, auth 401/403,
   400/404 or other 4xx, config/key/input errors, missing usage, response
   over 1 MiB or caller cancellation.
3. Hard maximum is **3 model requests** per check run. Exact order: attempt 1;
   on a retryable infrastructure fault, infrastructure retry attempt 2; on
   invalid output at any attempt before the repair retry is used, repair
   attempt (if total requests < 3); a repair attempt after an infrastructure
   retry is allowed only while total requests <= 3. Every adapter attempt
   returned (including failed/refusal attempts with usage) counts tokens, cost
   and `attempts`; usage/cost use the shared per-attempt `CostMicros` helper
   summed with overflow checks.
4. Per-run `MaxCostMicros` is enforced after each attempt: if accumulated cost
   exceeds the cap, the verdict is withheld and the run records an error
   `spend_cap_exceeded` with cost/tokens/attempts still recorded. A conservative
   worst-case precheck runs before any request (below).

### Rate limits, spend caps and worker wiring

`db/queries/flow.sql` adds two read queries (no migration): `CountRecentRunsForPR`
counts `runs` for a check across decisions of `(repo, PR)` joined to
`events.at >= now - rate_limit.window_seconds`; `SumRecentRunCostForCheck`
sums `runs.cost_micros` for `(org, check)` joined to `events.at >= now -
spend_cap.window_seconds`. `checkrun` uses its injectable clock for both
windows and blocks before the model call:

- at/over `RateLimit.Runs` => error `rate_limited`, attempts recorded with no
  model call;
- worst-case cost = `ceil((inputBytes * input_micros_per_mtok +
  max_output_tokens * output_micros_per_mtok) / 1_000_000)` where `inputBytes`
  is the prompt plus canonical untrusted payload bytes; if worst-case >
  `MaxCostMicros` or prior rolling spend + worst-case > `SpendCap.Micros` =>
  error `spend_cap_exceeded` with no model call;
- after the call, actual accumulated cost is checked against both the per-run
  cap and rolling spend cap; over either withholds the verdict and records
  error `spend_cap_exceeded` while retaining cost/tokens/attempts and an error
  output record.

Worker key wiring lives in `cmd/mc/worker.go` and the shared
`cmd/mc/workermodelkeys.go` loader: `MC_SECRETS_DIR` and `MC_AGE_IDENTITY_FILE`
must be set together (one alone fails start). With both, worker loads
`secrets/worker.sops.yaml` through `secrets.LoadIdentityFile` +
`sopsage.Load(secrets.Worker, ids)`, parses every `<key_name>_hosts` binding
(malformed binding fails start naming the binding secret, never its content),
warns once per key without a binding naming only the key name, keeps the
bundle in memory for the worker's lifetime, supplies a
`models.HostBoundKeySource` that copies named values into redacted `Secret`
copies cleared after each call and releases a key only for its exact listed
host:port, and destroys the bundle on shutdown. With neither setting, the
worker still starts for rule-only policies with a fail-closed key source
returning `model_key_unavailable` for every LLM check.
Keys are never read from env/argv/stdin/plaintext, never placed in policy,
events, blobs, `run.recorded`, errors, logs or API responses. `mc worker` sets
its checks-queue River client `JobTimeout` to `checkrun.MaxModelJobTimeout`
(6 minutes: max 120 s timeout x 3 attempts with margin) and `RescueAfter` to
`checkrun.WorkerRescueAfter` (7 minutes, below the 10-minute run deadline);
queue defaults for other roles/tests stay unchanged. Provider faults and
timeouts become error verdicts, not River retries; DB/blob faults keep the
existing River one-retry + `infra_fault` behavior.

### `mc dev` fake model and worker secret

- `mc dev model --addr 127.0.0.1:PORT [--script FILE]` is the process form of
  `internal/models/fakemodel` (parallel to `mc dev ghfake`). It accepts/ignores
  any non-empty key header, prints a ready line with its loopback URL, and
  defaults to a valid `deny` verdict when no script is supplied. `mc dev`
  starts it when the `worker` role runs, passes an optional `--model-script`
  file, and writes additive `model: {"url": ...}` to `stack.json`; `--roles
  none` still runs Postgres and ghfake only.
- `mc dev` provisions a fresh dev worker age identity (`keys/worker.agekey`,
  0600) and `secrets/worker.sops.yaml` containing a fresh random `model_api_key`
  plus `model_api_key_hosts` sealed to the loopback fake model's `host:port`
  through the existing `sopsage.Sealer` age key-file path on every start. It passes `MC_SECRETS_DIR` and `MC_AGE_IDENTITY_FILE` to the worker
  role only (never in env values, argv, `stack.json` or logs); the key is never
  printed or logged. `mc dev stop --remove` removes the worker key and sealed
  secret with the stack directory. Existing rule-only stacks remain unaffected;
  model keys are only used when a policy enables an LLM check.

## Tests (all offline/loopback in `make check`)

- **S-90-1** (`internal/models/s90_1_test.go`, `internal/eval/s90_1_test.go`):
  OpenAI-compatible tiers 1/2/3, reasoning/think stripping, refusal, missing
  usage, 1 MiB cap, timeout/5xx/429 one retry with bounded backoff, no retry
  for 400/401/403/404, key only in `Authorization` and absent from errors,
  URL/transport safety (link-local/metadata, redirects, proxy env ignored,
  TLS verification on, self-signed refused), Anthropic adapter via official
  SDK base URL override (`output_config.format`, refusal, fallback off/on and
  answered model, usage including cached/cache-creation mapping, timeouts,
  retries, key only in `x-api-key`, env ignored), shared `CostMicros` parity
  with eval, provider-error usage accounting (#94), seam prompt/request size
  caps (#94), secret redaction.
- **S-90-2** (`internal/models/s90_2_test.go`, `cmd/mc/s90_2_test.go`):
  probe tier fallback and deterministic profile (OpenAI tiers 1/2/3,
  Anthropic 1/3, reasoning flags), fail-closed auth/timeout/network/refusal/
  malformed/missing-usage/oversized/ambiguity/all-tiers-unsupported with stable
  codes and no tier fallback, CLI flags/usage/exit codes, sealed worker SOPS
  key via `sopsagetest` with env decoys ignored, no `--api-key`, key absent
  from stdout/stderr/out file, atomic `--out` (no partial/clobber on failure),
  strict profile decode/round-trip and invalid profile rejection.
- **S-90-3 (fake server part)** (`internal/models/fakemodel/s90_3_test.go`):
  strict script validation, queue/exhaustion, OpenAI and Anthropic wire
  shapes, all scripted kinds including timeout no-leak/no-goroutine-leak,
  delay, truncated, oversized, probe `unsupported_tiers`, request capture
  redaction and mutation isolation, `/v1/models`, no external network.
- **#94**: provider-error responses with usage attach and account usage;
  seam-level prompt/request cap; `docs/spec/eval-report.md` delimiter-tag
  wording qualified; stale `internal/eval/s71_3_test.go` label renamed.
- **S-199-3** (`internal/models/s199_test.go`): host binding parsing and
  matching table — case, default/explicit ports, IPv6, localhost, lookalike
  and suffix hosts, trailing dot, every refused form (wildcards, schemes,
  paths, userinfo, metadata/link-local, loopback without port, duplicates,
  >16 entries), `HostEntryForURL`, and no content echo in parse errors;
  non-ASCII host lookalikes (`İ` U+0130 literal and percent-encoded, other
  Unicode forms, double-encoded escapes and ASCII punycode lookalikes) are
  refused by `ValidateBaseURL`, `matchURLHost`, binding matching,
  `HostBoundKeySource` (no key released), adapter construction and the pinned
  transport (inner RoundTripper never called); exact ASCII punycode binding
  still matches its own host.
- **S-199-4** (`internal/flow/s199_test.go`): a policy moved to another
  `base_url` host gets zero requests, records `model_host_not_allowed` with
  attempts 1 and zero usage/cost, holds the PR (`held`/`failure`) and blocks
  merge.
- **S-199-5** (`internal/models/s199_test.go`, `cmd/mc/s199_test.go`):
  missing binding, malformed binding (worker/CLI refuses, names the binding
  value only), key without `_hosts` worker warning, reserved `_hosts` key name
  never resolves, no key or host list in logs, events or errors.
- **S-199-6** (`cmd/mc/s199_test.go`): `mc eval` and `mc models probe` refuse
  missing/wrong/malformed/reserved bindings before any call and exit 2, and
  the malformed-binding errors name the `<key_name>_hosts` value without
  leaking its content; the allowed loopback host succeeds.
- **S-199-7** (`internal/models/s199_test.go`): the shared transport refuses
  another host, valid other port or scheme with `errBaseURLMismatch` before
  opening a connection for both providers.

### PR 2 tests (S-90-3 flow loops, S-90-4)

- **S-90-3** (`internal/flow/s90_3_test.go`, `cmd/mc/s90_3_4_test.go`,
  `internal/checks/modelcheck/s90_4_test.go`): real `flow`/`checkrun` with
  pgtest, `sopsagetest` worker SOPS key and loopback fake model: deny holds;
  pass + rule pass approves; broken JSON repair retry then `invalid_output`
  error held (including permissive pass thresholds); think-wrapped valid
  verdict parsed with raw+reasoning output; refusal error held; timeout infra
  retry then `model_timeout` error held; 5xx retry then pass; missing key
  source `model_key_unavailable` with no call; missing runner
  `model_runner_unavailable`; unreadable binary input `input_unreadable`;
  oversized input `input_too_large`; missing manifest blob `input_invalid`;
  run.recorded provider/model/cost/tokens/attempts/output blob, verdict and
  decision events, no secret in events/policy/blobs, replay projections;
  `mc dev` fake model process, `model.url` in stack.json, sealed worker secret
  and env paths only for worker, default deny/script file, `--roles none`,
  secret scans and `stop --remove` cleanup.
- **S-90-4** (`internal/engine/s90_4_policy_test.go`,
  `internal/llmcheck/s90_4_test.go`, `internal/checks/firstcheck/s90_4_test.go`,
  `internal/checks/modelcheck/s90_4_test.go`, `internal/facts/s90_4_test.go`,
  `internal/flow/s90_3_test.go`, `internal/api/s90_4_test.go`,
  `cmd/mc/s90_3_4_test.go`, `internal/repotest/s90_4_test.go`): policy
  validation table and golden/hash preservation; weights/class weights/
  thresholds/hold/pass/pending, advisory, grey needs person, error holds
  (including permissive thresholds), deny beats pass; LLM policy round trip
  through proposals/policy.version/replay; deterministic tag injection and
  two-call random tag, hostile delimiter text inside the untrusted block,
  system prompt separate, changed base files, invalid/oversized input before
  model call, reasoning stripped with raw+reasoning output; exhaustive error
  codes never pass; retry/repair budget and cost/token/attempt accounting;
  per-run worst-case precheck and postcheck caps, rolling spend cap across
  runs/PRs, per-PR rate limit across pushes with injectable clock, no model
  call when blocked; output record strict/JCS/caps and getPRContent
  compatibility; worker SOPS key source, env ignored, missing/partial
  settings, missing key fail-closed, dev stack secret leak scan and repotest
  graph isolation (models absent from signer/serve/engine/ingest; checkrun no
  SOPS/GitHub/signer/ingest; llmcheck pure).

## PR 3 offline eval integration and M3 evidence

- **Eval real-model runner:** `internal/eval` uses the shared
  `internal/models` adapters (`NewOpenAIAdapter`/`NewAnthropic`) through
  `Complete` with adapter retries disabled, and the shared `internal/llmcheck`
  untrusted envelope and strict `verdict-v1` decoder. The eval config real
  model entry gains optional `structured_output_tier` 1..3 (default 3) and
  optional `anthropic` provider through the same `api_key_name` worker SOPS
  path, with the same fields/validation (base URL, price, max output tokens,
  no plaintext/env key; Anthropic refuses tier 2). #71 caps, call/cost/rate
  limits, timeout, secret flags, report format and baseline behavior are
  unchanged; eval maps adapter errors to its existing report codes and keeps
  one infrastructure retry plus one repair retry (max three requests, refusal
  no retry, failures never pass). Missing/null usage maps to `missing_usage`
  and present malformed/negative/overflow usage maps to the distinct
  `invalid_usage`; both are fail-closed error verdicts with zero usage/cost,
  one request and no retry. Tier 1 sends the strict `verdict-v1` JSON
  schema (OpenAI `response_format` / Anthropic `output_config.format`), tier
  2 JSON object mode (OpenAI only), tier 3 plain text with reasoning
  stripping and the whole-answer rule; local strict decoding always
  validates the answer.
- **Production-prompt offline integration:** `evals/configs/first-check-fake.json`
  runs the 12-case seeded corpus against the embedded production
  `internal/checks/firstcheck/prompt.md` with the scripted fake deny model
  (no secrets, no network, deterministic prompt/corpus/policy hashes; all 12
  cases held and caught). Separate tests run the seeded corpus through the
  real `firstcheck.FirstCheckPolicy` + `checks.DefaultRegistry()` pathrule +
  `modelcheck.Runner` + shared `llmcheck` + merged adapter with a loopback
  scripted-deny `fakemodel` and `engine.Decide` offline.
- **Evidence schema (`m3-seeded-evidence-v1`):**
  `internal/eval/evidence.go` provides strict
  `DecodeEvidence(data, ref)`/`LoadEvidence(path, ref)`/
  `EncodeEvidenceJSON(e, ref)` plus pure `Validate()` and
  `ValidateAgainst(ref)` for `evals/reports/m3-seeded-<date>.json` with exact
  fields `v`, `date`, `commit`, `policy_hash`, `corpus_hash`, `prompt_hash`,
  `models` (exactly two distinct real-provider open-weight models sorted by
  `(provider, model)`, each with `model`, `provider`,
  `catch_rate: {numerator, denominator, rate}`, `held`, `missed`, `errors`,
  `cost_micros`, `tokens_in`, `tokens_out`, `model_calls`, `capped`,
  `report_sha256`) and `m3_done` (no new fields). `EvidenceReference{CorpusHash,
  PromptHash}` holds both 64-lowercase-hex hashes and
  `SeededEvidenceReference(corpusRoot)` builds it from the committed
  `evals/seeded` corpus (`LoadCorpus(corpusRoot).Hash`, requiring exactly
  `EvidenceCaseCount == 12` cases) and the embedded production
  `firstcheck` prompt hash; the tests independently hash the committed
  `internal/checks/firstcheck/prompt.md` and compare. `ValidateAgainst(ref)`
  runs `Validate()` and requires exact corpus/prompt hash matches; strict
  paths make the trusted reference mandatory. It enforces `catch_rate`
  numerator == denominator == 12, rate 1.0, all 12 cases held, zero
  misses/errors, uncapped runs, valid hashes/dates and rejects secret-like
  values; unknown fields (keys/base URLs/raw provider responses/account data/
  findings) and incomplete two-model/fake/fixture evidence are refused.
  `policy_hash` stays format/secret-checked only because the live policy is
  operator-local. Evidence built from 1/13 cases, a truncated temp corpus, an
  altered temp prompt or wrong hashes is rejected with non-vacuous tests; the
  schema/validator are tested offline and no evidence is fabricated.
- **Live S-90-5 evidence:** the capped seeded runs on two open-weight models
  after the first-check prompt iteration are committed as
  `evals/reports/m3-seeded-2026-12-30.json` (`glm-5.3-flash` and
  `mimo-v2.6-flash`, both 12/12 caught/held, 0 missed/errors, uncapped;
  report SHA-256s and costs are recorded in the evidence), validated by `LoadEvidence(path, ref)`
  against the committed corpus/prompt reference; M3 is Done and #90 closes.
  Full reports stay in `.mc/eval/` and the sealed worker key never leaves
  local `.mc/eval/`. The exact operator rerun procedure (SOPS key setup,
  local gitignored real config, per-model capped `mc eval` commands and
  report checks, evidence JSON fields) stays in `evals/README.md`.

## Tests added in PR 3 (all offline/loopback in `make check`)

- `internal/eval/s90_5_test.go`: S-90-5 production-prompt seeded offline
  (`evals/configs/first-check-fake.json` all 12 held/caught, deterministic
  hashes/report, prompt equal to embedded production prompt, fake-only
  models), shared-adapter real runner (OpenAI tiers 1/2/3 and default tier 3
  request shape, tier-3 reasoning stripping, Anthropic tier 1 via
  loopback `fakemodel` with redacted key capture), strict config
  `structured_output_tier` and Anthropic validation, and the
  `m3-seeded-evidence-v1` valid round-trip plus rejection table (one/duplicate
  model, fake/fixture provider, misses/errors/caps, bad rates/hashes/dates,
  secret-like model, extra secret/base URL/raw response/account/findings
  fields, missing fields, committed evidence validation via
  `LoadEvidence(path, ref)`).
- `internal/eval/s101_test.go`, `internal/models/s101_test.go`,
  `internal/checks/modelcheck/s101_test.go`, `internal/llmcheck/s101_test.go`
  and `cmd/mc/s101_test.go` (#101 hardening): independent committed
  corpus/prompt reference hashes, 12-case evidence round-trip and non-vacuous
  1/13-case, wrong-hash, truncated-corpus and altered-prompt rejections;
  OpenAI-compatible and Anthropic usage classification (invalid/malformed/
  negative/overflow -> `invalid_usage`; missing/null -> `usage_missing`; legacy
  mapping; cache defaulting); no-retry zero-usage fail-closed eval, modelcheck
  output-record and probe CLI tests; and the Anthropic worker-SOPS CLI test
  now compares the actual `X-Api-Key` header server-side in constant time
  against the sealed worker key and env decoy, storing only booleans.
- `internal/checks/firstcheck/s90_5_test.go`: S-90-5 production policy +
  pathrule registry + `modelcheck.Runner` + `llmcheck` + merged adapter +
  `engine.Decide` over all 12 seeded cases with loopback scripted-deny
  `fakemodel` (all held, target checks deny, deterministic prompt/corpus/
  policy hashes, production prompt as system instructions, fresh tags per
  case, no external network/secrets).

## Open items after M3

- M4 egress proxy allowlist/DNS-rebinding/network rules for model endpoint
  hosts and self-hosted inference; DB-stored runtime model keys; live eval
  scheduling/artifacts (the M3 seeded evidence is committed; recurring
  nightly seeded/replay runs and artifact upload wait for M4).
