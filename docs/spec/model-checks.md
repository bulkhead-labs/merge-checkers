# Model checks: adapters, capability probe and fake model server (PR 1)

This document defines the contracts implemented by PR 1 of #90 on top of the
`internal/models` seam from #71 PR 3: the OpenAI-compatible and Anthropic
adapters, shared transport safety and key handling, the `mc models probe`
capability probe and `model-profile-v1` document, and the scripted fake model
server (`fakemodel-script-v1`). It also folds the #94 hardening notes.

PR 1 does not change policy, engine, flow, check-runner, API/OpenAPI, DB,
event, UI, MCP or signer behavior. Policy `Models` / `Check.LLM` fields, the
first LLM check prompt and runner wiring, caps/rate limits, worker SOPS key
loading in `mc worker`, and `mc dev` fake-model/worker-secret wiring are PR 2;
the M3 done-criterion live seeded run and final status are PR 3. This document
covers the PR 1 surface and notes the deferred parts.

`internal/models` is worker/CLI-only and must not import `internal/secrets`,
`internal/secrets/sopsage`, `internal/github`, `internal/signer`,
`internal/ingest`, `internal/engine` or `internal/eval`. It never reads root
environment variables. The signer, engine, serve and ingest paths never import
it. `cmd/mc` alone loads SOPS and supplies a `KeySource`.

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
  does not retry. `mc eval` owns its call/repair retry budget and error codes
  (`missing_usage`, `invalid_usage`, `invalid_request`, `invalid_base_url`,
  `invalid_api_key`, `canceled`, `response_too_large`).
- `Complete` is the M3 adapter call. It validates the request, selects the
  structured-output tier, strips reasoning before parsing, detects refusals,
  performs at most one bounded infrastructure retry and returns every attempt
  in `Response.Attempts`. `Response.Usage` is the sum across attempts;
  per-attempt usage is in `Attempts[i].Usage` so cost can be rounded per
  attempt with the shared `CostMicros` helper. The Anthropic adapter's
  `Generate` delegates to `Complete`.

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
parsed `Text` (reasoning stripped; tier-3 JSON extracted), `RawText`,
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
| 3 | Plain text; first balanced valid JSON value extracted after reasoning stripping (or the stripped text left for the strict decoder to fail closed) | Same plain-text extraction |

### Reasoning output

`<think>...</think>` blocks are stripped from model text before parsing:
multiple blocks are removed, tag matching is case-insensitive, and an unclosed
`<think` fails closed by moving the remainder to reasoning and leaving no
parseable tail. `reasoning_content` (and the `reasoning` alias) from an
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
- missing or invalid usage -> `usage_missing` (no retry; fail closed because
  cost cannot be computed safely);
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
  non-negative integers up to 2^53; anything else is `usage_missing` (legacy
  `Generate` maps these to `missing_usage`/`invalid_usage`).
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
  is `model_config_invalid`; tier 3 sends plain text and extracts JSON.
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
  captured as reasoning; `<think>` tags are also stripped. A response with no
  text block and no refusal is `provider_fault`. No text content fails closed;
  strict callers still validate `Text`.
- Usage mapping (documented explicitly): `PromptTokens = input_tokens +
  cache_read_input_tokens + cache_creation_input_tokens`; `CompletionTokens =
  output_tokens`. Cached/cache-creation counts default to zero when absent and
  must be non-negative integers when present. `input_tokens` and
  `output_tokens` must be present (JSON-valid) and non-negative; missing or
  invalid usage is `usage_missing`. Total input overflow or above 2^53 fails
  closed. The same `CostMicros` helper computes cost from the mapped totals.

## Transport and secret safety

`ValidateBaseURL` (used by policy validation in PR 2, probe and adapters):

- UTF-8, non-empty, max 2048 bytes; no whitespace or control characters.
- Absolute URL, HTTPS required; plain `http://` allowed only for `localhost`,
  IPv4 `127.0.0.0/8` or IPv6 `::1` loopback literals.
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
    Key(name string) (Secret, error)
}
type Secret struct { ... } // redacted
```

`cmd/mc` loads the worker SOPS bundle through the existing sealed path
(`secrets.LoadIdentityFile` + `sopsage.Load(secrets.Worker, ids)`), destroys
the bundle after use, and implements `KeySource` by copying only the named
value into `models.NewSecret`, then clearing its temporary raw buffer. Adapters
resolve the key per call, put it only in the provider auth header, and clear
the `Secret` via `Clear()` after the call (best-effort for Go/SDK string
copies). `Secret` implements redacted `String`, `Format`/`Fprintf` verbs,
`GoString`, `slog.LogValuer`, `MarshalJSON` and `MarshalText`; its bytes are
never exported. Missing, empty or malformed keys fail `model_key_unavailable`
without sending a request. No key is accepted from env, argv, stdin, plaintext
files or config; `mc models probe` has no `--api-key` flag.

## Stable error codes

| Code | Meaning | Probe exit |
| --- | --- | --- |
| `model_key_unavailable` | key missing/empty/malformed or SOPS decrypt failure | 2 |
| `model_config_invalid` | bad flags, URL, model id, key name, schema, tier or limits | 2 |
| `input_unreadable` | model input unreadable (reserved for check runner, PR 2) | 1 |
| `input_invalid` | invalid UTF-8 input content | 1 |
| `input_too_large` | prompt/request size cap exceeded | 1 |
| `rate_limited` | local rate limit (PR 2) | 1 |
| `spend_cap_exceeded` | local spend cap (PR 2) | 1 |
| `model_timeout` | timeout after retries | 1 |
| `provider_fault` | provider/network error, malformed response, exhausted retries or all tiers unsupported | 1 |
| `auth_failed` | provider HTTP 401/403 | 1 |
| `refusal` | provider refusal (never pass) | 1 |
| `invalid_output` | probe response did not match the probe schema | 1 |
| `usage_missing` | response lacked valid token usage | 1 |
| `response_too_large` | response exceeded 1 MiB cap | 1 |
| `model_runner_unavailable` | runner not wired (PR 2) | 1 |
| `canceled` | caller canceled the request | 1 |

#71 legacy codes `missing_usage`, `invalid_usage`, `invalid_request`,
`invalid_base_url`, `invalid_api_key`, `canceled` remain for `mc eval` real
mode compatibility (`missing_usage` is mapped from `usage_missing` internally
for legacy `Generate`). `InvalidOutput` never passes and every model error
maps to an `error` verdict in PR 2; no error code or message ever contains a
key, header or raw provider body.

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
  `anthropic`; `model` passes the provider model-id check (1..128 printable
  ASCII from letters/digits/`.`/`_`/`:`/`-`); `base_url` passes
  `ValidateBaseURL`.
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
  `cmd/mc` from `secrets/worker.sops.yaml` via the sealed worker read path;
  missing identity, decrypt failure, missing/empty/invalid key exit 2 with
  `model_key_unavailable`. The SOPS bundle is destroyed after the probe and
  temporary key copies are cleared.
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
3. If tier 2 is also explicitly unsupported, try tier 3 plain text and extract
   the balanced JSON value; valid schema match records tier 3.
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
  "exhausted": "error"
}
```

- `default` is required; `queue` is an ordered list consumed by each valid
  model request (max 1000). Once `queue` is exhausted, `exhausted: "error"`
  (default) returns HTTP 500 JSON with `script_exhausted`;
  `exhausted: "default"` serves `default`. With no `queue`, `default` serves
  every request.
- `kind` defaults to `ok`:
  - `ok`: `content` or `verdict` (`pass`/`deny`/`grey` with optional
    `findings` exact `{path,line,message}`, line >= 0, caps/no NUL); renders
    `{"verdict":...,"findings":[...]}` when no raw content.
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
  NUL/invalid UTF-8 content, findings without verdict and oversized scripts
  are refused by `ParseScript`/`LoadScript` (non-symlink regular file, max
  1 MiB).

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

## Deferred to PR 2 / PR 3

- Policy `Models`/`LLM` fields and validation, `first-check` production
  prompt, strict shared `verdict-v1` decoder, check runner/flow dispatch,
  rate/spend caps, per-run cost caps, output records, worker SOPS wiring,
  `mc dev` fake model process and sealed worker secret, OpenAPI/TS regen,
  decision/event/API docs.
- M3 done criterion: seeded corpus held on two open-weight models via capped
  real mode, sanitized evidence under `evals/reports/`, final status/changelog
  and closing #90.
