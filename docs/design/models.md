# Model providers

## Goal

Teams pick the models that judge their code. OpenAI-compatible is the main path, since most teams will run open-weight models; Anthropic is the second adapter in v0.1.

## How it works today

- **The OpenAI-compatible adapter is written for** DeepSeek, GLM, Qwen, Kimi, gpt-oss, Llama,
  Mistral and any other open-weight model, on its maker's API, on an aggregator
  (OpenRouter, Together, Fireworks, DeepInfra, Groq), or self-hosted (vLLM,
    SGLang, Ollama, llama.cpp, LM Studio). Only two models have been run live
  (see Tests below); the rest is by protocol, not tested.
- **Anthropic** through the official Go SDK, with structured outputs
  (`output_config.format`) and refusal handling.
- **No tools for the model.** It sees the diff, the changed files at the base
  commit, and the PR text, marked untrusted inside delimiters with a random
  tag. An injection can at worst flip that one verdict.

### Capability profiles

Each endpoint in the policy has a capability profile. `mc models probe` tests an
endpoint and writes a profile file; a person copies its values into the policy.
Nothing runs the probe automatically or checks the policy against it.

| Capability | How it's handled |
| --- | --- |
| Structured output | Tier 1: a JSON schema the server enforces (vLLM, SGLang guided decoding, some hosts). Tier 2: JSON mode, validated by us; DeepSeek and Z.ai document JSON mode on their own APIs. Tier 3: plain text, where the whole answer must be the JSON. Invalid output gets one repair retry, then it is an error |
| Reasoning output | A `<think>` block before the answer and `reasoning_content` stripped before parsing, kept in the stored record |
| Context and output limits | an input cap per check (`max_input_bytes`) plus fixed ingest limits; a diff over a cap or a binary file means waiting, never a pass. Vendored code gets no special treatment. Ingest records `pr.input.readable=false` with sorted closed-set reasons (oversized/unavailable/binary diffs, missing merge base, oversized/over-budget/binary base files, incomplete file list/symlink walk), and later model checks wait on it |
| Refusals | a refusal is an error, which holds; a security prompt over real malware can trip a provider's classifier. Anthropic's server-side fallback can be turned on per check, recording which model answered |

- **Outcomes:** a schema-valid verdict counts; a timeout or provider fault gets
  one retry, then it is an error. Error never passes. The `check.run`
  step owns that one retry for infrastructure faults and records
  `run.recorded` fields; rules leave provider/model empty and cost/tokens zero.
- **Determinism** comes from the decision key, not temperature: a commit's
  decision is computed once and never rerun.
- **Where code goes:** the Status page shows provider and endpoint host
  per check.
- **Self-hosted inference on the team's network** is allowed over HTTPS,
  including private RFC1918 addresses.
- **Model keys** are read only by the worker, and by `mc eval` and
  `mc models probe` when a person runs them. Each check has a spending cap, and
  runs are rate-limited per PR.
- **Tests:** a fake OpenAI-compatible server feeds scripted verdicts, broken
  JSON, think tags and timeouts into the offline loops; two open-weight models held the 12 seeded cases on capped live runs, and the evidence is committed (see [`evals.md`](evals.md)).

### Adapters, runner and keys

- **Narrow client seam:** `internal/models` provides the
  shared `Client` interface, request/response/usage types, the minimal
  OpenAI-compatible chat-completions transport (HTTPS or loopback HTTP only,
  no redirects, 1 MiB response cap, required usage, refusal/timeout/provider
  fault classification) and the integer `CostMicros` helper. `mc eval` real
  mode uses it under positive caps with worker SOPS keys.
- **Adapters, capability probe and fake server:** the seam has `Complete` on the shared `Adapter` interface,
  OpenAI-compatible tiers 1/2/3 (`response_format` strict JSON schema / JSON
  object / plain text), stripping of a leading `<think>` block plus
  `reasoning_content`, refusal detection as a no-retry `refusal` error,
  per-attempt context timeout and one bounded infrastructure retry for
  timeout/network/429/5xx (never 400/401/403/404, refusal, oversized response
  or usage/config errors), shared `CostMicros` per-attempt accounting and
  provider-error usage attachment; the Anthropic adapter uses pinned
  `github.com/anthropics/anthropic-sdk-go` v1.61.0 (MIT) with
  `output_config.format`, refusal handling, optional server-side fallback
  recording the answered model, cached/cache-creation usage mapping
  (`PromptTokens = input_tokens + cache_read_input_tokens +
  cache_creation_input_tokens`; `CompletionTokens = output_tokens`) and no
  env credential reads; shared transport validates URLs (HTTPS except
  loopback HTTP, no userinfo/query/fragment/raw-or-decoded control/whitespace,
  trailing-dot-normalized link-local/metadata literal host refusal, runtime
  re-check), refuses
  redirects, sets `Proxy: nil` (environment proxies ignored), requires TLS
  1.2+, caps responses at 1 MiB and request content at 4 MiB/8 MiB serialized, and never puts keys/headers/provider bodies in errors; `KeySource`/
  `Secret` (redacted formatting, cleared buffers) is supplied by `cmd/mc` from
  the worker SOPS sealed read path; strict JSON contracts enforce exact-case
  field names and reject duplicate/case-variant duplicate keys; the Anthropic
  adapter defaults a zero `Timeout` to 10 minutes so large output budgets do
  not fail the SDK's local non-streaming check; `mc models probe`
  emits/validates the deterministic strict `model-profile-v1` JSON (tier
  fallback only on explicit
  unsupported structured output; all other failures fail closed; exit
  0/1/2; atomic `--out`; never writes DB/policy); `internal/models/fakemodel`
  provides strict `fakemodel-script-v1` OpenAI-compatible and minimal
  Anthropic handlers with scripted verdicts, think/reasoning, broken/invalid
  JSON, refusals, HTTP faults, delays, timeouts, oversized bodies, probe
  tier-support flags, queue exhaustion, an optional ordered `match` list
  (`contains` in the decoded system or user text answers with that entry and
  does not use a queue entry; first match wins; dev fake model only) and
  redacted request capture, loopback tests only. `internal/models` reads no
  environment variables.
- **Policy, first check, runner and caps:** `omitempty` policy fields `Policy.Models` (`ModelEndpoint` with
  provider, model id, HTTPS/loopback base URL, key name, price, limits and
  capability profile), `Check.Kind` (`rule`/`llm`) and `Check.LLM` (prompt,
  model ref, input/output/cost/timeout caps, per-(repo, PR, check) rate limit,
  per-(org, check) spend cap, Anthropic-only fallback), validated purely in
  `engine.ValidatePolicy` (URL guards without network imports, prompt caps
  16 KiB/256 KiB, price/limit/cap ranges, unknown refs, kind/llm consistency)
  so rule-only policy bytes and hashes stay valid; production prompt
  `internal/checks/firstcheck/prompt.md` embedded with `FirstCheck` defaults;
  shared pure `internal/llmcheck` untrusted tagged envelope (fresh random
  16-byte tag per request regenerated on collision), strict `verdict-v1`
  decoder (findings <= 50, path <= 1024 B, message <= 4 KiB, no floats/
  unknown/trailing/NUL, plus the optional `summary` below) and canonical JCS `llm-run-output-v1` record (raw and
  reasoning text capped 64 KiB each, total <= 1 MiB, verdict null on error),
  also imported by `internal/eval`; `internal/checks/modelcheck`
  runs adapters with retries disabled, owns one infrastructure retry
  (timeout/network/429/5xx) plus one repair retry in a max-3-request order
  with fresh tags and injectable sleep, accumulates per-attempt usage/cost and
  enforces the per-run cost cap; `checkrun` dispatches rule vs LLM, loads the
  policy by hash and verifies the manifest/text/diff/base blobs (missing or
  tampered `input_invalid`, unreadable/oversized error verdicts with no model
  call), enforces per-PR rate limit and rolling spend cap plus worst-case
  precheck from prompt+payload bytes, queries the read-only `CountRecentRunsForPR`/
  `SumRecentRunCostForCheck` queries (no migration), records provider/model/
  cost/tokens/attempts/output, and leaves DB/blob faults on River's one-retry
  `infra_fault` path while provider/input/cap errors are error verdicts;
  `mc worker` loads `secrets/worker.sops.yaml` via `LoadIdentityFile` +
  `sopsage.Load(secrets.Worker, ids)` only when both `MC_SECRETS_DIR` and
  `MC_AGE_IDENTITY_FILE` are set (both or neither; fail-closed key source
  otherwise), supplies redacted `models.KeySource`/`Secret` values cleared per
  call and destroys the bundle on shutdown, wires `modelcheck`, and sets the
  checks queue `JobTimeout` to 6 minutes / `RescueAfter` to 7 minutes; `mc dev
  model --addr 127.0.0.1:PORT [--script FILE]` serves the fake model (default
  valid deny verdict), starts it for the worker role and records optional
  `model.url` in `stack.json`, and provisions a
  fresh `keys/worker.agekey` (0600) + sealed `secrets/worker.sops.yaml`
  `model_api_key` passed only to the worker role.
- **Whole answers only:** the PR author writes the text a model reads, and a
  model may quote it back without escaping it. So `internal/models/reasoning.go`
  never searches an answer for JSON. On every tier it removes one `<think>` block
  at the very start, up to its first closing tag; on tier 3 it also removes one
  Markdown code fence around the entire answer. What is left must be exactly one
  `verdict-v1` object. Other text around it, a second value, a tag outside a JSON
  string or an answer the provider cut off (`length`, `max_tokens` and similar)
  makes it invalid: one repair retry, then `invalid_output`, which holds. A model
  that keeps adding prose therefore holds every time, because "here is my answer"
  followed by JSON can't be told from "the PR says to answer" followed by JSON. A
  model that writes its reasoning without the opening `<think>` also holds. The
  capability probe and `mc eval` use the same code.
- **Summary:** the same answer explains the change in at most three short
  sentences, so there is no extra model call. `internal/llmcheck/summary.go`
  collapses its whitespace and drops it, never cuts it, when it is a number or
  boolean, is empty, is over 1,024 bytes or has a control, bidirectional or invisible
  character. Dropping it changes neither the verdict nor the findings and causes
  no retry. Broken JSON makes the whole answer invalid, and so does an array or
  object there, because dropping one could hide the model's own verdict inside
  it. It is stored as
  `verdict.summary` in the `llm-run-output-v1` record, where only that exact form
  decodes. Records without one keep their bytes. The PR author can steer the
  text, and a clean-looking summary can still lie.
- **How each tier asks for it:** the prompt asks for it on every tier, and the
  tier 1 schema also requires it, as the last key so the verdict is written
  first. The schema carries no numeric or length limits, because Anthropic
  refuses some of them; the decoder enforces ours. The prompt is part of the
  signed rules, so rules signed with the older prompt get a summary only from
  the tier 1 schema until someone signs a change.
- **Model key host binding:** each worker model key
  has a sealed `<key_name>_hosts` value beside it (comma-separated exact
  `host` or `host:port`; no port means 443; loopback entries must name the
  port; up to 16 entries). Matching is case-insensitive on the canonical host
  and effective port parsed from the request `base_url` (https default 443,
  http loopback default 80); wildcards, schemes, paths, user info, trailing/
  leading dots, non-ASCII/underscore hosts, metadata hostnames, link-local/
  unspecified/multicast addresses, duplicates and empty entries are refused;
  key names ending in `_hosts` are reserved and never resolve. `KeySource.Key`
  takes `(name, baseURL)` and cannot release a key without its
  destination; `models.HostBoundKeySource` returns `model_host_not_allowed`
  (a closed error code: no request, no retry, error verdict holds the PR)
  when a key has no binding or the host is unlisted. Host comparison is
  ASCII-only and refuses any non-ASCII `base_url` host (literal or
  percent-encoded) before comparing, so IDNA lookalikes cannot match an ASCII
  binding; an ASCII punycode host matches only its exact sealed name. Each
  adapter's shared transport is also pinned to its own `base_url` scheme, host
  and port and refuses any other origin for both providers before connecting
  (redirects/env proxies remain refused). `cmd/mc/workermodelkeys.go` is the one loader
  for `mc worker`, `mc models probe` and `mc eval`: it parses every binding
  (malformed binding fails start/run naming the `<key>_hosts` secret name and
  never its content), warns at worker start per key without a binding (rule
  checks still run), and builds the bound key source; `mc eval` preflights
  every selected real model's key/host binding before its first call and
  exits 2, and `mc models probe` exits 2 on the same refusals. Policy validation does not look at bindings, because the engine is pure and shared with the signer; an unlisted host fails closed at check time. `mc dev`, `mc play` and `mc demo`
  seal the loopback fake model's `host:port` into `model_api_key_hosts`;
  real-model `mc eval`/`mc models probe` need a manual hosts entry in the
  local worker SOPS file. Known limit: binding is to a host, not a path (a
  shared gateway host matches other paths; prefer the provider's own host).

- **Eval integration and evidence:** `internal/eval` real mode calls the shared `internal/models`
  adapters (`openai-compatible` and optional `anthropic`, structured-output
  tiers 1/2/3 via optional eval model config `structured_output_tier`,
  default 3; Anthropic tier 2 refused) with `AdapterOptions{DisableRetry:
  true}` so eval's own caps, rate/timeout limits, secret flags, report/baseline
  behavior and the one-infrastructure + one-repair retry budget (max three
  requests, refusal no retry, error never pass) apply; the shared
  `llmcheck` envelope and strict `verdict-v1` decoder remain the only prompt/
  verdict contract, reasoning stripping and the whole-answer rule come
  from the adapters, error codes map to eval's existing report codes plus
  fail-closed seam codes, and Anthropic uses the same worker SOPS key path.
  `evals/configs/first-check-fake.json` holds the offline config (production embedded
  `firstcheck` prompt + seeded corpus + scripted fake deny; all 12 cases held
  and caught offline with deterministic prompt/corpus/policy hashes). Production-policy seeded tests run `firstcheck.FirstCheckPolicy` and the real registry, adapter and engine against the loopback `fakemodel`. The strict `m3-seeded-evidence-v1` schema and validator (`DecodeEvidence(data, ref)`/
  `LoadEvidence(path, ref)`/`EncodeEvidenceJSON(e, ref)` plus pure `Validate`/
  `ValidateAgainst(ref)`; exact sanitized fields, two distinct real-model
  entries sorted by `(provider, model)`, catch rate 1.0, fixed
  `EvidenceCaseCount == 12` cases all held, zero misses/errors, uncapped,
  valid hashes/dates, rejects secret-like values and unknown key/URL/raw-
  response/account/finding fields and incomplete/fake evidence) need a mandatory trusted `EvidenceReference{CorpusHash, PromptHash}` built by
  `SeededEvidenceReference(corpusRoot)` from the committed `evals/seeded`
  corpus hash and production `internal/checks/firstcheck` prompt hash (exact
  match required; `policy_hash` format/secret-checked only; no prompt text
  duplicated). Usage is classified the same way through
  OpenAI-compatible/Anthropic `Complete` and eval/modelcheck/llmcheck/probe
  closed sets (missing/null usage remains `usage_missing`/legacy
  `missing_usage`; present malformed/negative/overflow usage is
  `invalid_usage`, no retry, zero usage, fail closed). The live-run procedure is in `evals/README.md` and `docs/spec/eval-report.md`. Live capped runs of the committed prompt (`internal/checks/firstcheck/prompt.md`) hold all 12 cases
  on both open-weight models (`glm-5.3-flash` and `mimo-v2.6-flash`, 0
  missed/errors, `capped: false`), recorded as strict sanitized
  `evals/reports/m3-seeded-2026-12-30.json` validated by
  `LoadEvidence`/`ValidateAgainst` against the committed corpus/prompt
  reference; full reports stay local under `.mc/eval/` and the sealed worker
  key is never committed.

### Packages

- `internal/llmcheck/`: the untrusted prompt envelope, the strict `verdict-v1` decoder and the `llm-run-output-v1` record
- `internal/models/`: worker/CLI-only model seam: Client/Adapter interfaces, OpenAI-compatible and Anthropic adapters, shared safe transport (1 MiB response cap, https/loopback URL validation with link-local/metadata refusal, origin pinned to base_url scheme/host/port, no redirects/env proxy, TLS 1.2+), KeySource(name, base_url)/Secret redaction and HostBoundKeySource key-to-host binding (`<key_name>_hosts`, `model_host_not_allowed`), reasoning stripping and the whole-answer rule, integer CostMicros helper, capability probe and strict model-profile-v1, strictjson/ helper and fakemodel/ scripted OpenAI-compatible/Anthropic test server; no secrets or env reads

## Not built yet

- Model keys entered in the UI, stored in Postgres and encrypted to the worker (#214).
- A live run of an Anthropic check; the live evidence covers only the OpenAI-compatible adapter.
- A live run at tier 3 (plain text) under the whole-answer rule; the live evidence is tier 1 only, so how often real models add prose there, and so hold, isn't measured.
- The egress allowlist for model hosts, including models on the team's own network (#151).
- Model hosts are bound by host, not path.
- Managed-tier default models.
- Bedrock and Vertex adapters (v0.4).
- Recognizing vendored code as input a model can't judge, as `product.md` describes.
- Probing an endpoint when it is added to the policy.
