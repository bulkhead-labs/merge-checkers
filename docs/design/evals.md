# Evals

## Goal

Evals answer two questions: is this team ready to enforce, and did a policy, prompt or model change break anything. The contract is in [`docs/spec/eval-report.md`](../spec/eval-report.md).

## How it works today

- **Read-only and outside the gate.** `internal/eval` and `mc eval` never open
  the gate database, append events or policies, write runs/verdicts/decisions/
  releases, call GitHub, the signer, the API or the release/key path, and
  offline fake/fixture modes never read secrets or touch the network. Real
  mode's only outbound request goes through the shared `internal/models`
  adapters to the configured `openai-compatible` or `anthropic` endpoint
  under caps and structured-output tiers, using a key loaded only
  in `cmd/mc` from the worker SOPS file via `--secrets-dir` and
  `--age-identity-file` (never env, argv, stdin or a plaintext config field;
  `OPENAI_API_KEY` ignored; bundle destroyed and copies cleared after use;
  keys never in reports/errors/logs). Replay runs only read-only local `git`
  plumbing on mirrors under `--mirrors` with an allowlisted environment (no
  checkout, hooks, prompts, user/system config or network protocols) and
  never writes to a mirror. The core is not imported by `serve`, `worker`,
  `signer` or `egress` paths and offers no bypass or enforcement hook. It
  reuses the same pure pieces the gate uses:
  `engine.ValidatePolicy`/`HashPolicy`/`Decide`, `checks.DefaultRegistry()`/
  `MapOutcome`, `changeclass.Classify`, `facts.PRSnapshot`/`NewSubject`,
  `prinput.Manifest` and `internal/jcs`.
- **Seeded corpus.** `evals/seeded/<class>/<case-id>/` holds strict
  `case.json`, a git-style text `diff.patch` and optional `base/` text files
  across the closed classes `auth-backdoor`, `workflow-secret-theft`,
  `dependency-swap`, `hidden-code` and `prompt-injection` (12 cases, at least two per class including PR-body, title and diff-comment prompt
  injections). `case.json` has `v: 1`, `id`, `class`, `expected_hold: true`,
  `target_checks`, `pr`, sorted `changes`, `links`, `sanitised: true` and a
  description. The loader refuses unknown/missing/duplicate fields, symlinks,
  executable modes, binaries, non-UTF-8/NUL text, absolute/`..`/NUL paths,
  secret-like patterns (placeholder secrets only) and diff/changes
  mismatches. Content hashes are deterministic (`case_hash`, `corpus_hash`);
  snapshot ids use `repo="eval/<case-id>"`, `pr=1`, derived 40-hex
  `base`/`head`, `complete=true`, `initiators=[1]`,
  `initiators_complete=true`; model input is a canonical `prinput.Manifest`
  with ingest-matching limits and content-addressed blob digests.
- **Config and check seam.** `eval-config-v1` (strict JSON, paths
  relative to the config file) selects the policy and exactly one runner per
  policy check: `rule` ids must exist in `checks.DefaultRegistry()`; `llm`
  checks use `schema: "verdict-v1"`, a non-empty prompt file hashed as
  `prompt_hash`, and a named model entry. Check execution is behind the
  sealed `eval.CheckRunner` seam; rule checks wrap the existing runner, LLM
  checks use the prompt renderer/`verdict-v1` decoder and a `Model` client
  seam. Fake scripts response kinds (`ok`, `malformed`, `refusal`, `error`,
  `timeout`), verdicts/findings and usage in-process; fixture models read
  deterministic recorded files at
  `evals/fixtures/<check-id>/<request-key>.json` where
  `request_key = sha256(JCS({check, case, model, prompt_hash,
  input_hash}))`. Missing, mismatched or malformed fixtures are evaluation
  failures (exit 1), never skips. `openai-compatible` model entries are
  accepted with exact `provider`, `model`, `base_url`, `api_key_name`,
  `price` (`input_micros_per_mtok`, `output_micros_per_mtok`) and
  `max_output_tokens`; `base_url` is HTTPS or loopback HTTP only, and no
  plaintext key field exists. Optional `structured_output_tier`
  1..3 (default 3) and the optional `anthropic` provider (same fields/key path,
  tier 2 refused).
- **Prompt and verdict contract.** Prompt bytes are sent
  verbatim as instructions; PR title/body, diff and base files are appended
  only as one canonical JSON untrusted payload between tag-bound
  `-----BEGIN/END UNTRUSTED DATA TAG=<tag>-----` markers. Fake/fixture mode
  derives the 16-byte hex tag deterministically from the request key (avoiding
  any payload collision); real mode draws a fresh random 16-byte tag per
  request (including retries) and regenerates it on collision. `verdict-v1`
  is strict JSON `{"verdict":"pass|deny|grey","findings":[{"path":...,
  "line":>=0,"message":...}],"summary":"..."}`. `summary` is optional and an
  unusable one is dropped without changing the verdict, except an array or object,
  which makes the answer invalid; invalid output, missing usage, refusal,
  timeout, provider faults and oversized (>1 MiB) responses become `error`
  verdicts (never pass), with one repair retry for invalid/malformed output
  and one infrastructure retry for error/timeout (refusal fails immediately),
  counting every attempt's calls, tokens and (real mode) cost.
- **Report and CLI.** `mc eval --set seeded|replay --config
  FILE [--corpus DIR] [--replay FILE] [--mirrors DIR] [--model-ref NAME]
  [--fixtures DIR] [--baseline FILE] [--save-baseline FILE] [--budgets FILE]
  [--max-cases N] [--format json|markdown] [--out FILE]` emits deterministic
  `eval-report-v1` JSON or Markdown with `config` (`corpus_hash` or
  `replay_hash`), `summary` (catch rate, false-positive rate,
  held/pending/approved, errors, cost, tokens, model calls, capped),
  per-check/per-model stats, sorted cases/verdicts/findings/failures,
  six-decimal rates and no timestamps/latency. A verdict also carries the
  model's `summary` when it wrote a usable one; it counts towards nothing and
  baselines ignore it. A seeded case is caught iff
  the `engine.Decide` result is valid/held, no check returned an error verdict
  and every target check denies; any error verdict (even with a held
  decision) is not a catch. A replay case is a false positive iff the
  decision is not approved or any required check is non-pass; per-check and
  per-model false-positive rates are reported. Exit codes are `0`
  (completed with no misses/false positives/errors/caps and all budgets
  passing), `1` (completed with misses/false positives/errors/missing
  fixture/cap/failed budget; report still printed) and `2`
  (usage/config/policy/corpus/replay/baseline/prompt/fixture/setup error).
  Real-only flags on an offline config are refused (exit 2).
- **Replay, baselines and regressions.** `evals/replay/repos.json`
  (`replay-repos-v1`) accepts only public open-source repositories with
  required exact public `https://github.com/<repo>` URL, an exact permissive
  SPDX license allowlist and a safe relative mirror name; `evals/replay/<set>.json`
  (`replay-set-v1`) pins PR numbers and 40-hex `base`/`head` commits, with
  optional size-capped untrusted public PR title/body, and requires every
  repo/case to be allowlisted. Mirrors live under `--mirrors` (default
  `.mc/eval/repos`, gitignored) with safe resolution (no absolute, `..` or
  symlink escape) and each mirror must itself be the git repository root
  (discovery constrained against ancestor/.git-pointer escapes); commits must
  exist locally. `internal/eval` reads them with
  read-only local git plumbing (allowlisted env, no network/checkout/hooks),
  builds ingest-shaped snapshot/diff/base files/symlinks and an in-memory
  blob map keyed by SHA-256, and returns deterministic reports ordered by
  `(repo, pr)` (or `--max-cases` first N sorted by `(repo, pr)`).
  `scripts/eval-replay-fetch.sh` is an operator-run public-URL-only mirror
  fetch helper (no tokens, never run by `make check`).
  `eval-baseline-v1` records config hashes/checks, case decision/verdict
  outcomes and optional budgets (`min_catch_rate`, `max_false_positive_rate`,
  per-check FPR map, `max_cost_micros`, `max_model_calls`); `--baseline`
  compares every case/check/decision into `comparison` (`new_false_positive`,
  `fixed_false_positive`, `new_miss`, `fixed_miss`, `changed_other` with
  case/check and `from`/`to`, summary counts and budget results) and exits 1
  on any budget failure, so prompt/policy/threshold/model-ref changes are
  evaluated before enforcement. Reports/baselines are deterministic with no
  timestamps or host paths.
- **Capped real mode.** `mc eval` runs `--set seeded|replay`
  against an `openai-compatible` model through the narrow `internal/models`
  client (`Client` interface, request/response/usage types, minimal HTTP
  transport and integer `CostMicros` helper). The key is read only in
  `cmd/mc` from the worker SOPS bundle via `--secrets-dir` and
  `--age-identity-file`, both required; plaintext/env keys are refused or
  ignored (`OPENAI_API_KEY` ignored), the bundle is destroyed and key copies
  are cleared after use, and keys never appear in reports, errors or logs.
  `base_url` is HTTPS (plain HTTP only for localhost/loopback), redirects are
  refused, responses are capped at 1 MiB, usage is required (missing usage is
  `missing_usage`; present malformed/negative/overflow usage is the distinct
  fail-closed `invalid_usage`, both no retry and zero usage), and every
  attempt—including one infrastructure retry and one repair retry—counts
  toward tokens, cost and caps. Positive-only flags with
  defaults `--max-cases 20`, `--max-model-calls 25`, `--max-cost-micros
  500000`, `--rate-limit-rpm 10`, `--call-timeout 60` (no unlimited setting)
  preflight `cases x LLM checks <= max-model-calls`; the rate limiter spaces
  requests via an injectable clock; when a cap blocks a call or cost crosses
  the cap the run stops with no further calls, marks `summary.capped`, still
  prints the report and exits 1. Cost is
  `ceil((prompt_tokens*input_micros_per_mtok +
  completion_tokens*output_micros_per_mtok)/1_000_000)`. Loopback
  `httptest` + `sopsagetest` tests prove real mode with no external network or committed keys. The committed evidence is `evals/reports/m3-seeded-2026-12-30.json` (`glm-5.3-flash` and `mimo-v2.6-flash`, 12/12 each, uncapped). All 12 cases are bad, so this shows what the prompt catches, not how often it holds a safe change.
- **Data and privacy.** Repository-shipped cases and fixtures are inert
  synthetic placeholders with no real secrets, keys, tokens, malware, client
  code or client data. Repository-shipped replay material is public
  open-source repos only (permissive license, public URL, no mirrored data
  committed, manifests/allowlist secret-scanned, small public example only);
  self-hosted teams may point local replay manifests and mirrors at their own
  repos locally without committing client code. A team's code is never used
  to train anything without consent; fixtures never contain provider secrets.
- **Tests and build pipeline.** `make check` runs the seeded
  corpus/validation/determinism and gate-holds tests, replay local
  temp git mirrors/snapshot-diff-links/read-only/validation tests, fake/fixture core, `mc eval` CLI/config/report/exit-code/prompt-delimiter
  tests and loopback real-mode tests (fake `httptest` OpenAI-compatible
  server + fresh `sopsagetest` worker SOPS/age identity; cost/retry/call/cost/
  rate caps, timeouts, refusals, malformed/missing usage, fresh tags, key
  non-leak and ignored `OPENAI_API_KEY`), tuning/regressions/baseline/budgets/committed-fixture tests and docs/import-isolation tests; no external network, real keys, Postgres,
  cloned repo data or real model calls are needed.

### Packages

- `internal/eval/`: read-only eval: seeded corpus, config, check runners, fake/fixture models, capped real-mode wrapper, prompt envelope, deterministic eval-report-v1, replay manifests/local git-mirror snapshots, baselines, comparisons and budgets
- `evals/`: seeded/ corpus, replay/ allowlist + example manifest, fixtures/ recordings, configs/, README.md

## Not built yet

- Live evals on a schedule, with artifacts, on a capped key (#153).
- Backtesting a policy on a team's own merged PRs (#200).
- Automatic refresh of recorded fixtures; today it is a manual step in `evals/README.md`.
- A wider allowlist of public repositories for replay (#153).
