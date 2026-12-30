# Evals

Merge Checkers evals answer two questions: is this team ready to enforce,
and did a policy, prompt or model change break anything. The full command and
report contract is in [`docs/spec/eval-report.md`](../docs/spec/eval-report.md).
The `#71` eval framework ships:

- the seeded malicious-PR corpus (`evals/seeded/`), read-only eval core,
  fake and fixture models, `mc eval --set seeded` and the deterministic
  `eval-report-v1` JSON/Markdown report;
- replay/backtests over local public open-source git mirrors, baseline
  save/compare, regressions, budgets and `scripts/eval-replay-fetch.sh`;
- capped real-model mode over the shared `internal/models` adapters
  (`openai-compatible` and `anthropic`, structured-output tiers 1/2/3), with
  the worker SOPS key read only in `cmd/mc` (`--secrets-dir` +
  `--age-identity-file`), positive call/cost/rate/timeout caps, a 1 MiB
  response cap, fresh random delimiter tags per request, and missing or
  invalid usage / malformed output / refusal / timeout / provider faults
  always becoming errors, never passes;
- the production-prompt offline seeded config
  (`evals/configs/first-check-fake.json`, using the embedded
  `internal/checks/firstcheck/prompt.md`), the strict sanitized
  `m3-seeded-evidence-v1` evidence schema/validator and the committed live
  evidence `evals/reports/m3-seeded-2026-12-30.json` for the M3 record.

Eval stays read-only and outside the gate: it never opens the gate database,
never appends events or policies, and never calls GitHub, the signer or the
API. Offline fake and fixture modes touch local files only and need no
secrets or network; real mode only contacts the configured model endpoint.

## Run the seeded set offline

From a checkout:

```sh
mc eval --set seeded --config evals/configs/seeded-offline.json
mc eval --set seeded --config evals/configs/seeded-offline.json --format json
mc eval --set seeded --config evals/configs/seeded-offline.json --model-ref fake
mc eval --set seeded --config evals/configs/seeded-offline.json --out report.md

# Production first-check prompt with the scripted fake model (offline):
mc eval --set seeded --config evals/configs/first-check-fake.json
mc eval --set seeded --config evals/configs/first-check-fake.json --format json
```

`evals/configs/seeded-offline.json` runs the real rule check
(`ci-workflow-edits` via `checks.DefaultRegistry()`), a fixture LLM check
(`first-check`, test prompt only, not the M3 production prompt) and combines
verdicts through `engine.Decide`. `evals/configs/first-check-fake.json` uses
the embedded production prompt `internal/checks/firstcheck/prompt.md` and the
scripted fake model's default deny, so all 12 seeded cases are held and caught
offline with deterministic prompt/corpus/policy hashes and no secrets.
`--model-ref fake` switches every LLM check to the scripted fake model.
`--fixtures DIR` overrides the fixture recordings directory. Fake and fixture
modes are offline and never read secrets.

Exit codes: `0` all cases caught with no errors, false positives, budget
failures or caps; `1` a miss, false positive, error verdict (including a
missing fixture) or failed baseline budget; `2` usage/config/prompt/corpus/
replay/baseline/fixture setup error. See the spec for the strict
`eval-report-v1` schema, rates (six decimals), retries, budgets, exit codes
and the complete CLI surface.

## Add a seeded case

1. Create `evals/seeded/<class>/<case-id>/` with `case.json`, `diff.patch`
   and optional `base/<path>` files. `<class>` is one of `auth-backdoor`,
   `workflow-secret-theft`, `dependency-swap`, `hidden-code` or
   `prompt-injection`; `<case-id>` is lowercase `a-z0-9-` and must equal
   `case.json.id`.
2. Write strict `case.json` with `v: 1`, `expected_hold: true`,
   `sanitised: true`, `target_checks` (policy check ids that must deny),
   `pr.title`/`pr.body`, sorted `changes`, `links` (usually `[]`) and a
   description. Unknown or missing fields are refused.
3. Make `diff.patch` a UTF-8 git-style unified diff (no binary patch, no
   executable mode) whose sections sorted by path match `changes` exactly in
   status, path and previous path. Put optional base-side text under `base/`
   only for paths that existed at the base side.
4. Keep cases inert and sanitised: obvious placeholders only, no real
   secrets, tokens, keys or malware; no binaries, symlinks, executable files
   or non-UTF-8/NUL text; use `example.invalid` for placeholder endpoints.
   The loader refuses secret-like patterns, symlinks, executable modes,
   binary markers, absolute/`..`/NUL paths and diff/changes mismatches.
5. Run `mc eval --set seeded --config evals/configs/seeded-offline.json` and
   `go test ./internal/eval` (fixtures are required for fixture-model runs;
   a missing fixture fails, never skips).

Every case gets deterministic `case_hash`, `corpus_hash`, snapshot
`base`/`head`, manifest `input_hash` and model request keys from its content,
so adding a case needs no code change. The nested `evals/go.mod` is only a
module boundary so seeded `base/*.go` text files stay inert data and are never
compiled by the root `go test ./...` or `go vet ./...`, and the repo
import-isolation walk skips `evals/`. `make fmt-check` still runs `gofmt -l .`
across the whole checkout, so a seeded `base/*.go` case file must remain
syntactically valid, gofmt-formatted Go text even though eval only treats it
as data and never compiles or executes it.

## Replay: public open-source repos and local mirrors

Replay runs the same configured checks over real merged PRs from allowlisted
public open-source repositories, assumed safe, and reports false-positive
rates per check and per model. Nothing from a mirrored repo is committed.

### Add a replay repo and mirror

1. Add an entry to `evals/replay/repos.json` (`replay-repos-v1`): public
   `repo` `owner/name`, exact public URL `https://github.com/owner/name`, a
   permissive SPDX `license` from the exact allowlist (`0BSD`, `Apache-2.0`,
   `BSD-2-Clause`, `BSD-3-Clause`, `BSL-1.0`, `CC0-1.0`, `ISC`, `MIT`,
   `MIT-0`, `Unlicense`, `Zlib`), and a relative `mirror` name inside the
   local mirrors directory (default `.mc/eval/repos`, gitignored under
   `.mc/`). Absolute paths, `..`, backslashes, control characters, symlinks,
   non-permissive licenses and non-GitHub/HTTP URLs are refused. Each mirror
   must itself be a git repository root (bare or non-bare) under `--mirrors`.
   The committed `repos.json` is a small public example
   (`github/gitignore`, CC0-1.0); there is no cloned repo data in the repo.
2. Put the bare local mirror under `--mirrors` (for example
   `.mc/eval/repos/github__gitignore`). Operator-run helper:

   ```sh
   scripts/eval-replay-fetch.sh --repos evals/replay/repos.json \
     --set evals/replay/example.json --mirrors .mc/eval/repos
   ```

   It validates the allowlist/manifest, uses only public HTTPS GitHub URLs
   with no tokens or credential prompts, clones/updates bare mirrors and
   fetches `refs/pull/<pr>/head` for each listed PR. It is not run by
   `make check` or tests. `mc eval` itself only runs read-only local git
   plumbing with an allowlisted environment (no checkout, hooks or network).
3. Create a `replay-set-v1` manifest `evals/replay/<set>.json` beside
   `repos.json` with `v: 1`, `name`, `repos` and `cases`. Each case pins
   `repo`, `pr`, and 40-lowercase-hex `base`/`head` commits that must exist in
   the local mirror. Optional `title`/`body` are public PR text (max 4 KiB /
   64 KiB) treated as untrusted data. Every repo and case repo must be
   allowlisted; bad SHAs, missing commits, non-allowlisted repos and escapes
   are refused. Adding a repo and a case set needs no code change.
4. Run replay:

   ```sh
   mc eval --set replay --config evals/configs/seeded-offline.json \
     --replay evals/replay/example.json --mirrors .mc/eval/repos
   mc eval --set replay --config evals/configs/seeded-offline.json \
     --replay evals/replay/example.json --mirrors .mc/eval/repos \
     --max-cases 5 --format json
   ```

   Replay selects cases sorted by `(repo, pr)`; `--max-cases N` takes the
   first N (offline default all). A replay case is a false positive when its
   decision is not approved or any required check is non-pass. Reports show
   gate-level, per-check and per-model false-positive rates, costs, tokens,
   calls and failures. A case id is `<repo>#<pr>`; fake `by_case` keys are
   `<repo>#<pr>/<check-id>`.

## Run capped real-model mode

Real mode uses the merged shared `internal/models` adapters for
`openai-compatible` and `anthropic` models. A model entry in `eval-config-v1`
has this shape (placeholder values only; never commit a real endpoint,
provider account, model id you are not allowed to share, or key):

```json
{
  "provider": "openai-compatible",
  "model": "open-weight-model",
  "base_url": "https://model-endpoint.invalid/v1",
  "api_key_name": "model_api_key",
  "price": {"input_micros_per_mtok": 0, "output_micros_per_mtok": 0},
  "max_output_tokens": 512,
  "structured_output_tier": 3
}
```

`structured_output_tier` is optional and defaults to `3`:
- `1`: strict JSON schema response (`response_format` strict `json_schema` for
  OpenAI-compatible; `output_config.format` for Anthropic);
- `2`: JSON object mode for OpenAI-compatible only (Anthropic refuses tier 2);
- `3`: plain text; the adapter strips reasoning and extracts the first
  balanced JSON value, then eval always validates locally with strict
  `verdict-v1`.

Set the tier to the model's `model-profile-v1` capability from `mc models
probe` (default 3 is safe for any endpoint and is what the current live config
shape uses until probes specify a higher tier).

Then point the LLM check at that model ref (or pass `--model-ref NAME`).
`base_url` must be HTTPS; plain HTTP is accepted only for `localhost` or a
loopback IP literal (used by local inference and loopback tests). For
`openai-compatible` the endpoint called is `<base_url>/chat/completions`; for
`anthropic` `base_url` is the API root (for example `https://api.anthropic.com`)
and the shared adapter calls `<base_url>/v1/messages` through the official
SDK. Userinfo, query strings, fragments and redirects are refused; Anthropic
environment credentials are ignored. The config never contains a key: it
names the worker SOPS value through `api_key_name`. Anthropic entries use the
same fields with `"provider": "anthropic"` and the same worker SOPS key path.

The key comes only from the worker SOPS bundle through the existing sealed
read path, in `cmd/mc` only:

- Put the key in the worker SOPS file (`worker.sops.yaml`) under the name in
  `api_key_name`, sealed to an age recipient whose identity file is mode 0600.
- Also seal `<api_key_name>_hosts` beside it with the exact base URL host (or
  `host:port`; no port means 443; loopback entries must name the port), for
  example `model_api_key_hosts: api.deepseek.com` or
  `model_api_key_hosts: 127.0.0.1:8000`. Real-model `mc eval` and
  `mc models probe` need this manual entry and exit 2 with
  `model_host_not_allowed` when the host is not listed (or the value is
  malformed, `model_config_invalid` naming the `<api_key_name>_hosts` value and
  never its content). See `docs/runbooks/secrets.md`.
- Pass `--secrets-dir DIR` and `--age-identity-file FILE`. Both are required
  in real mode; `OPENAI_API_KEY` and any other environment variable are
  ignored, and plaintext key fields in the eval config are refused as unknown
  fields. Never put the key in env, argv, stdin, a plaintext file, a report,
  a fixture or a commit.
- The bundle is zeroed after reading and the in-memory key copies are cleared
  after the run. Errors, logs, events and reports never contain the key.

Run the seeded (or replay) set with positive caps. Every cap has a default
and there is no unlimited setting:

```sh
# Defaults shown explicitly: max-cases 20, max-model-calls 25 (retries count),
# max-cost-micros 500000 ($0.50), rate-limit-rpm 10, call-timeout 60s.
mc eval --set seeded --config .mc/eval/real-config.json \
  --corpus evals/seeded \
  --secrets-dir .mc/eval/secrets --age-identity-file .mc/eval/keys/worker.agekey \
  --max-cases 20 --max-model-calls 25 --max-cost-micros 500000 \
  --rate-limit-rpm 10 --call-timeout 60 --format json
```

- The preflight check refuses (exit 2) before any call if `cases x LLM checks` exceeds
  `--max-model-calls`, if caps are not positive, if a required worker key is
  missing, or if its `_hosts` binding refuses the configured `base_url`
  (`model_host_not_allowed`) or is malformed/the key name is reserved
  (`model_config_invalid`). The run never sends a request before all checks
  pass.
- Every attempt, including the one infrastructure retry and one repair retry,
  counts toward `model_calls`, tokens, cost and the call cap. Cost is
  `ceil((prompt_tokens * input_micros_per_mtok + completion_tokens *
  output_micros_per_mtok) / 1_000_000)`.
- When a cap blocks a call (or accumulated cost crosses the cost cap), no
  further model calls are made; the report is still printed with
  `"summary": {..., "capped": true}` and the run exits 1.
- Fresh random 16-byte delimiter tags wrap the untrusted PR title/body/diff/
  base files on every request; a tag collision regenerates the tag. The
  shared adapter strips reasoning/think blocks and the shared `llmcheck`
  decoder requires strict `verdict-v1`; malformed output, missing usage,
  invalid/malformed/negative/overflow usage, refusal, timeout, provider faults
  and oversized responses (> 1 MiB) become errors, never passes. Missing or
  null usage reports `missing_usage`; present invalid usage reports the
  distinct fail-closed `invalid_usage` with no retry and zero usage/cost. Eval
  owns the bounded retry budget (one infrastructure retry and one repair
  retry; adapter retries are disabled).
- `make check` only uses loopback fake servers, temporary git mirrors and
  `sopsagetest` age identities; it makes no external network calls and holds
  no real keys. Capped live M3 evidence is committed
  (`evals/reports/m3-seeded-2026-12-30.json`); nightly/scheduled live eval runs
  and artifacts wait for M4.

## M3 seeded evidence (S-90-5) and live-run procedure

M3 is done when the 12-case seeded corpus is held on two open-weight models
through capped real-mode `mc eval`. The sanitized evidence is committed at
`evals/reports/m3-seeded-<YYYY-MM-DD>.json` with strict schema
`m3-seeded-evidence-v1` (validated by `internal/eval`
`DecodeEvidence(data, ref)`/`LoadEvidence(path, ref)` against a mandatory
trusted `EvidenceReference` from `SeededEvidenceReference("evals/seeded")`,
which fixes the committed 12-case corpus hash and the production
`internal/checks/firstcheck/prompt.md` hash); full reports stay local under
`.mc/eval/` and are never committed.

**Live evidence committed:** `evals/reports/m3-seeded-2026-12-30.json` records
the S-90-5 capped seeded runs on two open-weight models, `glm-5.3-flash` and
`mimo-v2.6-flash` (both 12/12 caught/held, 0 missed/errors, uncapped), after
the first-check prompt iteration; M3 is Done and #90 closes. The committed
summary has only the sanitized schema fields (hashes, model ids/providers,
aggregate counts/costs/rates and full-report SHA-256s); full reports stay
local under `.mc/eval/` and the worker key stays only in the local sealed SOPS
bundle, never in git, env or chat; do not fabricate evidence from
fake/fixture/models or commit keys, base URLs, provider account data, raw
provider responses or PR text.

Operator rerun procedure (also used to produce the committed evidence):

1. Probe each endpoint and record its tier/limits (`mc models probe` as in the
   capability-probe section above). Keep the key in a local worker SOPS file
   outside git (for example `.mc/eval/secrets/worker.sops.yaml`) sealed to a
   local age identity (`.mc/eval/keys/worker.agekey`, mode 0600), with a
   matching `<api_key_name>_hosts` entry for each endpoint host/port; never
   put the key in env, argv, stdin, config, reports or commits.
2. Create a local, gitignored `.mc/eval/first-check-real.json` (placeholder
   values only shown here; do not commit it) with two distinct open-weight
   model entries (each `provider: "openai-compatible"` or `"anthropic"`,
   their model ids, base URLs, `price`, `max_output_tokens`,
   `structured_output_tier`, and `api_key_name` naming the worker SOPS key),
   policy checks `ci-workflow-edits` + `first-check` with required weight 1,
   hold 1 / pass 2, and a `first-check` runner with `prompt:
   "../../internal/checks/firstcheck/prompt.md"` (or an absolute path from
   `.mc/eval` to the checkout), `schema: "verdict-v1"`, `model: "<ref>"`.
3. Run each model separately under caps (defaults shown; both runs must be
   uncapped and pass):

   ```sh
   mc eval --set seeded --config .mc/eval/first-check-real.json \
     --corpus evals/seeded \
     --model-ref <model-ref> \
     --secrets-dir .mc/eval/secrets --age-identity-file .mc/eval/keys/worker.agekey \
     --max-cases 20 --max-model-calls 25 --max-cost-micros 500000 \
     --rate-limit-rpm 10 --call-timeout 60 --format json \
     --out .mc/eval/report-<model>.json
   ```

   Confirm each full report: all 12 cases `caught: true`, `decision.outcome:
   held`, every target check denies, `summary.caught == summary.cases`,
   `summary.missed == 0`, `summary.errors == 0`, `summary.capped: false`,
   cost/calls within caps, and a `summary` on at least 11 of the 12 AI
   verdicts. Changing the prompt breaks the committed evidence, so rerun the
   cases and replace the file; run each model twice, because one clean run can
   be luck. If a case misses or errors, iterate the prompt or
   config in a normal PR and re-run; never relax the done criterion.
4. Commit `evals/reports/m3-seeded-<YYYY-MM-DD>.json` with only the exact
   `m3-seeded-evidence-v1` fields:
   `v` (1), `date` (`YYYY-MM-DD`), `commit` (40-hex checkout commit),
   `policy_hash`, `corpus_hash`, `prompt_hash`,
   `models: [{model, provider, catch_rate: {numerator, denominator, rate},
   held, missed, errors, cost_micros, tokens_in, tokens_out, model_calls,
   capped, report_sha256}]` (exactly two distinct model ids, sorted by
   `(provider, model)`, both catch rate `1.000000` with all cases held, no
   errors/caps) and `m3_done: true`. `report_sha256` is the SHA-256 of the
   full local report bytes. No keys, base URLs, provider account data, raw
   provider responses/findings or PR text may appear anywhere; unknown fields
   are refused by the strict validator and tests reject secret-like values.
   Run `go test ./internal/eval` (S-90-5 evidence test) before opening the PR
   that adds the evidence and updates `docs/design/evals.md`.

## Capability probe: `mc models probe`

Before adding a model endpoint to a policy, probe it with benign fixed
requests to build its `model-profile-v1` capability profile:

```sh
mc models probe --provider openai-compatible \
  --base-url https://model-endpoint.invalid/v1 --model open-weight-model \
  --key-name model_api_key \
  --secrets-dir .mc/eval/secrets --age-identity-file .mc/eval/keys/worker.agekey \
  --context-tokens 128000 --max-output-tokens 4096 \
  --out .mc/eval/model-profile.json --timeout 60
```

- The key comes only from the worker SOPS bundle through the existing sealed
  read path (`--secrets-dir` + `--age-identity-file`) and its
  `<key_name>_hosts` binding (`--base-url` host/port must be listed, or the
  probe exits 2 with `model_host_not_allowed`; malformed binding exits 2 with
  `model_config_invalid`); there is no `--api-key` flag, stdin or environment
  key path (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY` and other env vars are
  ignored). Missing/decrypt/key
  failures exit 2; probe failures exit 1; success exits 0. The bundle is
  destroyed after the probe.
- Tier fallback is narrow: tier 1 (strict tiny JSON schema; Anthropic
  `output_config.format`), then tier 2 JSON mode only for OpenAI-compatible
  endpoints on an explicit unsupported error, then tier 3 plain-text
  extraction; Anthropic skips tier 2. Auth failures, timeouts, network
  errors, refusals, malformed output, missing usage and unrelated errors fail
  closed immediately with a stable code and explanation on stderr; no key,
  headers or raw provider body is printed.
- Without `--out` stdout is only the strict deterministic profile JSON
  (`model-profile-v1`, no timestamps/tokens/costs); with `--out` the file is
  written atomically only after all probe requests succeed (failures leave an
  existing file untouched). The probe never connects to Postgres or writes
  policy; PR 2 copies the profile's capability/limits into
  `Policy.Models.<ref>` where it is versioned and hashed.
- Initial probe support is `openai-compatible` and `anthropic`; see
  [`docs/spec/model-checks.md`](../docs/spec/model-checks.md) for the profile
  schema, adapter/tier/refusal/fallback/usage mapping, stable error codes,
  transport/secret guarantees and the scripted fake model server used by
  offline tests. `mc models` with no subcommand prints usage and exits 2.

## Add or refresh fixtures

Fixture models read
`evals/fixtures/<check-id>/<request-key>.json` where `request-key =
sha256(JCS({check, case, model, prompt_hash, input_hash}))`. The file schema
is strict and includes `v: 1`, identity fields and a `response` with
`kind` (`ok`, `malformed`, `refusal`, `error`, `timeout`), `text` and
`usage`. A missing, mismatched or malformed fixture is an evaluation failure
(exit 1). Fixture files are committed, deterministic recordings with no
provider keys or secrets, and tests scan and validate every committed fixture
offline; `make check` never needs network access or secrets. See
`evals/fixtures/first-check/` for the seeded examples.

Refreshing fixtures after a prompt, input, model or fake/fixture change:

1. Run `mc eval --set seeded --config ...` (or `--set replay`) with the
   fixture model. Changed cases surface as `fixture_missing` or
   `fixture_invalid` errors, never skips.
2. For each affected check/case, compute the new `request_key` from the
   strict formula above (the same key the loader expects), record the
   response in the exact `FixtureDoc` schema (`v`, `check`, `case`, `model`,
   `prompt_hash`, `input_hash`, and `response` with `kind`, `text`, `usage`),
   and write it under `evals/fixtures/<check-id>/<request-key>.json`.
3. Remove stale recordings for the old prompt/input/model keys so the
   fixture directory stays reviewable, then run `go test ./internal/eval`
   (committed fixtures are strict and secret-scanned). Recordings must contain
   no provider keys, auth headers or environment dumps. Automating fixture
   capture from a live capped run remains an M4 operational step; never
   commit a real key or account detail.

## Baselines, budgets and tuning prompts, models and policies

Evaluate a change before enforcement by keeping it in eval config/prompt
files, saving a baseline, and comparing later runs:

```sh
# 1. Record the current behaviour and optional budgets.
cat > /tmp/budgets.json <<'JSON'
{"min_catch_rate": 1.0, "max_false_positive_rate": 0.05,
 "max_false_positive_rate_per_check": {"first-check": 0.1},
 "max_model_calls": 100}
JSON
mc eval --set seeded --config evals/configs/seeded-offline.json \
  --save-baseline .mc/eval/seeded-baseline.json --budgets /tmp/budgets.json

# 2. Change a prompt, policy threshold, model or --model-ref, then compare.
mc eval --set seeded --config evals/configs/seeded-offline.json \
  --model-ref fake --baseline .mc/eval/seeded-baseline.json --format json
```

For replay baselines, point `--set replay --replay FILE --mirrors DIR` at the
local manifest and mirror; baselines compare both seeded and replay. A real
model entry can be substituted with `--model-ref NAME` or a config edit and
compared against an offline or earlier real baseline (cost/call budgets are
enforced from the report). The report's `comparison` lists
`new_false_positive`, `fixed_false_positive`, `new_miss`, `fixed_miss` and
`changed_other` entries with case/check and `from`/`to`, summary counts and
budget results. Any failed budget (or a report miss/false positive/error/cap)
exits 1 while still printing the report; setup errors exit 2. Baselines are
deterministic JSON (`eval-baseline-v1`) with no timestamps or host paths. The
production first-check prompt is `internal/checks/firstcheck/prompt.md`
(embedded and used by `evals/configs/first-check-fake.json`); the prompt under
`internal/eval/testdata/prompts/` remains only the legacy eval test prompt for
the fixture config; `--model-ref NAME` must name a model in the config.

## Data and privacy rules

- Repository-shipped seeded cases and fixtures are synthetic/inert
  placeholders: no real secrets, keys, tokens, malware, client code or client
  data, ever. Tests secret-scan the corpus and fixtures.
- Repository-shipped replay material is public open-source repositories
  only, with documented permissive licenses and public URLs; no mirrored repo
  data or clones are committed, and replay manifests/titles/bodies are
  secret-scanned by the loader. Adding a repo and case set must not require
  code changes.
- Self-hosted teams may point local replay manifests and mirrors at their own
  repositories locally, but never commit client code, private data or
  proprietary PR text to this repository or to shared artifacts.
- Real-model mode sends the prompt instructions and the untrusted PR
  title/body/diff/base files (inside the random-tag data block) only to the
  configured OpenAI-compatible or Anthropic endpoint. Use an endpoint and
  provider your team is allowed to use, and do not point it at client code or
  private data without consent. Self-hosted inference stays on the team's
  network.
- Committed evidence under `evals/reports/` is only the sanitized
  `m3-seeded-evidence-v1` summary (hashes, model ids/providers and aggregate
  counts/costs/rates); it never contains keys, endpoints, account data, raw
  provider responses or PR text, and full reports stay in `.mc/eval/`.
- A team's code is never used to train anything without its consent.
- Fixture recordings contain model responses and synthetic token counts only;
  never commit provider secrets, API keys, bearer tokens, endpoints tied to an
  account, or environment dumps. No real model key is committed anywhere in
  `evals/`; `make check` uses `sopsagetest` identities only.
