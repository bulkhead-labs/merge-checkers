# Evals

Merge Checkers evals answer two questions: is this team ready to enforce,
and did a policy, prompt or model change break anything. The full command and
report contract is in [`docs/spec/eval-report.md`](../docs/spec/eval-report.md).
PR 1 of #71 ships the seeded corpus, the read-only eval core, fake and
fixture models, `mc eval --set seeded` and the deterministic
`eval-report-v1` JSON/Markdown report. PR 2 adds replay/backtests over local
public open-source git mirrors, baseline save/compare, regressions, budgets
and `scripts/eval-replay-fetch.sh`. Capped real-model mode lands in PR 3 of
#71.

## Run the seeded set offline

From a checkout:

```sh
mc eval --set seeded --config evals/configs/seeded-offline.json
mc eval --set seeded --config evals/configs/seeded-offline.json --format json
mc eval --set seeded --config evals/configs/seeded-offline.json --model-ref fake
mc eval --set seeded --config evals/configs/seeded-offline.json --out report.md
```

`evals/configs/seeded-offline.json` runs the real rule check
(`ci-workflow-edits` via `checks.DefaultRegistry()`), a fixture LLM check
(`first-check`, test prompt only, not an M3 production prompt) and combines
verdicts through `engine.Decide`. `--model-ref fake` switches every LLM check
to the scripted fake model. `--fixtures DIR` overrides the fixture recordings
directory. Fake and fixture modes are offline and never read secrets.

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
local manifest and mirror; baselines compare both seeded and replay. The
report's `comparison` lists `new_false_positive`, `fixed_false_positive`,
`new_miss`, `fixed_miss` and `changed_other` entries with case/check and
`from`/`to`, summary counts and budget results. Any failed budget (or a
report miss/false positive/error) exits 1 while still printing the report;
setup errors exit 2. Baselines are deterministic JSON (`eval-baseline-v1`)
with no timestamps or host paths. The prompt under
`internal/eval/testdata/prompts/` is only an eval test prompt until M3 ships
the first production prompt; `--model-ref NAME` must name a model in the
config. Capped real-model runs arrive in PR 3.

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
- A team's code is never used to train anything without its consent.
- Fixture recordings contain model responses and synthetic token counts only;
  never commit provider secrets, API keys, bearer tokens or environment dumps.
