# Evals

Merge Checkers evals answer two questions: is this team ready to enforce,
and did a policy, prompt or model change break anything. The full command and
report contract is in [`docs/spec/eval-report.md`](../docs/spec/eval-report.md).
PR 1 of #71 ships the seeded corpus, the read-only eval core, fake and
fixture models, `mc eval --set seeded` and the deterministic
`eval-report-v1` JSON/Markdown report. Replay/backtests, baselines/budgets
and capped real-model mode land in PR 2 and PR 3 of #71.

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

Exit codes: `0` all cases caught with no errors; `1` a miss, error verdict
(including a missing fixture) or failure; `2` usage/config/prompt/corpus/
fixture setup error. See the spec for the strict `eval-report-v1` schema,
rates (six decimals), retries, exit codes and the complete CLI surface.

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

## Tune prompts, models and policies

Keep changes in the eval config/prompt files first; eval is read-only and
never edits the gate's policy or events. Edit the prompt or point an LLM
check at another model entry, run `mc eval --set seeded ... --format json`
(or `--format markdown`), and review the report's `config`, `summary`,
per-check/per-model stats, cases and failures. Tests use the fixture prompt
under `internal/eval/testdata/prompts/` until M3 ships the first production
prompt. `--model-ref NAME` must name a model in the config. Baseline
save/compare, budgets and replay false-positive rates arrive in PR 2;
capped real-model runs arrive in PR 3.

## Data and privacy rules

- Repository-shipped seeded cases and fixtures are synthetic/inert
  placeholders: no real secrets, keys, tokens, malware, client code or client
  data, ever. Tests secret-scan the corpus and fixtures.
- Repository-shipped replay material (PR 2) is public open-source repositories
  only, with documented permissive licenses and public URLs; no mirrored repo
  data or clones are committed. Adding a repo and case set must not require
  code changes.
- Self-hosted teams may point local replay at their own repositories locally,
  but never commit client code, private data or proprietary PR text to this
  repository or to shared artifacts.
- A team's code is never used to train anything without its consent.
- Fixture recordings contain model responses and synthetic token counts only;
  never commit provider secrets, API keys, bearer tokens or environment dumps.
