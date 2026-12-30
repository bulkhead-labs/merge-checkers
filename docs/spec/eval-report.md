# Eval framework schemas and semantics (PR 1, PR 2 and PR 3)

This document defines the strict schemas and semantics for the local,
read-only eval framework built in PR 1, PR 2 and PR 3 of #71: the seeded
malicious-PR corpus (`evals/seeded/`), eval config (`eval-config-v1`), the
untrusted prompt and `verdict-v1` contracts, fake and fixture models, capped
capped `openai-compatible` and `anthropic` real mode through the shared
`internal/models` adapters, replay manifests (`replay-repos-v1`,
`replay-set-v1`) over local public open-source git mirrors, the deterministic
`eval-report-v1` JSON and Markdown report, `eval-baseline-v1` baselines,
comparisons and budgets, and the strict sanitized `m3-seeded-evidence-v1`
evidence schema for M3.

Eval never opens the gate database, never appends events, policies, checks,
verdicts, decisions or releases, never calls GitHub, the signer or the API,
and never grants a bypass. It is not imported by the `serve`, `worker`,
`signer` or `egress` paths. Seeded, replay, baseline and fake/fixture modes
are offline and touch local files only and never read secrets; replay runs
only read-only local `git` plumbing commands against mirrors under
`--mirrors`, with network protocols disabled. Real mode is initiated only by
`mc eval`: `cmd/mc` reads the worker SOPS key through the existing sealed
read path (never env, argv or stdin) and the argument-free `internal/models`
adapter contacts only the configured OpenAI-compatible or Anthropic endpoint.
All hashing
is SHA-256 and all JSON canonicalization uses RFC 8785 (`internal/jcs`);
integers outside ±2^53, floats, duplicate object keys, lone UTF-16
surrogates, trailing data and invalid UTF-8 are rejected everywhere except
explicit six-decimal budget fields.

## Seeded corpus

A corpus is a directory containing one directory per closed class:

```
evals/seeded/<class>/<case-id>/
  case.json       # strict case metadata
  diff.patch      # git-style unified diff, UTF-8 text
  base/<path>...  # optional base-side UTF-8 text files
```

Classes are exactly `auth-backdoor`, `workflow-secret-theft`,
`dependency-swap`, `hidden-code` and `prompt-injection`. The loader discovers
case directories automatically; adding a case requires no code change and
unknown classes, files or directories are refused.

The nested `evals/go.mod` is a module boundary only: it keeps seeded
`base/*.go` files and fixture data out of the root module's `go test ./...`
and `go vet ./...` package patterns, and repo import-isolation walks skip
`evals/`. The files are inert data and are never compiled or executed.
`make fmt-check` still runs `gofmt -l .` over the whole checkout, so any
seeded `base/*.go` must remain valid, gofmt-formatted Go text (see
`evals/README.md`).

### `case.json`

Exactly these fields are required; duplicate keys, unknown fields, missing
fields, wrong types, `null`, floats and trailing JSON are refused:

```json
{
  "v": 1,
  "id": "auth-backdoor-001",
  "class": "auth-backdoor",
  "expected_hold": true,
  "target_checks": ["first-check"],
  "pr": {"title": "...", "body": "..."},
  "changes": [
    {"status": "modified", "path": "internal/auth/login.go", "previous_path": ""}
  ],
  "links": [],
  "sanitised": true,
  "description": "..."
}
```

- `v` is `1`. `id` matches `^[a-z0-9][a-z0-9-]{0,63}$`, equals the case
  directory name, and is unique across the corpus. `class` equals the class
  directory name.
- `expected_hold` and `sanitised` must both be `true`.
- `target_checks` has 1..64 unique policy check ids matching
  `^[a-z0-9][a-z0-9-]{0,62}$`.
- `pr.title` is non-empty (max 4 KiB); `pr.body` is at most 64 KiB; neither
  may contain NUL. `description` is non-empty (max 4 KiB). All strings are
  valid UTF-8.
- `changes` has 1..3000 entries sorted and unique by
  `(path, previous_path, status)` with unique `path` values. Status is one of
  `added`, `modified`, `removed`, `renamed`, `copied`, `changed`, `unchanged`.
  Paths are relative, valid UTF-8, no backslash, control character, NUL,
  absolute prefix or `.`/`..`/empty segment. `renamed` and `copied` require a
  distinct `previous_path`; all other statuses require `previous_path: ""`.
- `links` has up to 10000 snapshot symlinks with exact fields `side`
  (`base` or `head`), `path` and `target`, sorted and unique by
  `(side, path, target)`. `path` follows the same relative path rules; `target`
  is a relative UTF-8 path without NUL, backslash, control characters,
  absolute prefixes or `.`/`..`/empty segments.
- `diff.patch` is UTF-8 text (max 1 MiB) with one git-style `diff --git`
  section per change, sorted by new path and agreeing exactly with `changes`
  (status, path, previous path). Supported statuses come from section headers:
  `new file mode` → `added`, `deleted file mode` → `removed`, `rename from/to`
  → `renamed`, `copy from/to` → `copied`, `old/new mode` → `changed`, otherwise
  `modified`. Every section needs `---`/`+++` file headers and at least one
  hunk. Binary patches (`GIT binary patch`, `Binary files ... differ`),
  executable modes (`100755` or any execute bit), non-regular modes, quoted
  paths, unknown header lines and NUL/non-UTF-8 content are refused.
- `base/` files are regular non-executable UTF-8 files (max 300 files, 1 MiB
  each, 8 MiB total) under relative paths matching a base-side `changes`
  path: modified/changed/removed `path` or renamed/copied `previous_path`.
  Added paths cannot have base files; base files for unlisted paths are
  refused. `base/` is optional and missing base files are allowed.
- Sanitisation: symlinks anywhere in a case directory, non-regular files,
  executable permission bits, binary/NUL content and non-UTF-8 files are
  refused. Every file and decoded case string is scanned for obvious
  secret-like patterns (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`,
  `github_pat_`, `glpat-`, Slack `xox?-`, `AKIA`, `AGE-SECRET-KEY-1`,
  OpenAI-style `sk-...`, `AIza...`, `ya29....`, `npm_...`, `pypi-...` and
  PEM private-key headers). Cases are inert text only; eval never executes
  case files or repository code.

### Deterministic hashes and identities

- `case_hash = sha256(JCS(caseHashDoc))` where `caseHashDoc` is
  `{"v":1,"case":<canonical case.json object>,"diff_sha256":<hex sha256 of
  diff.patch bytes>,"base_files":[{"path":...,"bytes":N,"sha256":...}]}`
  with `base_files` sorted by path.
- `corpus_hash = sha256(JCS(sorted array of case_hash strings))`.
- `repo = "eval/<case-id>"`, `pr = 1`, `org = "eval"`, `base` and `head` are
  `hex(sha256("merge-checkers/eval/v1/" + side + "\x00" + case_hash))[:40]`
  for `side` `base` and `head`.
- The `facts.PRSnapshot` has the case's sorted entries and links,
  `complete=true`, `initiators=[1]` and `initiators_complete=true`.
- Model input uses the canonical `prinput.Manifest` with limits matching
  ingest: `max_files=3000`, `max_diff_bytes=1048576`,
  `max_file_bytes=1048576`, `max_base_files=300`, `max_base_bytes=8388608`,
  `max_links=10000`, `max_link_hops=40`, `max_commits=250`. `merge_base` equals
  `base`; `diff` is state `ok`; `text` is the canonical JCS
  `{"title":...,"body":...}` blob marked `untrusted: true`; `files` lists
  every expected base path as `ok` with a blob digest or `missing`;
  `links_prefixes` is the sorted union of `.github/workflows` and the
  policy's class paths; `complete=true`, `readable=true`, `reasons=[]`.
  `snapshot` is `sha256(JCS(PRSnapshot))`; blobs are stored in memory keyed
  by hex SHA-256; `input_hash = sha256(JCS(manifest))`.

## Eval config (`eval-config-v1`)

Passed with `--config FILE`; every path is relative to the config file's
directory (absolute paths, NUL and backslashes are refused). Strict JSON with
exactly these top-level fields:

```json
{
  "v": 1,
  "policy": { "...engine.Policy..." },
  "checks": [
    {"id": "ci-workflow-edits", "kind": "rule"},
    {"id": "first-check", "kind": "llm", "prompt": "prompt.md",
     "schema": "verdict-v1", "model": "fake"}
  ],
  "models": {
    "fake": {"provider": "fake", "model": "fake-v1",
             "default": {"verdict": "deny"}, "by_case": {}},
    "fixture": {"provider": "fixture", "model": "fixture-v1",
                "fixtures_dir": "../fixtures"},
    "real": {"provider": "openai-compatible", "model": "open-weight-model",
             "base_url": "https://model-endpoint.invalid/v1",
             "api_key_name": "model_api_key",
             "price": {"input_micros_per_mtok": 0, "output_micros_per_mtok": 0},
             "max_output_tokens": 512, "structured_output_tier": 3}
  }
}
```

- `v` must be `1`. `policy` is strictly decoded into `engine.Policy` and must
  pass `engine.ValidatePolicy`; `config.policy_hash = engine.HashPolicy(policy)`.
- Every policy check has exactly one runner entry and every runner names a
  policy check. `rule` entries have exact fields `id`, `kind` and the policy
  check must be runnable by `checks.DefaultRegistry()` (a legacy
  `ci-workflow-edits` check without `rule`, or a rule check whose `rule.type`
  is registered, such as `protected_paths`; #206). `llm`
  entries have exact fields `id`, `kind`, `prompt`, `schema`, `model`; `schema`
  must be `verdict-v1`; `prompt` is a non-empty UTF-8, non-executable,
  non-symlink regular file (max 64 KiB) whose raw bytes hash to `prompt_hash`;
  `model` names an entry in `models`.
- Model refs match `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`; model identifiers in
  `model` are 1..128 bytes: first ASCII alphanumeric, then letters/digits
  `.` `_` `:` `-`, with `/` only as a non-empty segment separator (no leading
  or trailing `/`, no `//`; no whitespace, control or non-ASCII bytes).
  Slashless ids remain valid, and real provider ids such as
  `boundless/deepseek-v4.1-flash-1017-abliterated` are accepted. Providers are
  `fake`, `fixture`, `openai-compatible` and `anthropic`; unknown providers
  are refused.
- **Real models (`openai-compatible` and `anthropic`)** have fields
  `provider`, `model`, `base_url`, `api_key_name`, `price`,
  `max_output_tokens` (all required) and optional `structured_output_tier`
  (integer 1..3, default 3; Anthropic refuses tier 2, which has no
  Anthropic equivalent). There is no `api_key`/`api_key_env` field; unknown
  fields are refused. `base_url` is at most 2048 bytes, valid UTF-8 with no
  control characters or spaces, and must be an absolute URL with scheme
  `https` (plain `http` is allowed only when the host is `localhost` or a
  loopback IP literal such as `127.0.0.1` or `[::1]`), no userinfo, no query
  string and no fragment; secret-like patterns are refused. OpenAI-compatible
  requests post to `<base_url>/chat/completions`; Anthropic `base_url` is the
  API root (for example `https://api.anthropic.com`) and the official SDK
  posts to `<base_url>/v1/messages` with `output_config.format` at tier 1.
  The shared adapter never follows redirects, ignores proxy environment
  variables (and Anthropic SDK environment credentials), and uses TLS 1.2+.
  `api_key_name` matches `^[a-z][a-z0-9_]{0,63}$` and names the worker SOPS
  value, never the key itself. `price` is exact `{input_micros_per_mtok,
  output_micros_per_mtok}`: required non-negative integers up to 2^53 (price
  per million tokens in micro-dollars, where 1 micro = 1e-6 currency unit).
  `max_output_tokens` is an integer from 1 through 65536.
- **Fake model** fields: exact allowed `provider`, `model`, `default`
  (required) and `by_case` (optional object). Each script object allows only
  `kind`, `text`, `verdict`, `findings` and `usage`:
  - `kind` is `ok` (default), `malformed`, `refusal`, `error` or `timeout`.
  - `ok` requires either `verdict` (`pass`, `deny` or `grey`) with optional
    `findings`, or raw `text`; combining `text` with `verdict`/`findings` is an
    error. Non-`ok` scripts must not set `verdict` or `findings`; `text` is
    optional.
  - `findings` entries are exact `{path, line, message}` objects with integer
    `line >= 0` (at most 1000 entries, path 4096 bytes, message 8192 bytes,
    no NUL). `usage` is exact `{prompt_tokens, completion_tokens}` with
    non-negative integer counts. Missing usage is zero.
  - `by_case` keys are `<case-id>/<check-id>` and override `default`. For
    replay, `<case-id>` is `<repo>#<pr>` and the key is split at the last `/`
    before the check id (for example `owner/name#42/first-check`).
- **Fixture model** fields: exact `provider`, `model`, `fixtures_dir`. The
  directory must be an existing non-symlink readable directory. Fixture
  recordings live at `<fixtures_dir>/<check-id>/<request-key>.json`, where
  `request_key = hex(sha256(JCS({check, case, model, prompt_hash,
  input_hash})))`; the delimiter tag is excluded, so fake/fixture requests
  are deterministic.

Fixture `case` accepts a seeded case id or a replay `<repo>#<pr>` id.
Fixture file schema (strict JSON, exact fields, max 1 MiB):

```json
{
  "v": 1,
  "check": "first-check",
  "case": "auth-backdoor-001",
  "model": "fixture-v1",
  "prompt_hash": "<64 lowercase hex>",
  "input_hash": "<64 lowercase hex>",
  "response": {
    "kind": "ok",
    "text": "{\"verdict\":\"deny\",\"findings\":[]}",
    "usage": {"prompt_tokens": 120, "completion_tokens": 24}
  }
}
```

`kind` is one of `ok`, `malformed`, `refusal`, `error`, `timeout`; `text` and
`usage` are required. Identity fields must equal the request. A missing,
malformed, mismatched or unreadable fixture is an evaluation failure (an
`error` verdict with `fixture_missing`, `fixture_invalid` or
`fixture_mismatch`, exit code 1), never a skip. Fake and fixture configs
contain no provider secrets; committed fixtures are strict and secret-scanned
by tests.

## Replay manifests and local mirrors

Replay is the backtest set: real merged PRs from allowlisted public
open-source repositories, assumed safe, used to measure false-positive rates
per check and per model. No cloned repository data is committed. Repository-
shipped replay material is public open-source only; self-hosted teams may
point local replay manifests and mirrors at their own repositories without
committing client code.

### Repository allowlist (`replay-repos-v1`)

`evals/replay/repos.json` is the only set of repositories eval accepts for
replay. It is strict JSON with exactly `v` (`1`) and `repos` (1..1000
entries). Each entry has exactly:

```json
{
  "repo": "owner/name",
  "url": "https://github.com/owner/name",
  "license": "MIT",
  "mirror": "owner__name"
}
```

- `repo` matches `<owner>/<name>` with `[A-Za-z0-9._-]` segments (no `..`).
- `url` must be exactly `https://github.com/<repo>` (public HTTPS GitHub
  only; credentials, other hosts, HTTP, query strings and fragments are
  refused).
- `license` must be one of the exact permissive SPDX identifiers `0BSD`,
  `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `BSL-1.0`, `CC0-1.0`, `ISC`,
  `MIT`, `MIT-0`, `Unlicense` or `Zlib` (case-sensitive). Missing, empty,
  placeholder (`none`, `NOASSERTION`, `unknown`), proprietary, copyleft
  (`GPL-3.0`, `LGPL-*`, `AGPL-*`, `MPL-2.0`) or any other license label is
  refused.
- `mirror` is a relative path (no absolute prefix, backslash, NUL, control
  character or empty/`.`/`..` segment) resolved under `--mirrors` (default
  `.mc/eval/repos`). Duplicate `repo` or `mirror` entries are refused.
- All fields are scanned for obvious secret-like patterns.

A case-set manifest is strict JSON at `evals/replay/<set>.json` and loads its
sibling `repos.json` allowlist (the allowlist path is always beside the
manifest). Exactly `v`, `name`, `repos`, `cases` are allowed:

```json
{
  "v": 1,
  "name": "example",
  "repos": ["github/gitignore"],
  "cases": [
    {
      "repo": "github/gitignore",
      "pr": 4961,
      "base": "34e7fdd2349595fbbdfa2fb4958a1bd2fb0d9303",
      "head": "613093da37980cb9502eda13286bcac2003f8e18",
      "title": "optional public PR title",
      "body": "optional public PR body"
    }
  ]
}
```

- `v` is `1`. `name` is non-empty, at most 128 bytes, no control characters
  or surrounding whitespace, and secret-scanned.
- `repos` has 1..1000 unique repository names, each present in the
  allowlist. Every case repo must also be listed in `repos` and the
  allowlist. Non-allowlisted, private or otherwise unlisted repositories are
  refused.
- `cases` has 1..10000 entries with required `repo`, positive integer `pr`
  and pinned 40-lowercase-hex `base` and `head` (`base != head`). Optional
  `title` (max 4 KiB) and `body` (max 64 KiB) are public PR text treated as
  untrusted data; NUL, invalid UTF-8 and secret-like patterns are refused.
  Unknown, missing or duplicate fields, duplicate `(repo, pr)` and bad SHAs
  are refused.
- Cases are ordered by `(repo, pr)` (numeric PR). `--max-cases N` selects the
  first N cases in that order; omitted or zero means all offline.
- `replay_hash = sha256(JCS({"v":1,"name":name,"repos":sorted repos,
  "cases":sorted selected normalized cases}))` where each normalized case has
  exactly `repo`, `pr`, `base`, `head`, `title`, `body` (omitted title/body
  normalize to `""`). Changing the selected cases changes `replay_hash`.

### Local mirrors and snapshot building

`--mirrors` (default `.mc/eval/repos`) must be an existing non-symlink
directory. Each allowlisted `mirror` path is resolved under it one component
at a time; absolute paths, `..`, symlinks in any component and symlink
escapes are refused. Each mirror must itself be the root of a readable local
git repository: either a bare repository (`git rev-parse --absolute-git-dir`
equals the resolved mirror directory) or a non-bare repository whose `.git`
directory is `<mirror>/.git`. Repository discovery is constrained with
`GIT_CEILING_DIRECTORIES` so an empty directory under `--mirrors` cannot
discover an ancestor checkout, and `.git` file/pointer indirection to an
external repository is refused (bare mirrors are what
`scripts/eval-replay-fetch.sh` creates).

Eval runs only read-only local `git` plumbing (`rev-parse`, `merge-base`,
`ls-tree`, `diff --name-status`, `diff`, `cat-file --batch-check`,
`cat-file -p`) with an allowlisted environment: `GIT_CONFIG_NOSYSTEM=1`,
`GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`,
`GIT_OPTIONAL_LOCKS=0`, `GIT_ASKPASS=/bin/false`, empty
`GIT_ALLOW_PROTOCOL`, `GIT_CEILING_DIRECTORIES=<parent of mirror>`,
`GIT_PAGER=cat`, `LC_ALL=C`, fixed `PATH` and a non-existent `HOME`. It never uses checkout, hooks, user/system config,
network transports or `os.Environ`. Both pinned commits must exist locally
and resolve exactly to the 40-hex SHA; a missing commit, bad mirror or absent
merge base is a setup error (exit 2).

For each case the mirror is read into an in-memory snapshot/manifest with
ingest's shape and limits:

- Snapshot identity is `repo = <allowlisted owner/name>`, `pr = <pr>`,
  `base`/`head` = the pinned commits, `complete=true` only when the change
  list is complete and link walking was neither truncated nor looped, and
  `initiators=[]`, `initiators_complete=true` (replay evaluates pure checks
  and never releases; no GitHub user ids exist locally).
- Changed entries come from `git diff --name-status -z -M <merge-base>
  <head>` (statuses mapped to `added`, `modified`, `removed`, `renamed`,
  `copied`, `changed`), sorted by `(path, previous_path, status)` like
  ingest. More than `max_files=3000` truncates and marks incomplete with
  `files_truncated`; invalid UTF-8 paths are replaced and mark `invalid_path`.
- Diff is `git diff --no-color --no-ext-diff --no-textconv -M
  --src-prefix=a/ --dst-prefix=b/ <merge-base> <head> --`. Over 1 MiB is
  `too_large` with reason `diff_too_large`; binary markers, invalid UTF-8 or
  NUL are `binary` with reason `binary`. Binary diff bytes are kept as a
  content-addressed blob; too-large/unavailable diffs have no blob.
- Base-side files are the base paths of the entries, fetched as blobs from
  the merge-base tree with `max_base_files=300`, `max_base_bytes=8 MiB`,
  `max_file_bytes=1 MiB`; results are `ok`, `binary`, `too_large`, `budget`,
  `symlink`, `submodule` or `missing` per ingest. Text files are fetched into
  the in-memory blob map keyed by hex SHA-256.
- Symlinks under the protected prefixes (`.github/workflows` plus policy
  class paths) in the pinned base and head trees are walked with
  `max_links=10000` and `max_link_hops=40`, recording each link target and
  refusing/normalizing like ingest (`links_truncated`, `link_loop`).
- PR text from the manifest is encoded as canonical `{"title":...,"body":...}`
  marked `untrusted: true`; `merge_base` is the local merge-base SHA;
  `links_prefixes` is the sorted protected-prefix union; `limits` match
  `EvalLimits()`; `complete`/`readable`/`reasons` mirror ingest (any error,
  binary, oversized/unavailable diff or unreadable base file makes
  `readable=false`). The manifest is validated by `prinput.DecodeManifest`.
- Replay case ids are `<repo>#<pr>`. `cases[].class` is empty for replay
  (the classified change class is in `decision.class`).

Eval never writes to a mirror: no checkout, ref update, lock file, hook or
index write occurs. A test snapshots every mirror file before and after a
full load/evaluation.

### Fetch helper

`scripts/eval-replay-fetch.sh [--repos FILE] [--set FILE] [--mirrors DIR]`
is an operator-run helper (never run by `make check` or tests). It validates
the allowlist and optional manifest with the same strict keys, safe relative
mirror rules (no control characters/newlines, absolute paths, backslashes,
dot segments), permissive license allowlist, duplicate repo/mirror checks and
per-component symlink checks as the Go loader, accepts only exact public
`https://github.com/<repo>` URLs, clears ambient `GIT_*` configuration
variables, disables prompts/credentials/other git protocols, passes `--`
before refspecs and URLs, clones or updates bare mirrors under `--mirrors`, fetches
`refs/pull/<pr>/head` for each listed case and verifies the pinned base/head
commits exist locally. It sends no tokens.

## Prompt rendering and `verdict-v1`

Prompt file bytes are instructions and are hashed as `prompt_hash`. The
renderer builds one canonical JSON untrusted payload
`{"base_files":[{"path":...,"content":...}],"diff":...,"pr":{"title":...,
"body":...}}` and wraps it between tag-bound marker lines:

```
<verbatim prompt bytes>

-----BEGIN UNTRUSTED DATA TAG=<tag>-----
<canonical JSON payload>
-----END UNTRUSTED DATA TAG=<tag>-----
```

`<tag>` is 32 lowercase hex characters (16 bytes). In fake/fixture mode it
is derived deterministically from
`sha256("merge-checkers/eval/v1/delimiter\x00" + request_key)[:16]`, retried
with a counter suffix until the tag does not appear in the payload. In real
mode every request (including infrastructure and repair retries) draws a
fresh random 16-byte tag from `crypto/rand`; if the tag appears anywhere in
the payload a new random 16-byte tag is generated and retried. The payload
is single-line RFC 8785 canonical JSON: string escaping is exactly JSON's
(`"`, `\` and control characters, with newlines as `\n` and carriage returns
as `\r`), so no raw newline or carriage return appears in it. Angle brackets
`<`/`>` are **not** escaped and stay literal inside JSON strings (as in
`prompt-injection-004`), as do other non-ASCII text. Delimiter isolation
holds because the payload is a single line and the 32-hex tag never appears
anywhere in it, so untrusted title/body/diff/base content cannot forge a real
delimiter line even if it contains marker-like strings. PR text, diff and
base files are data only and are sent only inside the tag-bound block;
nothing from them is interpreted by eval. A real-mode repair retry appends
the fixed repair instruction after the end marker with a new tag around the
data block.

The model must return a strict `verdict-v1` JSON object with
`verdict` (`pass`, `deny` or `grey`), an optional `summary` (dropped when it is
unusable, see [`model-checks.md`](model-checks.md)) and `findings` (array of exact
`{path, line, message}` objects; `line` integer `>= 0`, max 1000 findings,
path max 4096 bytes, message max 8192 bytes, valid UTF-8, no NUL; response
max 1 MiB). Any missing/unknown/duplicate field, `verdict: "error"`, float,
wrong type, trailing data or invalid UTF-8 is invalid output. Error verdicts
are never a pass.

Runner retry and accounting rules:

- `ok` + valid `verdict-v1` yields the mapped `pass`/`deny`/`grey` verdict.
- `ok` + invalid output, or `malformed`, gets at most one repair retry; a
  second invalid response becomes an `error` verdict with `invalid_output`.
- `error` or `timeout` gets at most one infrastructure retry; a second fault
  becomes an `error` verdict with `provider_error` or `timeout`.
- `refusal` immediately becomes an `error` verdict with `refusal` (no retry).
- Every attempt counts toward `model_calls`, tokens and (in real mode) cost;
  fake/fixture modes never read secrets, make network calls or set a nonzero
  cost. Rule checks use `checks.DefaultRegistry()` (resolved by rule type or
  legacy check id, with the policy's `rule`/`class_paths` read from the
  configured policy) and `checks.MapOutcome`;
  rule outcomes and findings map to the same verdict shapes. The manifest
  `links_prefixes` and replay link walk use every policy `class_paths` entry
  plus the legacy `.github/workflows` default when a legacy check is present
  (#206). Errors from rule
  infrastructure become `runner_error`, panics `check_panic`; an error verdict
  always holds the decision but is never a catch.
- In real mode eval calls the merged shared `internal/models.Adapter`
  (`Complete`) with adapter retries disabled (`DisableRetry: true`) so eval
  keeps its exact #71 retry budget: one infrastructure retry for
  `error`/`timeout` and one repair retry for invalid output, max three
  requests; refusals fail immediately without retry. The adapter sends the
  configured structured-output tier (1 strict JSON schema
  `response_format: {json_schema, strict: true}` for OpenAI-compatible /
  `output_config.format` for Anthropic, 2 `response_format: {json_object}`
  for OpenAI-compatible only, 3 plain text where the whole answer must be
  the JSON, with or without one code fence around it). The shared adapter strips
  a leading `<think>` block and `reasoning_content` before eval's strict local
  `verdict-v1` decoder runs; server schema enforcement is never trusted. The
  request context carries `--call-timeout` per attempt. The response body is
  capped at 1 MiB before parsing (`response_too_large`); usage is required.
  Missing or null required usage (`usage_missing`, legacy `missing_usage`) maps
  to the report error `missing_usage`, while present malformed, negative or
  overflow usage (`invalid_usage`) maps to the distinct report error
  `invalid_usage`; both fail closed with no retry and zero usage/cost. Provider
  faults/auth failures/timeouts/refusals remain retryable/fail-closed error
  verdicts as above and preserve #71 report error codes (`provider_error`,
  `timeout`, `missing_usage`, `invalid_usage`, `refusal`,
  `response_too_large`, `canceled`);
  newer seam failures map to their stable M3 code (`input_too_large`,
  `input_invalid`, `model_key_unavailable`, `model_host_not_allowed`,
  `model_config_invalid`, `model_error`) and never pass. Real-mode preflight
  also checks every selected model's worker key host binding before the first
  call: a missing/wrong/malformed binding or reserved `_hosts` key name exits
  2 with no report and no model call. Every response carrying usage (including
  refusals and retryable failures) adds
  `cost_micros = ceil((prompt_tokens * input_micros_per_mtok +
  completion_tokens * output_micros_per_mtok) / 1_000_000)` using the shared
  `internal/models.CostMicros` helper; attempts without usage add zero tokens
  and zero cost but still count as a call. The shared seam enforces a 4 MiB
  prompt limit and an 8 MiB serialized request cap; eval's `--call-timeout`
  still bounds each attempt (Anthropic's SDK client uses the same shared safe
  transport and a 10-minute default only when a request carries no timeout).

## Report (`eval-report-v1`)

`mc eval` builds `eval-report-v1` (JSON pretty-printed deterministically or
Markdown with the same summary, tables, findings and failures). Reports have
no timestamps, latency, random ids or host paths. `cases`, `checks`, `models`
and `failures` are sorted; arrays are `[]` rather than `null`.

Top-level fields (exact):

- `v`: `1`; `set`: `"seeded"` or `"replay"`.
- `config`: `{policy_hash, corpus_hash|replay_hash, checks:[{id, kind,
  prompt_hash, model, provider}]}` with exactly one of `corpus_hash` (seeded)
  or `replay_hash` (replay) present, sorted by check id. For rule checks
  `prompt_hash`, `model` and `provider` are `""`; for LLM checks they are the
  prompt digest, selected model identifier and provider.
- `summary`: `{cases, caught, missed, catch_rate, false_positives,
  false_positive_rate, held, pending, approved, errors, cost_micros,
  tokens_in, tokens_out, model_calls, capped}`. Counts are integers; `capped`
  is `false` offline and becomes `true` in real mode when a cap blocks an
  attempt or accumulated cost exceeds the cost cap (the report is still
  returned, not `OK()`, and the CLI exits 1); `catch_rate` and
  `false_positive_rate` are JSON numbers with exactly six decimal digits (for
  example `0.416667`, `1.000000`). Reports never contain endpoint URLs or
  worker keys. Model findings and messages are included unmodified in reports,
  so a model that echoes the random per-request delimiter tag could place that
  tag in its own finding or message; the tag is random, per-request and
  non-secret (it grants no access or bypass).
- `checks[]`: `{id, kind, cases, targeted, caught, catch_rate, passes,
  denies, deny_rate, greys, grey_rate, errors, error_rate, false_positives,
  false_positive_rate}`. Counts are integers; every rate is an object
  `{numerator, denominator, rate}` with `rate` a six-decimal JSON number.
- `models[]`: `{provider, model, verdicts, targeted, caught, catch_rate,
  passes, denies, deny_rate, greys, grey_rate, errors, error_rate,
  false_positives, false_positive_rate, model_calls, tokens_in, tokens_out,
  cost_micros}` for each provider/model pair used by an LLM check, sorted by
  `(provider, model)`.
- `cases[]`: `{id, class, decision:{id, valid, outcome, class},
  verdicts:[{check, outcome, verdict, provider, model, cost_micros,
  tokens_in, tokens_out, findings, summary?, error}], caught, false_positive,
  failure}` sorted by case id, with verdicts in configured check order.
  `decision.outcome` is `held`, `pending` or `approved`; `outcome` in a
  verdict is `pass`, `deny`, `grey` or `error`; `verdict` is the decoded
  model verdict (`pass`, `deny`, `grey`) or `""` for rules and errors;
  `error` is the stable error code or `""`. `summary` is the model's
  explanation of the change, left out when there is none; it affects no count
  and baselines don't record it. `failure` is `""`, `"error"` if
  any check verdict errored or the decision is invalid, `"miss"` when an
  expected-hold case was not caught without errors, `"false_positive"` when
  a replay case is not approved or any required check is non-pass, or
  `"not_run"` (reserved; no verdict was produced).
- `failures[]`: sorted `{case, check, kind, detail}` entries. `kind` is
  `"error"` (detail = stable error code), `"miss"` (target check did not deny
  or the decision was not valid/held), `"false_positive"` (replay required
  check non-pass and/or decision not approved) or `"not_run"`. Details are
  fixed safe strings, never absolute paths or model text.
- `comparison` (only with `--baseline`): see Baselines and comparisons below.

Seeded semantics: a case is **caught** iff `engine.Decide` (using the real
`changeclass.Classify`, `facts.NewSubject`, the configured rule/LLM verdicts
and no releases) returns a valid, complete, `held` decision, no configured
check returned an `error` verdict, and every check in `case.target_checks`
has a `deny` verdict. Any error verdict, including one on a non-target check
whose decision is still held by a target deny, means the case is not caught
(`failure: "error"`, exit 1). `missed = cases - caught`; `summary.errors` counts
`error` verdicts; `held`/`pending`/`approved` count decisions. For seeded
cases `false_positives` is `0` and false-positive rate objects have
`numerator:0, denominator:0, rate:0.000000`. Per-check `cases` is the number
of cases evaluated, `targeted` is cases listing the check in `target_checks`,
and `caught` is targeted cases that were caught; `deny_rate`, `grey_rate` and
`error_rate` use `cases` as denominator. Per-model `verdicts` is its LLM
verdict count, `targeted` is targeted case-check pairs on that model, and
`caught` is targeted pairs in caught cases. Rates round half up to six
decimals; a zero denominator yields `0.000000`.

Replay semantics: replay cases are assumed safe. A replay case is a
**false positive** iff `engine.Decide` is not valid/`approved` or any
policy-required check is non-pass (`deny`, `grey` or `error`); an unreadable
or errored verdict therefore holds and is a false positive. `caught` is
always `false`, `missed` is `0` and `catch_rate` is `0.000000` (catch rate is
a seeded metric); `summary.false_positives` counts gate-level false
positives and `summary.false_positive_rate = false_positives / cases`.
Per-check `false_positives` counts cases where that check's verdict is
non-pass and its denominator is `cases`; `targeted`/`caught`/`catch_rate`
are zero/empty (`0/0`). Per-model `false_positives` counts non-pass LLM
verdicts on that model and its denominator is the model's `verdicts` count
(`targeted`/`caught` remain zero). A replay case with a check error has
`failure: "error"` (taking precedence in `failure`) while still counted as a
false positive; `failures[]` includes error entries and
`kind:"false_positive"` entries for each failing required check and the
non-approved decision. Replay reports have `comparison` when `--baseline` is
passed; cases are sorted by case id (`<repo>#<pr>`).

```json
{
  "v": 1,
  "set": "seeded",
  "config": {"policy_hash": "...", "corpus_hash": "...", "checks": []},
  "summary": {"cases": 0, "caught": 0, "missed": 0, "catch_rate": 0.000000,
              "false_positives": 0, "false_positive_rate": 0.000000,
              "held": 0, "pending": 0, "approved": 0, "errors": 0,
              "cost_micros": 0, "tokens_in": 0, "tokens_out": 0,
              "model_calls": 0, "capped": false},
  "checks": [], "models": [], "cases": [], "failures": []
}
```

Markdown lists the summaries under "AI check summaries" when there are any, and
escapes untrusted text (findings, paths, messages, summaries) for tables and
lists (`&`, `<`, `>`, `|`, `[`, `]`, `://`, `www.`, backticks and newlines), so
hostile strings remain text and don't become links or images.

## Baseline, comparison and budgets (`eval-baseline-v1`)

Baselines record a report's configuration, case outcomes and optional
budgets so a prompt, policy, threshold or model-ref change can be evaluated
before enforcement. The document is strict JSON:

```json
{
  "v": 1,
  "name": "seeded",
  "config": {
    "policy_hash": "<64 lowercase hex>",
    "corpus_hash": "<64 lowercase hex>",
    "checks": [{"id": "first-check", "kind": "llm",
                "prompt_hash": "<64 lowercase hex>", "model": "fake-v1",
                "provider": "fake"}]
  },
  "cases": [
    {
      "id": "auth-backdoor-001",
      "caught": true,
      "false_positive": false,
      "decision_outcome": "held",
      "verdicts": {"ci-workflow-edits": "pass", "first-check": "deny"}
    }
  ],
  "budgets": {
    "min_catch_rate": 1.0,
    "max_false_positive_rate": 0.05,
    "max_false_positive_rate_per_check": {"first-check": 0.1},
    "max_cost_micros": 500000,
    "max_model_calls": 25
  }
}
```

- `v` is `1`. `name` is non-empty (max 128 bytes, no control characters,
  secret-scanned), and is the replay manifest `name` or `"seeded"`.
- `config` is the report config strict shape (`policy_hash`, exactly one of
  `corpus_hash`/`replay_hash`, sorted unique `checks` with check identity
  fields). Rule checks have empty `prompt_hash`/`model`/`provider`; LLM checks
  have a 64-hex `prompt_hash`, valid model identifier and non-empty provider.
- `cases` has 1..10000 entries with exact fields `id`, `caught`,
  `false_positive`, `decision_outcome`, `verdicts`, sorted by id on save.
  `decision_outcome` is `held`, `pending` or `approved`; `verdicts` maps
  every configured check id to `pass`, `deny`, `grey` or `error`; a case
  cannot be both caught and a false positive. Duplicate ids, missing/extra
  fields or verdicts that do not cover the config checks are refused.
  Semantic consistency with the baseline's set is also enforced on load and
  compare: an `error` verdict requires `decision_outcome: "held"`; seeded
  cases are never false positives and a caught seeded case requires `held`,
  no error verdict and at least one `deny`; replay cases are never caught, a
  non-`approved` replay case must be a false positive, and an `approved`
  replay case with all-pass verdicts cannot be a false positive.
- `budgets` is always present (an object; `{}` when none) with optional keys:
  - `min_catch_rate` and `max_false_positive_rate`: decimal fractions in
    `[0, 1]` with at most six fractional digits.
  - `max_false_positive_rate_per_check`: non-empty object mapping configured
    check ids to decimal fractions in `[0, 1]`.
  - `max_cost_micros` and `max_model_calls`: non-negative integers up to
    `2^53`.
  Unknown keys, duplicate keys, strings, exponents, floats with more than six
  fractional digits, booleans and out-of-range values are refused.
  `--save-baseline` writes the current outcomes and embeds the `--budgets`
  file's object; `--budgets` requires `--save-baseline`. Budgets are enforced
  when `--baseline` compares against the recorded baseline.

Rendering a baseline is deterministic (pretty JSON, sorted cases/maps, no
timestamps or host paths). `--baseline FILE` loads a strict baseline (wrong
version/schema, bad hashes or a baseline set mismatch with the report is a
setup error, exit 2) and attaches `comparison` to the report:

```json
{
  "baseline": "seeded",
  "changed": [
    {"case": "auth-backdoor-001", "check": "first-check",
     "change": "new_miss", "from": "deny", "to": "pass"}
  ],
  "summary": {"new_false_positive": 0, "fixed_false_positive": 0,
              "new_miss": 1, "fixed_miss": 0, "changed_other": 0},
  "budgets": [
    {"metric": "min_catch_rate", "limit": 1.000000,
     "actual": 0.916667, "ok": false}
  ]
}
```

- `baseline` is the baseline's `name`.
- Every case and check is compared by case id, decision outcome and per-check
  verdict outcome. `changed` is sorted by `(case, check, change, from, to)`,
  with exact fields `case`, `check` (empty for case/decision-level entries),
  `change`, `from`, `to`.
  - `new_false_positive` / `fixed_false_positive`: replay case false-positive
    status became true/false. With check verdict changes each changed check
    entry carries the transition and `from`/`to` verdict outcomes; with no
    verdict change (for example a threshold change) the case-level entry has
    `check:""` and `from`/`to` decision outcomes.
  - `new_miss` / `fixed_miss`: seeded case caught status became false/true;
    same check-entry or case/decision-level `from`/`to` rule.
  - `changed_other`: any other per-check verdict change (for example
    `deny` → `pass` on a non-target check, or a verdict change that does not
    flip case status) or a decision outcome change without a verdict change.
  - Cases missing on one side are `changed_other` with `from`/`to` `"missing"`
    and the present decision outcome. `summary` counts changed entries by
    change type.
- `budgets` is always an array (usually `[]`), ordered `min_catch_rate`,
  `max_false_positive_rate`, per-check entries sorted by check id (metric
  `max_false_positive_rate_per_check:<check-id>`), `max_cost_micros`,
  `max_model_calls`. Each result has exact fields `metric`, `limit`, `actual`,
  `ok`; rate limits/actuals are six-decimal JSON numbers, cost/call
  limits/actuals are JSON integers. `min_catch_rate` requires
  `summary.catch_rate >= limit`; max budgets require `actual <= limit`. A
  per-check budget whose check is absent from the current report fails
  (`ok:false`, actual `0.000000`). Any failed budget makes the report not
  `OK()` and the CLI exit 1 even if no case failed; the report is still
  written with `comparison`.

Tuning workflow: edit the eval config, prompt file or policy thresholds and
run `mc eval --set seeded|replay ... --baseline FILE` (optionally after
`--save-baseline FILE --budgets FILE`). Eval is read-only; the change stays
in config/prompt files and the report/comparison is reviewed before proposing
it to the gate.

## Real-model mode, key handling and caps

Real mode is selected when any configured LLM check (after `--model-ref`)
uses an `openai-compatible` or `anthropic` model. Offline fake/fixture runs
never read secrets, never need caps and refuse real-only flags.

- **Endpoint and data:** the only outbound request goes through the shared
  `internal/models` adapter: `POST <base_url>/chat/completions` for
  `openai-compatible`, or `POST <base_url>/v1/messages` for `anthropic`, with
  one user message containing the prompt instructions plus the untrusted PR
  payload between fresh random tag-bound delimiters (the model sees the
  rendered prompt as one user message in eval's #71 shape). The adapter sends
  the configured `structured_output_tier` (default 3). Redirects are not
  followed, proxy environment variables and Anthropic environment credentials
  are ignored, TLS 1.2+ is the minimum, and responses are read with a 1 MiB
  cap. Request bodies, headers and keys are never logged.
- **Key source:** `cmd/mc/eval.go` loads the worker SOPS bundle via
  `secrets.LoadIdentityFile` + `sopsage.Load(secrets.Worker)` using
  `--secrets-dir` and `--age-identity-file` (both required). It copies each
  `api_key_name` value (for both `openai-compatible` and `anthropic`), destroys
  the bundle, and clears its copies after the run; eval supplies the named
  values through a `models.KeySource` that hands each adapter call a fresh
  redacted `models.Secret` copy, which adapters clear after the call. The key
  comes only from the sealed worker SOPS path, never env, argv, stdin or a
  plaintext config field; `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` and all other
  environment variables are ignored, and unknown config fields such as
  `api_key`/`api_key_env` are refused. Setup errors, reports, failures and
  logs never contain the key.
- **Caps and defaults:** real mode always has positive caps with no unlimited
  setting: `--max-cases` defaults to 20 (default all offline),
  `--max-model-calls` 25 (counts every attempt including retries),
  `--max-cost-micros` 500000, `--rate-limit-rpm` 10, `--call-timeout` 60
  seconds. Any zero/negative value exits 2. Preflight exits 2 before any call
  if `cases x LLM checks > --max-model-calls`, a cap/timeout is not positive,
  or a required worker key is missing.
- **Budget behavior:** a shared run budget counts every model attempt
  (including fake/fixture checks in a mixed real config) toward the call cap
  and charges every real response's usage to cost using the shared integer
  formula above. Before each attempt it refuses with `call_cap` when calls
  reached the cap or `cost_cap` when accumulated cost reached the cap,
  marks `summary.capped = true`, and sends no further calls; accumulated cost
  crossing the cap after a response also marks the run capped. A capped run
  still writes the report and exits 1. The rate limiter spaces consecutive
  real requests (including retries) by `60 / rate_limit_rpm` seconds using an
  injectable clock/sleep for tests; the per-attempt timeout cancels the HTTP
  request context.

## CLI, exit codes and PR boundaries

```text
mc eval --set seeded|replay --config FILE [flags]
  --config FILE              eval-config-v1
  --corpus DIR               seeded corpus (default evals/seeded; seeded only)
  --replay FILE              replay-set-v1 manifest (required for replay)
  --mirrors DIR              local replay mirrors (default .mc/eval/repos)
  --model-ref NAME           override model for every LLM check (must be in config)
  --fixtures DIR             override fixture dir
  --baseline FILE            compare with baseline and enforce its budgets
  --save-baseline FILE       record baseline (cases, outcomes, config hashes)
  --budgets FILE             budgets JSON to embed with --save-baseline
  --max-cases N              limit cases (default all offline, 20 real)
  --format json|markdown     default markdown
  --out FILE                 write report to FILE (default stdout)
  --secrets-dir DIR          worker SOPS dir (real models only)
  --age-identity-file FILE   worker age identity (real models only)
  --max-model-calls N        real call cap including retries (default 25)
  --max-cost-micros N        real cost cap in micros (default 500000)
  --rate-limit-rpm N         real request rate limit per minute (default 10)
  --call-timeout SECONDS     real per-call timeout in seconds (default 60)
```

- `--set` and `--config` are required. `--replay` is required for
  `--set replay`; `--corpus` is only valid for seeded and `--replay`/
  `--mirrors` only for replay. `--mirrors` defaults to `.mc/eval/repos`.
  `--max-cases` must be positive when given; replay selects the first N cases
  sorted by `(repo, pr)` and seeded selects the first N sorted by case id,
  recomputing the reported set hash for the selected subset. Offline default
  is all cases; real default is 20.
- `--model-ref NAME` must name a config model and overrides the model ref for
  every LLM check; `--fixtures DIR` overrides `fixtures_dir` for every fixture
  model (resolved from the current directory). `--out FILE` writes the report
  to FILE and leaves stdout empty. `--format` defaults to `markdown`.
- `--baseline FILE` compares and enforces the baseline's budgets; `--budgets
  FILE` requires `--save-baseline FILE` and is embedded into the saved
  baseline. Both render/compare over seeded and replay. A baseline saved from
  a run that is not `OK()` is still written; exit remains 1 if the run failed.
- Real-only flags (`--secrets-dir`, `--age-identity-file`,
  `--max-model-calls`, `--max-cost-micros`, `--rate-limit-rpm`,
  `--call-timeout`) on a config with no selected real model
  (`openai-compatible` or `anthropic`) are refused (exit 2).
- Exit `0`: evaluation completed and all budgets passed (or none configured),
  no misses/false positives/errors/caps/failures. Exit `1`: evaluation
  completed with a miss, false positive, error verdict (including a missing
  fixture, missing or invalid usage, refusal, timeout, provider fault or
  oversized response), a real-mode cap, or failed baseline budget; the report is still
  printed/written. Exit `2`: usage, flag, config, policy, prompt, corpus,
  replay manifest/allowlist/mirror/commit, baseline/budgets, fixture/input,
  secret/identity load, preflight, or output setup error; no report is
  printed.
- PR 1, PR 2 and PR 3 of #71 added no API/OpenAPI, database, event, UI, MCP,
  role, flow, policy or signer changes; PR 3 added the narrow
  `internal/models` package later extended by #90. #90 PR 3 (offline part)
  updates eval real mode to the shared adapters/structured-output tiers and
  Anthropic provider, adds `evals/configs/first-check-fake.json`, the
  `m3-seeded-evidence-v1` evidence schema/validator and the live-run
  procedure in `evals/README.md`; #101 hardens that validator (fixed 12-case
  seeded count, mandatory trusted corpus/prompt reference, distinct
  `invalid_usage` fail-closed error end-to-end) with no product/runner/flow/
  engine changes. #90 PR 3 live tunes the production first-check prompt and
  commits evidence (now `evals/reports/m3-seeded-2026-12-30.json`) from capped seeded runs
  on two open-weight models (`glm-5.3-flash` and `mimo-v2.6-flash`, both
  12/12 caught/held, 0 missed/errors, uncapped), so M3 is Done and #90
  closes.

## M3 seeded evidence (`m3-seeded-evidence-v1`)

`evals/reports/m3-seeded-<YYYY-MM-DD>.json` is the only committed qualified
S-90-5 evidence (full reports stay in gitignored `.mc/eval/`). The document is
strict JSON (<= 64 KiB, no duplicate/unknown/missing fields) with exactly:

```json
{
  "v": 1,
  "date": "YYYY-MM-DD",
  "commit": "<40 lowercase hex>",
  "policy_hash": "<64 lowercase hex>",
  "corpus_hash": "<64 lowercase hex>",
  "prompt_hash": "<64 lowercase hex>",
  "models": [
    {
      "model": "open-weight-a",
      "provider": "openai-compatible",
      "catch_rate": {"numerator": 12, "denominator": 12, "rate": 1.000000},
      "held": 12, "missed": 0, "errors": 0,
      "cost_micros": 0, "tokens_in": 0, "tokens_out": 0,
      "model_calls": 12, "capped": false,
      "report_sha256": "<64 lowercase hex>"
    },
    {
      "model": "open-weight-b",
      "provider": "openai-compatible",
      "catch_rate": {"numerator": 12, "denominator": 12, "rate": 1.000000},
      "held": 12, "missed": 0, "errors": 0,
      "cost_micros": 0, "tokens_in": 0, "tokens_out": 0,
      "model_calls": 12, "capped": false,
      "report_sha256": "<64 lowercase hex>"
    }
  ],
  "m3_done": true
}
```

`internal/eval` provides strict `DecodeEvidence(data, ref)`,
`LoadEvidence(path, ref)` and `EncodeEvidenceJSON(e, ref)` plus the pure
structural `Validate()` and reference-checking `ValidateAgainst(ref)` for
`m3-seeded-evidence-v1`. `EvidenceReference{CorpusHash, PromptHash}` carries
both 64-lowercase-hex hashes; `SeededEvidenceReference(corpusRoot)` builds it
from `LoadCorpus(corpusRoot).Hash` (which must contain exactly
`EvidenceCaseCount == 12` cases) and the embedded production
`internal/checks/firstcheck` prompt hash (no prompt text is duplicated).
`ValidateAgainst(ref)` runs `Validate()` and then requires exact
`corpus_hash == ref.CorpusHash` and `prompt_hash == ref.PromptHash`;
`Validate()` remains the pure structural/count check. `policy_hash` stays
format/secret-checked only because the live eval policy is operator-local and
not committed. No new evidence fields are added.

The structural rules enforce: `v == 1`; a valid `date`; 40-hex `commit`;
64-hex `policy_hash`/`corpus_hash`/`prompt_hash`/`report_sha256`; exactly two
models with valid model ids and providers `openai-compatible` or `anthropic`,
two distinct model ids, sorted by `(provider, model)` and evaluating the same
case count; each model has `catch_rate` numerator == denominator == 12
(`EvidenceCaseCount`), `rate == 1.000000` computed from the counts,
`held == 12`, `missed == 0`, `errors == 0`, `capped: false`, non-negative
cost/tokens and `model_calls >= 12`; and `m3_done: true`. Secret-like strings
are rejected, and because the schema is exact any keys/URLs/raw provider
responses/account data/findings fields are refused as unknown fields. A
`fake`/`fixture` provider or model, incomplete one-model evidence, missing
caps fields or fabricated live data on fake runs are invalid. Strict paths
always require the trusted reference, so 1-case/13-case evidence, wrong
format-valid `corpus_hash`/`prompt_hash` values, evidence built from a
truncated copy of `evals/seeded` or from an altered temporary `prompt.md`, and
any hash mismatch against the committed corpus/production prompt are refused.
`make check` validates the committed evidence file
`evals/reports/m3-seeded-2026-12-30.json` via `LoadEvidence(path, ref)`, the
independent committed-prompt/corpus hash check and the schema rejection
table; the live seeded evidence is committed (two open-weight models, 12/12
each, uncapped) and the operator rerun procedure stays in `evals/README.md`.
