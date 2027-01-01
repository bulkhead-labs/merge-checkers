# Build pipeline and CI

## Goal

Contributors and agents build with only the credentials their task needs. Tasks should run side by side and iterate offline, and nothing should merge without a green run on the exact commit.

## How it works today

The workflow itself is in [`process.md`](../process.md).

### Where the work runs

| Work | Runs on | State |
| --- | --- | --- |
| Coding agents | in a checkout; each task in its own git worktree, removed when the PR merges; the repo stays harness-neutral | the record lives in git and issues |
| Inner and stack loops | in the task's worktree: `mc dev` runs every role as a process with ghfake, the fake model and the task's own Postgres database and ports, using the pinned socket-only Postgres harness; `mc play` / `make play` layers a persistent seeded demo-journey playground and real embedded UI on the same stack; no Docker needed | none |
| Stack e2e (`make e2e`) | locally in the task's worktree and in GitHub Actions `.github/workflows/e2e.yml`: builds the UI (`web`), brings stacks up through `mc dev` and drives the main scenario through `GET /v1/events` and ghfake, plus the browser scenarios and the `mc play` demo journey test through the real UI and virtual authenticator, with the shared screen-fit helper `e2e/web/tests/support/overflow.ts` called by every e2e spec that renders a signed-in screen and sweeping every protected route kind and signed-in screen in `s305_screen_overflow.spec.ts` (`TestS_305_ScreenOverflowCheck`) at 1280x720 and 390x844 (the `f7c5d5c` undo demonstration was local only); `e2e/stack` runs `e2e/web` Playwright (`npx --no-install playwright test --reporter=json`) as a bounded subprocess with only non-secret loopback `MC_APP_URL` (and the loopback `MC_E2E_CONTROL_URL` plus its per-run bearer token `MC_E2E_CONTROL_TOKEN`, registered for redaction and never in argv/logs/artifacts); the Actions workflow runs on every ready `pull_request` (`types: [opened, synchronize, reopened, ready_for_review]`, job guard `if: github.event.pull_request.draft != true` so draft PRs run only after `gh pr ready`, and conditional job name `${{ github.event.pull_request.draft == true && 'e2e-draft-skipped' || 'e2e' }}`, which GitHub does not evaluate for a skipped job, so a skipped draft run never reports a green `e2e`; the same guard and conditional name `${{ github.event.pull_request.draft == true && 'e2e-webkit-draft-skipped' || 'e2e-webkit' }}` on `e2e-webkit`, so a skipped draft run never reports a green `e2e-webkit`), path-filtered pushes to `main` (paths `web/**`, `e2e/**`, `api/**`, `db/**`, `internal/alerts/**`, `internal/api/**`, `internal/audit/**`, `internal/authz/**`, `internal/blob/**`, `internal/changeclass/**`, `internal/checkname/**`, `internal/checks/**`, `internal/demo/**`, `internal/devstack/**`, `internal/doctor/**`, `internal/e2eweb/**`, `internal/engine/**`, `internal/enforce/**`, `internal/enroll/**`, `internal/eval/**`, `internal/events/**`, `internal/facts/**`, `internal/flow/**`, `internal/ghfake/**`, `internal/github/**`, `internal/ingest/**`, `internal/jcs/**`, `internal/keys/**`, `internal/llmcheck/**`, `internal/mcp/**`, `internal/mds3/**`, `internal/mirror/**`, `internal/models/**`, `internal/pgcluster/**`, `internal/pgtest/**`, `internal/play/**`, `internal/policydiff/**`, `internal/policystore/**`, `internal/prinput/**`, `internal/proposals/**`, `internal/queue/**`, `internal/release/**`, `internal/s3/**`, `internal/secrets/**`, `internal/settings/**`, `internal/signer/**`, `internal/store/**`, `internal/tokenadmin/**`, `internal/tools/noskip/**`, `internal/webauthn/**`, `internal/webui/**`, `cmd/mc/**`, `Makefile`, `.nvmrc`, `.github/workflows/**`, `go.mod`, `go.sum`, the one path list under `on.push.paths`) plus `workflow_dispatch`; two jobs, `e2e` and `e2e-webkit`, with no `needs` in either direction, each on ubuntu-latest with a 45-minute cap (`make e2e` step cap 30 minutes, WebKit run step cap 10 minutes), concurrency group `${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}` with `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`, so PR runs supersede each other per PR while pushes to `main` or manual dispatches get their own group and are never cancelled or replaced by a later merge or dispatch; on a PR a `scope` step (`fetch-depth: 2`; before setup-node and the cache restores) creates a detached worktree at `HEAD^1` in `$RUNNER_TEMP/base`, runs the base branch's `internal/tools/e2escope` against the PR checkout's merge commit (`HEAD^1..HEAD`, `--no-renames`, `--ignore-submodules=none`) with `GOMODCACHE="$RUNNER_TEMP/gomod"` and `GOCACHE="$RUNNER_TEMP/gocache"` so the restored caches stay untouched until the restore, and sets `verdict=skip` only when the tool exits 0 and prints exactly `skip`; every later step runs only when `verdict != 'skip'`, while any error or other output runs the browser tests, so a PR with no listed path changed passes without a browser; `contents: read` only, pinned action SHAs matching `ci.yml`, Node from `.nvmrc` and Go from `go.mod`, the Go cache restored from the key `ci.yml` saves (e2e never saves it), the Postgres download and npm caches shared with `ci.yml`, Playwright Chromium revision 1260 headless shell cached by `e2e/web/package-lock.json` and installed after `make web-e2e-deps` by `scripts/playwright-install-with-deps.sh 3 140 --only-shell chromium` (up to 3 bounded attempts of root `npx --no-install playwright install-deps chromium` under `timeout -k 20s 140s`, a bounded `pkill` + `dpkg --configure -a` recovery between attempts, then `npx --no-install playwright install --only-shell chromium` as the runner user; 10-minute step cap), `TMPDIR=/var/tmp`, no repository secrets or product/ghfake tokens in env/argv/logs; expected about 10 minutes per run warm; the browser is selectable with `MC_E2E_BROWSER` (`chromium` default, `firefox`, `webkit`, `brave` by `MC_E2E_BRAVE_PATH`), Chromium keeps the full suite on every ready PR; Firefox is installed through `scripts/playwright-install-with-deps.sh 3 520 firefox` (30-minute step cap) and runs its passkey-free specs on pushes to `main` and `workflow_dispatch` only (never on PRs), while the separate `e2e-webkit` job installs WebKit through `scripts/playwright-install-with-deps.sh 3 520 webkit` (30-minute step cap), caches it under its own key (WebKit revision 2413), runs `make e2e-browser MC_E2E_BROWSER=webkit` (10-minute step cap) beside `e2e` on every ready PR that needs browser tests, and uploads under its own evidence name `e2e-evidence-webkit-<run id>`; both are selected by `e2e/web/browser-matrix.json` and `internal/e2eweb`; `e2e` is required by ruleset `main`, pinned to GitHub Actions (15368), with no bypass; `make check` stays fast and browser-free | none on success; allowlisted, secret-scanned evidence under `.mc/e2e-artifacts/` uploaded with 14 days retention (failure logs/state/traces and S-123 evidence/screenshots only; the screenshots are PNG files, which the text scan can't read; keys, sealed secrets, control tokens, raw DB and raw Playwright results/traces never copied) |
| Optional mirror e2e (`make e2e-mirror`) | locally in the task's worktree, Docker-required and optional: pinned Silo (MinIO-compatible) + ClickHouse compose profile, real dev-stack flow, bucket init/WORM/IAM, mirror backfill, verify/doctor, ClickHouse s3() load/queries, outage/catch-up + incremental ReplacingMergeTree; run as one heavy job at a time via `make e2e-mirror` (`TMPDIR=/var/tmp`; the script refuses to start below 2 GiB available memory); optional manual `workflow_dispatch`-only Actions workflow (zero cost) | allowlisted secret-scanned `.mc/e2e-artifacts/mirror-<run>/evidence.json` only; containers/volumes/run dir cleaned; never `make check`/`mc dev` |
| `make check` on every ready (non-draft) PR and push to `main`; `make race` on pushes to `main` only | GitHub Actions, one job `check` on ubuntu-latest, 45-minute cap (10-minute caps on the make check steps and 30 minutes on `make race`; warm main-push `check` jobs take about 25-32 minutes: the make check steps about 8-10.5 minutes, the `make race` step about 15-19 minutes and setup 1-2 minutes); `pull_request` triggers `types: [opened, synchronize, reopened, ready_for_review]` with job guard `if: github.event.pull_request.draft != true` so draft PRs run CI only after `gh pr ready` and conditional job name `${{ github.event.pull_request.draft == true && 'check-draft-skipped' || 'check' }}`, which GitHub does not evaluate for a skipped job, so a skipped draft run never reports the required `check`, and concurrency group `${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}` with `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`, so PR runs supersede each other per PR while every push to `main` gets its own group and is never cancelled or replaced as a pending run by a later merge; pinned `actions/setup-node` from `.nvmrc` runs before the checks for `web-check` and `web-e2e-check`, with npm cache keyed on both `web/package-lock.json` and `e2e/web/package-lock.json`; no browser install; the `make check` prerequisites run in Makefile order as three bounded steps (`make fmt-check vet`, `make openapi sqlc-check api-check web-check web-e2e-check`, `make test`) so a cold build cannot time out the whole check, while local `make check` is unchanged; `actions/setup-go` sets `cache: false` and explicit `actions/cache/restore`/`actions/cache/save` steps cache `~/go/pkg/mod` then `~/.cache/go-build` under an OS/arch/Go-version/`go.mod`+`go.sum` key with a prefix restore-key, plus a `main`-only bootstrap restore of the old `setup-go-…` main cache when our key matches nothing, using the same absolute runner paths `/home/runner/go/pkg/mod` then `/home/runner/.cache/go-build` so `actions/cache`'s raw-path cache version matches setup-go's `go env` paths; the save runs only on success and non-exact hits (after `make race`, `continue-on-error`) so failed or timed-out runs do not save partial caches; the Postgres download cache keeps its exact key before the run steps; `internal/repotest` guards that the e2e path list covers every package `mc` and the e2e tests import (derived with `go list -tags e2e -deps -test ./e2e/... ./cmd/mc ./internal/tools/noskip` on linux/amd64 and matched with `internal/prready`, failing closed on any error or implausibly small set) and that no file under `e2e/web/tests/` calls `page.unroute(` (use `page.unrouteAll({ behavior: "wait" })`), and that `web-check` still runs `vitest list _random_steps` with `MC_WALK_SEEDS=999999937` and hands its JSON list to `internal/tools/walkguard -sentinel 999999937`, which requires a listed case ending `seed 999999937` for every `web/src/**/*_random_steps.test.{ts,tsx}` and fails on an empty, missing or unreadable list; `make check` runs fake/fixture eval tests, replay against small temporary local git mirrors and loopback-only real-mode tests with an `httptest` fake OpenAI-compatible server and `sopsagetest` identities (no external network, real keys or cloned repo data) | none; `check` and `e2e` are both required by ruleset `main`, pinned to GitHub Actions (15368), with no bypass |
| PR readiness (`make pr-ready PR=<n>`) | locally in the task's worktree via `make pr-ready PR=<n>` (one heavy job at a time): cheap pre-checks first (PR is open, working tree clean, local `HEAD` equals the PR head, branch merge-tree clean against freshly fetched `origin/<base>`, no negated closing keyword in title, body or commit messages), then `make check`, then — when a changed path is under `web/` — the new random-step sequences for each `web/src/**/*_random_steps.test.{ts,tsx}` (derived from the head SHA: 2,000 for the pull request page, 300 each for My keys and the pull request list, 300 for any other such test; a failure stops before `make build` and names the seed, its steps and the rerun command; no flag or environment variable skips or shrinks the walk, the child gets only `PATH`, `HOME`, `TMPDIR` and `LANG`, and the Vitest JSON report must show every asked seed passed), then `make build`, then `make e2e` only when a changed path matches the `on.push.paths` list read from `.github/workflows/e2e.yml` at runtime (renames list both paths, unsupported patterns fail closed; needs git 2.38 or newer for `git merge-tree --write-tree`); reads GitHub only through `gh pr view` and never marks a PR ready, edits or merges it; the workflow's `scope` step and `make pr-ready` share the path filter in `internal/prready` | none; prints the paste block with the full commit SHA and passed/skipped counts parsed from `noskip` and Vitest output, including the random steps line with the ranges passed or skipped when no changed path is under `web/` |

- **Why race runs only on `main`:** PR runs stay about half as long and cheap, and every merge is still raced. A red `check` on `main` gets a `task` issue and a fix forward.
- **Why the e2e path list is read from `e2e.yml`:** `on.push.paths` in `.github/workflows/e2e.yml` is the one list: GitHub uses it for pushes to `main`, the PR `scope` step uses the base branch's copy of `internal/tools/e2escope` to decide whether the changed paths (`HEAD^1..HEAD`) need the browser tests, and `make pr-ready PR=<n>` parses it at runtime, so there is one list to maintain and the local skip decision matches the workflow's; `--no-renames` lists both sides of a rename, `--ignore-submodules=none` keeps a `.gitmodules` `ignore = all` setting from hiding a new gitlink under a listed folder, any unsupported pattern fails closed, and any error or unexpected output in the scope step runs the browser tests. A guard in `internal/repotest` (run by `make check`) derives the package set with `go list -tags e2e -deps -test ./e2e/... ./cmd/mc ./internal/tools/noskip` for linux/amd64 and requires every `.go` file of each package directory to match the list using the same `internal/prready` parser and matcher, failing closed on a `go list` error, empty output or implausibly small set.
- **Why PRs are draft-first and main pushes never cancel:** builders open PRs as **drafts** and push freely while local `make check` and `make build` pass; draft `pull_request` events (`opened`, `synchronize`, `reopened`) match the workflow triggers but both `check` and `e2e` jobs carry `if: github.event.pull_request.draft != true`, so no Actions minutes are spent until the PR is marked ready (`gh pr ready`), which fires `ready_for_review` and runs CI once on that head; later pushes to a ready PR run CI again, so fix rounds return the PR to draft (`gh pr ready --undo`) and mark it ready again once the fix is final, local checks pass and the next review is ready. A skipped run is not green: GitHub reports a skipped job as success, which would satisfy ruleset `main`'s required `check` or `e2e` on an untested head, so the `check`, `e2e` and `e2e-webkit` jobs carry a conditional name (`${{ github.event.pull_request.draft == true && 'check-draft-skipped' || 'check' }}`, the same with `e2e-draft-skipped` / `e2e`, and `e2e-webkit-draft-skipped` / `e2e-webkit`), which GitHub does not evaluate for a skipped job: a draft run reports some other name, never `check`, `e2e` or `e2e-webkit`; only a non-draft PR run or a push to `main` reports `check`, `e2e` or `e2e-webkit` (and manual runs), and merging requires the `check`, `e2e` and `e2e-webkit` runs on the exact head to have conclusion `success`, never a skipped, missing, pending, cancelled or red run; `e2e` and `e2e-webkit` run on every ready PR and pass without a browser when no listed path is touched. GitHub's ruleset still requires just `check` and `e2e`; agents also do not merge on a red, missing or cancelled `e2e-webkit`. `cancel-in-progress` is true only for `pull_request` events (`${{ github.event_name == 'pull_request' }}`), and non-PR runs use a per-run concurrency group (`${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}`) instead of `github.ref`: with `cancel-in-progress: false` GitHub still allows only one pending run per group (the default `queue: single`) and cancels a queued run when another enters the group, so a shared `main` group would let a third merge cancel the queued second merge. With a unique group per non-PR run, a later merge never cancels an earlier `main` push's `check`, `make race` or `e2e` result and every main commit eventually gets its full run. No main-push step relies on serialization: runners are separate, shared caches are keyed by content and a duplicate save simply loses the reservation (the Go save is already `continue-on-error`), and artifact names already include `github.run_id`.
- **Why no cheaper runner vendor is adopted yet (evaluate later):** public repositories get free standard GitHub-hosted runners, so Blacksmith or another cheaper runner would be evaluated only if Actions spend needs it, and never as a self-hosted runner.
- **Why `make e2e` runs in Actions on every ready PR and path-filtered `main`:** the real-stack loop is the only coverage that exercises the built Vite UI, `mc dev`, ghfake and the browser virtual authenticator together, so after the approved Actions budget it runs in its own `.github/workflows/e2e.yml` workflow without slowing the required `check` job. The single path list under `on.push.paths` names changes that can affect the stack or browser flows (`web/**`, `e2e/**`, `api/**`, `db/**`, `internal/alerts/**`, `internal/api/**`, `internal/audit/**`, `internal/authz/**`, `internal/blob/**`, `internal/changeclass/**`, `internal/checkname/**`, `internal/checks/**`, `internal/demo/**`, `internal/devstack/**`, `internal/doctor/**`, `internal/e2eweb/**`, `internal/engine/**`, `internal/enforce/**`, `internal/enroll/**`, `internal/eval/**`, `internal/events/**`, `internal/facts/**`, `internal/flow/**`, `internal/ghfake/**`, `internal/github/**`, `internal/ingest/**`, `internal/jcs/**`, `internal/keys/**`, `internal/llmcheck/**`, `internal/mcp/**`, `internal/mds3/**`, `internal/mirror/**`, `internal/models/**`, `internal/pgcluster/**`, `internal/pgtest/**`, `internal/play/**`, `internal/policydiff/**`, `internal/policystore/**`, `internal/prinput/**`, `internal/proposals/**`, `internal/queue/**`, `internal/release/**`, `internal/s3/**`, `internal/secrets/**`, `internal/settings/**`, `internal/signer/**`, `internal/store/**`, `internal/tokenadmin/**`, `internal/tools/noskip/**`, `internal/webauthn/**`, `internal/webui/**`, `cmd/mc/**`, `Makefile`, `.nvmrc`, `.github/workflows/**`, `go.mod`, `go.sum`); `push` to `main` is filtered by GitHub from the same list, `workflow_dispatch` covers manual runs, and concurrency cancels superseded PR runs only, never main pushes. On a PR the workflow starts on every ready PR, a `scope` step runs the base branch's tool with `GOMODCACHE`/`GOCACHE` under `$RUNNER_TEMP` so the restored caches are untouched until the restore, compares the changed paths with the list using the base branch's code, and the browser steps are skipped (the job passes quickly without a browser) only when the tool exits 0 and prints exactly `skip`; any error, unexpected output, missing tool, unsupported pattern, non-merge `HEAD`, mismatched PR head SHA or empty diff runs the browser tests. Draft PRs are skipped until marked ready, and a skipped draft run never evaluates the conditional name and never reports a green `e2e`. Warm full runs are expected to take roughly 10 minutes (capped at 45 minutes) with cached Node/Go/Postgres and cached Playwright Chromium revision 1260; evidence upload is limited to allowlisted, secret-scanned `.mc/e2e-artifacts/` files for 14 days. Chromium runs on every ready PR and Firefox installs and runs only on pushes to `main` and `workflow_dispatch` (`github.event_name != 'pull_request'`), never on pull requests. WebKit runs in the separate `e2e-webkit` job beside `e2e` on every ready PR that needs browser tests, on `main` and by hand, with no `needs` in either direction, the same scope step, its own browser cache key (WebKit revision 2413), its own evidence name `e2e-evidence-webkit-<run id>` and a 10-minute run step cap. Each browser install step goes through `scripts/playwright-install-with-deps.sh` to stop a slow Ubuntu mirror from turning the job red at random: it splits Playwright's install into `playwright install-deps` run as root under `timeout -k 20s <seconds>` for at most 3 attempts, then `playwright install` as the runner user; between failed attempts a bounded `sudo -- timeout -k 5s 25s sh -c 'pkill -KILL -x ...; sleep 1; dpkg --configure -a'` stops any apt/dpkg process that escaped the killed attempt's process group (so it cannot keep the lock), configures packages a kill left unpacked or half-configured, bounds the whole recovery at 30 s, and logs a non-zero dpkg exit (for example a half-installed package the next apt-get re-unpacks from the cached `.deb`) so the remaining attempts still run; completed `.deb` files stay in `/var/cache/apt/archives`, so retries continue from where the killed attempt stopped, and any failed attempt still fails the step (no `continue-on-error`, no skip). `install-deps` has no `--only-shell` flag and resolves the same dependency groups as the old `--with-deps` call (checked against Playwright 1.66.1: `chromium` gives `chromium` and `tools`, `firefox webkit` gives `firefox`, `webkit` and `tools`). The Chromium step keeps its 10-minute cap with 3 x 140 s attempts and a 20 s kill grace: 3 x (140 + 20) = 7 minutes plus two 30 s recoveries leaves 60 s of the 10 minutes for the headless-shell download (the guard reserves 45 s), and 3 x 140 s = 420 s against the measured 3m48s slow-mirror Chromium install leaves 3m12s margin. The Firefox and WebKit steps each keep a 30-minute cap with 3 x 520 s attempts and a 20 s kill grace: 3 x (520 + 20) = 27 minutes plus two 30 s recoveries leaves 2 minutes for one browser download (the guard reserves 45 s), and 3 x 520 s = 26 minutes against the measured incident (118 MB at about 90 kB/s is about 22 minutes of download, plus 3 x (5 s apt-get update + 2 s startup) and 17 s dpkg = 22m38s) leaves 3m22s margin, over 3 minutes. Worst observed slow-mirror `e2e` job: setup 2m16s + Chromium 3m48s + `make e2e` 7m34s + Firefox install 30m + Firefox run 42s + upload 3s = 44m23s < 45m (2700 s), leaving 37 s. Worst case `e2e-webkit` with install and run both at their caps: setup 2m16s + install 30m + run 10m + upload 3s = 42m19s < 45m, leaving 161 s.

- **Why eval tests stay offline:** `make check` runs only the seeded corpus, fake and fixture models, small temporary local git mirrors for replay, loopback `httptest` fake model servers with temporary `sopsagetest` worker keys for real-mode caps/errors/tags, strict config/replay/report/baseline/fixture schemas and import-isolation checks. Live capped evals are run by hand.
- **What protects agents from a hostile PR:** the seeded PRs carry prompt
  injection aimed at agents, and agents should hold only the credentials their
  task needs. Nothing in this repo enforces that boundary today: a steered
  agent can use whatever credentials it was given. Setup needs no root; `make`
  is installed user-locally by `scripts/install-make.sh`.
- **How parallel tasks stay apart:** each task has its own git worktree, and
  `mc dev` gives it its own Postgres database and ports, so stacks run side by
  side without clashing. What we give up: there is no wall between tasks, so a
  steered agent can disturb another task's files on the same machine.
- **Why so little hardware:** with ghfake and processes instead of Docker
  stacks, one task fits on a small machine; parallel tasks share a machine, so
  heavy jobs run one at a time.
- **Taste reviews:** `make play` gives a clickable local copy, and `mc demo` a
  terminal walkthrough, from any Linux checkout. The `mc play` browser test saves
  screenshots at 2x. PRs don't carry screenshots or recordings automatically.
- **UI build is separate:** `make web` (and `make build`, which depends on it)
  needs Node from `.nvmrc` and runs `npm ci --ignore-scripts` then Vite; it
  copies the build into `internal/webui/assets/` beside the committed
  placeholder. Plain Go commands never invoke Node, and `ci.yml` adds pinned
  `actions/setup-node` as a step in the single fast `check` job, with npm
  cache keyed on both `web/package-lock.json` and `e2e/web/package-lock.json`;
  the separate `e2e.yml` workflow pins the same Node/npm cache for real-stack
  runs. `make check` runs `web-check` and `web-e2e-check` (`npm ci
  --ignore-scripts` plus `tsc --noEmit` in `e2e/web`); neither installs nor
  launches a browser. `make e2e` depends on `web` and `web-e2e-deps`, builds
  the Vite UI and runs Playwright locally and in Actions with the cached
  Chromium revision 1260.

### Browser test harness

`e2e/web/` is a separate npm project with its own exact-pinned
`package-lock.json` (`playwright@1.66.1`, whose `browsers.json` pins Chromium
revision **1260**, `chromium_headless_shell-1260`). It installs with `npm ci --ignore-scripts`
(no browser download) and runs one headless-shell worker with `retries: 0`,
no `webServer` and bounded timeouts. `make web-e2e-deps` installs it;
`make web-e2e-check` runs only `tsc --noEmit` and is part of `make check` (no
Playwright test and no browser). `make e2e` depends on `web` (the real Vite UI
built into the embedded assets) and `web-e2e-deps`; the Go `e2e/stack` tests
preflight `GET /sign-in` (503 `ui_not_built` fails with `run make web`), start
stacks, seed ghfake, run `npx --no-install playwright test --reporter=json` in
`e2e/web` as a bounded subprocess with only the non-secret loopback
`MC_APP_URL` (and the in-test loopback controller
`MC_E2E_CONTROL_URL` plus its per-run bearer token `MC_E2E_CONTROL_TOKEN`) in
an allowlisted env; the token is registered for redaction and never appears
in argv, logs, stack files or artifacts, and the run asserts exit 0, expected
passing test ids and a parsed JSON report. Only bounded Playwright JSON/stdout/stderr are registered through
`devstacktest`'s artifact allowlist and secret scan; raw `test-results/`,
reports, browser profiles and traces are never copied. Tests drive Chrome's virtual authenticator directly through the CDP WebAuthn
domain (`WebAuthn.enable`, `WebAuthn.addVirtualAuthenticator`,
`WebAuthn.getCredentials`, `WebAuthn.removeVirtualAuthenticator`,
`WebAuthn.disable`) in `e2e/web/tests/support/webauthn.ts`, and no
third-party WebAuthn or CBOR library is used.

**Two kinds of test passkey.** Chromium (and Brave) use the CDP virtual
authenticator above. WebKit has no CDP domain, so its run uses Playwright's
own test passkeys through `browserContext.credentials` in
`e2e/web/tests/support/webkit_passkeys.ts`, the only file allowed to use that
API. Before the first page opens it adds an empty `PublicKeyCredential` class
if the browser has none, then calls `context.credentials.install()`. Those
keys are ES256 with `none` attestation, user verified, a counter that goes up
and a stored user handle, and report a hardware or device key with an
all-zero AAGUID that is not synced, so AAGUID-allowlist and synced-key tests
stay in Chromium. To add a second key, a test first puts the old one away, as
the browser refuses a key that is already on the account: Chromium gets a new
virtual authenticator, WebKit deletes the test passkey. Asking for a synced or backup key in WebKit throws, and so
does any passkey use in Firefox.

**The HTTPS gate (test code only).** WebKit rejects the product's required
`__Host-` Secure cookies over the dev stack's `http://localhost` origin, so
WebKit's passkey tests use `e2e/stack/https_gate_test.go`. It starts
`mc dev --roles worker,signer` through `devstacktest` (leaving out `serve`,
because an origin cannot be changed later), opens a TLS listener on
`127.0.0.1:0` with `httptest`'s built-in certificate for the origin
`https://localhost:<port>`, creates `keys/app.agekey` and
`secrets/app.sops.yaml` with the existing `secrets` and `sopsage` packages,
points ghfake's OAuth callback and webhook at the gate, runs
`mc init keys --rp-id localhost --origin https://localhost:<port>` as
`mc_app`, and starts `mc serve` with `settings.Settings.Environ()`, logging to
`<stack>/logs/serve.log` so the existing leak checks and evidence rules cover
it. An `httputil.ReverseProxy` on the TLS listener forwards TLS to `mc serve`,
keeps `Host`, `Origin`, `Cookie` and `Set-Cookie` unchanged, adds no
forwarding header and flushes each write at once for the event stream. The
product and `mc dev` are unchanged. `newBrowserM2Fixture` picks the gate for
WebKit and today's stack for every other browser; Go-side API calls and the UI
preflight keep using plain loopback HTTP, and `appOrigin()` reads the
non-secret `MC_E2E_APP_ORIGIN` only when the gate sets it.
`TestS_361_3_HTTPSFrontChangesNothing` proves the front's pass-through and
streaming in the browser-free suite.

**Selectable browser (`MC_E2E_BROWSER`).** The setting accepts exactly
`chromium` (the default), `firefox`, `webkit` and `brave`, and `make e2e`
passes it through to the Go harness and Playwright. An unknown value fails
immediately in the `e2e-browser-check` Make prerequisite and again in
`e2e/stack` `TestMain` before `mc` is built or any stack starts, naming the
bad value and the allowed values; there is no fallback to Chromium and no
skip. Chromium keeps the full suite and stays the default and the required
run. `make e2e-browser` runs only the browser Go tests for the selected
browser; `make e2e MC_E2E_BROWSER=firefox` runs the browser-free tests plus
Firefox's browser tests. `e2e/web/browser-matrix.json` is the single source of
truth: per browser it lists the spec files to pass and the test-title ids
expected in them, and it classifies every `e2e/stack` Go test as browser-free
or mapped to its spec file(s). A spec file not in a browser's list is left out
of the Playwright argv, so it never appears in the report; nothing is
grep-skipped or `test.skip`ped at run time. `make check` guards the matrix
(`internal/repotest/s358_test.go`): every spec and `test("...")` title is in
the Chromium list, every other browser is a subset of Chromium, Firefox lists
no passkey/CDP helper, WebKit lists none of the Chromium CDP helper and no
synced-key request, every `func Test...` in `e2e/stack` is classified, and
every spec passed by a runner is in the matrix.

| Spec (title id) | Chromium | Firefox | WebKit | Brave | Why |
| --- | --- | --- | --- | --- | --- |
| `s201_9_people` (S-201-9) | runs | out | runs | runs | main passkey path through the real screens; WebKit uses Playwright's test passkeys over the HTTPS gate |
| `s52_1_harness` (S-52-1) | runs | runs | runs | runs | no passkey; static mock session |
| `s259_11_setup_status_unknown` (S-259-11) | runs | runs | runs | runs | mocked API, sessionStorage and error states, no passkey |
| `s54_enroll` (S-54-4) | runs | runs | out | runs | invite, refusal paths, OAuth cookie and GitHub link finish, no passkey; WebKit rejects the required `__Host-` Secure cookies over the dev stack's `http://localhost` origin and S-201-9 covers the same steps over HTTPS |
| `s54_enroll_register` (S-54-4b) | runs | out | out | runs | CDP virtual authenticator registration, replay and reuse refusals |
| `s52_2_virtual_authenticator` (S-52-2) | runs | out | out | runs | CDP WebAuthn virtual authenticator |
| `s357_lost_code` (S-357-1), `s357_lost_invite` (S-357-4) | runs | out | out | runs | setup/invite flows enroll through the CDP virtual authenticator (`newHuman`) |
| `s364_dialog` (S-364-6) | runs | runs | runs | runs | mocked API; the key prompt is a stand-in that only counts and waits, so nothing is signed |
| `s365_page` (S-365-5) | runs | out | out | runs | mocked API and no key prompt |
| `s369_add_key` (S-369-1) | runs | out | runs | runs | two key prompts, each from its own click, which Safari's engine is strict about |
| `s436_deny` (S-436-1) | runs | out | runs | runs | denies from the page; the key prompt comes after a call to the gate and needs a click of its own |
| `s379_reject` (S-379-1) | runs | out | runs | runs | rejects from the page; the key prompt comes after a call to the gate and needs a click of its own |
| `s369_states` (S-369-2) | runs | runs | runs | runs | mocked API; both key prompts are stand-ins |
| `s386_denied` (S-386-9) | runs | out | out | runs | mocked API and no key prompt; the dialog's focus rules are already checked in every browser by `s364_dialog` |
| all other S-60/S-125/S-195/S-201/S-258/S-259/S-260/S-276/S-277/S-304/S-305/S-307/S-363/S-364 specs, `s369_approval` (S-369-3), `s386_deny` (S-386-11) and `s438_reject` (S-377-1) | runs | out | out | runs | passkey sign-in, approval or release through the CDP virtual authenticator |

Firefox has no CDP virtual authenticator and no test passkey, so its list
holds only the passkey-free specs; the S-54-4 contract half stays in
`s54_enroll.spec.ts` and the virtual-authenticator half in
`s54_enroll_register.spec.ts`. WebKit lists the passkey-free screens plus
`s201_9_people` (S-201-9), `s369_add_key` (S-369-1), `s436_deny` (S-436-1) and `s379_reject` (S-379-1) through the HTTPS gate
and Playwright's test passkeys; `s54_enroll` stays out because it checks the `http://localhost`
origin itself and S-201-9 covers the same steps over HTTPS. A missing
Firefox or WebKit binary fails at the first browser spec with Playwright's own
message plus the harness's line naming the browser and
`(cd e2e/web && npx --no-install playwright install firefox|webkit)`. To run
Brave, point `MC_E2E_BRAVE_PATH` at an absolute Brave executable:
`MC_E2E_BROWSER=brave MC_E2E_BRAVE_PATH=/path/to/brave make e2e`; Brave is
launched as Chromium with `launchOptions.executablePath` and runs the full
Chromium list (passkey specs included). On a local run with a real Brave
binary (v1.101.68) every listed spec passed. A missing, relative or
non-executable path fails before any stack starts, and `MC_E2E_BRAVE_PATH` is
ignored and not passed on for the other browsers. Brave is local-only, never
in CI. CI runs Chromium on every ready `pull_request` as before; pushes to
`main` and `workflow_dispatch` also install Firefox through
`scripts/playwright-install-with-deps.sh 3 520 firefox` (the same split retry
install as Chromium, in a 30-minute step) and run
`make e2e-browser MC_E2E_BROWSER=firefox` after Chromium. WebKit runs in its
own `e2e-webkit` job beside `e2e` on every ready PR that needs browser tests,
on `main` and by hand: it installs WebKit through
`scripts/playwright-install-with-deps.sh 3 520 webkit` (30-minute step), runs
`make e2e-browser MC_E2E_BROWSER=webkit` (10-minute cap) and uploads
allowlisted evidence under `e2e-evidence-webkit-<run id>`. It has no `needs`
in either direction, its own browser cache key with WebKit revision 2413, the
same scope step and a 45-minute cap; a draft run reports
`e2e-webkit-draft-skipped`, never `e2e-webkit`. GitHub's ruleset still
requires just `check` and `e2e`; AGENTS.md and docs/process.md say agents also
do not merge on a red, missing or cancelled `e2e-webkit`. A slow or stalled
Ubuntu mirror cannot fail an install on the first attempt: the script retries
the root `install-deps` apt step up to 3 times with a 20 s kill grace, stops
leftover apt/dpkg processes and runs a bounded `dpkg --configure -a` recovery
between attempts (tolerating and logging a non-zero recovery exit), and still
fails the job if every attempt fails.

**What the WebKit run can't prove:** Safari's own passkey prompt, Touch ID or
iCloud Keychain (Playwright answers `navigator.credentials` itself), synced
passkeys (its test key always reports itself as not synced), and that
Playwright's WebKit build matches a given Safari release. If WebKit on Linux
has no `PublicKeyCredential`, the helper's empty class hides how the product
behaves without it. A real Safari check stays a release-time item, not part
of daily work.

### The loop

1. **Spec:** each issue carries acceptance scenarios. Agents write them;
   the maintainer decides only issues and PRs labelled `needs-abdul`.
2. **Inner loop, seconds:** `make check`: lint, unit tests, engine property
   tests. It runs
   gofmt, `go vet`, OpenAPI validation, a sqlc drift check, an oapi-codegen
   drift check, `web-check` (openapi-typescript drift, `tsc --noEmit` and
   Vitest unit tests, after `npm ci --ignore-scripts`), `web-e2e-check`
   (`npm ci --ignore-scripts` in `e2e/web` then `tsc --noEmit` only; no
   Playwright test or browser) and tests (failing on any skipped test, and on
   any top-level test over 120 s when `-max-test-time 120s` is passed,
   printing the five slowest top-level tests), including the engine property
   tests and the database-backed tests. The Vitest tests fail when a signed-in
   screen has no row in `web/src/testing/readFactRows.ts`, or states something
   as fact while the read behind it failed or hasn't answered; a new screen adds
   a row with its path, its good answers, the sentences that need each read and
   what may stay on the page without it.
   They also take the state banner, the decision box, the key confirmation and the deny
   dialog of the pull request page through fixed sequences of random steps
   (`web/src/testing/releaseWalk.tsx`), with answers that come late, old or not at all.
   `web/src/testing/releaseLines.ts` has a row for each sentence with the newer answers
   that make it false. They fail when one of them says something that its row calls false,
   or shows a sentence without a row; a new sentence adds one. The rows are written by
   hand, so an answer that a row doesn't look at isn't noticed. The walks take a reader on
   the release list, off it, one who worked on it, or one whose deny already stands (the
   seeds pick among them), and `web/src/testing/releaseWalk.tsx` fails any line that
   claims the reader may release or deny when the reader may not. Words that no answer can
   make false carry a reason beside them (`stands` in `releaseLines.ts`, the second item of `FIXED` in
   `changeModel.ts`); `web/src/testing/rows.test.ts` fails in `web-check`, naming the
   file and row, when a row has neither a `falseWhen` nor a `stands` reason of at least
   10 non-space characters, when a `FIXED` entry has no reason of that length, or when a
   row has both. `web/src/testing/readers.ts` holds the kinds of reader each walk covers,
   what the server lets each do, and the words that claim the reader may approve, reject,
   start, release or deny. Every random-step test imports it and uses one of its exports, or
   has one line comment `// readers: one kind — <reason>` (at least 20 non-space
   characters) saying why its page has one kind of reader; an `internal/repotest` test
   in `make check` fails naming any discovered random-step test without one, and fails
   if `readers.ts` gains any import. Every random-step test
   (`web/src/**/*_random_steps.test.{ts,tsx}`, the files Vitest's include can
   run) builds its cases as `.each(withExtraSeeds(<fixed list>))("... seed %i", ...)`
   from `web/src/testing/randomSteps.ts`, so each case title ends with its seed;
   `MC_WALK_SEEDS=1000-3999` (or one number) adds seeds to the fixed ones, never
   fewer. `make check` asks Vitest what would run instead of reading the test's
   source: `web-check` runs `vitest list _random_steps --json=<file>` with
   `MC_WALK_SEEDS=999999937` (a seed no fixed seed uses), and
   `internal/tools/walkguard` fails naming any discovered random-step test that
   has no listed case ending `seed 999999937`, and fails when the list is empty,
   unreadable or missing; it runs no test. A test that ignores or skips
   `withExtraSeeds`, or whose titles don't end with the seed, is named by `make
   check`. `make pr-ready` walks new
   sequences derived from the head commit (and the test path) when a PR changes
   `web/`; the same head always gets the same sequences. The pull request list's
   walk (`web/src/s366_random_steps.test.tsx`) works out each row's part, badge,
   title and sentence in its own words from `api/openapi.yaml` and the pull
   request list section of `docs/design/web-ui.md`, not from `lib/prlist.ts` or
   `lib/prwords.ts`, and its model picks the row it changes from its own facts.
   For the rest of the page, closed sections too,
   `web/src/testing/wholePage.ts` lists the words about the checks that an
   answer can make false. Other words there aren't checked.
   `web/src/s367_random_steps.test.tsx` does the same for the whole approval page of a
   change, with its rows in `web/src/testing/changeModel.ts` and its kinds of reader in
   `web/src/testing/readers.ts`. It fails on any sentence that says somebody else can or has to reject the
   change. It takes the gate's refusals of a reject from the Go source (`web/src/testing/gateTexts.ts`), so
   new words there are checked too.
   `web/src/testing/ruleChanges.json` has a rules change for every field a policy can have;
   after adding a field, write it again with
   `go test ./internal/policydiff -run TestS_367_2 -update-web`.
3. **Stack loop, minutes:** `make e2e` depends on `web` (builds the real Vite
   UI into the embedded assets) and `web-e2e-deps` (`npm ci --ignore-scripts`
   in `e2e/web`), then runs `go test -tags e2e -count=1 -timeout 20m -json
   ./e2e/...` through noskip with no time limit, bringing stacks up through `mc dev` and driving the main scenario through `GET /v1/events` and ghfake, including the
   restart-after-SIGKILL scenario, plus the browser scenarios through
   the real UI and virtual authenticator; the Go stack tests run
   `npx --no-install playwright test --reporter=json` in `e2e/web` as a
   bounded subprocess with only non-secret loopback `MC_APP_URL` (and the `MC_E2E_CONTROL_URL` and per-run `MC_E2E_CONTROL_TOKEN`, registered for
   redaction and never in argv/logs/artifacts), assert its report and
   `/v1/events`/ghfake agreement; the controller requires that bearer token
   on every route and policy-change waits poll verified applied policy and
   `policy.version` SSE state with a bounded timeout instead of sleeping, and
   failure artifacts (allowlisted logs, `stack.json`, ghfake state, Postgres
   log, SSE transcript, HTTP trace, bounded Playwright JSON/stdout/stderr and
   `mc audit verify` output) go under `.mc/e2e-artifacts/` after a secret
   scan; raw Playwright `test-results/`, reports, browser profiles and traces
   are never copied. `make check` only vets Go `e2e/` and typechecks
   `e2e/web`, never builds the UI or runs a browser. The Playwright harness
   and virtual-authenticator helper cover all browser tests. Every e2e spec
   that renders a signed-in screen calls the shared screen-fit helper
   `e2e/web/tests/support/overflow.ts` at a loaded state (replacing the earlier
   one-off overflow checks), and `s305_screen_overflow.spec.ts`
   (`TestS_305_ScreenOverflowCheck`) sweeps every protected route kind and every
   signed-in screen test id at 1280x720 and 390x844, including the open release
   request and the invite panel at both widths, and guards its route and screen
   table against `web/src/routes.ts`, `web/src/testids.ts` and
   `web/src/screens/*.tsx` at both widths; its S-305-2 check was proved by
   undoing the `f7c5d5c` panel fix locally and was not committed.
4. **Ready for review:** `make pr-ready PR=<n>` on the exact head before a
   reviewer starts runs the cheap pre-checks, then the long checks, including
   the head-derived web random-step walks and path-filtered `make e2e`, and
   prints the block to paste into the PR description.
5. **Review:** a fresh reviewer agent per PR; security code also gets a
   security pass.
6. **Merge:** agents squash-merge on green unless the PR needs the maintainer
   (`AGENTS.md` rule 3).

### Accounts and tokens

- **Contributors** use their own GitHub credentials and tokens, scoped to what
  they need. The workflows use no repository secrets; tests run on ghfake and
  the local stack.
- **No persona accounts.** Multi-person scenarios (author, approver, attacker,
  the initiator rule, a stolen session) run on ghfake.

### Packages

- `internal/repotest/`: tests on the repo itself: docs, workflows, Makefile and import rules
- `internal/prready/`: PR readiness checks for `make pr-ready` and the PR e2e scope decision: path filter, closing keywords, counts and orchestration
- `internal/tools/prready/`: thin CLI for `make pr-ready`
- `internal/tools/e2escope/`: thin CLI for the e2e workflow's PR `scope` step
- `e2e/web/`: Playwright 1.66.1 project, own lockfile, Chromium revision 1260; `e2e/web/browser-matrix.json` lists per browser the spec files and test-title ids to run and classifies every `e2e/stack` Go test
- `internal/e2eweb/`: loads and validates the browser matrix, `MC_E2E_BROWSER` and `MC_E2E_BRAVE_PATH`, and selects the Go tests and spec files for a browser (used by `e2e/stack` and `make check`)
- `e2e/stack/`: Go stack e2e (build tag `e2e`)
- `.github/workflows/`: fast check CI, e2e on every ready PR (path-filtered pushes to main), optional manual mirror e2e

## Not built yet

- Compose, network self-test and gVisor runs on PRs that touch `deploy/` (#152, #153).
- A nightly run: the real-GitHub contract run with the ghfake parity score, live seeded evals on a capped key, and an image scan, with one report of what broke and what needs a person (#131, #153).
- Moving the real-stack tests out of `make check`, which would bring it back to seconds (#153).
- Live runs on a test organization (#131).
- Follow-ups to the `e2e` workflow, including evidence screenshots that no scan can read (#188).
- Screenshots at 2x and a short recording on each UI PR.
- The gate checking this repo's own PRs, on its own small VM.
- Read-only doctor runs in a production organization, and an Enterprise Cloud trial before launch, to cover what only Enterprise has.
- A real-device Safari check, which stays a release-time item: Playwright's WebKit cannot prove Safari's own passkey prompt, Touch ID, iCloud Keychain or an exact Safari release.
