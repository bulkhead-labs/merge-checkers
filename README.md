<p align="center">
  <a href="https://bulkheadlabs.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/brand/bulkhead-lockup-dark.svg">
      <img src="docs/brand/bulkhead-lockup-light.svg" alt="Bulkhead Labs" width="280">
    </picture>
  </a>
</p>

# Merge Checkers

**Exit Checkers for code**, from [Bulkhead Labs](https://bulkheadlabs.com).

> [!WARNING]
> Merge Checkers is **not production ready** and must not be relied on to protect real repositories yet. It has never run against real GitHub and has no supported deployment.

Merge Checkers is a required GitHub check that only your team's own gate can
pass. Rules and LLM checks on models you pick judge every pull request. A pull
request they hold is released only with passkeys or hardware keys, in the gate,
never in GitHub. It is self-hosted and open source.

It applies [Exit Checkers](https://bulkheadlabs.com/writing/exit-checkers/),
Bulkhead Labs' design for guarding every path by which value leaves custody,
to the paths by which code reaches production.

![A held pull request with its release panel and the reason it is held](docs/images/held-pull-request.png)

## The problem

An approval from a GitHub account is the last thing between a change and
production. Two attackers get past it the same way:

1. **A stolen employee session.** An attacker takes a laptop or a GitHub
   session, opens or approves a malicious pull request, and merges it.
2. **A coding agent off its leash.** An agent with repo access opens pull
   requests that do damage, by mistake or because something it read told it to.

With Merge Checkers, approvals from GitHub accounts are not enough to merge.
The gate's own check must pass, and getting past a hold takes a key the stolen
session doesn't have.

## How it works

1. **One required check.** A GitHub ruleset requires the check
   `merge-checkers/<branch>` on each protected branch, pinned to the gate's own
   GitHub App. Only the gate's signer can post it.
2. **Every pull request is judged.** Rules use no model: by default an edit to
   a CI workflow is held. LLM checks run a prompt on a model you pick,
   including your own inference through an OpenAI-compatible endpoint. Signals,
   such as an approval seconds after a push, are planned for v0.2.
3. **The team sets the thresholds.** Each check has a weight. A pull request
   passes, is held, or needs a person. By default one deny holds, and an error
   is never a pass.
4. **People release with keys.** A hold never ends on its own. A held pull
   request is released in the gate, never in GitHub, with a passkey or a
   hardware key, by as many people as the team set. The signature covers one
   commit, so a new push is judged again. By default nobody who authored,
   pushed to or approved the pull request can release it.
5. **Everything is on the record.** Decisions, releases and rule changes go
   into an append-only, hash-chained event log that `mc audit verify` checks.
   The signer posts only decisions it can recompute from that log.

Changing the rules works the same way: a change is a proposal that people sign
with their keys before it applies.

## What it does not stop

Merge Checkers raises the cost of an attack and leaves a trail. It is not
bulletproof:

- An attacker who controls the gate's own admin (key enrollment, the policy,
  the App's private key) goes around it.
- Anyone who compromises the gate's host or database can approve a pull request.
- A patient attacker can keep pushing commits until a model lets one through.
- An org owner can delete the ruleset. The gate is designed to alert on that;
  it can't prevent it.

The full list is in [`docs/product.md`](docs/product.md#the-threat), and what
v0.1 leaves out is in the
[release notes](docs/release-notes/v0.1.0.md#known-limits).

## Status

**v0.1, open source under Apache-2.0; it runs locally only.** v0.1 is the
complete product running locally on the fake GitHub; it does not gate real
repositories yet. Real GitHub and deployment are planned for v0.2.

| | |
| --- | --- |
| Works today | Setup, real passkey and security key enrollment, rules and LLM checks, releases with keys, signed rule changes, the event log, the CLI, MCP and evals, all on a local fake GitHub (`ghfake`) |
| Not yet | Real GitHub, a supported deployment, Slack alerts |

Changes are in [`CHANGELOG.md`](CHANGELOG.md), with
[v0.1.0 release notes](docs/release-notes/v0.1.0.md).

## Get started

`make play` runs the whole product on your machine: the real gate, web UI and
event log, with a fake GitHub and a scripted model standing in. You enroll a
real passkey, watch a pull request be held, and release it with your key.

You need:

- Linux (x86-64 or arm64) with Go as listed in `go.mod` and GNU Make
- system `git` 2.40 or newer
- Node 26.15.1 and npm, as pinned in `.nvmrc` (needed once, to build the UI)
- two browser profiles, each with a passkey or security key, or Chromium
  DevTools' virtual authenticator

No Docker and no GitHub account are needed. The first build needs the network
once, for the pinned npm packages and about 15 MB of Postgres.

```sh
git clone https://github.com/bulkhead-labs/merge-checkers.git
cd merge-checkers
make play
```

Open the Setup link it prints, then follow the 12 steps in
[`docs/demo.md`](docs/demo.md). Press Ctrl-C to stop; `make play` again resumes.

To work on the code:

```sh
make build    # builds the UI, then writes bin/mc
make check    # formatting, vet, generated-code drift, UI checks and tests
```

## Learn more

- [Exit Checkers](https://bulkheadlabs.com/writing/exit-checkers/): the white paper this design comes from
- [`docs/product.md`](docs/product.md): what it does and why
- [`docs/design/README.md`](docs/design/README.md): how it is built, and progress
- [`docs/demo.md`](docs/demo.md): the 12-step demo guide
- [`docs/design/build-and-ci.md`](docs/design/build-and-ci.md): the build pipeline and CI
- [`evals/README.md`](evals/README.md): how to add cases, replay repos and case sets, and run and tune evals
- [`docs/spec/eval-report.md`](docs/spec/eval-report.md): eval corpus, replay, config, baseline and report schemas
- [`docs/runbooks/event-log-mirror.md`](docs/runbooks/event-log-mirror.md): the optional off-host event-log mirror
- [`docs/runbooks/github-app-permissions.md`](docs/runbooks/github-app-permissions.md): GitHub App permissions
- [`docs/process.md`](docs/process.md): how work gets done here
- [`AGENTS.md`](AGENTS.md): rules for agents (and people)
- [`SECURITY.md`](SECURITY.md): how to report a vulnerability privately

## Reference

The sections below are the working detail for contributors. Each one is folded;
open the one you need.

## Build

<details>
<summary>Build, checks, e2e tests and the dev stack</summary>

Requires Go as listed in `go.mod` and GNU Make. Building the UI or running
`make check` also needs Node 26.15.1 and npm as pinned in `.nvmrc` and
`web/package.json` (`engines`); UI packages are exact-pinned and installed with
`npm ci --ignore-scripts`. On a machine without `make` and without root, run
`scripts/install-make.sh` once to install it under `~/.local`.

```sh
scripts/install-make.sh   # only if make is missing
make build                # builds the UI with make web, then writes bin/mc
./bin/mc help
make play                 # builds the UI and bin/mc, then runs the mc play playground
make check
```

Open PRs as drafts and push freely while local `make check` and `make build`
pass: draft pushes do not run CI. Mark a PR ready (`gh pr ready`) once it is
final to trigger one full CI run on that head; GitHub's `main` ruleset requires
both `check` and `e2e`, so merge only when the `check` and `e2e` runs on that
head have conclusion `success`. Both run on every ready PR, and `e2e` passes
without a browser when no listed path is touched. A skipped draft run never
reports `check` or `e2e` and is not green.

`make web` builds the Vite app and copies it into `internal/webui/assets/`.
`make check` includes `web-check`, which checks the committed openapi-typescript
types against `api/openapi.yaml` (`make web-api-gen` regenerates them), runs
`tsc --noEmit` and runs Vitest unit tests. A separate Playwright project lives
in `e2e/web/` with its own exact-pinned `package-lock.json` (`playwright@1.66.1`,
whose browsers.json pins Chromium revision 1260); `make web-e2e-deps` installs
it with `npm ci --ignore-scripts`, and `make web-e2e-check` (also in
`make check`) only runs `tsc --noEmit` there. No Playwright test or browser runs
in `make check`. Plain `go build ./...`, `go vet ./...` and `go test ./...`
never need Node or npm: a clean checkout embeds only the committed placeholder,
and `mc serve` returns a 503 `ui_not_built` problem+json for the UI until
`make web` puts a real build there.

Tests that need Postgres use the pinned, socket-only `pgtest` harness (no root
or Docker). The first run downloads about 15 MB to `~/.cache/mc/postgres`; later
runs are offline, and per-task state lives in `.mc/` (gitignored). `make race`
is CI-only: it needs a C compiler and runs on pushes to `main`.

`make e2e` builds the real Vite UI (`web`, copied into the embedded assets)
before running locally with Node and the cached Chromium revision 1260
(`~/.cache/ms-playwright/chromium_headless_shell-1260`): the Go
`e2e/stack` tests start stacks through `mc dev`, seed ghfake, run
`npx --no-install playwright test --reporter=json` in `e2e/web` as a bounded
subprocess with only the non-secret loopback URLs (`MC_APP_URL` and the M2
`MC_E2E_CONTROL_URL`) plus, for M2, the per-run controller bearer token
`MC_E2E_CONTROL_TOKEN` in an allowlisted env; the token is registered for
redaction and never appears in argv, logs or artifacts, the M2 controller
requires it on every route, and policy-change waits poll verified applied
policy state instead of sleeping. The run asserts `/v1/events`, ghfake and
the database. It covers the M1 loop and the M2 browser flows (S-60: release
with a key, new push holds again, backup-flag/AAGUID policies, two-person
quorum, proposal approval). CI runs the same real-stack loop in
`.github/workflows/e2e.yml` on every non-draft pull request (CI runs
when the PR is marked ready for review and on later pushes while it is ready;
a `scope` step skips the browser steps quickly when no listed path changed,
and runs them on any doubt or error), path-filtered pushes to `main`
and manual dispatch with Node from `.nvmrc`, the cached Chromium revision 1260
headless shell (`TMPDIR=/var/tmp`, 45-minute job cap), uploading only
allowlisted, secret-scanned evidence under `.mc/e2e-artifacts/` for 14 days;
nightly/live-model runs wait for M4/#153. `make check` stays browser-free and
only typechecks `e2e/web`.

Other browsers: `MC_E2E_BROWSER` selects `chromium` (the default, full suite),
`firefox`, `webkit` or `brave`. Firefox covers the passkey-free specs listed
for it in `e2e/web/browser-matrix.json` (passkey specs are left out, never
skipped). WebKit (the engine Safari uses) also runs the main passkey path
(S-201-9) through Playwright's own test passkeys on a test HTTPS gate
(`https://localhost:<port>`), because WebKit rejects the product's `__Host-`
Secure cookies on `http://localhost`; it still leaves out the enrollment
contract that checks the `http://localhost` origin itself. Chromium keeps the
full suite. Run them with `make e2e MC_E2E_BROWSER=firefox` or
`make e2e-browser MC_E2E_BROWSER=webkit`; CI runs Firefox on pushes to `main`
and manual dispatch only, never on pull requests, and runs WebKit in its own
`e2e-webkit` job beside `e2e` on every ready pull request that needs browser
tests (agents also do not merge on a red, missing or cancelled `e2e-webkit`).
Brave is not a Playwright built-in browser: point `MC_E2E_BRAVE_PATH` at an
absolute Brave executable, for example
`MC_E2E_BROWSER=brave MC_E2E_BRAVE_PATH=/path/to/brave make e2e`; it is
launched as Chromium and runs the full Chromium list locally only. On a real
Brave 1.101.68 run every listed spec passed.

`make e2e-mirror` is the optional, Docker-required full event-log mirror
pipeline (pinned `pgsty/silo` MinIO-compatible object store + pinned
`pgsty/mc` + pinned ClickHouse): real bucket object-lock/Compliance init,
WORM/IAM denials, a real dev-stack flow, `mc mirror` backfill,
`mc audit verify --mirror`, `mc doctor --host`, ClickHouse `s3()` load and
queries, object-store outage/catch-up and incremental loading. Run it as one
heavy job at a time (`make e2e-mirror`); it is never part of `make check`,
`make e2e` or `mc dev`. Only allowlisted, secret-scanned
evidence under `.mc/e2e-artifacts/mirror-<run>/` is kept and the compose
project/volumes/run state are cleaned up. See
[`docs/runbooks/event-log-mirror.md`](docs/runbooks/event-log-mirror.md) for
the full deployment and e2e runbook.

### Dev stack

`mc dev` runs one task's stack as local processes, with no Docker or root:
Postgres through the pinned harness, ghfake and the roles. By default it runs
all three roles (`serve`, `worker`, `signer`), which run the M1 flow;
`--roles` picks a subset, and `./bin/mc dev --roles none` runs Postgres and
ghfake only. Each stack lives in `.mc/<name>/` (gitignored); `mc dev` prints a
ready line pointing at `.mc/<name>/stack.json`, which holds the loopback URLs,
the database DSN and, when the signer role runs, the dev App id (`app_id`).
Fields for roles that don't run are left out. Tests read `stack.json` and
never assume a port. Stop the stack with `./bin/mc dev stop` (add `--name NAME`
for another stack); add `--remove` to delete its state directory.

</details>

## Evals

<details>
<summary>Running the seeded and replay evals</summary>

`./bin/mc eval --set seeded --config evals/configs/seeded-offline.json` runs the
seeded malicious-PR corpus through the real rule check, an offline fixture
model and `engine.Decide`, printing a deterministic report. `./bin/mc eval --set
replay --config evals/configs/seeded-offline.json --replay
evals/replay/example.json --mirrors .mc/eval/repos` backtests allowlisted
public open-source PRs from read-only local mirrors, and `--save-baseline`/
`--baseline`/`--budgets` record and enforce regressions and false-positive
budgets. Use `--format json` for the machine report and `--model-ref fake`
for the scripted fake model. Capped real-model runs use an
`openai-compatible` model with a worker SOPS key passed through
`--secrets-dir`/`--age-identity-file` and positive call, cost, rate and
timeout caps (`--max-model-calls`, `--max-cost-micros`, `--rate-limit-rpm`,
`--call-timeout`). Missing required usage reports `missing_usage` and present
malformed, negative or overflow usage reports `invalid_usage` (both fail
closed, no retry, zero usage/cost); committed M3 `m3-seeded-evidence-v1`
reports are validated against the 12-case seeded corpus hash and the
production prompt hash. See [`evals/README.md`](evals/README.md) and
[`docs/spec/eval-report.md`](docs/spec/eval-report.md).

</details>

## Model providers

<details>
<summary>Probing a model endpoint</summary>

`./bin/mc models probe` builds a strict deterministic `model-profile-v1` capability
profile for an OpenAI-compatible or Anthropic endpoint (tier support,
reasoning output, fixed refusal handling, operator-supplied limits). The key
is read only from the worker SOPS bundle via `--secrets-dir` and
`--age-identity-file`; no API key flag or environment key exists, the probe
never writes the database or policy, and `--out` writes atomically only after
every probe request succeeds. Failure exits 1 or 2 with a stable code and
never prints keys, headers or raw provider bodies. See
[`docs/spec/model-checks.md`](docs/spec/model-checks.md) and
[`evals/README.md`](evals/README.md) for the probe runbook, adapter/tier and
fake-server contracts.

</details>

## Try it: `mc play`

<details>
<summary>What <code>mc play</code> seeds, passkey options, resume and reset</summary>

From a Linux checkout with Go, system `git` 2.40 or newer and Node 26.15.1 /
npm (as in `.nvmrc`, needed only to build the UI):

```sh
make play
```

`make play` builds the Vite UI into `internal/webui/assets`, builds `bin/mc`
and runs `./bin/mc play`; `make play ARGS="--name NAME"` passes flags, and
`make build && ./bin/mc play` is the same without the Make target. If the
embedded `index.html` is missing, `mc play` fails fast with `UI is not built;
run make play (or make build)`. It runs the real stack under `.mc/play/`
(Postgres, ghfake, `serve`, `worker`, `signer` and the dev fake model) with the
real embedded React UI: no Docker, no real GitHub and no Playwright or browser
needed at runtime.

What it seeds through the real product paths:

- ghfake org `acme`, users `alice` (owner), `bob` (write) and `carol` (write),
  a GitHub user who joins the gate in steps 10 and 11, private repo
  `acme/storefront` with a small storefront codebase (README, package.json,
  server, cart, auth and CI/deploy workflows) on `main` pushed as bob, the dev
  App installation, a `checks:read` observer App and the `merge-checkers/main`
  ruleset for exact `refs/heads/main` with branch deletion and force pushes
  blocked, the check pinned to the dev App id and an empty bypass list, so
  Status shows no problem for `acme/storefront`. A playground created before
  the ruleset gained branch deletion and force-push rules keeps its old
  ruleset, so Status shows a problem until you reset with
  `./bin/mc play --name NAME --fresh`.
- A one-time bootstrap invite, issued as a setup code and link for alice
  (shown once, expires after 15 minutes; the link fills in the code and removes
  it from the address bar). If the code expires before you use it, press Ctrl-C
  and run `./bin/mc play` again for a new one. Open the link (`http://localhost:<port>`, not
  `127.0.0.1`, so the WebAuthn RP ID matches), choose Continue with GitHub, pick
  `alice` in ghfake and create a real passkey or hardware key.
- `mc play` follows your browser instead of leading. It posts nothing while
  you create the organization, enroll and work through Setup: type `storefront`
  under the org `acme`, let the live checks confirm the App can read it, keep No
  wait and sign the starter rules (`ci-workflow-edits`, hold 1 / pass 1, repo
  `acme/storefront`, one approver) with a fresh signature on the proposal page.
  `mc play` never signs or approves for you.
- Once the starter rules are applied, it pushes and opens two PRs as bob: PR #1
  "Cache npm packages in CI" edits `.github/workflows/ci.yml` and is held by
  `ci-workflow-edits` (signer failure); PR #2 "Explain how to run the store
  locally" edits `README.md` and is approved (signer success, left open and
  mergeable). Bob tries to merge PR #1 while it is held and GitHub refuses
  (HTTP 405).
- It waits for you to start and sign the release for PR #1 in the UI
  (Pull requests -> PR #1 -> Release, or Home -> Needs you). It creates
  no release request; the decision passes, the signer posts success, and `mc play`
  merges PR #1 (HTTP 200).
- Then it proposes one policy change through the API: add the AI review check
  `first-check` using the production prompt on the loopback dev fake model
  (scripted default `pass` verdict that passes everything except the login PR,
  not a real model; script `.mc/play/play-model-script.json`, mode 0600) and
  set the pass threshold to 2. The change appears under Home -> Needs you;
  the terminal prints its `approve_url`. Review it and sign it: you see exactly
  what changes and where code will be sent.
- After the AI review check applies, it pushes and opens PR #3 "Speed up login"
  (`src/auth/login.ts`, held by `first-check` whose finding points at the line
  that skips the password check) and prints the finding. Nobody releases PR #3.
- It follows Carol through step 10: in People you add `carol` and sign, open
  her invite link in a second browser profile as `carol`, and she enrolls with
  a real key and signs in. The terminal prints Carol's status from the gate's
  read API (`/v1/people`, `/v1/keys`, `/v1/policy`): not on the gate, invite
  open, waiting for her key, key type refused by the rules, a usable key not
  yet on the release list, or ready. Then in People you click Allow to release
  on her row and sign. `mc play` pushes and opens PR #4 "Deploy every night"
  (held by `ci-workflow-edits`, `first-check` passes), and in step 11 Carol
  opens PR #4 from Pull requests, starts the release and signs; `mc play` merges PR #4
  and prints Step 11 naming her as the releaser (any allowed person's release
  counts). It never creates a release request or signs for you.
- It prints the closing line for steps 1 to 11 (PR #4 is described from the
  merge itself: released and merged, or merged without a release) and
  `Step 12: open Activity log`, which you check in the browser: it shows the whole
  log in words, including
  carol signing the release of `storefront #4`, and Status shows no problem
  for `acme/storefront`.

The 12-step walkthrough, with what to do, what you should see and what to say
at each step, is in [`docs/demo.md`](docs/demo.md). In short: open the setup
link and enroll a real passkey; on Setup connect `storefront` and sign the
starter rules; watch Pull requests fill in live with PR #1 (held) and PR #2
(approved) without a reload; open Needs a decision and the PR detail for
PR #1, start the release and sign it; review the AI review check change under
Home -> Needs you; see PR #3 held by the AI check with its finding on the
line that skips the password check, and leave it unreleased; in People add
carol, sign, invite her and enroll her in a second browser profile with a
key, then Allow to release; PR #4 is held, Carol releases it from Needs a
decision, and `mc play` merges it; open My keys, Activity log for the whole
log in words and Status for no problem.

Progress lines appear in the terminal as events are recorded, and `mc play`
stays running until Ctrl-C. `mc play` prints an `ssh -N -L` command for showing
the playground from another computer (same port on both sides,
`http://localhost:<port>` and `127.0.0.1`). With all 12 steps passing in the
browser journey test, this is the release gate for the v0.1.0 tag.

### Passkeys: normal browser vs Chromium virtual authenticator

- **Normal browser:** open `http://localhost:<port>` and use a synced passkey
  (iCloud Keychain, Google Password Manager), a device-bound platform passkey
  or a USB security key (localhost is a secure context). New installs allow
  synced passkeys by default in the first policy; the starter rules keep them
  allowed.
- **Chromium virtual authenticator (Linux VM with no authenticator):** open
  DevTools (F12) → More tools (⋮ → More tools) → WebAuthn, enable **Enable
  virtual authenticator environment**, and click **Add** to add an
  authenticator with: Protocol **CTAP2**, Transport **internal**, Supports
  resident keys checked, Supports user verification checked, Is user verified
  checked, Automatic presence simulation checked, and Default backup
  eligibility / Default backup state both unchecked (off). Keep DevTools open
  for enrollment, sign-in, proposal approval and release approval. A virtual
  authenticator belongs to one tab: create each person's keys and sign only in
  the tab where you added it; other tabs can watch but have no key.

`mc play` prints the App origin, ghfake URL, an `ssh -N -L` forward command for
every start, the one-time setup code and link once, personas (alice is the gate
admin and releaser; bob is the ghfake PR author and not a gate person; carol
is the second GitHub user who joins the gate and releases PR #4 in steps 10
and 11), next steps and stop/reset commands. It does not
launch a browser. API read/propose tokens are host-only in memory and never
printed or stored; the setup code and link are in memory only and never written
to `stack.json`, logs or state; all tokens, the code (with and without dashes)
and the link are redacted from failure output.
No credential or key is seeded: every WebAuthn registration, sign-in and
assertion is real and verified by the product.

### Resume, reset and flags

`mc play [--name NAME] [--fresh] [--no-seed]` (default name `play`; same name
rules as `mc dev`/`mc demo`). From a checkout, run it as `./bin/mc play ...`.

- Ctrl-C or `./bin/mc dev stop --name play` stops the stack and keeps state
  (database, ghfake repos, keys, logs); run `./bin/mc play` again to resume from
  `.mc/play/play-state.json` and verified event replay (a resumed run prints a
  concise status instead of the full next steps). A setup code and link are
  shown only when the stack issues one (first start, or a restart before the
  first key finishes; once a key exists it tells you to sign in instead); if
  state is lost after setup it prints `run mc play --name play --fresh`.
  Releases are started and signed in the UI, so an expired or superseded
  release request is simply started again there; `mc play` follows the gate's
  current decision for the same head (including a base or policy change and a
  policy rollback A -> B -> A, which the gate answers through its read API). The starter-rules proposal is created by Setup
  and the AI review check proposal is created by `mc play` through the API, so
  an expired, superseded or rejected AI proposal is rebuilt by `mc play` from
  the current policy (there is nothing to start again in the UI; approve the new
  one under Home -> Needs you). One that is approved and still waiting is kept,
  also past its expiry. The state file is version 3.
- A playground with a saved state file from an older version (including the old
  `local/app` world) is refused before anything is written or started: stop it
  and run `./bin/mc play --name NAME --fresh`; nothing is deleted without `--fresh`.
  An old stack with no state file is not refused up front: it starts and fails
  at bootstrap with an error that adds the same `--fresh` hint, and nothing is
  deleted there either.
- `./bin/mc play --fresh` requires a stopped stack (it refuses a running one),
  removes the previous stack through `devstack.Stop(..., true)` and starts
  clean with a new invite.
- `./bin/mc dev stop --name play --remove` deletes `.mc/play/`;
  `./bin/mc dev stop --name play` alone keeps it.
- `--no-seed` starts only the stack and the setup code for debugging (no
  ghfake world, policy, PRs or release request; the GitHub picker has no
  persona, so it is not the click-through path).
- There is no `--keep` (play is always interactive), no browser auto-launch and
  no skip/insecure/auth-bypass flag.

</details>

## Try it: `mc demo`

<details>
<summary>The short scripted demo</summary>

From a Linux checkout with Go and system `git` 2.40 or newer:

```sh
make build
./bin/mc demo
```

`mc demo` starts a real local stack (Postgres, ghfake, signer, worker, serve)
under `.mc/demo/`, seeds the M1 policy, opens a workflow PR that is held (the
`merge-checkers/main` check fails and the merge is refused) and a README-only PR
that is approved and merged, then runs `mc audit verify`. It prints a
read-only API token and a ready-to-paste curl command for
`GET /v1/events?after=0` once as it goes, and removes the stack when it
finishes. The first run downloads about 15 MB of Postgres into
`~/.cache/mc/postgres`; later runs are offline. No GitHub App, keys or Docker
are needed.

Use `./bin/mc demo --keep` to keep the stack running and print how to inspect
it. Press Ctrl-C (or run `./bin/mc dev stop --name demo`) to stop it while
keeping its state, and add `--remove` to delete `.mc/demo/`. `--name NAME`
names the stack (default `demo`).

</details>

## Secrets

<details>
<summary>How service secrets are stored</summary>

Each service gets one standard SOPS YAML file (`signer.sops.yaml`,
`worker.sops.yaml`, `app.sops.yaml`) encrypted to age recipients; the `sops`
CLI can read and edit them with an age key file. In dev and tests, use
`sopsagetest` or the `Sealer` with a fresh age identity per test (mode 0600).
Never put a key in env, argv, stdin or a plaintext file; `SOPS_AGE_KEY` is
ignored by design.

</details>

## Licence

Merge Checkers is licensed under the Apache License, Version 2.0. See
[`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

Bundled third-party material keeps its own licence:

- the UI fonts under `web/src/fonts/` are under the SIL Open Font License 1.1
  ([`web/src/fonts/licenses/`](web/src/fonts/licenses/));
- `internal/ghfake/testdata/github-openapi/` is a slice of GitHub's REST API
  description (`github/rest-api-description`) under the MIT Licence
  ([`LICENSE.md`](internal/ghfake/testdata/github-openapi/LICENSE.md));
- the River queue schema in `db/migrations/00006_river_001.sql` through
  `00013_river_008.sql` is from `riverqueue/river` v0.51.3 under the Mozilla
  Public License 2.0 ([`db/migrations/LICENSE-River.txt`](db/migrations/LICENSE-River.txt)).

Security issues: see [`SECURITY.md`](SECURITY.md).

---

Merge Checkers is maintained by [Bulkhead Labs](https://bulkheadlabs.com) and
licensed under [Apache-2.0](LICENSE).
