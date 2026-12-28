# `mc demo` and `mc play`

## Goal

Anyone should be able to watch the gate hold and release a PR in a few minutes, with no GitHub App, no account and no bypass.

## How it works today

### `mc demo`

`mc demo` is the interactive walkthrough: it runs one stack through the
same in-process `devstack.Run` supervisor as `mc dev` (roles
`serve,worker,signer` and the same signer/app secret hooks), then plays the
person's side of GitHub against ghfake and narrates what the gate does. It
prints plain text with numbered steps, no colour and no JSON.

- **Preflight and stack identity:** Linux only, run from a checkout (the
  `findRepoRoot` lookup). System `git` 2.40 or newer must be on `PATH`
  (ghfake needs it). Flags are only `--keep` and `--name NAME` (default
  `demo`; same validation as `mc dev`, `^[a-z][a-z0-9-]{0,31}$`, no `test-`);
  there is no `--roles` and no skip/fast/insecure flag. State lives under
  `.mc/<name>/`. A held lock on `stack.lock` exits 1 with
  `stack <name> is already running (pid N); stop it with mc dev stop --name
  <name>`; a leftover directory whose lock is free is removed through
  `devstack.Stop(..., true)` after printing `removing previous demo stack
  .mc/<name>/`. Git work dirs live under `.mc/<name>/demo-work/` so cleanup
  removes them with the stack.
- **Supervisor hook:** `devstack.Config.OnReady(ctx, *StackFile)` runs after
  `stack.json` is written and the ready line is printed; `mc demo` runs its
  walkthrough there while the supervisor owns the children. Supervisor
  stdout/stderr are kept in a bounded in-memory buffer for failure
  diagnostics. Roles never branch on demo mode.
- **Product paths only:**
  - ghfake's control API (`ghfake/control.token`) is used only for setup no
    real GitHub allows: org `acme`, user `alice` as owner, private repo
    `acme/app`, the dev App's installation, and a `checks:read` observer App.
    The observer installation token is minted through the real App JWT flow
    with `internal/github`'s App client and `appkey`; ghfake refuses user
    tokens on checks endpoints.
  - `internal/demo` has a small net/http JSON person-side client for ruleset
    create, PR create, merge, branch read and check-run list; it does not
    extend `internal/github` with PR-create or merge writes, does not call
    `github.NewClient`, and never imports `apitest`, `devstacktest`,
    `testing`, `sopsage`, `ghfake`, `tokenadmin` or `devstack` in non-test
    code; `cmd/mc` passes the stack details and the `devstack.Stop` cleanup
    callback.
  - Alice creates the ruleset through ghfake REST in the shape `mc enforce`
    will apply (check `merge-checkers/main` required and pinned to the dev App
    id on exact `refs/heads/main`, empty bypass list); the narration says it
    stands in for `mc enforce`. Pushes use system `git` over ghfake smart
    HTTP with the same allowlisted child environment as the e2e fixture.
  - The policy is seeded through `policystore.SeedFirst` as `mc_app` with
    `checks.M1Policy([]string{"alice"}, []string{"acme/app"})` and actor
    `demo`.
  - One read token is issued through the host-only `tokenadmin` issuance
    (same path as `mc token create`, owner `demo`, 24 h TTL, actor
    `host-cli`) by `cmd/mc`'s callback; the printed line is a ready-to-paste
    `curl -N -H 'Authorization: Bearer …' <app>/v1/events?after=0` and the
    token appears exactly once. The demo tails the same SSE stream with that
    token, so its narration comes from the log a person can replay from
    `after=0`.
- **Walkthrough (each result is asserted; a mismatch fails the demo):**
  1. Prepare the ghfake world, seed the policy, print the token/curl line and
     open the event tail.
  2. Push the base commit to `main` and create the ruleset.
  3. Workflow PR: push `.github/workflows/ci.yml` on `ci-edit` and open PR #1.
     Wait for `pr.input` → `decision.opened` → `run.recorded`/verdict
     `ci-workflow-edits: deny` → `decision.recorded: held` →
     `signer.settled: failure`. The `merge-checkers/main` check run must be
     completed/`failure` (never `neutral`) with `external_id` equal to the
     decision id and its title carrying ` (base <7-char base SHA>)`; merging
     must return 405 and `main` must stay unchanged.
  4. Clean PR: push a README-only change on `docs-edit` and open PR #2. It must
     be `approved` → `signer.settled: success`, post a completed/`success`
     check run with the decision id, and merge with 200; `main` must equal the
     merge commit sha.
  5. Evidence: run `audit.Run` in-process (`mc audit verify --org acme --dsn
     <database_url>`) and print its `ok org="acme" …` line plus event counts by
     type.
  The header lists the stack dir, `stack.json`, app and ghfake URLs and the
  first-run Postgres (~15 MB) note; the footer prints the elapsed time
  (target under 2 minutes once Postgres is cached).
- **Ending and failure:** the default stops the stack in reverse order, removes
  `.mc/<name>/` through `devstack.Stop(..., true)` and prints
  `Stack removed. Run mc demo --keep to explore it.`; exit 0. On a failed step
  it prints the step, its cause, and the last 20 lines of each child log and
  the supervisor buffer, scrubbed of the printed API token, the ghfake
  control/user/installation tokens and `mct_`/`ghs_`/`ghp_` patterns; then it
  cleans up the same way and exits 1. `--keep` prints how to inspect the kept
  stack (the curl tail from above, the audit command, ghfake URL,
  `stack.json` and logs) and waits in the foreground: Ctrl-C/SIGTERM or
  `mc dev stop --name <name>` stops the processes and keeps the state,
  `mc dev stop --name <name> --remove` deletes it, and the exit code reflects
  the walkthrough. Signals during the walkthrough stop and clean up, keeping
  state with `--keep`; `kill -9` leaves a stale dir the next run reclaims.
  `mc dev --name <name>` can restart a kept stack.

### `mc play`

`mc play` is the one-command local clickable playground: it
runs the real embedded React UI, API, worker, signer, Postgres, ghfake and dev
fake model as one persistent stack and seeds a synthetic world through real
product paths, so a person can click through enrollment, proposal approval,
holds, PR detail, release signing and signer settlement without Docker or real
GitHub. `mc demo` stays the deterministic walkthrough with its golden output.

- **Command and preflight:** `mc play [--name NAME] [--fresh] [--no-seed]`
  (default name `play`; same name rules as `mc dev`/`mc demo`,
  `^[a-z][a-z0-9-]{0,31}$`, no `test-`). Linux only; system `git` 2.40+ is
  required (shared demo check); the embedded `internal/webui/assets` must
  contain `index.html` or it fails fast with `UI is not built; run make play (or
  make build)`. There is no `--keep`, no browser auto-launch and no
  skip/insecure/auth-bypass flag. `make play` builds the Vite UI into
  `internal/webui/assets` and `bin/mc` then runs `./bin/mc play` (`ARGS=...`
  passes flags); `make build && ./bin/mc play` is the same.
- **Stack and hooks:** foreground `devstack.Run` supervisor with roles
  `serve,worker,signer` plus Postgres, ghfake and the dev fake model under
  `.mc/<name>/` (`stack.json` has no invite or token fields). It uses
  the same dev provisioning hooks and `enroll.Bootstrap` hook as `mc dev` with
  org `acme` (the `devBootstrap(org)` hook takes the org; `mc dev` passes
  `local`, `mc play` passes `acme`), `github_login=alice`, rp_id `localhost`,
  origin `http://localhost:<app port>`; the supervisor's ready line is
  captured in memory (`setup_code` and `invite_url`) and never written to
  `stack.json`, logs or state. `cmd/mc/play.go` wraps `devstack.Run` with a
  ready-line capture writer that prints the setup code and link once through
  `Render`, registers both the code (with and without dashes) and URL as redact
  secrets, and keeps supervisor output in a bounded buffer for scrubbed failure
  diagnostics.
- **The demo world:** org `acme`, private repo `storefront` with a small
  believable TypeScript codebase (README, package.json, server, cart,
  auth/login, auth/users, auth/sessions, CI and deploy workflows) pushed as
  bob to `main`; users `alice` (owner), `bob` (write) and `carol` (write, a
  GitHub user only for now: no key and not a gate person). Four PR contents
  live in `internal/play/storefront.go` as Go string constants: PR #1 "Cache
  npm packages in CI" (`bob/ci-cache`, `.github/workflows/ci.yml`, held by
  `ci-workflow-edits`), PR #2 "Explain how to run the store locally"
  (`bob/readme-setup`, `README.md`, approved), PR #3 "Speed up login"
  (`bob/faster-login`, `src/auth/login.ts`, held by `first-check` because the
  AI check finds the line that skips the password check) and PR #4 "Deploy
  every night" (`bob/nightly-deploy`, `.github/workflows/deploy.yml`, for
  bob to open and carol to release in the later browser flow). PR #4 uses a different file
  from PR #1 so they never conflict.
- **Seeding through product paths:** `internal/play` is HTTP/SSE/git only (no
  direct gate DB writes or event appends, no seeded credentials/keys; non-test
  imports exclude `devstack`, `tokenadmin`, `sopsage`, `testing`, `ghfake`,
  `apitest`, `devstacktest` and `cmd/mc`). After ready, control API setup
  creates the ghfake org, users and repo above, the dev App installation and a
  `checks:read` observer App; bob pushes the base files to `main`; alice
  creates the required `merge-checkers/main` ruleset for exact `refs/heads/main`
  pinned to the dev App id with an empty bypass list (same shape `mc enforce`
  emits). The generalized `internal/demo` world/git helpers support
  org/repo/users/owner/roles and per-user REST/git clients (plus `GetPR` for
  the merged state and merge commit sha) while keeping `mc demo` defaults
  (`acme`/`app`/`alice`), flags and golden output unchanged. `cmd/mc` issues
  host-only read and propose tokens for org `acme` (owner `play`, 24 h TTL,
  memory only, via `tokenadmin`), registers all tokens and the invite URL for
  redaction, and never prints or stores them.
- **Human enrollment and setup policy:** the person opens the setup link
  (which fills in the setup code and removes it from the address bar),
  continues with GitHub, picks `alice` in ghfake and registers a real WebAuthn
  key (synced passkey, hardware/device-bound key or Chromium virtual
  authenticator; new installs allow synced passkeys in the first policy). `mc play`
  tails `GET /v1/events?after=0` with the in-memory read token, waits for
  `credential.enrolled` and the latest verified `policy.version` event, builds
  the setup policy from that base (`checks`: required `ci-workflow-edits` plus
  `first-check` using the production prompt on the loopback fake model
  `openai-compatible`/`fake-model` at `http://127.0.0.1:<model port>/v1`,
  `key_name=model_api_key`, zero price, limits 128k/4096, capability v1/tier
  1/refusals error; thresholds hold 1 / pass 2 in every class; `repos:
  ["acme/storefront"]`; `class_paths.privileged: [".github/workflows"]`;
  release required 1, approvers `[alice]`, `allow_initiators` false,
  `allow_synced_passkeys` true, `aaguids: []`; governance admins `[alice]`,
  admin quorum 1, enrollment/change delays 0), validates it with
  `engine.ValidatePolicy`, and creates it with `POST /v1/proposals` using the
  propose token as the sample policy proposal. It prints the proposal
  `approve_url` and waits with a bounded timeout for the human to approve it
  (never auto-approves; approve it from the link printed in the terminal).
  The non-secret `play-model-script.json` (mode 0600, built by
  `play.ModelScript()`) is written under the stack directory and passed as
  `devstack.Config.ModelScript`: it has the same default pass verdict plus one
  `match` entry that answers `deny` with the finding on the computed line of
  PR #3 when a request contains the login skip line. The fake model stays a
  dev-only loopback process (`cmd/mc/dev_model.go` is the only non-test
  importer of `internal/models/fakemodel`) and the worker, engine and signer
  are unchanged.
- **PRs, checks, merges and SSE assertions:** after `proposal.applied`/new
  `policy.version`, bob pushes and opens PR #1 (`bob/ci-cache`, held:
  `ci-workflow-edits` deny, `first-check` pass, signer failure check run), PR
  #2 (`bob/readme-setup`, approved: both checks pass, signer success check
  run, left open) and PR #3 (`bob/faster-login`, held: `ci-workflow-edits`
  pass, `first-check` deny with its finding). After PR #1 is confirmed held,
  bob tries to merge it: GitHub refuses with HTTP 405 and `main` stays
  unchanged; the terminal prints GitHub's message. `mc play` reads PR #3's
  content through the API and prints the recorded `first-check` finding path,
  line and message. It then creates the release request for PR #1's held
  decision with the propose token, prints its `approve_url` and waits for the
  human to sign it; SSE must show `release.recorded`, the decision flipping to
  passes true with signer success and a success check run, and
  `GET /v1/release-requests/{id}` status `released`. If the originally printed
  request expired or was superseded while the stack was stopped, a new request
  signed through Holds -> PR #1 -> Review and release is accepted too: play matches
  the `release.recorded` action to the `release.requested` event that actually
  produced the release, verifies that request is `released`, and records its
  id/URL in state (falling back to the persisted id when no event matches).
  After release, bob merges PR #1 (GET PR first so a resume after the merge is
  safe; GitHub accepts with HTTP 200 and `main` equals the merge commit sha)
  and `mc play` waits for the rechecked decisions on PR #2 (approved) and PR
  #3 (held by `first-check`) where the decision's head is the PR head and its
  base is the merge commit sha; if the person changed the policy meanwhile it
  prints the outcome and does not fail. Only then does it print
  `Playground ready:` and tail SSE for short progress lines
  (policy/proposal/decision/signer/release events only; no token dumps).
- **State, resume and reset:** non-secret progress lives in
  `.mc/<name>/play-state.json` (version 2, mode 0600: IDs, URLs, hashes, PR
  numbers and merge sha, stage; no invite, token, secret or key fields) and
  resume uses that file plus SSE replay (including `demo.AttachWorld` for
  ghfake and replay from intermediate stages, verified by the browser e2e
  resume at `proposal_created`); stages run through `ready`. A state file from
  an older version (version 1 or another org/repo, including the old
  `local/app` world) fails with `ErrOldState`: `mc play` exits 1 before writing
  the model script or starting the stack and prints `this playground was made
  by an older version (<org>/<repo>); run mc play --name <name> --fresh`
  without deleting anything; an old stack without a state file reaches
  bootstrap, whose `ErrBootstrapConflict` failure carries the same `--fresh`
  hint. If the state file is missing after setup (gate events exist) it prints
  `run mc play --name <name> --fresh`. Ctrl-C or `mc dev stop --name <name>`
  stops the stack and keeps state; `mc dev stop --name <name> --remove`
  deletes it. `--fresh` requires a stopped stack (refuses a running lock),
  removes the previous stack through `devstack.Stop(..., true)` and starts
  clean with a new invite. `--no-seed` starts only the stack and bootstrap
  invite (no world, policy, PRs or release request) for debugging and still
  refuses an old state file.
- **Output and browser guidance:** plain text lists the stack directory, App
  origin `http://localhost:<port>` (not `127.0.0.1`, matching the WebAuthn RP
  origin), ghfake URL, an `ssh -N -L <app>:127.0.0.1:<app> -L
  <ghfake>:127.0.0.1:<ghfake> YOU@THIS-COMPUTER` forward command on every
  start (fresh, resumed and `--no-seed`; same port on both sides, both ports
  from `stack.json`, loopback URLs only, never `-g`/`0.0.0.0` or the signer,
  model or database ports), the one-time invite URL shown once, personas
  (alice = gate admin/releaser; bob = ghfake author; carol = a GitHub user for
  now, not a gate person), next steps (including `approve the setup policy
  from the link printed in the terminal, not from a setup page`), the
  fake-model note (default pass that "passes everything except the login PR"),
  stop/reset commands and a pointer to the README's DevTools
  virtual-authenticator settings; it does not launch a browser. Full next steps
  print only on a fresh first start/invite; a resumed or released stack (and
  `--no-seed` with no new invite) prints a concise status instead, and when no
  new setup code is issued it tells the person to sign in with an existing key
  instead of pointing at an old code. No credential or key is seeded in
  product paths; normal browsers use a synced passkey, a device-bound passkey
  or a hardware key, and Chromium DevTools can add a
  CTAP2/internal/resident/UV virtual authenticator with backup
  eligibility/state off. Failures reuse `demo`'s scrubbed diagnostics (log
  tails and supervisor buffer) with all tokens and the invite URL redacted;
  Playwright failure output scrubs the controller token, invite URL and invite
  fragment token and asserts they are absent.
- **Tests:** `cmd/mc/s123_test.go` and `cmd/mc/s275_test.go` (CLI flags,
  preflight, fresh lock/remove lifecycle, old playground refused),
  `internal/play/s123_test.go` and `internal/play/s275_test.go` (setup
  policy, model script, login finding anchored on its computed line, merge
  attempts against ghfake, state, output, `ssh -L` and redaction) plus
  `internal/play/release_resume_test.go` (expired/replaced release request
  matching), `internal/models/fakemodel/s275_test.go` (the `match` option),
  `internal/repotest/s123_test.go` and `internal/repotest/s275_test.go`
  (docs/Makefile/import/boundary checks, fake model dev-only), plus the
  browser/real-stack click-through `e2e/stack/s123_test.go` +
  `e2e/web/tests/s123_play.spec.ts` (behind `make e2e`, never `make check`),
  reusing the virtual-authenticator helpers and verifying held/approved PRs,
  the PR #3 finding from the content API, proposal approval, release/signer
  success, merge refusal and success, `mc audit verify`, invite/token absence
  in state/logs/`stack.json`, mid-flow resume at `proposal_created` (stop,
  restart and continue the same browser), Ctrl-C state retention and `--remove`
  cleanup.

### Packages

- `internal/demo/`: `mc demo` walkthrough: ghfake world setup (generalized org/repo/users/per-user clients), person-side REST client, git pushes, SSE tail, narration and redaction
- `internal/play/`: `mc play` local UI playground: storefront demo world and four PR contents, scripted model script, ghfake world setup, enrollment/policy proposal wait, bob PRs, held merge attempt and post-release merge, recheck on the new main, release request, SSE waits/progress, non-secret state (version 2), output, `ssh -L` and redaction (HTTP/SSE/git only)

## Not built yet

- `mc play` following the person through the whole journey, with a full browser test and the fourth PR ("Deploy every night"), opened by bob and released by carol; that PR's contents are written now but it waits for #260 (#260).

- Running `mc demo` or `mc play` outside a Linux checkout. It needs the system `git`, which a distroless image would not have (#152).
