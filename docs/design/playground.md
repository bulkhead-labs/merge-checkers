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
    will apply (branch deletion and force pushes blocked, and the check
    `merge-checkers/main` required and pinned to the dev App id on exact
    `refs/heads/main`, empty bypass list); the narration says it stands in for
    `mc enforce`. Pushes use system `git` over ghfake smart HTTP with the same
    allowlisted child environment as the e2e fixture.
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

`mc play` is the one-command local clickable playground: it runs the real
embedded React UI, API, worker, signer, Postgres, ghfake and dev fake model as
one persistent stack and seeds a synthetic world through real product paths,
then follows the person through the v0.1 demo journey with no Docker or real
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
  `.mc/<name>/` (`stack.json` has no invite or token fields). It uses the same
  dev provisioning hooks and `enroll.Bootstrap` hook as `mc dev` with org
  `acme` (the `devBootstrap(org)` hook takes the org; `mc dev` passes `local`,
  `mc play` passes `acme`), `github_login=alice`, rp_id `localhost`, origin
  `http://localhost:<app port>`; the supervisor's ready line is captured in
  memory (`setup_code` and `invite_url`) and never written to `stack.json`,
  logs or state. `cmd/mc/play.go` wraps `devstack.Run` with a ready-line capture
  writer that prints the setup code and link once through `Render`, registers
  both the code (with and without dashes) and URL as redact secrets, and keeps
  supervisor output in a bounded buffer for scrubbed failure diagnostics.
- **The demo world:** org `acme`, private repo `storefront` with a small
  believable TypeScript codebase (README, package.json, server, cart,
  auth/login, auth/users, auth/sessions, CI and deploy workflows) pushed as
  bob to `main`; users `alice` (owner), `bob` (write) and `carol` (write, a
  GitHub user who has no key until step 10 and is not a gate person until
  alice adds her). Four PR contents
  live in `internal/play/storefront.go` as Go string constants: PR #1 "Cache
  npm packages in CI" (`bob/ci-cache`, `.github/workflows/ci.yml`, held by
  `ci-workflow-edits`), PR #2 "Explain how to run the store locally"
  (`bob/readme-setup`, `README.md`, approved), PR #3 "Speed up login"
  (`bob/faster-login`, `src/auth/login.ts`, held by `first-check` because the
  AI check finds the line that skips the password check) and PR #4 "Deploy
  every night" (`bob/nightly-deploy`, `.github/workflows/deploy.yml`, for
  bob to open in step 10 and carol to release in step 11). PR #4 uses a
  different file from PR #1 so they never conflict. Carol is a GitHub user at
  first and becomes a gate person in steps 10 and 11: alice adds her in
  People, she enrolls with a real key, and alice allows her to release.
- **Seeding through product paths:** `internal/play` is HTTP/SSE/git only (no
  direct gate DB writes or event appends, no seeded credentials/keys; non-test
  imports exclude `devstack`, `tokenadmin`, `sopsage`, `testing`, `ghfake`,
  `apitest`, `devstacktest` and `cmd/mc`). After ready, control API setup
  creates the ghfake org, users and repo above, the dev App installation and a
  `checks:read` observer App; bob pushes the base files to `main`; alice
  creates the `merge-checkers/main` ruleset for exact `refs/heads/main` with
  branch deletion and force pushes blocked, the check pinned to the dev App id
  and an empty bypass list (same shape `mc enforce` emits), so Status shows no
  problem for `acme/storefront`; a playground created before the ruleset
  gained those rules keeps its old ruleset and shows a problem on Status until
  `mc play --fresh`. The generalized `internal/demo` world/git helpers support
  org/repo/users/owner/roles and per-user REST/git clients (plus `GetPR` for
  the merged state and merge commit sha) while keeping `mc demo` defaults
  (`acme`/`app`/`alice`), flags and golden output unchanged. `cmd/mc` issues
  host-only read and propose tokens for org `acme` (owner `play`, 24 h TTL,
  memory only, via `tokenadmin`), registers all tokens and the invite URL for
  redaction, and never prints or stores them.
- **Following the person (demo steps 1 to 12):** `mc play` tails
  `GET /v1/events?after=0` with the in-memory read token and every wait is a
  yes/no question asked of the whole event log, so work done early or while
  stopped passes at once. It posts nothing before the person finishes Setup:
  the person opens the one-time setup link (which fills in the setup code and
  removes it from the address bar), confirms the organization `acme`, continues
  with GitHub as `alice`, registers a real WebAuthn key (synced passkey,
  device-bound key or Chromium virtual authenticator), signs in, then on Setup
  types `storefront`, lets the live doctor checks confirm the App can read
  `acme/storefront`, keeps No wait and signs the starter rules proposal
  (`ci-workflow-edits` only, hold 1 / pass 1, repo `acme/storefront`, one
  approver, synced passkeys allowed, delays 0). `mc play` never signs,
  approves or creates that proposal; the Setup screen does. State stages in
  `.mc/<name>/play-state.json` are `world` -> `starter_signed` -> `pr1_opened`
  -> `pr2_opened` -> `prs_settled` -> `merge_refused` -> `pr1_merged` ->
  `ai_proposed` -> `ai_applied` -> `pr3_opened` -> `pr3_settled` ->
  `carol_ready` -> `pr4_opened` -> `pr4_settled` -> `pr4_merged` (the end;
  `mc play` then tails events). Each stage saves state before printing its
  line. The latest verified `policy.version` listing `acme/storefront` in
  `repos` completes `starter_signed` (it also records alice's person id from
  `person.github_linked` by GitHub login, never the last enrolled person).
- **Carol and PR #4 (steps 10 and 11):** after `pr3_settled`, `mc play` asks
  the gate's read API (`GET /v1/people`, then `/v1/keys`, then `/v1/policy`)
  about Carol after each new event and every 5 s, because a key's start time
  and an invite's expiry make no event. It prints one line when Carol's status
  changes: not on the gate; added with an open invite link; no open link; a
  linked person with no active key (with an open invite link, carol opens
  that link; without one, alice makes a new link); a key waiting until
  `usable_after` (with the time); a key type the release rules refuse (synced
  passkey not allowed or AAGUID not allowed); a usable key but not on the
  release list; or ready (linked as `carol`, an active key the release rules
  accept whose `usable_after` has passed, and her person id in
  `release.approvers`, matched by person id so alice's key never counts). When
  ready it waits for the event stream to reach `policy_seq`, saves the policy
  hash and `carol_ready`, and opens PR #4 (`bob/nightly-deploy`). It waits for
  PR #4's decision (script: held, `ci-workflow-edits` deny, `first-check`
  pass two seconds later, so the page first shows a hold that nobody can release
  yet), records the decision's policy hash as the held-merge baseline only
  when the decision held PR #4 and `ci-workflow-edits` denied it (rules that
  approve PR #4 despite the deny set no baseline; a baseline an older run
  saved for an approved decision is dropped on resume), and prints the
  decision. It then waits for a passing decision for PR #4: any allowed
  person's release counts, a release counts only with the decision's passing
  `decision.recorded` (the gate still enforces the quorum), and while waiting
  it keeps Carol's status current and prints her status line instead of the
  wait line when she can no longer release (removed from the list or her key
  revoked), and the wait line again if she becomes ready again. If PR #4
  already passed when the wait starts, it prints that instead of waiting for
  Carol. It reads PR #4 from GitHub first in both later stages, so a stop
  after the merge is safe. On merge it checks the merge the way PR #1 is
  checked, except that a merge without a release is accepted only when the
  decision was approved under a policy hash that differs from
  `pr4_held_policy_hash`; a merge under that held policy hash or without
  approval stops loudly. It saves `pr4_merged`, prints Step 11 naming everyone
  whose key signed the release (matching `credential_id` in
  `release.recorded` to `/v1/keys`), and prints the closing line for steps 1
  to 11 followed by `Step 12: open Activity log`; it cannot see that page, so it never
  says step 12 is done. The closing line describes merged PR #4 from the
  merge fact (`released and merged` or `merged without a release`), saved as
  `pr4_merge_released` in state, as it does PR #1 (`pr1_merge_released`),
  because the gate never judges a merged PR again.
- **PRs, merges and release:** after `starter_signed` bob pushes and opens PR
  #1 (`bob/ci-cache`) and PR #2 (`bob/readme-setup`) with the storefront head
  and content; `mc play` waits for both decisions (`ci-workflow-edits` deny /
  pass, signer failure / success) and their completed check runs on the base
  commit. Bob then tries to merge PR #1 while held: GitHub refuses with HTTP
  405, `main` stays at the base commit, and the terminal prints GitHub's
  message. If the person already released PR #1, the refused attempt is
  skipped. After any merge, `mc play` takes the decision GitHub accepted: the one
  named by the newest successful check run completed by the PR's `merged_at`. A
  later run does not count, because the gate posts a check run again on the same
  head, merged or not, when a rule change makes another decision current. It
  loads the event log up to its current head and looks for
  that decision's release: a `release.recorded` event and the decision's passing
  `decision.recorded` at or after it (the gate writes one release event per
  signature, before a required quorum is met). Without a release, it accepts the merge only if
  the gate approved the PR under a `policy_hash` that differs from the saved
  starter policy hash; otherwise it stops loudly. `mc play` creates no release request: it asks
  the gate's read API (`GET /v1/prs/{owner}/{repo}/{number}`) which decision is
  current for PR #1 and its head (the latest decision by effective order, never
  a pinned decision id or the newest `decision.opened`, so a base or policy
  change and a policy rollback A -> B -> A are followed), using the event
  stream only to wake up and for recorded releases. The read API is ahead of the
  stream, which the server refreshes once a second, so every PR answer is held
  until the stream has reached the decision's newest event; no outcome depends
  on a timer. Both merge stages first read PR #1 from GitHub, so a stop between
  the merge and the state save is safe. `mc play` then waits for the current
  decision to pass, for the signer to settle that result and for its check run
  to be the newest one on GitHub, and merges PR #1 (HTTP 200, `main` equal to
  the merge commit sha). It asks the gate again after each new event, or every
  5 s without one. A 405 after release is printed once and tried again when the
  gate records something new. The same release-and-merge wait runs for PR #4
  in `pr4_settled`, with `pr4` / `pr4_head` / `pr4_decision_id` /
  `pr4_held_policy_hash` / `pr4_merge_sha` in state; the PR #1 baseline stays
  `starter_hash`. Both merge stages save the merge answer (`pr1_merge_released`,
  `pr4_merge_released`) in state, and every line about a merged PR reads that
  answer. A file saved by the steps 1 to 9 build after PR #1's merge has no
  answer: resume makes the same check once, before it prints anything, and
  saves the answer, or stops as the merge itself would have.
  Outcome and completion lines, live and on resume, describe open PRs by the
  gate's current decision (a release counts only with its passing
  `decision.recorded` at or after a `release.recorded`), so a later rule change
  that re-judges a PR or a policy rollback cannot state an old result as
  current; an open PR being judged again is described as waiting for a new
  decision. Merged PR #1 and PR #4 are described from their merge
  (`released and merged` or `merged without a release`), since the gate never
  judges a merged PR again.
- **AI review check and PR #3:** `play.BuildAICheckPolicy` clones the current
  verified policy and changes only the checks (appends `first-check`, a
  required weight-1 LLM check using the production prompt on the loopback fake
  model `openai-compatible`/`fake-model` at `http://127.0.0.1:<model port>/v1`,
  `key_name=model_api_key`, zero price, limits 128k/4096, capability v1/tier
  1/refusals error), the models map (adds that model) and the pass threshold
  (2 in every class); repos, class paths, release rules, approvers, governance
  and every other field stay as they were. It is posted with the propose token
  and the terminal prints `approve_url`; the change also appears under Home
  -> Needs you. If the policy already has `first-check`, nothing is posted; a
  superseded, rejected or expired (24 h) proposal is rebuilt from the current
  policy and posted again (posting the same change again is safe). One that has its
  approvals and only waits for its time is not replaced: `mc play` keeps waiting
  for it. Once the latest
  verified policy contains `first-check`, bob pushes and opens PR #3
  (`bob/faster-login`), `mc play` waits for its decision (`ci-workflow-edits`
  pass, `first-check` deny, signer failure) on the merge base, waits for the
  completed failure check run, reads PR #3's content through the API and prints
  the recorded `first-check` finding path, line and message. Nobody releases PR
  #3; if someone does, `mc play` prints a line and carries on, and if there is no
  `first-check` finding to print (for example a rule change removed the check)
  it prints the recorded outcome and continues. The
  scripted non-secret `play-model-script.json` (mode 0600, built by
  `play.ModelScript()`)
  is written under the stack directory and passed as `devstack.Config.ModelScript`:
  a default pass verdict plus three `match` entries, each on text that only one
  pull request contains. PR #3's answers `deny` with the finding on the computed
  line of the login skip; PR #2's and PR #4's answer `pass` with no findings, PR #4's after two seconds.
  Each answer has its own summary, which the API returns and `mc play` doesn't
  print. The fake model stays a dev-only loopback process (`cmd/mc/dev_model.go`
  is the only non-test importer of `internal/models/fakemodel`) and the worker,
  engine and signer are unchanged.
- **Timeouts, token expiry and failure:** there is no timeout on waiting for a
  person, so a presenter can leave the stack up for up to 24 h per run;
  infrastructure waits (a decision, its check run, the event stream) keep
  `DecisionTimeout` (90 s). The read token lasts 24 h: when it is rejected (the
  event stream or another read request), `mc play` says state is kept and to
  run it again, and stops the stack. A rejected propose token (issued just
  after it, also 24 h) is a normal failure, not a read-token expiry. The token
  that reads check runs lasts an hour; on a 401 `mc play` registers the
  observer App again, as a resume does, with the same permission and
  repository, and tries once more. The ghfake user tokens last 30 days. The
  setup code lasts 15 minutes; the output says how to get a new one. A person going
  off script (changing rules, releasing PR #1 early, PR #3 or PR #4, or
  removing Carol from the release list) is printed with the outcome recorded
  in the events and the run continues; a settled decision that differs from
  the script is reported and followed, so resume never gets stuck. Removing `acme/storefront` from the rules before PR #3 is judged stops
  the run after 90 s with a message saying to add `acme/storefront` back to the
  rules (or run `mc play --fresh`) and run `mc play` again. Apart from that and
  infrastructure faults, the run does not stop within those 24 h.
  Failures reuse `demo`'s scrubbed diagnostics (log tails and supervisor
  buffer) with all tokens and the invite URL redacted; Playwright failure
  output scrubs the controller token, invite URL and invite fragment token and
  asserts they are absent.
- **State, resume and reset:** non-secret progress lives in
  `.mc/<name>/play-state.json` (version 3, mode 0600: IDs, URLs, hashes, PR
  numbers, proposal expiry, merge shas and release answers, stage; no invite,
  token, secret or key fields). Version 3 already names the steps 10 to 11 stages, so a file
  saved by the steps 1 to 9 build continues at step 10. Resume loads the whole
  event log through its current head before running any stage, then uses SSE
  replay (including `demo.AttachWorld` for ghfake and replay from every saved
  stage), so a half-loaded snapshot cannot rebuild a proposal from the starter
  policy. A state
  file from an older version (version 1 or 2, or another org/repo, including
  the old `local/app` world) fails with `ErrOldState`: `mc play` exits 1 before
  writing the model script or starting the stack and prints `this playground
  was made by an older version (<org>/<repo>); run mc play --name <name>
  --fresh` without deleting anything; an old stack without a state file
  reaches bootstrap, whose `ErrBootstrapConflict` failure carries the same
  `--fresh` hint. If the state file is missing after setup (gate events exist)
  it prints `run mc play --name <name> --fresh`. Ctrl-C or `mc dev stop --name
  <name>` stops the stack and keeps state; `mc dev stop --name <name>
  --remove` deletes it. `--fresh` requires a stopped stack (refuses a running
  lock), removes the previous stack through `devstack.Stop(..., true)` and
  starts clean with a new invite. `--no-seed` starts only the stack and
  bootstrap invite (no world, policy, PRs or release request) for debugging and
  still refuses an old state file.
- **Output and browser guidance:** plain text lists the stack directory, App
  origin `http://localhost:<port>` (not `127.0.0.1`, matching the WebAuthn RP
  origin), ghfake URL, an `ssh -N -L <app>:127.0.0.1:<app> -L
  <ghfake>:127.0.0.1:<ghfake> YOU@THIS-COMPUTER` forward command on every
  start (fresh, resumed and `--no-seed`; same port on both sides, both ports
  from `stack.json`, loopback URLs only, never `-g`/`0.0.0.0` or the signer,
  model or database ports), the one-time invite URL shown once, personas
  (alice = gate admin/releaser; bob = ghfake author; carol = second GitHub
  user, added in People and allowed to release PR #4 in steps 10 and 11), next
  steps for demo steps 1 to 12 (merges show in the terminal), the fake-model note (default
  pass that "passes everything except the login PR"), stop/reset commands and
  a pointer to the README's DevTools virtual-authenticator settings; it does
  not launch a browser. Full next steps
  print only on a fresh first start/invite; a resumed stack prints a concise
  status instead, and when no new setup code is issued it tells the person to
  sign in with an existing key instead of pointing at an old code. Resuming
  before anyone enrolled prints the new setup link once (the previous code is
  closed) and never says no new link was issued. No credential or key is
  seeded in product paths; normal browsers use a synced passkey, a
  device-bound passkey or a hardware key, and Chromium DevTools can add a
  CTAP2/internal/resident/UV virtual authenticator with backup
  eligibility/state off.
- **Tests:** `cmd/mc/s123_test.go`, `cmd/mc/s275_test.go` and
  `cmd/mc/s260_shutdown_test.go` (CLI flags, preflight, fresh lock/remove
  lifecycle, old playground refused, real-stack serve stopping fast with an
  open event stream), `internal/play/s123_test.go`, `internal/play/s275_test.go`,
  `internal/play/s275_runner_test.go`, `internal/play/s260_test.go`,
  `internal/play/s260_fix_test.go`, `internal/play/s260_sync_test.go` and
  `internal/play/s321_test.go`
  (scripted model and login finding, state, output, `ssh -L` and redaction,
  BuildAICheckPolicy only changing checks/models/pass threshold, nothing
  posted before starter rules signed and no release request, resume from every
  stage repeating no push/merge/proposal, already-satisfied stages passing at
  once, release before the refused attempt and a 200 without release failing
  under the unchanged starter policy (and accepted under changed rules), a new
  decision for the same head and a policy rollback A -> B -> A with a release
  on A both followed to the merge, superseded/rejected/expired AI proposal rebuilt and
  an already applied one not repeated, v2 state refused and kept,
  resumed-before-enrollment message, the whole event log loaded on resume
  through `Run` (with a gap between events), off-script settled decisions
  printed and followed, completion and resumed lines using the current
  decision after a later rule change, a 405 after release printed once and
  waiting for a new event, a stream more than a second behind the read API, a
  stop between a merge, push or new PR and the state save, no polling while
  waiting for a person, a clear message when the repo was removed from the
  rules, read-token expiry distinct from a rejected propose token, the check-run
  token expiring while waiting for a person at PR #1 and PR #4, Carol's
  status rows from the read API including alice's key not counting and a
  waiting key becoming usable (including a revoked key with an open new
  link), resume at each new stage (and the steps 1 to 9 line at
  `pr3_settled`), PR #4's rules rollback, merge without a release baseline
  and two-person release, approval despite a deny both live and from an old
  state file, one signature without a passing decision not counting as a
  release for PR #1, PR #3 and PR #4 (including Step 11 and the closing line
  live and on resume, the refused-attempt skip and every phrase), state
  files without a merge answer at every stage from `pr1_merged` to
  `pr3_settled` (a second decision released, A -> B -> A with a check run posted
  again after the merge, a held PR merged without a release still stopping, one
  lookup only), a check run posted between the merge and the state save, a
  release of PR #3's newer decision named in the event tail, a genuine
  two-signature release and a release followed by a later failing record still
  counting, Alice releasing PR #4, an early or slow-stream PR #4 release, PR
  #4's closing phrase after a later rule change live and on resume, and the
  wait line after Carol is removed and allowed again),
  `internal/api/httpapi`
  shutdown tests (open streams end at once and in-progress requests finish),
  `internal/models/fakemodel/s275_test.go` (the `match` option),
  `internal/repotest/s123_test.go` and `internal/repotest/s275_test.go`
  (docs/Makefile/import/boundary checks, fake model dev-only), plus the
  browser/real-stack journey test `e2e/stack/s123_test.go` +
  `e2e/web/tests/s260_journey.spec.ts` (behind `make e2e`, never `make check`):
  demo steps 1 to 12 in a real browser with the virtual authenticator, PR
  lists filling in live, restart at `merge_refused` with tabs open, release of
  PR #1, the AI review check proposal, PR #3 held with its diff finding, then
  step 10 (alice adds carol, carol enrolls with a hardware key, a second restart at
  `pr3_settled`, and alice allows her to release), step 11 (PR #4 held, carol
  releases it, `mc play` merges it), step 12 (Activity log shows carol releasing
  `storefront #4`, Status shows no problem) and `mc audit verify`;
  invite/enroll/token absence in state/logs/`stack.json`/output, event order,
  first-check run bounds, 2x screenshots, Ctrl-C state retention, resume and
  `--remove` cleanup. With all 12 steps passing, this journey is the release
  gate for the v0.1.0 tag.

### Packages

- `internal/demo/`: `mc demo` walkthrough: ghfake world setup (generalized org/repo/users/per-user clients), person-side REST client, git pushes, SSE tail, narration and redaction
- `internal/play/`: `mc play` local UI playground: storefront demo world and four PR contents, scripted model script, ghfake world setup, following the person through demo steps 1 to 12 (starter rules signed on Setup, bob's PRs, held merge attempt, release and merge, AI review check proposal, PR #3 finding, Carol's status via the read API, PR #4 release and merge, closing line), SSE waits/progress, non-secret state (version 3, with PR #4 fields), output, `ssh -L` and redaction (HTTP/SSE/git only)

## Not built yet

- Running `mc demo` or `mc play` outside a Linux checkout. It needs the system `git`, which a distroless image would not have (#152).
