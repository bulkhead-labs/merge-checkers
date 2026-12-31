# The local stack: `mc dev` and test Postgres

## Goal

Any task can run the whole gate on its own machine in seconds, with no root, no Docker and no shared state.

## How it works today

### `mc dev`

`mc dev` is a foreground supervisor that only orchestrates processes. It
starts Postgres, ghfake and the selected roles for one stack, writes
`stack.json`, and on SIGINT/SIGTERM stops everything in reverse order. Roles
never branch on a dev mode; they read deployment settings from `MC_*`
variables and print a ready line.

- **Stack identity:** `mc dev [--name NAME] [--roles LIST] [--model-script FILE]` (default `dev`) uses
  `<worktree>/.mc/<name>/` (mode 0700, gitignored) as the stack's identity.
  Names match `^[a-z][a-z0-9-]{0,31}$` and may not start with `test-`, because
  `pgtest` sweeps dead `.mc/test-*` directories. The supervisor holds an
  exclusive `flock` on `<stack>/stack.lock` for its whole life; a busy lock
  exits with `stack <name> is already running (pid N)`.
- **Fake model and worker secret:** when the `worker` role runs, `mc dev`
  starts `mc dev model --addr 127.0.0.1:<port> [--script FILE]` (a
  `fakemodel` HTTP process; default script returns a valid `deny` verdict,
  accepts/ignores any non-empty key header), provisions fresh
  `keys/worker.agekey` (0600) and sealed `secrets/worker.sops.yaml`
  (`model_api_key` plus `model_api_key_hosts` bound to the fake model's
  loopback `host:port`) through `sopsage.Sealer`, passes only the two secret paths
  to the worker role, and writes additive `model: {"url": ...}` to
  `stack.json`. `--roles none` still runs only Postgres and ghfake;
  `mc dev stop --remove` removes the worker key and secret with the stack; no
  key value is printed, logged or placed in env, argv or `stack.json`.
- **Layout under `<stack>/`:** `stack.lock`, `supervisor.pid`, `stack.json`,
  `pg/` (pgcluster `StateDir=<stack>`, `Temporary=false`), `ghfake/` (state
  directory and `control.token`, mode 0600), `run/<child>.pid`,
  `logs/<child>.log`, and on stacks with the signer role `keys/signer.agekey`
  (0600) and `secrets/signer.sops.yaml` (plus a non-secret `signer-app.json`),
  plus on stacks with serve `keys/app.agekey` (0600) and
  `secrets/app.sops.yaml`, plus on stacks with the worker role
  `keys/worker.agekey` (0600) and `secrets/worker.sops.yaml` (`model_api_key`,
  `model_api_key_hosts`).
- **Enrollment bootstrap:** `mc dev` pre-allocates the `app` port before
  provisioning serve so the hooks know `origin = http://localhost:<port>`.
  `ProvisionServe` configures ghfake OAuth for the dev App (`PUT
  /_ghfake/v1/apps/{id}/oauth`, callback
  `http://localhost:<port>/enroll/github/callback`), seals the webhook secret
  and OAuth client id/secret into `secrets/app.sops.yaml`, and the
  `Bootstrap` hook calls the same `enroll.Bootstrap` as `mc init keys` with
  org `local`, `rp_id=localhost`, `--github-login alice` and that origin.
  Before the first key a restart closes the old setup code and issues a new
  one (printed on the ready line); on a fully initialized stack it is a no-op;
  partial state fails closed. The first-start one-time setup code and link are
  printed once on `mc dev`'s stdout as optional `setup_code` and `invite_url`
  fields on the existing ready line; they are never written to `stack.json`,
  child logs, pidfiles or artifacts. `devstacktest`
  keeps them in memory only, registers the code (with and without dashes) and
  link as redact secrets and exposes `InviteURL`/`SetupCode` on the `Stack`
  handle; `mc dev stop --remove` clears them.
- **Ports:** each listener (`app`, `signer`, `ghfake`, `model`) gets
  `20000 + uint32(sha256(absStackDir ‖ 0x00 ‖ service)[:4]) % 10000`. The port
  is probed by binding `127.0.0.1:port`; on a clash it bumps by one, wrapping
  inside 20000–29999 and skipping ports this stack already holds (100 tries).
  If a child exits before ready with a bind error, the supervisor probes the
  next port and retries, up to three re-probes. Everything binds `127.0.0.1`
  only. `stack.json` records each URL from the child's ready line, never the
  probed number.
- **Start order and readiness:** Postgres (in-process via `pgcluster.Start`,
  database `mc`, 60 s), then ghfake (`mc dev ghfake --addr 127.0.0.1:<port>
  --state-dir <stack>/ghfake`, fresh random control token on stdin, 30 s),
  then when the worker role runs the fake model (`mc dev model --addr
  127.0.0.1:<port> [--script FILE]`, loopback only, 30 s), then roles in
  canonical order `signer`, `worker`, `serve` with `<role>` and no flags
  (30 s). Readiness is one JSON line `{"event":"ready",...}` on stdout;
  ghfake prints `api_url` and `git_url`, listening roles print `url`, and the
  supervisor's first-start ready line may carry `setup_code` and
  `invite_url` once for dev enrollment. After
  ready, stdout and stderr go to `logs/<child>.log`. When every child is ready
  the supervisor writes `stack.json` atomically (0600) and prints
  `{"event":"ready","stack":"<path to stack.json>"}`.
- **`stack.json` v1:** `version`, `name`, `stack_dir`, `roles` (`[]` with
  `--roles none`), `database_url` (DSN to `mc`), `postgres_dsn` and `ghfake`
  (`api_url`, `git_url`) are always present. `app` and `signer` (`url`) are
  present only when those roles run, optional `model: {"url": ...}` when the worker role runs, and `app_id` (the dev App) only when the
  signer role runs, because the signer's provisioning creates the App. Absent
  fields are omitted from the JSON, never written as `null` or `""`. Tests and
  `devstacktest` find ports only through this file.
- **Role settings:** `internal/settings` defines the non-secret settings roles
  read from env: `MC_DATABASE_URL`, `MC_LISTEN_ADDR`, `MC_GITHUB_API_URL`,
  `MC_GITHUB_WEB_URL`, `MC_SIGNER_URL`, `MC_SECRETS_DIR`, `MC_AGE_IDENTITY_FILE`,
  `MC_GITHUB_APP_ID` and `MC_MDS3_METADATA`. `MC_GITHUB_WEB_URL` is given to
  serve as the ghfake web root; it is validated like the API URL with plain
  http allowed only for localhost/loopback. `MC_MDS3_METADATA` is the optional
  non-secret path to the operator-bundled offline FIDO MDS3 BLOB passed only
  to serve (empty = none configured; no runtime download or refresh; see
  [`docs/spec/mds3-attestation.md`](../spec/mds3-attestation.md)). A child's environment is an allowlist only: `PATH`,
  `HOME`, `TMPDIR`, `LANG`, `XDG_RUNTIME_DIR`, `XDG_CACHE_HOME`, plus the
  `MC_*` settings for that role. The supervisor's own environment (tokens,
  model keys) is never inherited, and no secret goes in env or argv. On start
  the dev database is prepared and migrated (`store.EnsureRoles`,
  `PrepareDatabase`, goose as `mc_owner`), and each role gets its own DSN:
  `signer` connects as `mc_signer`, `serve` as `mc_app` and `worker` as
  `mc_worker`; only `signer` gets the signer secret paths and
  `MC_GITHUB_APP_ID`, `serve` gets the app secret paths
  (`keys/app.agekey`, `secrets/app.sops.yaml`) plus the non-secret
  `MC_GITHUB_APP_ID` when the signer role runs (so the doctor check pins the
  App), and `worker` gets only `MC_DATABASE_URL` (the `mc_worker` DSN) plus
  its worker secret paths and never the App id.
- **Dev signer key:** on first start with the signer role, `cmd/mc` generates
  an age identity (`keys/signer.agekey`, 0600) and an RSA App key in memory,
  seals the key with the SOPS sealer into `secrets/signer.sops.yaml`, registers
  the public key with ghfake through `/_ghfake/v1` using the control token in
  memory, and stores the non-secret App id. A restart reuses the sealed key.
  `devstack` takes this as an injected `Provision` hook and never links SOPS.
- **Process groups and parent death:** each child starts with `Setpgid: true`
  and `Pdeathsig: SIGTERM` from a goroutine locked to one OS thread until the
  child exits; Postgres keeps pgcluster's `SIGQUIT` Pdeathsig. Stop sends
  SIGTERM to `-pgid` (catching ghfake's git grandchildren), waits 10 s, then
  sends SIGKILL to `-pgid`; Postgres stops through `Cluster.Stop`.
- **Pidfiles and reclaim, never by name:** `run/<child>.pid` is JSON
  `{pid, pgid, start_ticks, exe, argv}`. A child's record is written only after
  `/proc/<pid>` shows the started exe and argv (`exec` has finished); an
  incomplete record is never written. Once the stack lock is held, a stale
  pidfile signals `-pgid` only if `/proc/<pid>` exists and its start time, exe
  and cmdline match the record; otherwise the process is left alone and the
  pidfile deleted. Postgres is reclaimed with `pgcluster.Reclaim(<stack>,
  false)` through its own `postmaster.pid`. Process names are never used.
- **Stopping:** SIGINT/SIGTERM to the supervisor or `mc dev stop [--name
  NAME]` stops the stack. `stop` finds the live supervisor through
  `supervisor.pid`, the busy lock and `/proc` checks, sends SIGTERM and waits
  for the lock to be released; if the lock is free it runs the stale reclaim.
  A clean stop removes temporary state (`stack.json`, `run/`, `supervisor.pid`,
  `ghfake/control.token`, the socket directory) and keeps Postgres data,
  ghfake repos, logs, keys and sealed secrets so a restart resumes.
  `mc dev stop --remove` also deletes `<stack>/`. Stop never touches another
  stack.
- **Failure is clear and fail-fast:** a child that exits before ready prints
  `<role> exited before ready (exit N): <last stderr line>`, tears down what
  started, writes no `stack.json` and exits 1. A child that dies after ready
  stops the whole stack with exit 1; there is no restart loop. `--roles
  serve,worker,signer` is the default, any subset of those roles may be given,
  `--roles none` runs Postgres and ghfake only, and only known role names are
  accepted, never arbitrary commands.
  `serve`, `worker` and `signer` are all real, so the default stack starts and
  runs the whole flow. `mc dev ghfake` is the process form of ghfake.
- **Egress and platform:** dev omits `egress`: the design egress refuses plain
  HTTP and loopback, but ghfake is plain HTTP on loopback, and adding a dev
  exception would be a dev-mode branch. Dev also has no network isolation to
  enforce. `mc dev` is Linux-only for now, like pgcluster.
- **Memory:** summed PSS over the supervisor, Postgres (postmaster and its
  descendants, since aux processes get their own process groups), ghfake and
  the real serve, worker and signer roles measures about 130–160 MiB per stack
  across 22–23 processes in side-by-side runs.

### Test Postgres

Tests and `mc dev` run Postgres 18.7.0 from pinned zonky
`embedded-postgres-binaries` jars, each jar's sha256 pinned in
`internal/pgcluster/pins.go`. The first fetch (about 15 MB) is cached under
`~/.cache/mc/postgres` (`${XDG_CACHE_HOME:-~/.cache}/mc/postgres`, flocked so
parallel packages fetch once) and later runs are offline. An in-repo runner
starts `initdb` and `postgres` directly, without a daemonizing library: each
cluster is socket-only in a 0700 directory `$XDG_RUNTIME_DIR/mc-<hash>`, under
the 107-byte socket limit, trusts only local socket connections, and opens no
TCP port. Task state lives under gitignored `.mc/<name>/`; an owner `flock` and
the data directory's own `postmaster.pid` reclaim a dead cluster, never
matching processes by name, and `Pdeathsig` stops Postgres with `SIGQUIT`
(immediate shutdown, no checkpoint) when its parent is killed with `kill -9`;
the next start recovers committed WAL. The cluster runs with `fsync=off`,
`full_page_writes=off` and `synchronous_commit=on`, so a commit returns only
after its WAL record is written to the OS and a committed row survives that
kill and restart; `fsync` stays off because tests simulate process death, not
host power loss.

A package opts into `pgtest` with
`func TestMain(m *testing.M) { pgtest.Main(m, storetest.Options()) }`; each
test gets its own database cloned from a once-migrated `mc_template`. Roles
come from `store.EnsureRoles` at cluster bootstrap, and the template is
prepared and migrated as `mc_owner`; tests connect as runtime roles with
`(*DB).DSNAs` or `(*DB).PoolAs`. Tests never skip for a missing database, and
`make check` pipes `go test -json ./...` through `internal/tools/noskip`, which
fails if any test is skipped or if any top-level test (the largest time among
it and its subtests) takes longer than 120 s, and always prints the five
slowest top-level tests; `make e2e` runs noskip with no time limit. `make race`
runs with cgo, runs in CI because it needs a C compiler, and runs on pushes to `main`, not on PRs; CI
caches `~/.cache/mc/postgres`. The harness is Linux-only for now. In CI the
`check` job allows 45 minutes with a 30-minute `make race` step cap; warm
main-push `make race` steps take about 15-19 minutes.

### Packages

- `internal/pgcluster/`: pinned socket-only Postgres runner (tests, dev)
- `internal/pgtest/`: one test cluster per package, a cloned database per test
- `internal/devstack/`: `mc dev` supervisor: ports, children, stack.json, reclaim, optional OnReady hook
- `internal/devstack/devstacktest/`: test Stack handle: start, kill -9, restart, stop, failure artifacts, stale e2e- sweep

## Not built yet

- A way for `mc dev` to exercise egress. ghfake is plain HTTP on loopback, which the proxy must refuse (#151).
- macOS and Windows; the harness is Linux-only.
