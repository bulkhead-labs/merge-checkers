# Merge Checkers: technical design

This is the canonical technical design, and it stays current. Every PR links
the sections it relates to and updates this file when the work changes the
design, finishes an item on the status tables, or departs from the plan (a
change-log row with the reason). Product decisions are in
[`product.md`](product.md).

## Status

v0.1 is designed. Built: M1 walking skeleton, M2 keys, M3 model checks and the
#71 eval framework, the local UI playground and core UI screens, the v0.1 demo
brand foundation (#257: tokens, self-hosted fonts, responsive shell and
components), M4-A keyslots and `mc secrets`, the optional off-host event-log
mirror (M4 slices 1-5), M5-A/B/C offline (`mc doctor`, `mc enforce`,
`mc init github`), and M6-A/B/C (`mc doctor --format agent`, MCP `/mcp` server
and tools, `mc mcp`). Not built
yet: M4-B/C/D/E (sealed boot #150, egress #151, compose/image/gVisor #152,
Actions/nightly #153), M5-D live test org (#131), M6-D..H alerts (#165-#169),
and M7. PR history lives in the change log; the sections below keep specifics.

| Area | Status | In v0.1 |
| --- | --- | --- |
| [Stack and repo layout](#stack-and-repo-layout) | In progress | Go binary `mc` (roles serve, worker, signer, egress, mirror; CLI), React UI in `web/`, Postgres, OpenAPI-first contract; Playwright 1.66.1 harness in `e2e/web/` (Chromium revision 1260); mirror deployment and runbook; one-command local clickable UI playground `mc play` / `make play` with `internal/play` built (#123; `mc play` seeds a local ghfake world and drives the real UI); policy read view and editor support check `rule` configuration (#206); v0.1 demo V2 brand foundation (#257: light/dark tokens, self-hosted OFL fonts, left-rail/top-bar shell, hand-written components, restyled Sign-in and Enroll; CSP unchanged). |
| [Architecture](#architecture-and-trust-boundaries) | In progress | app, worker, signer and planned egress; the signer alone holds the App key and recomputes every decision; ingest, reconciler, flow and settler wired; per-base GitHub check binding (`merge-checkers/<branch>`, `base_ref` in decision key and signed release) closes the shared-head bypass (#187 PR2); initiators count ever-approved reviewers (#182); release verification; policy rollback A→B→A with same-hash re-sequencing (#194); stdlib SigV4 S3 client + loopback fake S3 test double built (#111); mirror format package built (#112); optional mirror exporter/role + migration 00019_event_mirror.sql/mc_mirror/mirror_state built (#113; verify/watcher/doctor #114 and deployment/e2e #115); durable retries and recovery sweep (#181); least-privilege worker DB role `mc_worker` restricted to run/verdict events and its DML (#209, #199 PR 3). Known gaps: egress is not built (#151), and Postgres roles have no per-service password yet so the worker restriction is application-level until #152 (D2). |
| [Data model and the event log](#data-model-and-the-event-log) | In progress | per-org insert-only hash chain with triggers, same-transaction projections, blob store; migrations through `00024_base_ref.sql` (`base_ref` on `decisions` and `release_requests`, included in the decision unique key; #187 PR2) after `00023_roster_repo_ids.sql` (append-only `person_access` and `repo_identities` projections, `persons.removed_seq/removed_at`, v2 `person.added` row shape and widened proposals checks, #236 PR 1) after `00022_mc_worker.sql` (worker role grants, `mc_lock_decision`, and the trigger writer-to-event-type matrix, #209), `00021_policy_versions_seq.sql` (policy rollback A→B→A keys `policy_versions` by `(org_id, policy_hash, seq)`, #194) and `00020_enroll_invite_proposal.sql`; migration `00019_event_mirror.sql` lands `mirror_state` (`internal/mirror` implements the exporter (#113), `mc_mirror`); River queue schema. |
| [API and MCP](#api-and-mcp) | In progress | REST `/v1` (30 operations, 30 backed, no stubs), SSE + JSON events, bearer and session principals, CSRF and exact Origin, host-only `mc token`; `base_ref` on decision/snapshot/release-action objects and the UI shows the base branch, per-base check name and short base hash (#187 PR2); public setup status (`getSetupStatus`), invite/setup-code inspection (`inspectEnrollInvite`) and `Session.org` (#259 V6a); optional check `rule` field in policy contracts (#206); permission registry `internal/authz` with fixed ten-permission list and seven built-in roles defined/golden-tested but not yet enforced, today's behavior preserved (#231 PR 1); proposal `effect`/`policy_diff` and read-only `getProposalPolicy` for the approval screen (#195 PR2, no waiting by default); read-only `listPeople` for the People screen (#201 PR 2, verified links/roles/open invite expiry, no token material or key counts); MCP streamable HTTP `/mcp` server and `mc mcp` stdio bridge with core tools plus `explain_hold`/`run_doctor` (bearer-only, no release/approve/enroll/key/settings tool); keys never via token. |
| [GitHub, ghfake and doctor](#github-ghfake-and-doctor) | In progress | own GitHub App, per-base required `merge-checkers/<branch>` check, one exact-ref check ruleset per protected branch, ghfake with ingest/OAuth/manifest/ruleset reads, `mc doctor` org/repo/host with `--format markdown`, `json` or `agent` (including MC-D-013 old plain name and MC-D-014 multi-branch/mismatched check), `mc enforce` planner (reads ruleset list summaries plus per-ruleset detail; safe legacy ruleset upgrade order: drops the plain check only when every covered repo/branch has a per-branch ruleset and the legacy detail is fully readable, otherwise keeps it with `MC-E-003` and prints no PUT for unreadable/unmodelled rulesets; already-upgraded legacy rulesets without a gate check compare normally and rerun clean; any ruleset read gap is an open `MC-D-012`; unencodable branch names are per-repo `MC-E-004` findings), `mc init github` manifest/SOPS/install flow; M5-B `mc enforce` planner built (#129, it forces `do_not_enforce_on_create: false` on its gate rulesets); M5-C `mc init github` built (#130); live test org run (#131) blocked on access; #187 PR2 adds the shared per-base check binding and enforce/doctor updates; #204 adds shared model-input/ingest-builder refactors, bounded merged-PR listing and ghfake merged-base/list-sort fixes (the fail-closed empty-diff rule also applies to live ingest; no other gate behavior change); #236 PR 1 parses `Pull.BaseRepo.ID` and writes `repo.identified` before the PR snapshot from ingest/reconciler, with ghfake repo IDs and a control rename that keeps the ID. |
| [Keys](#keys-webauthn-with-passkeys-and-hardware-keys) | In progress | passkeys or hardware keys by policy, signer WebAuthn verifier shared with the app, discoverable sign-in with sessions and CSRF, first-admin setup code (20 chars in five groups, SHA-256 normalized at rest, 15m, single use, login-bound; rerun closes older codes before the first key) replacing the old bootstrap link, first policy allowing synced passkeys by default for new installs (legacy `checks.M1Policy` and stored policies unchanged; synced keys refused early when the policy says no) (#259 V6a, #198 D5), bootstrap/enrollment with GitHub OAuth link, admin-quorum proposals and release requests with fresh assertions, single-use invite/revoke APIs, offline MDS3/AAGUID gate and browser key UI; a proposal's starter counts towards the admin quorum like any other effective admin and `release.allow_initiators` affects releases only (#202 item 1); one-round adding by default: an applied `person.add` with signed `first_key: true` authorizes one first-key invite using the signed login, while `governance.person_add_rounds: 2` keeps a separate `key.enroll` round, and unlinked `key.enroll` invites use the applied `person.add` login (#201 PR 1); key lifecycle quorum guard and `mc keys recover` planned (#198); pure `internal/policydiff` policy diff and loosening classifier built (#203, #195 PR1) and consumed by the proposal `effect`/`policy_diff` API and approval screen (#195 PR2; the optional waiting-period wiring remains #195 PR3); M2 worker role `mc_worker` restricts the worker to run/verdict events and its DML (#209); #236 PR 1 adds roster/repo-identity event validators, projections and `LoadRoster`/`LoadRepoIndex` replay with the recorded pre-A3 E24 fixture (no role-changing writer or behavior yet). |
| [Models](#model-providers) | Done | OpenAI-compatible (open weights first) and Anthropic adapters, capability probe, scripted fake model, first LLM check runner with caps, rate limits and SOPS worker keys (#90); H2b (#208, #199 PR 2) adds sealed worker key-to-host binding (`<key_name>_hosts`), `Key(name, base_url)` key release with `model_host_not_allowed`, transport origin pinning and shared loader for worker/probe/eval |
| [Evals](#evals) | Done | #71 complete: seeded corpus, replay over local mirrors, baselines/budgets, capped real mode, strict evidence validation (#101), committed 12/12 seeded evidence on two open-weight models; rule checks dispatch by rule type or legacy check id (#206); nightly scheduling waits for M4. |
| [Secrets and boot](#secrets-and-boot) | In progress | SOPS file per service; M4-A keyslots (age, SSH, passphrase, TPM, YubiKey) with `mc secrets add-keyslot`, `edit` and `rotate`, init keyslot selection and hardening (#149, #161); sealed boot (`mc unseal`) and TPM unattended boot wait for M4-B (#150). |
| [Deployment](#deployment) | In progress | deployment/runbook, IAM policy templates and pinned compose mirror profiles built (#115); full self-host compose, egress-proxy self-test and optional gVisor still planned (M4-C/D, #151/#152). |
| [Build pipeline](#build-pipeline-and-the-iteration-loop) | In progress | dedicated build VM, worktree per task, offline loops; `mc demo`; `mc play` / `make play` one-command local UI playground built (#123); `make e2e` M1/M2/S-123 and S-187-11 locally and in path-filtered `.github/workflows/e2e.yml` (#184, cached Chromium 1260, allowlisted `.mc/e2e-artifacts/` evidence, 45-minute cap); `web-check` and `web-e2e-check` in `make check`; nightly/live-model/compose runs wait for M4/#153. |

Status values: Planned, In progress, Done, Deviated (with a change-log row).

## Stack and repo layout

One Go binary, `mc`, runs every server role and the CLI; the UI is a React SPA
built into it; Postgres holds everything. Chosen for build speed with agents
and for the gate's own supply chain: one signed image, a small dependency tree,
crypto from the standard library.

| Layer | Choice | Why |
| --- | --- | --- |
| Server and CLI | Go; one binary with roles `serve`, `worker`, `signer`, `egress` and optional `mirror` (built #113), and commands `mirror` (env-only optional role, built #113), `init`, `enforce` (built #129), `doctor`, `eval`, `models probe`, `mcp` (built #163), `unseal`, `secrets`, `migrate`, `backup`, `audit verify` (with `--mirror` built #114), `token`, `demo`, `dev`, `play` | Static binary, one image to sign; agents write Go well and the compiler catches what tests miss |
| UI | React + TypeScript (Vite), built in Docker, embedded with `go:embed` | Talks only to the public API through a generated client |
| Contract | OpenAPI 3.1 in `api/openapi.yaml`, written first; oapi-codegen (Go), openapi-typescript (UI) | One source of truth for UI, CLI, MCP and agents |
| Database | Postgres; sqlc for typed queries, goose for migrations | Needed for the managed tier anyway; the queue lives in it too |
| Queue | River (Postgres) | No Redis |
| Libraries | go-github, go-webauthn (registration in the app and the test cross-check; assertions are verified by the stdlib `internal/webauthn`), anthropic-sdk-go, openai-go, the MCP Go SDK `v1.3.1` (MIT), getsops/sops, filippo.io/age, golang.org/x/text; parquet-go `v0.34.0` (Apache-2.0, pure Go, no cgo, zstd via `klauspost/compress`) for the optional event-log mirror's `mc-event-mirror-v1` Parquet segments (#112) | Official or mature; no second runtime; x/text provides Unicode NFKC and case folding for path rules; pinned Parquet writer reviewed for license, no-cgo and deterministic byte-for-byte output |
| Tests | Go tests, property tests on the engine, Playwright (TypeScript) | Playwright drives the virtual authenticator |

Given up: two languages instead of one. npm is used only when building the UI,
never at runtime. We don't build on PR-Agent: our LLM check is only a prompt, a
model and a schema, and PR-Agent would bring Python into the trust boundary. We
borrow its ideas for large diffs.

```
cmd/mc/              one binary: all roles and the CLI
internal/checkname/  ContextFor(baseRef): the one per-base GitHub check-name encoder shared by signer, enforce, doctor and tests (percent-encodes bytes outside [a-z0-9._/-], max 100-byte context, empty/over-long refused)
internal/engine/     Decide(): pure function, shared by app and signer
internal/policydiff/ pure policy diff and loosening classifier (#203, #195 PR1; consumed by the proposal API/UI in #195 PR2): deterministic bounded change records (path/area/summary/before/after/before_bytes/after_bytes/truncated/effect/egress), conservative verdict-set comparison for checks/weights/thresholds/modes, models and destination egress, release, governance (admins/quorum/delays), repos, class_paths (symmetrical pathrule prefix matching, privileged always wins over sensitive, one segment-keyed trie of both policies' class_paths deriving node and generic-descendant transitions closed under component-wise max for multi-file PRs, invalid stored class_paths treated as privileged for every PR, literal `**/name` prefixes compared conservatively) and H4 rule coverage (engine.Check.Rule read directly; per-check protected-path coverage from the rule classes' class_paths compared with loss as loosening, legacy ci-workflow-edits fallback to `.github/workflows`), unknown-field fail-closed keyed by check id with a reflection rule test, Version 1 for proposal API/UI/alerts/delay; imports only engine, pathrule and stdlib, no I/O/clock/randomness
internal/authz/     pure fixed permission list, built-in role table (seven roles, golden-tested) and operation/action/MCP-tool permission registry (#231 PR 1); no I/O, clock or randomness
internal/{api,mcp,signer,github,doctor,enforce,checks,models,events,store,alerts}
internal/enroll/       shared bootstrap, invite/GitHub OAuth link, WebAuthn registration and enrollment approvals
internal/webauthn/   stdlib-only assertion verifier shared by app and signer; webauthntest/ software authenticator, tests only, never linked by cmd/mc
internal/api/{apigen,httpapi,apitest}  generated contract, HTTP/SSE handlers, test-only token helper
internal/{facts,changeclass}  decision fact loader and pure path-to-class mapper
internal/prinput/    PR input manifest types and strict decoders shared by ingest and the API
internal/{queue,flow,flow/checkrun,policystore}  River wrapper, transactional flow steps, worker-side check runner, first policy seed
internal/checks/   check registry, path rules, M1 policy; modelinput/ shared model-input manifest/blob loader and sanitizer used by checkrun and the backtest importer
internal/eval/     read-only eval: seeded corpus, config, check runners, fake/fixture models, capped real-mode wrapper, prompt envelope, deterministic eval-report-v1, replay manifests/local git-mirror snapshots, baselines, comparisons and budgets
internal/models/   worker/CLI-only model seam: Client/Adapter interfaces, OpenAI-compatible and Anthropic adapters, shared safe transport (1 MiB response cap, https/loopback URL validation with link-local/metadata refusal, origin pinned to base_url scheme/host/port, no redirects/env proxy, TLS 1.2+), KeySource(name, base_url)/Secret redaction and HostBoundKeySource key-to-host binding (`<key_name>_hosts`, `model_host_not_allowed`), reasoning/JSON extraction, integer CostMicros helper, capability probe and strict model-profile-v1, strictjson/ helper and fakemodel/ scripted OpenAI-compatible/Anthropic test server; no secrets or env reads
internal/s3/       stdlib-only SigV4 HTTPS S3 client for the optional event-log mirror (#111): Put/Get/Head/ListObjectsV2, multipart create/upload/list-parts/complete/abort/list-uploads, bucket versioning/object-lock reads; redacted+zeroed credentials seam, HTTPS/TLS1.2+ except loopback HTTP, custom RootCAs only, no redirects/env proxy/DNS-rebinding dial checks, metadata/link-local refusal, RFC1918 allowed, bounded responses/timeouts/payload streaming SHA-256 verification that withholds the final payload byte until trailing-data/EOF and hash checks pass, typed sanitized errors, one signed attempt; keys and list prefixes stay on path-segment boundaries (exact configured-prefix listing needs a trailing slash), signed headers include all sent x-amz-meta-* headers and derived signing keys are cleared; no AWS SDK/SOPS/env reads and no Delete/PutRetention/LegalHold/Bypass surface
internal/s3/s3fake/  loopback-only httptest fake S3 test double: buckets, versioning/object-lock/Compliance default retention, conditional writes 412/409, multipart lifecycle, ListObjectsV2 pagination, mirror/mirror-read path-segment prefix-scoped role permissions and result filtering, WORM/expiry, failure injection, redacted bounded request capture (all non-empty identity values) and independent SigV4 verifier rejecting any unsigned x-amz-* header; tests only, never linked by cmd/mc
internal/secrets/    keys and secrets core: service names, redacted value bundles, leak scanner, keyslot spec kinds (`age`, `ssh`, `passphrase`, `tpm`, `yubikey`) and age X25519 identity files; sopsage/ is the only SOPS importer (linked only by cmd/mc): strict multi-keyslot load/seal/keyservice for age X25519, SSH, passphrase (scrypt X25519 identity file), TPM and YubiKey with pinned plugin allowlist/executable checks (owner root/euid, setuid/setgid refusal, exec-by-fd, bounded protocol I/O/deadlines), in-process protocol client and plugin identity/recipient files; sopsagetest/ test helpers incl. the real-protocol fake plugin (test-only, never linked by cmd/mc); appkey/ the JWTSigner seam
internal/audit/      mc audit verify: walks the chain and head; `--mirror` (host-only read-only, separate mirror-read credentials, bucket prerequisites, strict manifests/anchors/Parquet/chain/head comparison, warnings and exit semantics) built (#114)
internal/mirror/format/  built (#112): deterministic `mc-event-mirror-v1` Parquet+zstd writer/reader, strict JCS manifest/anchor/key layout (exported strict `ParseKey` in #114), test vectors and binary fixture
internal/mirror/       exporter built (#113): optional mirror role's verified keyset reads, bounded streaming single-PUT/multipart Parquet segments, conditional write-once manifest/anchor commit, crash reconciliation, advisory-lock runner and mirror_state checkpoint; verify + watch built (#114): `internal/mirror/verify` read-only checker and `internal/mirror/watch` DB-only 30s River watcher; deployment/runbook/compose/e2e slices built (#115)
internal/alerts/       narrow stdlib HMAC-SHA256 signed mirror.lag webhook sender (interim until M6; URL policy, no redirect/env proxy, TLS1.2+, 10s timeout, 4KiB drain cap, name/secret clearing) built (#114)
internal/github/       explicit-base GitHub read layer (#128): org/repo/installation, repo/org rulesets incl. `includes_parents`, effective branch rules, branch protection and admin-token-path plan read; no redirects, response caps, sorted bounded pagination with Link loop guard, token clearing; ingest/tree/blob/compare/review reads unchanged; #130 adds App manifest types/build/validate and origin validation, strict unauthenticated `POST /app-manifests/{code}/conversions` with redacted secret carrier, `GetAuthenticatedApp`, org repo listing and admin org ruleset inventory; #204 adds bounded `ListMergedPulls` (merged PRs into the default branch, newest merge first, 10-page cap with `Partial`, limit up to 500) and merged metadata on `Pull`
internal/doctor/       `mc doctor --host` mc-doctor-host-v1 findings (CONFIG/EGRESS/REACHABLE/BUCKET, sorted by id, read-only S3) built (#114); `mc doctor` org/repo core report `mc-doctor-report-v1` (closed probes MC-D-001..005, MC-D-010..014 including per-branch checks, old plain name and multi-branch/mismatched ruleset findings, JSON + Markdown, signer doctor-purpose token per repo, unknown on read gaps, no admin token) built (#128, updated #187 PR2); `--format agent` (`RenderAgent`, deterministic read-only `mc-doctor-report-v1` preamble, one-line plain-text sections, #162) built; full web/API/MCP surface stays M6
internal/enforce/      pure `mc enforce` planner (#129): facts in, deterministic `gh api` POST/PUT ruleset commands, findings and person-only findings out; no I/O, no tokens, no admin path, no evaluation enforcement
internal/mcp/          streamable HTTP `/mcp` handler + tool registry + bearer-only auth/Origin middleware + bounded small/detail formatters built (#163): core tools `list_prs`, `get_decision`, `list_events` (JSON page, never SSE), `get_policy`, `propose_change` map one-to-one to API operations/service methods; M6-C adds `explain_hold` and `run_doctor` (#164) mapped to additive `explainHold`/`runDoctor`; MCP error codes, 1 MiB output bound; `mc mcp` env-only stdio bridge; specs in `docs/spec/mcp.md`
deploy/compose/compose.mirror.yaml  optional standalone mirror overlay (#115): profile `mirror-e2e` (pinned Silo MinIO-compatible store + pinned ClickHouse, internal-only network, no published ports, per-run certs/SOPS/config, memory/cap limits) and profile `mirror` (optional production wiring example: pinned `${MC_IMAGE}`, non-root/read-only/cap_drop/no-new-privileges/no ports, non-secret env, mounts only mirror.sops.yaml + age identity + CA bundle); never default compose/`mc dev`/`make check`/`make e2e`
deploy/mirror/policies/  checked-in bucket hardening (`DenyInsecureTransport` via `aws:SecureTransport=false`; anonymous access denied by private bucket/no Allow statements), `mirror-policy.json` and `mirror-read-policy.json` IAM templates with `<bucket>`/`<prefix>` placeholders (#115)
docs/runbooks/event-log-mirror.md  mirror deployment/operations runbook (#115): pinned image/license/SBOM notes, bucket lock/Compliance init, IAM allowed/denied actions, SOPS+age identities/sealing/rotation/restore, env table, egress/network rules, ClickHouse/DuckDB/BigQuery/Athena loading, retention/limits and `make e2e-mirror` commands/evidence/troubleshooting
e2e/mirror/            optional full Silo + ClickHouse mirror pipeline e2e behind the `mirrore2e` build tag (#115; untagged `doc.go` keeps `go test ./...`/`make e2e` empty): test-only SigV4/Admin API bucket init, WORM/IAM denials, real gate flow -> mirror backfill -> verify/doctor -> ClickHouse s3() load/queries -> outage/catch-up + incremental ReplacingMergeTree -> allowlisted secret-scanned evidence/cleanup
scripts/mirror-e2e.sh   Docker/Compose/Go/openssl/MemAvailable>=2GiB checks, `TMPDIR=/var/tmp`, bounded output, trap cleanup and `make e2e-mirror` runner (#115)
internal/tokenadmin/ host-only token create/revoke/list via the event log (cmd/mc + apitest only)
internal/blob/       content-addressed blob Store interface; pgblob/ Postgres insert-only implementation
internal/ingest/     PR snapshotter, webhook receiver and ETag reconciler; build.go exposes the no-write Builder shared by live ingest and backtest import
internal/store/queries/  sqlc output (committed); storetest/ shares pgtest Options
internal/ghfake/     the local GitHub fake (M1 routes, rulesets/org rulesets with plan limits, branch protection/rules reads, OAuth, App manifest registration page + unauthenticated conversion endpoint and App/installation permissions+events state (#130), pinned OpenAPI slice; #204 merges keep the PR's earlier base SHA, merged PRs keep their diff, and pull listing supports sort/direction; #238 check-run user logins follow GitHub's App+person+installation rule, manifest `url` required with optional webhook/events/callbacks, browser account-picker memory, device-code route/control and org App installation listing)
internal/pgcluster/  pinned socket-only Postgres runner (tests, dev)
internal/pgtest/     one test cluster per package, a cloned database per test
internal/devstack/   `mc dev` supervisor: ports, children, stack.json, reclaim, optional OnReady hook
internal/devstack/devstacktest/  test Stack handle: start, kill -9, restart, stop, failure artifacts, stale e2e- sweep
internal/demo/       `mc demo` walkthrough: ghfake world setup (generalized org/repo/users/per-user clients), person-side REST client, git pushes, SSE tail, narration and redaction
internal/play/       `mc play` local UI playground: ghfake world setup, enrollment/policy proposal wait, bob PRs, release request, SSE waits/progress, non-secret state, output and redaction (HTTP/SSE/git only)
internal/settings/   non-secret deployment settings roles read from MC_* env
internal/webui/      embedded UI handler: assets/ placeholder, SPA serving, ui_not_built, CSP/security headers
internal/tools/      small build/test helpers (noskip)
.mc/                 gitignored per-task state (test clusters, dev stacks, Postgres data, logs, sockets, e2e artifacts)
api/openapi.yaml     db/migrations/     db/queries/     sqlc.yaml
web/ (SPA)           React + TypeScript Vite UI: routes, typed API client, WebAuthn wrapper, text-only components and screens, committed generated API types
e2e/web/             Playwright 1.66.1 project, own lockfile, Chromium revision 1260
e2e/stack/           Go stack e2e (build tag `e2e`)
evals/               seeded/ corpus, replay/ allowlist + example manifest, fixtures/ recordings, configs/, README.md
deploy/compose/      docs/ (design, process, spec/)
scripts/             no-root developer setup, eval-replay-fetch.sh (operator-run public replay fetch helper)
.github/workflows/   fast check CI, path-filtered PR/main e2e, optional manual mirror e2e
```

sqlc is run through `go run
github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1`, pinned in the Makefile and verified
by sumdb, so the build VM needs no cgo; its generated output lives in
`internal/store/queries` and `make check` fails on drift. oapi-codegen v2.9.0
is run the same way through `go run` (`make api-gen`), generating the
`std-http-server`, models and client into `internal/api/apigen/apigen.gen.go`;
`make api-check` fails on drift. Goose v3.30.2 is a library dependency
(`db/migrations` is embedded). River v0.51.3 runs on Postgres (`riverpgxv5`);
its schema ships as goose migrations `00006_river_001.sql`–`00013_river_008.sql`
(one per River schema version so each migration is atomic and the enum change
commits before later use), generated from the pinned module's `rivermigrate`
SQL with a drift test in `internal/queue`.

The UI uses Node pinned in `.nvmrc` (also in `web/package.json` engines) and
exact-pinned npm dependencies installed with `npm ci --ignore-scripts`. The
pinned `openapi-typescript` dev dependency generates `web/src/api/schema.d.ts`
from `api/openapi.yaml` (`make web-api-gen`); the generated file is committed
and `make web-check` (part of `make check`) regenerates to a temp file and
`cmp`s it against the committed copy, then runs `tsc --noEmit` and Vitest unit
tests. `make web-deps` installs the packages, `make web` builds Vite and copies
`index.html` and hashed `assets/` into `internal/webui/assets/` while keeping
the committed `placeholder.txt`; those copies are gitignored. `make build`
depends on `web`, while `go build`, `go vet`, `go test` and a clean checkout
need no npm or Node: `internal/webui` embeds the placeholder, reports
`ui_not_built` until the real build is present, and serves CSP
`default-src 'self'; frame-ancestors 'none'` plus `X-Content-Type-Options:
nosniff` and `Referrer-Policy: no-referrer` on every UI response.

The UI foundation (#59) adds no router, state library, UI kit or npm
dependency, and the v0.1 demo brand foundation (V2, #257) keeps that rule.
`web/src/styles.css` imports small files under `web/src/styles/`: `tokens.css` carries the Bulkhead
Brand Board colours as CSS variables for light and dark `prefers-color-scheme`
(background/surface, text/muted, accent, accent-ink, accent-text, good,
warning, bad, divider, input-border, plus the mockup's `sunken` and `hover`
fills and 9%/12% chip tint), the 120 ms control and 200 ms panel motion tokens
with `cubic-bezier(.2,.7,.2,1)` and zero durations under
`prefers-reduced-motion`, 4–8 px radii, and a 208 px rail width; primary
buttons use dark `accent-ink` text on the accent because white on the accent
fails contrast, focus outlines use `accent-text` (about 5.1:1 on the light
background), and disabled controls use muted text on a `sunken` fill rather
than transparency. Panels are flat with 1 px dividers and no card shadows,
status chips are tinted square icon + word + colour badges, labels and the
wordmark stay mixed case, Big Shoulders Display appears only on page titles
(weight 700), and Big Shoulders Stencil stays on the wordmark and sign-in
headline (weight 800). `fonts.css` self-hosts Latin `woff2` files from
`web/src/fonts/` (Big Shoulders Stencil Display for the wordmark and sign-in
headline only, Big Shoulders Display for page headings, Atkinson Hyperlegible
for body text and JetBrains Mono for code and hashes) with their OFL licence
texts under `web/src/fonts/licenses/`. Vite sets `assetsInlineLimit: 0` so
fonts are emitted under `/assets/` rather than `data:` URLs and emits the OFL
licence texts under `/assets/licenses/`, and `internal/webui/handler.go`
serves `.woff2` as `font/woff2` with the existing immutable `assets/` caching;
the content policy stays `default-src 'self'; frame-ancestors 'none'`.
`AppShell` renders a 208 px left rail on wide screens and a top bar on narrow
ones with Pull requests (`/holds`, plus `All PRs` `/prs` until V3 adds tabs),
Policy, Posture and Audit (Overview and People links arrive with their screens
in V6 and V5), the org line when the session carries one, My keys in the
person menu (which closes on navigation, Escape and an outside click), and a
Local label on `localhost`; the narrow shell grid uses `minmax(0, 1fr)` so
table pages scroll inside their wrapper instead of overflowing the page.
Hand-written components with no new dependencies live in
`web/src/components/`: Button, StatusBadge (always icon, word and colour tone;
released adds a key icon), Card, PageHeader, Callout, EmptyState, Skeleton,
Stepper (completed steps announced to screen readers), CopyField (copy
success/failure announced and reset on value change), `<dialog>` Dialog (one
close notification on Escape or parent close) and Details. Sign-in and Enroll
are restyled; other screens pick up the tokens and type through their existing
class names, and exact signed-action row headers stay lower-case with no text
transform. Vitest computes the contrast of every semantic token pair in both
themes, checks the font/OFL assets, layout/focus/case rules and component
markup, and the S-52 browser check asserts the fonts load as `font/woff2` with
no CSP violation, the OFL texts are served, signed field names render
lower-case, the 208 px rail, no 390 px page overflow, the person menu closes,
and the policy editor error summary stacks.

`web/src/routes.ts` parses `window.location.pathname` and uses
`history.pushState`/`popstate` for `/sign-in`, `/enroll`,
`/enroll/github/callback`, `/keys`, the protected `/prs` (PRs list, #124 PR 1),
`/policy` (Policy read view, #125 PR 1) and `/policy/edit` (Policy editor,
#125 PR 2), `/posture` (Posture, #124 PR 2),
`/audit` (Audit, #124 PR 3) and `/holds`, PR detail
(`/prs/{owner}/{repo}/{number}`) and release confirmation
(`/release-requests/{request_id}`) routes built in PR 2, and proposal approval
(`/proposals/{proposal_id}`, the `approve_url` emitted by #58) built in PR 3;
`/` redirects to `/holds` and unknown routes show a plain not-found. `web/src/api/client.ts` is a typed
`get`/`post`/`delete` client over the generated OpenAPI paths (same-origin
cookie credentials, JSON 200/201 and 204 void responses, optional
`Idempotency-Key`, `application/problem+json` to `ProblemError`); UI code
never passes or stores an API token. `web/src/auth/webauthn.ts` maps server
options to discoverable sign-in (`allowCredentials` omitted, UV required),
resident ES256 `none`-attestation enrollment (UV required) and fresh
assertions over a server digest (UV required, session credential hint from
`sessionStorage` when known, otherwise discoverable); both release and
proposal confirmation use the same fresh-assertion wrapper. Sign-in
(`/sign-in`), invite enrollment (`/enroll`, `/enroll/github/callback`), My
keys (`/keys`), PRs list (`/prs`: `listPRs` with a decision newest-first
showing decision status/class, short head/base, each check's verdict badges
and short decision id, Refresh, cursor Load more, links to PR detail, copy
stating there is no open/closed state and PRs without decisions are omitted,
and loading/empty/problem states; #124 PR 1), Posture (`/posture`:
policy-derived `getPolicy` posture for gated repositories with a not-gated
note and no repository inventory yet, checks with modes/kinds/weights/class
weights and LLM prompts as plain text plus model ref/vendor/endpoint host,
thresholds, class paths, raw release and governance values with no
client-invented defaults, sorted model/vendor cards with key names only,
policy hash/seq, Refresh, loading/empty/problem states and explicit
unavailable notes for drift, doctor host findings and jurisdiction/compliance
provider checks (follow-up #127), never a fake OK; #124 PR 2), Audit (`/audit`:
the existing verified `GET /v1/events` JSON page form only, read-only, page
size 100, newest first, seq/at/type/actor/subject/writer/short hash with full
hash and prev_hash in the row, payload in a native collapsed `<details>` as
bounded plain-text `<pre>` capped at 8 KiB of UTF-8 bytes with a "truncated
for display" marker, probe `after=0&limit=1` for head then newest page
`after=max(head-100,0)`, Load older prepending and Check for new events
appending deduped by seq, manual Refresh replacing the rows with the newest
page (so more than 100 new events cannot leave an unfillable gap) with no
auto SSE tail or timers, an honest chain indicator that says "Full log loaded;
every row verified against the hash chain" only when every loaded row has a
finite seq and the rows are contiguous 1..head and otherwise reports the
loaded count and contiguity ("loaded rows are contiguous seq X–Y; N of head
#H loaded" or "loaded rows are not contiguous; N rows loaded of head #H")
with "full-log verification: mc audit verify", an explicit `chain_invalid`
failure indicator that appends no bad rows, loading/empty/error/401 states and
stable `audit*` testids; #124 PR 3, follow-ups #139), Holds (`/holds`: `listPRs`
status=held newest-first with cursor
Load more and empty/loading/problem states), PR detail
(`/prs/{owner}/{repo}/{number}`: parallel `getPR` + `getPRContent`, content 404
shown as "No recorded input", verdict metadata/findings/reasons/policy/
history, current/stale warning, release start only when current, recorded,
complete and valid, held or pending and not passing), release confirmation
(`/release-requests/{request_id}`: exact signed action fields, digest, plain
display text, quorum, approvals, fresh-assertion approval with 409 refresh,
403 refusal and 401 session gate) and proposal approval
(`/proposals/{proposal_id}`: action type, status, exact signed action fields
for all four action types as a labelled table and plain JSON, digest, plain
display text, UTC applies/expires/created times, quorum and approvals with
"You", the "applies at … after quorum; awaiting delay" note when approved,
fresh-assertion approval only while pending with 409 invalid-state refresh,
409 conflict replay, 403 refusal with a sign-in-with-a-different-key hint and
401 session gate) the Policy read view (`/policy`: verified `getPolicy`
policy hash/seq, checks with LLM prompts and model endpoints as plain text,
thresholds, class paths, repos, governance, release rules and the existing
proposals list linking to `/proposals/{proposal_id}`, with loading/empty/error
states) and the Policy editor (`/policy/edit`: a structured form for the full
policy document with add/remove checks and model endpoints, raw person ids,
client validation mirroring the engine while the server stays authoritative,
optional omission/null semantics, a pre-submit `getPolicy` freshness check that
stops with a reload prompt on a changed hash/seq, `POST /v1/proposals` with
only `policy.change` and sanitized same-origin `approve_url` navigation, with
no direct mutation, no person.add/key creation UI, loading/empty/error/stale
states and stable `policyEdit*` testids) render all untrusted strings (PR title/body,
PR list metadata/verdicts, diff, findings/output, display text, action fields,
policy/prompt/base URL/posture model text, event envelope/payload text,
problem details) only as
React text nodes (no HTML sinks, `eval`, inline styles or scripts, all CSS in
`web/src/styles.css`); the CSP stays exact `default-src 'self';
frame-ancestors 'none'`. Invite tokens are read only from the URL fragment,
validated as 43 base64url characters, kept in memory and `sessionStorage`
across the OAuth redirect, removed from the address bar and never rendered;
redirected GitHub authorize URLs must be http(s), and API `approve_url`s
resolve only to same-origin known UI paths with the
`/release-requests/{id}`/`/proposals/{id}` fallback. Stable `data-testid`
hooks live in
`web/src/testids.ts` for #60 and later UI screens (#124, #125); `make check`
stays browser-free.

`e2e/web/` is a separate npm project with its own exact-pinned
`package-lock.json` (`playwright@1.66.1`, whose `browsers.json` pins Chromium
revision **1260**, matching the build VM's cached
`chromium_headless_shell-1260`). It installs with `npm ci --ignore-scripts`
(no browser download) and runs one headless-shell worker with `retries: 0`,
no `webServer` and bounded timeouts. `make web-e2e-deps` installs it;
`make web-e2e-check` runs only `tsc --noEmit` and is part of `make check` (no
Playwright test and no browser). `make e2e` depends on `web` (the real Vite UI
built into the embedded assets) and `web-e2e-deps`; the Go `e2e/stack` tests
preflight `GET /sign-in` (503 `ui_not_built` fails with `run make web`), start
stacks, seed ghfake, run `npx --no-install playwright test --reporter=json` in
`e2e/web` as a bounded subprocess with only the non-secret loopback
`MC_APP_URL` (and, for M2, the in-test loopback controller
`MC_E2E_CONTROL_URL` plus its per-run bearer token `MC_E2E_CONTROL_TOKEN`) in
an allowlisted env; the token is registered for redaction and never appears
in argv, logs, stack files or artifacts, and the run asserts exit 0, expected
passing test ids and a parsed JSON report. Only bounded Playwright JSON/stdout/stderr are registered through
`devstacktest`'s artifact allowlist and secret scan; raw `test-results/`,
reports, browser profiles and traces are never copied. Tests drive Chrome's virtual
authenticator directly through the CDP WebAuthn domain (`WebAuthn.enable`,
`WebAuthn.addVirtualAuthenticator`, `WebAuthn.getCredentials`,
`WebAuthn.removeVirtualAuthenticator`, `WebAuthn.disable`), not Playwright's
experimental WebAuthn API and no third-party WebAuthn or CBOR library.

## Architecture and trust boundaries

Only the signer can pass the check: it alone holds the GitHub App key, and it
posts a pass only for a decision it recomputes itself.

```
            inbound                       gate host (every network internal)                     outbound
 GitHub webhooks ─┐                                                                          ┌─> GitHub API
                  ├─> Caddy ──> app (API, UI, MCP, webhook receiver) ──┐                     │   (checks, reads)
 People (tailnet)─┘              │ settle                                ├──> egress proxy ───┤
                                 v                                       │   (allowlist per  │
                               signer (holds the App key, posts check) ──┤    service)       ├─> Models
                               worker (runs checks, no GitHub access) ───┤                   │   (open weights,
                               mirror (optional; event log -> S3 WORM) ──┘                   │    Anthropic)
                                                                           └──────────────────┴─> S3 endpoint
                               Postgres (config, event log, encrypted secrets; no route out)   (mirror only)
```

| Service | Holds | Can reach |
| --- | --- | --- |
| `postgres` | config, events, projections, encrypted runtime secrets | nothing |
| `app` (`mc serve`) | API, UI, MCP, webhook receiver, doctor and watcher jobs | GitHub, with read-only tokens the signer mints |
| `worker` | sealed model keys and the least-privilege `mc_worker` database role (run/verdict events, blobs, runs/verdicts, queue DML; no sessions, tokens, people, credentials, invites, proposals, releases, River leader or job delete; #209, #199 PR 3) | model endpoints directly today; through `egress` once built (#151) |
| `signer` | the GitHub App private key, nothing else | api.github.com only |
| `mirror` (optional, #113) | prefix-scoped read+write S3 mirror credentials (`secrets/mirror.sops.yaml`: `GetObject` + required `ListBucket` + `PutObject`/`AbortMultipartUpload`/`ListMultipartUploadParts`, no Delete/retention changes); read-only DB access to events/event_heads and mirror_state | Postgres internally and only the configured S3 endpoint host:443 through `egress`; no inbound listener; no GitHub/model keys |
| `egress` | per-worker/app/signer allowlists (planned M4-C, #151; not built yet) | the outside, for the others, once built |
| `caddy` (optional) | TLS | inbound only |

**Not built yet (tracked in #151, #152, #199):** there is no `egress` service,
compose stack or gVisor overlay in v0.1 yet. Until they land, services have
direct network access and no non-loopback deployment is supported. The worker
connects as `mc_worker` (restricted to `run.recorded`/`verdict.recorded` and
its DML), but database roles have no passwords yet; the accepted D2
recommendation for #152 is to make Postgres accept each service only as its
own role. Until then, M2 is an application-level restriction that limits
worker mistakes and prepares the boundary, not a full security boundary
against a compromised worker that can authenticate as `mc_app`. A hacked
worker can still record a false pass for a check (the signer does not verify
which process produced a verdict in v0.1), read the whole event log and
add/change queue jobs; jobs carry only identifiers and serve recomputes from
them, and checking that a policy was approved with keys stays v0.3. It also has
direct `INSERT` on the `runs` and `verdicts` projection tables, so it can add
projection rows with no matching event: that cannot produce a pass, because
combine and the signer decide from verified events, but it can make the sweep
treat a check as done (leaving the PR held) and put false rows in the API
lists built on `ListVerdictsWithRuns`.

- **The optional off-host mirror** (`mc mirror`, design accepted in #72,
  exporter/role built in #113; verification, DB-only serve watcher and host
  doctor built in #114; deployment, runbook, compose profiles and full
  MinIO-compatible + ClickHouse e2e built in #115) is a separate follower process/role, not inside
  `serve`, `worker` or `signer`, so it neither widens the worker's hostile-input
  surface nor adds S3 egress/credentials to the API/UI process. It connects as
  the least-privilege `mc_mirror` database role (read-only on
  `events`/`event_heads`, DML on its own `mirror_state`), holds only
  prefix-scoped read+write S3 credentials (no delete/retention changes) from
  `secrets/mirror.sops.yaml`, has no GitHub App/model keys and no inbound
  listener, and reaches only Postgres internally and the configured S3 endpoint
  host:443 through `egress`.
  Verification (`mc audit verify --mirror`) uses separate host-side read-only
  credentials from `secrets/mirror-read.sops.yaml`, which are never mounted
  into the mirror; the spec, Parquet/JCS format, WORM requirements, verify
  reasons/exit codes and MinIO + ClickHouse e2e pipeline are in
  [`docs/spec/event-log-mirror.md`](spec/event-log-mirror.md); the operator
  runbook is [`docs/runbooks/event-log-mirror.md`](runbooks/event-log-mirror.md)
  and the optional compose overlay is `deploy/compose/compose.mirror.yaml`.
  Default `mc dev` roles are unchanged and require no Docker.
- **The signer** (`mc signer`, loopback only) answers two JSON calls on the
  internal network, `POST /internal/v1/mint-read-token` and
  `POST /internal/v1/settle`; v0.1 has no caller authentication, since the
  internal network is the boundary (enforced in M4). The typed internal client
  stays out of `/v1`. It boots with required non-secret settings
  (`MC_DATABASE_URL`, `MC_LISTEN_ADDR`, `MC_GITHUB_API_URL`,
  `MC_SECRETS_DIR`, `MC_AGE_IDENTITY_FILE`, `MC_GITHUB_APP_ID`), loads the App
  key only through the encrypted secrets path, destroys the bundle and PEM
  copy after parsing, connects only as `mc_signer` (it refuses another
  session user) and never links SOPS itself.
  `mint-read-token(repo, purpose)` uses a fixed table and nothing else: for
  ingest, contents, pull requests and members read; for doctor, administration,
  organization administration and organization rulesets read as well. Never
  checks write. It limits
  the token to that one repository and refuses the token unless the returned
  permissions match the request (only an added `metadata:read` is allowed; any
  broader permission, write or checks permission fails).
  `settle(decision)` carries identifiers only (`org`, `repo`, `pr`, `head`,
  `base`, `base_ref`, `policy_hash`, `decision_id`) and rejects unknown fields;
  `base_ref` is required and must equal the latest snapshot's `base_ref`. It loads
  the current policy, latest snapshot, verdicts and releases in one
  `REPEATABLE READ, READ ONLY` transaction, checks every loaded row's hash,
  copied columns, writer and strict payload (`docs/spec/decision-events.md`),
  builds the engine input from those facts (never from the request), including
  the change class from policy paths and the snapshot, recomputes with the
  same `engine` package, and verifies releases through the `ReleaseVerifier`
  seam with `WebAuthnVerifier` (#57), which delegates to the shared
  `internal/release.Verify` used by the app (#56): it loads verified key facts
  (RP configuration, person and GitHub link, credential enrollment, revocation
  and assertion timeline) in the same read-only transaction, refuses missing,
  tampered or revoked facts, verifies every assertion in every record, takes
  `signed_at` from the `release.recorded` row `at`, matches the single
  `credential.asserted` timeline entry (purpose `release`, action = decision
  id, nonce) for the counter baseline, verifies each assertion over the
  action digest with `internal/webauthn`, merges records with identical
  actions into one `engine.Release`, and omits actions whose `now > expires`
  on the signer's own clock so an expired action can never count and never
  poisons other actions for the same decision. The signer never reads an
  `engine.Signature` from an event or request, stays SELECT-only and writes no
  nonce rows; verifier failures fail closed as `recompute_error`. A
  request whose policy hash, head, base or base branch is not current is
  stale: 409 and nothing posted; a missing/invalid/over-long `base_ref` is
  refused 400 before posting, and the app's settle client treats that 400 as
  terminal while `engine.Decide` records `base_ref_unencodable` for a branch
  name that is valid but cannot fit the check-name limit. It posts the per-base check
  `checkname.ContextFor(base_ref)` (`merge-checkers/<encoded branch>`; the
  plain `merge-checkers` name is never posted) with its own single-repo
  `checks:write` token (never returned), `status: completed` and `external_id`
  equal to the decision id. Conclusion is `success` only if
  `Decide(...).Passes()` and the decision id matches; held, pending,
  needs-person, invalid, load and recomputation failures on a current key all
  post `failure`, never `neutral`, with fixed minimal titles (`Approved`,
  `Released`, `Held`, `Pending`, `Needs a person`, `Error`) followed by
  ` (base <7-char base SHA>)` and a summary with `base_ref` (a Markdown code
  span that safely fences backticks, `<`, `@` and other branch punctuation),
  full `base_sha`, the decision id and reason codes, so the gated base branch
  and commit are visible in the check output without Markdown injection. After posting it appends a
  `signer.settled` fact as `mc_signer`. Its database role reads everything and
  can only append events. **One signer replica only (L3):** the per-head settle
  lock is in-process (`internal/signer`), so v0.1 supports a single signer
  replica; a database advisory lock is the planned replacement before more
  replicas are allowed.
- **The webhook receiver** (`internal/ingest.Receiver`) treats a delivery as
  a trigger: POST and `application/json` only, body capped at 1 MiB, the raw
  body is read before any parsing, and exactly one `X-Hub-Signature-256`
  (HMAC-SHA256, compared with `hmac.Equal`) must verify first; an empty secret
  is refused at construction, so there is no unauthenticated mode. Only then
  are `X-GitHub-Event`/`X-GitHub-Delivery` and minimal routing hints read:
  gated repo matched case-insensitively, and for `pull_request` and
  `pull_request_review` only the PR number; `push` triggers an immediate repo
  reconcile; `ping` is 200 and other events are ignored with 202. The payload
  is never trusted for SHAs, files, title or sender: the trigger re-reads the
  PR from the API. Triggers go through a bounded coalescing queue keyed by PR;
  a full queue returns 503 and flags the repo for reconcile. It is wired into
  `mc serve` with the webhook secret by #22.
- **Enrollment bootstrap and key enrollment:** `internal/enroll` is the one host bootstrap and enrollment core. `mc init keys --org ORG --github-login LOGIN --rp-id HOST --origin URL` connects as `mc_app` only (same no-password/role checks as `mc token`), records `gate.rp_configured` once, adds the first admin person (`person.added`) and prints one `<origin>/create-organization#code=XXXX-XXXX-XXXX-XXXX-XXXX` setup link on stdout (the code and instructions go to stderr). Setup codes are 20 characters in five groups from the look-alike-free alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (100 random bits); case, spaces and dashes are ignored when typing, only the SHA-256 of the normalized code is stored, they expire after 15 minutes, work once and only for the named GitHub login, and live only in the fragment (never path, query, error, log, event, `stack.json` or child log). Bootstrap takes a gate-wide transaction advisory lock (`pg_advisory_xact_lock(hashtextextended('mc_gate_bootstrap', 0))`) before reading configured gate orgs, refuses before any write with `ErrBootstrapConflict` naming both orgs if any `gate_rp` org differs from `--org` (including a case- or whitespace-only variant, compared normalized, so one gate can never get a second configured org and break sign-in), then takes the per-org `mc_lock_head` lock; before any key exists, rerunning the command closes earlier open setup codes and issues a new one for the same first admin (no new event); `--github-login` can change until the person links, must match the linked login after, `--rp-id`/`--origin` must match the first run, and once any key has ever been enrolled (even revoked) it refuses as before. `getSetupStatus` is true before the first run and until the first key exists and false afterwards; `inspectEnrollInvite` returns only kind (`create_organization` or `join`), org and expiry with identical 401s for bad/used/expired values and never returns the login or consumes the invite. Other people's invites keep the 32-random-byte (43 base64url) token and `<origin>/enroll#token=` fragment. `mc dev` calls the same `Bootstrap` with org `local`, `rp_id=localhost` and origin `http://localhost:<app port>`; before the first key a restart issues a new code and closes the old one, fully initialized stacks are a no-op for dev, and partial state fails closed. Transient `enroll_invites` and `enroll_challenges` tables (migration `00016_enrollment.sql`) are a named non-projection exception; `mc_app` has SELECT/INSERT/UPDATE, no role gets DELETE and `mc_signer` gets nothing. GitHub link uses the App's OAuth client (web URL `MC_GITHUB_WEB_URL`, client id/secret in `app.sops.yaml`) with random state, PKCE S256, no scopes, exact `<origin>/enroll/github/callback`, a sealed `__Host-mc_oauth` cookie (AES-256-GCM key derived from the client secret; Secure, HttpOnly, SameSite=Lax, Path=/, no Domain; carries state, verifier, invite hash and expiry), `GET /user` through `internal/github`, and the OAuth token is never stored and is discarded after use. An unlinked person must match the invite's approved GitHub login case-insensitively; for a proposal-bound invite the expected login is re-derived from the verified signed proposal and must equal the invite row (a changed row is `500 chain_invalid` and links nothing); an already-linked person must match its stored GitHub id exactly. A successful finish also sets the sealed `__Host-mc_enroll` browser sign-in proof cookie (AES-256-GCM with a separate label-derived key; Secure, HttpOnly, SameSite=Lax, Path=/, no Domain; carries the invite token hash, org, person id, linked GitHub id and an expiry capped by the invite), which `Redeem` and `FinishEnroll` require and re-check (including again under the org lock) against the current link; proof refusals clear it, each successful finish rotates it and successful registration clears it, so the invite link alone or another browser cannot register the linked person's key. Known gap: approvals bind the GitHub login, not the GitHub id, so a renamed account's old login could be linked by whoever takes it; tracked as a follow-up. Wrong GitHub account is `403 forbidden` with a fixed message that never names the expected login; expired, used and unknown links share one `401 unauthenticated` message and cancelled/timed-out/failed GitHub sign-in or missing/invalid proof another. Registration uses go-webauthn in the app (ES256/P-256 only, discoverable credential, UV required, exclusions = the person's active credential ids; creation options request `attestation: direct` only when the verified policy has a non-empty AAGUID allowlist and `none` otherwise), consumes the invite and challenge atomically, writes `credential.enrolled`, and for the bootstrap invite seeds the first policy (`checks.M1Policy` with the first person id as approver, `governance.admins=[person]`, `admin_quorum=1`, default 24h delay, and `release.allow_synced_passkeys: true` for new installs per #198 D5; legacy `checks.M1Policy` and stored policies keep their exact bytes/hashes and still refuse synced keys) in the same transaction. A synced passkey registration is refused early with `403 forbidden` and a fixed clear message when the current verified policy does not allow synced passkeys, writing no events and leaving the invite and challenge unconsumed for another key. When the verified policy has a non-empty `release.aaguids` allowlist, enrollment also runs the offline MDS3 gate before writing: unlisted AAGUIDs are refused; allowlisted AAGUIDs known in the MDS3 bundle require an acceptable status and a verified direct packed x5c attestation against the entry's `attestationRootCertificates`; explicitly allowlisted AAGUIDs absent from a valid bundle pass per #46 decision 9; missing/tampered/expired metadata fails closed; all refusals are `403 forbidden`, write no events and leave the invite and challenge unconsumed ([`docs/spec/mds3-attestation.md`](spec/mds3-attestation.md)). The first credential in an org has `usable_after =` enrollment time; every later credential gets `usable_after =` enrollment time plus the current verified policy's `governance.enrollment_delay_seconds` (omitted = 24h default, explicit 0 disables). Later invites require one valid UV assertion from an active, usable credential of that person or distinct admin people meeting the admin quorum (`governance.admins` when set, otherwise people with the `admin` role; quorum 0/unset = all effective admins); the action is `{action:"key.enroll", org, person_id, nonce, expires}` hashed with JCS SHA-256, no counter/nonce logic is duplicated, and `internal/keys.VerifyAndRecordAssertion` is the shared verification/counter recorder (single-use nonce, accepted `credential.asserted`, recorded `credential.counter_regression` without auto-revoke). `createEnrollInvite` is backed (#126 PR 1, widened by #201 PR 1): session-only for a verified, applied `key.enroll` proposal (caller target person or a current effective admin who is also an effective admin of the base policy; login is the linked login, or for an unlinked target the login approved by their applied `person.add`) or an applied `person.add` proposal with signed `first_key: true` (caller current effective admin who is also a base-policy effective admin, current policy still `governance.person_add_rounds` 1, person never enrolled a key including revoked ones, login is the signed login or linked login if already linked; failed admin checks are `403 forbidden`, a `person.add` without `first_key` and other failed conditions are `409 invalid_state`), one proposal mints exactly one invite (nullable `enroll_invites.proposal_id` and unique partial index from migration `00020_enroll_invite_proposal.sql`; repeat/concurrent `409 invalid_state`), optional `Idempotency-Key` validated but not replayed, no assertions or extra events, and the shared `enroll.MintInviteTx` helper keeps the 32-byte token, SHA-256 hash, `#token=` fragment and 15-minute TTL. Every proposal-bound invite is re-verified with `proposals.LoadVerified` when the link is used; `finishEnroll` for a `person.add` invite re-checks under the org lock that the person never enrolled a key (`409 conflict`, including revoked keys). `revokeKey` is session-only around the shared proposal-creation core (`key.revoke`, `201` new / `200` existing open, no bearer or direct revoke); revocation still applies only through the #58 admin-quorum fresh-assertion approval and atomic apply appending `credential.revoked`. The host lost-keys recovery CLI is planned for v0.1 and tracked in #198; the quorum-reachability guard for revokes and policy changes is also tracked there. First-policy seeding and `policy.change` proposals validate newly written policies with `checks.ValidateNewPolicy` (rule and path-matcher traps), while stored policies keep loading through `engine.ValidatePolicy` alone; the seeded `M1Policy` stays a legacy `ci-workflow-edits` check without `rule`, so bootstrap bytes, hashes and verdicts are unchanged (#206).
- **The reconciler** (`internal/ingest.Reconciler`) polls open PRs per gated
  repo with `If-None-Match`/ETag caching (a 304 does not count against the
  rate limit). It re-ingests a PR whose latest snapshot head/base/base_ref
  moved (including a retarget between branches at the same SHA, or a
  pre-#187 snapshot with empty `base_ref`), whose manifest policy hash differs
  from the current policy, or whose last ingest failed. A per-owner rate gate updates from every response's rate headers,
  pauses below a remaining floor until Reset (clamped to 1 h), and honours a
  403/429 or `Retry-After`; 5xx and network failures back off exponentially
  with jitter (1 s to 5 min) per repo. #22 runs it in `mc serve`.
- **The flow:** ingest the PR → snapshot the diff and base files as
  content-addressed blobs → one run per check on the queue → each verdict is an
  event → combine into a decision → the signer settles it with GitHub. Ingest
  takes a repo-scoped read token from the signer's `mint-read-token` (purpose
  `ingest`, cached until 5 minutes before expiry, never logged). One pass
  reads the PR and files, merge base and diff, base files at the merge base,
  protected-path symlinks, initiators and PR text (one untrusted blob), then
  re-reads the PR and restarts up to three times if head, base, `base_ref` or
  `changed_files` moved. Only API truth is used; `base_ref` is the base
  branch ref read from GitHub's PR API, never the webhook payload, and is
  stored on both `pr.snapshot` and `pr.input`. `internal/ingest.Builder`
  (build.go) is the shared no-write builder for this pass and backtest import;
  an empty diff with non-zero `changed_files` is recorded as `diff_unavailable`
  and the input is unreadable rather than readable "no changes". This
  fail-closed empty-diff rule applies to live ingest too (a model check records
  an error instead of judging an empty diff); it is the only live gate
  behaviour change in #204. Initiators are the PR author,
  commit authors and committers, and anyone who ever submitted an `APPROVED`
  review; a later `COMMENTED` or `CHANGES_REQUESTED` review does not erase an
  approval, and a `DISMISSED` review counts too because GitHub no longer
  reports its prior state (counting extra initiators only refuses more
  releases, never fewer). **Known gap (H1b, tracked in #196):** `product.md`'s
  initiator rule names anyone who pushed to the PR too, but v0.1 does not yet
  capture pushers from trusted sources; commit identities can be forged or
  unmapped, and `initiators_complete` covers only the commit and review reads.
  Blobs are stored first, then
  `pr.snapshot` and `pr.input` are appended in one transaction under
  `mc_lock_head`; byte-identical payloads append nothing. `pr.snapshot` keeps
  paths byte-for-byte, sorts entries/links, sets `complete=false` on a
  truncated changed-file list (including the 3,000-file cap), invalid UTF-8
  path, or a cut-short/looping symlink walk, and records
  `initiators_complete=true` only when every commit and review page was read
  in full (`false` past 250 commits or `MaxCommits`, a leftover commit page,
  or a commit/review page bound cut short). Ingest records `pr.input` with
  the input hash (SHA-256 of the canonical JCS manifest blob) and `readable`
  plus sorted closed-set reasons; unreadable input means later checks wait,
  never pass.
  - **Transactional outbox on River (Postgres).** Every step appends its
    events, writes its projections and inserts the next job in one
    transaction. The live `events.Log` carries a `pr.input` enqueuer (only on
    the live log, never on `Replay`) that inserts `decision.open`. Serve's
    `decide` queue runs `decision.open` and `decision.combine`; the `checks`
    queue runs `check.run` in the worker; the `settle` queue runs `settle` in
    serve; `runs.sweep` is periodic in serve. Job args carry identifiers and
    the org only, never secrets, outcomes or snapshots. Critical flow jobs
    (`decision.open`, `decision.combine`, `settle`) allow 20 attempts with the
    queue's bounded exponential backoff (1s base doubling to a 5-minute cap);
    `check.run` keeps its 2-attempt budget. For the 20-attempt plans the 19
    retry delays add up to about 58.5 minutes (511s plus 10 x 300s), plus
    attempt time, before discard. Their River uniqueness is by args
    over pending states only (`available`, `pending`, `running`, `scheduled`,
    `retryable`), so a discarded job can be re-enqueued while duplicate
    pending work still coalesces.
  - **`decision.open`** locks the org head, loads the latest policy, snapshot
    and `pr.input` with the strict `facts` loaders, computes the key, decision
    id (including the snapshot `base_ref`) and change class, and appends
    `decision.opened` once; its projector inserts the `decisions` row and the
    unique index `(org_id, repo, head_sha, base_sha, base_ref, policy_hash)`
    refuses a second decision for the key. Before opening a new decision it also verifies that
    the manifest blob for the latest `pr.input` was built for the current
    policy, reading the blob through the same open transaction (never a second
    pool connection while holding the org head lock, so a burst of opens on a
    small pool cannot deadlock); if the input predates a policy change it
    records nothing and lets the reconciler re-ingest open PRs for the new
    policy, so `decision.opened` never pins an input built for an old policy. It inserts one `check.run`
    per policy check, unique by args while pending and backed by the
    deterministic run id, the unique `(org_id, decision_id, check_id)` verdict
    row and the worker's completed-verdict no-op, so a discarded check can be
    re-enqueued without producing a second verdict. Replaying `decision.open`
    for an existing unrecorded decision skips checks that already have a
    verdict or an existing pending/completed `check.run` job, so a replay
    racing a completing check cannot enqueue a redundant job after the
    pending-only unique slot is freed. Missing policy or snapshot
    records nothing (no decision, so the required check stays missing).
  - **`check.run`** loads the decision and the exact snapshot event by
    `snapshot_seq` (re-verifying hash, writer and strict payload), loads the
    decision's policy by hash, dispatches rule checks to the registry's runner
    over the snapshot and `kind: "llm"` checks to the injected
    `checks.ModelRunner` (`internal/checks/modelcheck` wired in `mc worker`)
    after verifying the input manifest/blobs through shared
    `internal/checks/modelinput` (#204, also reused by backtest) and enforcing
    rate/spend caps,
    stores the raw output blob and appends `run.recorded` and
    `verdict.recorded` (kind `pass`, `deny`, `grey` or `error`; `at` is the
    log clock in Unix seconds) plus `decision.combine` in one transaction. A
    rule outcome not recognised (including empty) is an `error` verdict
    (`invalid_outcome`); an unregistered rule is `no_implementation`; a
    missing LLM runner is `model_runner_unavailable`; a panic is
    `check_panic`; a rule's or model's own `error` is a verdict and is never
    retried. An infrastructure fault (runner error, database or blob failure)
    returns to River for one retry (`MaxAttempts = 2`); on attempt 2 it
    records an `infra_fault` error verdict and completes. Error never passes
    and a missing verdict never passes. LLM runs record provider/model,
    summed cost/tokens/attempts and the `llm-run-output-v1` output digest; the
    input contract and error codes are in [`docs/spec/model-checks.md`](spec/model-checks.md).
  - **`decision.combine`** loads the decision with the same `facts.LoadInput`
    the signer uses, verifies app-side `release.recorded` facts with the
    shared `internal/release.Verify` (failing closed on any verifier or fact
    error) and recomputes with `engine.Decide` including the verified releases.
    It appends `decision.recorded` on the first record when the decision is
    settleable (complete, or held), and later only when a release flips
    `Passes()` from false to true (outcome is unchanged; a previous pass never
    flips back to false and fails closed). Equal `Passes()` is a no-op; a stale
    decision (newer policy, head, base or base_ref) is a no-op. It enqueues `settle` only
    on the first record or on that flip, with an app-only `passes` discriminator
    in `SettleArgs` (unique by args over pending River states, so the held
    `passes:false` and released `passes:true` jobs coexist, repeat combine
    adds none and a discarded settle can be re-enqueued). An approval enqueues
    `decision.combine` with a per-approval
    release trigger argument so a combine job already running cannot swallow
    the approval. Recording `decision.recorded` and enqueueing `settle` happen
    in the same transaction; `decisions.recorded_seq` advances to the newest
    record.
  - **`settle`** sends the signer only the eight `SettleTarget` identifiers
    from the decision row (including `base_ref`; the `passes` discriminator
    and combine trigger never cross that boundary); 200, 404 and 409 are
    terminal, while network errors and 5xx retry with the bounded exponential
    schedule up to 20 attempts.
    The signer reloads verified facts, recomputes with the shared release
    verifier and maps approved/released to `success` and everything else to
    `failure`, never `neutral`; if its latest `signer.settled` for the
    decision already matches the recomputed
    key/class/outcome/passes/conclusion/reasons, is at or after the latest
    `decision.recorded`, and no later `signer.settled` exists on the same org,
    repository, head SHA and `base_ref` under another decision with a
    different policy hash, it returns that settlement (including
    `check_run_id`) without posting a duplicate check run or appending a
    duplicate event. Duplicate
    retries and recovery re-enqueues therefore converge on one current check
    post and event, a signer that fails after posting but before recording its
    fact is still retried, and another decision under a different policy hash
    (for example one made current by a rollback) that settled the same head
    later cannot make this decision skip a required re-post. Idempotency is
    narrowed to `(org, repo, head, base_ref)`: a later settlement for another
    `base_ref` posts a different per-base check name and neither blocks nor
    replaces this decision (#187 PR2). When a check run
    is posted but recording its `signer.settled` fails (including the
    fail-closed path), the signer remembers that org/repo/head/base_ref for
    the life of the process and skips the idempotency guard for that key
    until a post is recorded, so the next settle re-posts instead of leaving
    GitHub on the unrecorded failure while the log still shows an older
    success. A signer
    process crash between that post and the failed append, or a retry served
    by another signer replica (not supported in v0.1: only one signer replica
    is allowed until a DB advisory lock replaces the in-process lock), still
    falls back to the guard and fails closed (two faults are required to reach
    it).
  - **`runs.sweep`** runs every minute in serve as the flow recovery sweep.
    Each phase (`decision.open`, unrecorded, settle, release combine) has its
    own 10-second budget inside the sweep job's 1-minute timeout so a slow
    phase cannot starve later phases. A phase that exhausts its budget returns
    an error that joins any row errors already collected, so the sweep job
    reports/logs it instead of failing silently, and later phases still run;
    the next sweep restarts that phase from the beginning and re-scans the
    candidates (already-recovered work is skipped by idempotency), so a
    persistently slow phase is visible on every sweep. Candidate queries are
    keyset-paged in 100-row batches (batching bounds rows per query, while the
    phase budget bounds elapsed work); each decision is locked and re-checked
    in its own transaction, errors are joined so one failure does not stop
    later rows or orgs, and every enqueue is idempotent through pending-state
    uniqueness. Blob reads and writes under a transaction (manifest checks in
    `decision.open` and open recovery, and the `run_lost` output blob in the
    sweep) go through that same transaction. The sweep only selects
    decisions whose policy, head, base and base_ref are still current
    (matching `facts.LoadInput`) and re-checks that under the row lock, so
    superseded decisions are skipped and repeated sweeps add no jobs for them:
    - a latest `pr.input`/`pr.snapshot` pair gets `decision.open`
      re-enqueued only when the input was built for the current policy (its
      manifest `policy_hash` matches the current policy and it is either newer
      than the latest `policy.version` or is an older input reinstated by a
      fast A→B→A rollback; both the manifest blob and policy hash are
      re-checked under the org head lock), no decision exists for the current
      key and no pending `decision.open`; inputs built for another policy are
      left to the reconciler, which knows which PRs are open;
    - a current decision without `decision.recorded` gets missing `check.run`
      jobs re-enqueued before `RunDeadline`, and a missing `decision.combine`
      when all checks have verdicts or an early held verdict exists; past
      `RunDeadline` (10 minutes) a check with no verdict and no live
      `check.run` still gets an `error` verdict (`run_lost`, with a matching
      `run.recorded`) and a combine;
    - a current recorded decision whose latest `signer.settled` at or after
      the latest `decision.recorded` is missing, has the other `passes`
      value, or is followed by a later `signer.settled` on the same org,
      repo, head SHA and base_ref under another decision with a different
      policy hash
      gets `settle` re-enqueued so the per-base check matches the current
      decision (for example when reinstalling a historical policy hash makes
      its existing decision current again); the cross-policy later-settlement
      lookup joins `decisions` on `(org_id, repo, head_sha, base_ref)` (the
      decisions unique index) and finds `signer.settled` events by subject
      instead of scanning and parsing the org's settle events, so recovery
      stays bounded as the org accumulates thousands of settled decisions;
      `hasLaterSettlementOnHeadTx` and the signer's
      `existingCurrentSettlement` guard use the same join; a later settlement
      under the same policy hash or for another `base_ref` is not a rollback
      trigger, so repeated sweeps stay quiet there (#187 PR2 posts each base
      branch under its own check name). When no such cross-policy later
      settlement exists, the
      sweep still skips the decision if recomputing from the current facts
      shows the recorded `passes` can no longer be produced (for example the
      release approvals that flipped it to pass have all expired or been
      superseded by an action that no longer reaches quorum, so the signer
      would answer held again), until a fresh approval triggers combine or a
      new push/policy changes the key, instead of re-enqueueing a terminal
      no-op every minute. When a cross-policy later settlement does exist,
      settle is enqueued even if the recorded `passes` can no longer be
      produced, so the current policy's held result replaces the other
      policy's check on the head; and
    - a current recorded decision with a `release.recorded` event after its
      latest `decision.recorded` whose release combine never completed (for
      example a discarded `release:<seq>` job) gets a recovery
      `decision.combine` with a `recover:release:<seq>` trigger once no
      combine is pending. Completed River jobs are pruned after River's
      completed-job retention period (24h by default), so a release that
      never flips a current decision can be recombined at most about once per
      retention period.
    Re-settling is safe because the signer recomputes from verified facts;
    the sweep never appends events itself except the existing `run_lost`
    verdicts, so recovery cannot add duplicate decision or settlement events.
  - **Queue timeouts and rescue:** every River client sets `JobTimeout`
    explicitly to River's 1-minute default (the M1 path rule takes
    milliseconds) and `RescueStuckJobsAfter` to 2 minutes, above `JobTimeout`
    and well below `RunDeadline`, so a job left `running` by a mid-job SIGKILL
    is rescued and retried after about 2.5 minutes (rescue horizon plus River's
    30-second rescuer interval) instead of River's one-hour default. Only
    serve participates in River leader election: `mc worker` sets
    `queue.Config.LeaderElectionDisabled` and owns no periodic jobs, so
    serve alone is leader and the periodic jobs (`runs.sweep` recovery sweep,
    `proposals.sweep` and the mirror watcher), scheduled retries, stuck-job
    rescue and cleanup run regardless of which role starts first. Serve does
    not poll the checks queue but registers a rescue-only `check.run` worker
    (`checkrun.RescueOnlyWorker`, timeout `checkrun.WorkerRescueAfter` 7
    minutes) so its leader rescuer knows the kind and ignores a running model
    check until past 7 minutes instead of discarding it as an unknown kind;
    the rescue-only worker refuses to run a check job. Retries
    use `ExponentialRetryPolicy` (1s base delay doubling per attempt, capped
    at 5 minutes) instead of a fixed 2s delay; each delay is measured from
    the failed attempt's completion (`time.Now`), so a slow attempt still
    schedules a future retry and River never falls back to its own
    `attempt^4` default after the 5-minute cap, and the job is discarded once
    `MaxAttempts` is reached. The schedule is deterministic with no jitter
    (acceptable with four workers; jobs failing together retry together).
    These bounds are
    test-tunable in `queue.Config` (`RescueAfter`, `RetryDelay` and
    `MaxRetryDelay` beside `FetchPollInterval` and `JobTimeout`); roles never
    read them from env. The
    queue defaults stay the fast flow steps' bound; `checkrun.Worker.Timeout`
    bounds a model-check job to `checkrun.MaxModelJobTimeout` (6 minutes) and
    `mc worker` sets its checks-queue client `JobTimeout` to 6 minutes with
    `RescueAfter` 7 minutes, above the per-worker timeout and below the
    10-minute run deadline, while the serve leader rescuer uses the same
    7-minute `checkrun.WorkerRescueAfter` threshold via the rescue-only
    worker; tests prove a slow model call is cancelled by its model timeout
    and not rescued while legitimately running, and that serve ignores a
    running check for 3 minutes and rescues one stuck past 7.
  - **Grants and graphs:** `mc_signer` and `PUBLIC` get nothing on the River
    tables; `mc_app` gets the full DML River needs; `mc_worker` gets
    `SELECT, INSERT, UPDATE` on `river_job` and `river_queue` plus `USAGE` on
    `river_job_id_seq`, the `river_job_state` type and
    `river_job_state_in_bitmask` only (no `river_leader`, delete, cleanup or
    leader election, per #207/#209). The worker side
    (`internal/flow/checkrun` and its flow base) links no GitHub, signer,
    ingest or SOPS code; `mc worker` reads `MC_DATABASE_URL` plus the optional
    paired `MC_SECRETS_DIR`/`MC_AGE_IDENTITY_FILE` paths for worker SOPS keys.
  - **Gated repos and orgs:** the gated repo list is `policy.Repos` inside the
    policy document, covered by the policy hash, so it changes with keys in a
    new version and a new decision key. `mc serve` refreshes the receiver and
    reconciler from the latest policy (no new env setting); serve gets its
    webhook HMAC secret from `app.sops.yaml` (`github_webhook_secret`) and
    refuses to start without it.
- **Path rules** read only snapshot paths, both sides of every change, and
  normalize path tricks (git quoting, repeated percent-encoding, look-alike
  slashes and backslashes, NFKC, case folding, invisible characters, Windows
  trailing dots and spaces, dot segments and duplicate slashes), over-matching
  rather than under-matching. They return error, never pass, on a truncated
  file list or a malformed entry. A rule check carries an optional
  `rule: {type: "protected_paths", classes: [privileged|sensitive, ...]}`;
  `protected_paths` protects every `class_paths` entry in its sorted selected
  classes, findings name the matching entry, and the oversized-path shortcut
  uses the rule's own prefixes. The registry dispatches rule checks by rule
  type and fails closed on unknown types; a legacy `ci-workflow-edits` check
  without `rule` keeps protecting exactly `.github/workflows`, so old policy
  bytes, hashes and verdicts are unchanged, and `rule` is omitted when absent
  (default privileged paths change only in H4 PR 2). `engine.ValidatePolicy`
  validates only the new field (known type, sorted sensitive/privileged
  classes, at least one path in the chosen classes, no rule on an LLM check)
  so stored policies still load; `checks.ValidateNewPolicy` runs only for
  newly proposed or first-seeded policies and additionally refuses path-matcher
  traps (`deploy.`, `straße`), rule checks with no implementation, and more
  than 256 class paths. Ingest supplies `Complete` and symlinks under every
  policy protected prefix (all `class_paths` plus the legacy
  `.github/workflows` default when that legacy check is present) in the base
  and head trees, which rules follow into protected paths; it walks base/head
  trees component by component to each protected prefix using pathrule's
  shared `SegmentKey` normalization, follows symlinks inside the repo with a
  40-hop and link-count cap, records symlinks under the prefixes, and stores
  targets byte-for-byte. **Known product gap (H4, tracked in #197):** `product.md` also names CODEOWNERS, lockfiles, deploy config and composite actions as privileged, holds an author who is the only approver, holds bot/agent PRs on sensitive paths and waits a minimum time for privileged changes; PR 1 adds this policy-configurable rule mechanism without changing defaults, while the wider default list (PR 2), `**/name` matching (PR 3), the bot rule (PR 4), the sole-approver outcome (PR 5) and minimum wait/sole-approver enforcement are not implemented yet.
- **The engine** is a pure function, `Decide(policy, verdicts, releases,
  subject)`, with property tests and no clock. The subject is the fourth input
  because the change class, the PR's people and the decision key are inputs,
  never lookups. Outcome is computed from verdicts only: any error holds; a
  deny reaching the hold threshold holds, and deny wins over pass; approval
  waits for every check's verdict, advisory included; a pass reaching the pass
  threshold approves; anything else needs a person. A release is separate and
  never edits a verdict, and GitHub sees a pass only when `Decision.Passes()`.
  Zero values are the strict ones (held, error, required, initiator rule on,
  initiator list incomplete, hardware keys only); invalid input holds and
  can't be released. Every hash
  or digest failure fails closed: invalid UTF-8 is rejected rather than
  replaced by U+FFFD, integers outside ±2^53 are invalid, a release whose
  action digest cannot be computed is refused (`invalid_action`), and a
  signature with invalid UTF-8 or out-of-range numeric fields is refused
  (`invalid_signature`). `Decision.Passes()` accepts only a valid, complete
  decision produced by `Decide`; an unmarshaled or hand-built `Decision`
  cannot claim a pass. The app and the signer import the same package, so
  they can't disagree.
- **The watcher** in v0.1 runs inside the app: doctor on a timer, plus a signed
  heartbeat webhook so any outside dead-man's switch notices silence. The
  mirror watcher (#114) is a fixed 30-second River periodic job in serve that
  reads only Postgres as `mc_app` (`mirror_state` joined to `event_heads` and
  the first unmirrored event time), evaluates verification failures
  (`verify:<reason>` immediate), consecutive failures (`MC_MIRROR_ALERT_FAILURES`,
  default 3, 1..1000), durable lag (`MC_MIRROR_ALERT_LAG`, default 5m, 1s..24h,
  strictly greater) and inconsistent state (`verify:mirror_state_inconsistent`
  immediate), sends one signed `mirror.lag` webhook per active episode (trigger
  priority verification_failure > consecutive_failures > lag, reset after a
  clean evaluation, retry bounded 30s..5m with the same delivery id until 2xx,
  at-least-once across restarts), and never accesses S3 or holds mirror
  credentials; invalid thresholds log and disable the watcher without failing
  serve or gate paths. The off-host watcher comes in v0.5.

Said plainly: in v0.1 the signer is a key and process boundary, not yet a
boundary against someone who can write the database. That matches the
self-host risk statement. In v0.3 the same code path starts verifying the
signed governance record.

## Data model and the event log

Every fact is an event in an append-only, hash-chained log per org; the tables
people query are projections written in the same transaction.

- **The log:** `events(org_id, seq, at, type, actor, subject, writer, body,
  prev_hash, hash)` with `hash = sha256(prev_hash ‖ body)`. `body` holds the
  exact canonical JCS bytes (RFC 8785) produced and checked in Go, never a
  hashed `jsonb` column (`jsonb` rewrites numbers and key order); the other
  columns are copies of envelope fields kept for indexing and checked against
  the body. The full envelope, field rules, vectors and reason codes are in
  [`docs/spec/event-log.md`](spec/event-log.md). `seq` starts at 1 with a
  32-zero-byte genesis `prev_hash`; `writer` is the database session user.
  `mc_lock_head(org)` is a `SECURITY DEFINER` function that creates and locks
  the org's `event_heads` row so concurrent appends serialize per org, and a
  `BEFORE INSERT` trigger refuses a wrong seq, `prev_hash`, hash, forged
  `writer`, an event type the session user may not append (writer-to-type
  matrix in Roles and grants) or mismatched columns and advances the head in
  the same transaction; `mc_lock_decision(org, decision_id)` is a
  `SECURITY DEFINER` row lock on `decisions` for the worker.
  No role has UPDATE or DELETE on the log, and triggers refuse UPDATE, DELETE
  and TRUNCATE even for the owner and under `session_replication_role =
  replica` (`ENABLE ALWAYS`). `event_heads` refuses delete/truncate and
  non-increasing seq the same way. `mc audit verify` walks the chain in a
  read-only `REPEATABLE READ` snapshot per org and compares the head.
  The Audit screen shows server-verified event pages, reports full-log loaded
  only for contiguous 1..head and otherwise a partial indicator, and points at
  `mc audit verify` for full-log verification.
- **Off-host anchor and optional WORM mirror:** each heartbeat carries the
  chain head, so a truncated or rewritten log shows up outside the host. The
  head row catches tail truncation by someone who can bypass the trigger but
  does not rewrite the head; someone who can rewrite both is left to the
  off-host anchor. The optional off-host event-log mirror (#72 design accepted
  2026-12-22; S3 client/fake built #111, format #112, exporter/role/migration
  #113; `mc audit verify --mirror`, DB-only watcher and host doctor built
  #114; deployment/runbook/compose/e2e built #115) adds a second off-host copy to S3-compatible WORM storage per
  [`docs/spec/event-log-mirror.md`](spec/event-log-mirror.md): optional
  `mirror` role/process follows the log, validates every row (writers
  `mc_app`, `mc_worker` and `mc_signer`), writes bounded streamed Parquet+zstd
  segments (`mc-event-mirror-v1`, one row per event, `body` exact canonical
  JCS BINARY) under write-once
  `v1/orgs/<org_sha256>/...date=YYYY-MM-DD/seg-...` keys, then a canonical JCS
  manifest (`mc-event-mirror-manifest-v1`, the segment commit point) and anchor
  (`mc-event-mirror-anchor-v1`), and only then advances its checkpoint. Bucket
  setup requires versioning + object lock with bucket default **Compliance**
  mode 365 days (operator-configurable), prefix-scoped read+write mirror
  credentials (`GetObject` + required `ListBucket` on the prefix for
  retry/compare/crash-recovery/missing-anchor repair/reconcile, with no
  Delete/PutObjectRetention/PutObjectLegalHold/BypassGovernance; amended from
  write-only per Abdul's 2026-12-22 confirmation), TLS in transit,
  operator SSE at rest (no client-side encryption in v0.1 so ClickHouse/DWHs
  load Parquet directly), and egress only to the S3 endpoint host:443.
  Postgres remains primary and the mirror is best-effort, never blocking
  appends/decisions/holds/releases and never the restore source of record;
  failures/lag are retried and alerted, and `mc audit verify --mirror` verifies
  the Postgres chain, strict manifests/anchors, Parquet schema/footer, object
  SHA-256, row chain/body/columns and heads (reasons `mirror_behind`,
  `mirror_ahead`, `head_diverged`, `mirror_gap`, `mirror_truncated`,
  `mirror_reordered`, `mirror_missing_object`, `mirror_bucket_prerequisite`,
  `mirror_manifest_invalid`, `mirror_anchor_missing`, `mirror_anchor_invalid`,
  `mirror_object_hash_mismatch`, `mirror_object_invalid`,
  `mirror_body_invalid`, `mirror_chain_mismatch`; exit 0 only when Postgres and
  mirror agree, 1 on any mismatch including behind, 2 on usage/settings/
  connection/auth/bucket prerequisites).
  Retention expiry is a documented residual risk: after 365 days objects can be
  deleted/replaced and verification reports missing/hash/head mismatches; the
  heartbeat chain head stays an independent off-host anchor.
- **Roles and grants:** `mc_owner` owns the schema and runs goose; `mc_app` is
  the app/serve and CLI role; `mc_worker` is the worker role (migration
  `00022_mc_worker.sql`, #209); `mc_signer` reads everything and can only
  append events; `mc_mirror` is the optional mirror reader/exporter role.
  `store.EnsureRoles` creates all five roles LOGIN without passwords and fails
  closed on privileged attributes, duplicate names or membership in another
  role (including `mc_owner`); `PrepareDatabase` grants schema `USAGE` and
  revokes `CREATE` for the runtime roles, and public gets nothing on the
  event-log objects.
  The `events_before_insert` trigger maps the database session user to the
  event types it may append: `mc_worker` may append only `run.recorded` and
  `verdict.recorded`; `mc_signer` may append only `signer.*`;
  `mc_app` may append everything except `signer.*`; anyone else (including
  the owner) may append nothing. `key.recovery_*` events (planned #198) are
  therefore refused for the worker and allowed for `mc_app`. `mc_app` and
  `mc_signer` get `SELECT, INSERT` on `events`, `SELECT` on `event_heads` and
  `signer_facts`, and `EXECUTE` on `mc_lock_head`. `mc_worker` gets
  `SELECT, INSERT` on `events`, `blobs`, `runs` and `verdicts`; `SELECT` on
  `decisions`; `SELECT, INSERT, UPDATE` on `river_job` and `river_queue` plus
  `USAGE` on `river_job_id_seq`, the `river_job_state` type and
  `river_job_state_in_bitmask`; and `EXECUTE` on `mc_lock_head` and
  `mc_lock_decision(org, decision_id)` (a `SECURITY DEFINER` row lock so the
  worker can serialize with serve's combine/sweep without `UPDATE` on
  `decisions`). It gets nothing on sessions, tokens, people, credentials,
  invites, proposals, releases, `event_heads`, `policy_versions`,
  `signer_facts`, `mirror_state` or `river_leader`. `mc_signer` has no write
  grant on any projection table; signer-written facts are read through the
  `signer_facts` view over `events`. The shared verified fact loaders in
  `internal/facts`, used by serve, the worker and the signer, accept
  `mc_worker` or `mc_app` for `run.recorded`/`verdict.recorded`; every other
  app fact stays `mc_app` only. This is not a full security boundary until
  #152 restricts Postgres logins to each service's own role (D2 recommendation).
- **Mirror state and `mc_mirror` (migration `00019_event_mirror.sql` landed
  in #113; design accepted #72):**
  `mirror_state(org_id PRIMARY KEY, last_seq, last_hash, last_manifest_key,
  last_anchor_key, last_success_at, last_attempt_at, last_error,
  consecutive_failures)` is a named non-projection operational exception like
  `blobs`/`enroll_invites`, rebuildable from manifests and updated only after
  data + manifest + anchor PUTs succeed in one CAS transaction keyed on the
  prior `last_seq` (`last_error` has no secrets/bodies; failure updates only
  attempt/error/failure-count fields). `store.EnsureRoles` creates the runtime
  role `mc_mirror` (LOGIN without password, same fail-closed attribute,
  distinct-name and membership checks) with only `SELECT` on `events` and
  `event_heads`, `SELECT, INSERT, UPDATE` on `mirror_state`, nothing else and
  no `CREATE` on `public`; `mc_app` gets `SELECT` on `mirror_state` for serve's
  watcher/doctor so it can alert on mirror failure/lag without S3 credentials;
  `mc_signer` and `PUBLIC` get nothing; no role gets `DELETE`. `internal/mirror`
  runs short-lived advisory-locked exporter sessions per org
  (`mc_mirror:<org>`) on dedicated session connections outside the discovery
  query pool (capped at the pool's `MaxConns`/16), so discovery keeps pool
  capacity and every org progresses; it backfills from `seq 1` and never
  silently at head, plans segments from bounded metadata-only reads, streams
  and validates every row with `events.VerifyRow` one row at a time without
  materializing a full page, streams bounded Parquet segments to write-once
  keys (single conditional PUT or multipart with Abort on error), commits via
  manifest then anchor then CAS state, clears failure state on healthy
  caught-up passes (`MarkMirrorHealthy`) while preserving the checkpoint,
  reconciles the org prefix on startup and after backoff to repair missing
  anchors and advance only a contiguous verified chain without moving
  backward, and retries S3/verification failures with 1s..5m bounded
  exponential backoff while recording sanitized state.
  Duplicate segments after checkpoint regression are harmless (loaders/verify
  dedupe or read manifests only). `mc mirror` is an env-only role command
  (`MC_DATABASE_URL` as `mc_mirror`, sealed `secrets/mirror.sops.yaml` via
  SOPS+age, `MC_MIRROR_*` settings, no inbound listener); `mc dev` default
  process roles are unchanged (the dev database role `mc_mirror` is
  provisioned with the other runtime roles, but no mirror process/service or
  credentials run by default). `mc audit verify --mirror` (host-only read-only
  with `secrets/mirror-read.sops.yaml`), the DB-only 30s serve watcher with
  episode dedupe/retry and optional signed `mirror.lag` webhook
  (`alert_webhook_url`/`alert_webhook_secret` in `app.sops.yaml`, interim
  until M6), and `mc doctor --host` were built in #114; the MinIO + ClickHouse
  compose/e2e deployment slice was built in #115 (`deploy/compose/compose.mirror.yaml`
  with pinned `pgsty/silo`, `pgsty/mc` and `clickhouse/clickhouse-server`
  images, `deploy/mirror/policies/`, `docs/runbooks/event-log-mirror.md`,
  `e2e/mirror/` behind `mirrore2e`, `scripts/mirror-e2e.sh` and
  `make e2e-mirror`).
- **Decision facts:** `pr.snapshot` and `pr.input` carry `base_ref` (omitted on legacy pre-#187 rows); the decision key and signed release action carry `base_ref` (omitted when empty on legacy events so old ids/digests verify, while `engine.Decide` rejects empty `base_ref` so old decisions never pass). `policy.version`, `pr.snapshot`, `pr.input`,
  `decision.opened`, `decision.recorded`, `release.requested` and
  `release.recorded` are written by `mc_app`; `run.recorded` and
  `verdict.recorded` are written by `mc_worker` for normal checks (the serve
  recovery sweep still records `run_lost` rows as `mc_app`; legacy `mc_app`
  rows stay valid for both); `signer.settled` is written by `mc_signer`. The
  signer reads only the policy, snapshot, verdicts and releases;
  `release.requested` and the flow facts are app-only and documented under
  "App-written facts the signer does not read". `release.requested` projects into `release_requests` (migration
  `00017_release_requests.sql`) in the same transaction and `events.Replay`
  rebuilds it byte for byte; `mc_signer` has SELECT only. The envelope, exact payload fields and
  writers are in
  [`docs/spec/decision-events.md`](spec/decision-events.md), and migration
  `00002` adds the additive `events(org_id, type, subject)` index the signer's
  fact loader uses. The gated repo list is in the policy document (`repos`),
  covered by the policy hash. For every loaded row the signer checks
  `hash == sha256(prev_hash || body)`, strict body decode, copied columns and
  the expected writer; any failure is an error, never a skip. The signer never
  reads `pr.input`; ingest and reconcile validate it through the same strict
  loader. A settle does not walk the whole chain (`mc audit verify` does).
- **Key facts and projections** (migration `00015_keys_projections.sql`, spec
  [`docs/spec/key-events.md`](spec/key-events.md)): `gate.rp_configured`,
  `person.added`, `person.github_linked`, `credential.enrolled`,
  `credential.revoked`, `credential.asserted`,
  `credential.counter_regression`, `session.started` and `session.ended` are
  written by `mc_app` and projected in the same transaction into `gate_rp`,
  `persons`, `credentials`, `nonce_uses` (primary key
  `(org_id, credential_id, nonce)` enforcing single-use nonces per credential)
  and `sessions` (`token_hash` is the 32-byte SHA-256 at rest, unique).
  `gate.rp_configured` is immutable per org and refused once a person or
  credential exists; `credential.enrolled` stores algorithm, SPKI P-256 DER,
  AAGUID, backup-eligible flag, person link and `usable_after` fixed at
  enrollment; revocation is honored immediately; assertions carry the accepted
  sign counter; counter regressions are recorded without changing the counter,
  inserting a nonce or auto-revoking; sessions store only the token hash.
  Projectors enforce these rules on append and on `events.Replay`; the verified
  loaders in `internal/facts` check hash, strict decode, copied columns, writer
  and exact payload and are shared by app and signer. `mc_app` has SELECT/INSERT
  plus the needed UPDATE grants with no DELETE anywhere; `mc_signer` has SELECT
  only on all five tables. No new `events` index: the loaders use the existing
  `(org_id, type, subject)` index from `00002`, and nonce uniqueness is the
  `nonce_uses` primary key. Key projectors run on `mc serve` and `mc worker`;
  `mc signer` is unchanged.
- **Roster and repo identity events (migration `00023_roster_repo_ids.sql`, #236 PR 1, spec [`docs/spec/key-events.md`](spec/key-events.md)):** `person.roles_set`, `person.removed`, `repo.identified` and the v2 `person.added` form (`access_version: 2`, no roles, must be followed by `person.roles_set` in the same transaction) are app-written facts with strict validators/decoders in `internal/facts`. Append-only `person_access(org_id, person_id, seq, previous_seq, proposal_id, authority_permission, authority_seq, access bytea, at)` and `repo_identities(org_id, repo_id, name, seq, at)` are rebuildable projections written by `internal/keys` projectors in the same transaction and on `events.Replay`; `mc_app` has SELECT/INSERT only, `mc_signer` SELECT only and `mc_worker`/`PUBLIC` nothing. `persons` keeps old `roles` untouched, stores empty roles for a v2 person, and gains `removed_seq`/`removed_at` with GitHub id/login unique indexes ignoring removed people; `proposals` checks admit the reserved `person.set_roles`/`person.remove` actions and `authority_changed`/`stale_access` reasons ahead of PR 3 (loaders still accept only the old actions/reasons). `facts.LoadRoster(ctx, tx, org, maxSeq)` replays person events up to a position and cross-checks `persons`/`person_access`; `facts.LoadRepoIndex` replays/cross-checks `repo_identities`; `facts.LatestRepoIdentity` and `LatestRepoIdentityByID` read the latest verified name and ID facts. A tampered projection row fails closed. `repo.identified` is written by ingest/reconciler before the PR snapshot unless the latest verified event for the lowercased name names the ID and the latest verified event for the ID names the lowercased name (`facts.RepoIdentityCurrent`/`LatestRepoIdentityByID`; `Pull.BaseRepo.ID`), so `app`->`web`->`app` writes a fresh `app` event and a new repo reusing the old name gets a new ID; the serve ingest log (`flow.LiveLog`) registers `keys.Projectors()` and `ingest.New` refuses a log with no `repo.identified` projector, and no backfill is needed because no released version wrote the event. A name resolves case-insensitively to the current ID only while that ID's latest name still matches (rename keeps the ID and releases the old name), and an unknown ID matches only "all repos". Proposals may name only already identified repos without a GitHub call. No writer or proposal/API surface creates role events yet; migration Down restores the old shape and refuses if any new roster/repo event or v2 `person.added` exists. The recorded pre-A3 E24 fixture (`internal/facts/testdata/e24/pre_a3_log.json`, S-236-1) proves old logs replay with identical hashes, action digests, decisions and releases.
- **Transient enrollment state (migrations `00016_enrollment.sql` and `00020_enroll_invite_proposal.sql`):** `enroll_invites(org_id, invite_id, token_hash UNIQUE, kind bootstrap|enroll, person_id, approved_github_login, expires_at, created_at, redeemed_at, consumed_at, created_by, proposal_id)` and `enroll_challenges(org_id, challenge_id, invite_id, challenge 32 bytes, expires_at, created_at, consumed_at)` are a named non-projection exception, like `blobs`: they are rebuildable operational state, consumed with UPDATE and never deleted. `proposal_id` is nullable, allowed only for `kind = 'enroll'` (`^prp_[0-9a-f]{32}$`), and covered by unique partial index `(org_id, proposal_id) WHERE proposal_id IS NOT NULL`, so one applied `key.enroll` or `person.add` (with `first_key: true`) proposal authorizes exactly one invite; bootstrap and assertion-authorized invites keep it NULL. `mc_app` has SELECT/INSERT/UPDATE only, no role gets DELETE and `mc_signer` gets nothing (grants unchanged by 00020). Only the SHA-256 invite token hash is stored; the plaintext token exists only in the URL fragment and request body.
- **Release requests and transient idempotency (migrations `00017_release_requests.sql` and `00024_base_ref.sql`):** `release_requests(org_id, release_request_id, decision_id, repo, pr, head_sha, base_sha, base_ref, policy_hash, nonce, expires, created_seq, created_at)` is the rebuildable projection of the app-only `release.requested` fact, written in the same transaction and rebuilt byte for byte by `events.Replay`; `mc_app` has SELECT/INSERT and `mc_signer` has SELECT only. `api_idempotency(org_id, operation, idempotency_key, request_hash, resource_id, created_at)` is a named non-projection operational exception, like `blobs` and enrollment invites: it records optional `Idempotency-Key` replays and conflicts for release request create/approve, `mc_app` has SELECT/INSERT only, no role gets UPDATE or DELETE, and `mc_signer` gets nothing.
- **Proposal facts and projections (migration `00018_proposals.sql`, spec
  [`docs/spec/proposal-events.md`](spec/proposal-events.md)):**
  `proposal.created`, `proposal.approved`, `proposal.applied` and
  `proposal.superseded` are app-written facts (`mc_app`) the signer does not
  read in v0.1; approvals are recorded for later signer verification per #46
  decision 4. `proposals` stores the canonical signed action bytes, hex
  action hash, base64url digest, base/new policy hash, applies_at,
  expires_at, created_seq/at, status (`pending|approved|applied|superseded`;
  `expired` is derived from the policy clock), quorum_required,
  proposer_person_id, optional idempotency_key (unique partial index), and
  applied/superseded columns; `proposal_approvals` stores each verified
  approval (`person_id`, `credential_id`, digest, signed_at, seq; unique per
  proposal and credential). `mc_app` has SELECT/INSERT/UPDATE on `proposals`
  and SELECT/INSERT on `proposal_approvals`; no role gets DELETE, and
  `mc_signer` and `PUBLIC` get nothing. Proposal projectors run in `mc serve`
  and `mc worker` and `events.Replay` rebuilds both tables byte for byte.
  `proposal.created` carries the full new policy for `policy.change` but the
  signed action and digest cover only its hash plus action/org/base hash,
  applies_at, nonce, expires and type fields; the digest and display are
  always recomputed from the stored event; the verified loader also enforces
  `applies_at = created_at + base.governance.change_delay_seconds`,
  `expires = created_at + 24h`, and that a signed `person.add`
  `first_key: true` (strict JSON true only, refused false/other actions,
  omitted when false so old digests are unchanged) has a base policy whose
  `governance.person_add_rounds` is 1 (omitted default); `first_key` is
  server-set only on create, never a request field, and old `person.add`
  events without it never gain invite rights. Effective governance admins come from `facts.LoadRoster` replay of verified
  `person.added`, `person.roles_set` and `person.removed` facts (hash, copied
  columns, writer, strict payload, sequence checks) cross-checked against the
  `persons` and `person_access` projection rows at or before the proposal's
  `created_seq`, so tampered facts fail closed and replay is deterministic
  and old logs keep today's admins; a new policy's
  `governance.admins` must resolve to verified admin people at create and
  apply. Policy hashes may be reinstalled for operational rollback
  (A→B→A): create refuses only the current policy hash (`409 invalid_state`),
  apply appends a new `policy.version` event with the same hash and a new seq,
  and the `policy_versions` projection is keyed by `(org_id, policy_hash,
  seq)` (migration `00021_policy_versions_seq.sql`); an unresolvable new
  governance admin remains a `precondition` supersede. Latest-decision reads
  (`getPR`/`listPRs`/explain/release checks) rank a decision by the later of
  `opened_seq` and the newest `policy.version` seq for its policy hash, so the
  existing decision under a reinstalled hash becomes current again without
  re-opening the same decision key; its old releases/approvals under that
  policy hash verify and revive while they are unexpired, and are safely
  refused while another policy is current. Applied `person.add` facts must
  carry exactly the signed action's
  roles; the signed `github_login` is also the approved login for a
  `first_key` invite and for later unlinked `key.enroll` invites (re-derived
  through `proposals.ApprovedLogin`, which finds the proposal from verified
  `proposal.applied` facts and re-verifies only it with `LoadVerified`), and
  `person.add` create/apply duplicate checks cover linked people and waiting
  approved logins ignoring case (`proposals.LoginTaken`, which checks applied
  proposals only for still-unlinked people and re-verifies only a matching
  login; create `409 conflict`, apply `precondition`). The
  created person stays unlinked until a separate OAuth `person.github_linked`.
  Applying a proposal commits its effect
  (`policy.version`, `person.added`, `credential.revoked`, or nothing for
  `key.enroll`), `proposal.applied` and any stale-base supersedes in one
  transaction under the org head lock.
- **Projections** are ordinary tables written by projectors inside the append
  transaction; a projector failure rolls the whole append back. A test replays
  the log through the same verifying reader into empty tables and compares,
  proving every table can be rebuilt from events. `api_token` is a projection
  of `api_token.issued` and `api_token.revoked`; the SHA-256 token hash is in
  the event body and the plaintext token never is. The token facts' actor is
  `host-cli` (from `mc token`) or `apitest` (tests).
- **Blobs:** `blobs(org_id, digest, size, data, created_at)` is
  insert-only content-addressed storage, keyed by `(org_id, digest)` where
  `digest` is the 32-byte SHA-256 of `data`. A `BEFORE INSERT` trigger refuses
  a mismatched digest/size or a row over 16 MiB, and `ENABLE ALWAYS` triggers
  refuse UPDATE, DELETE and TRUNCATE even for the owner; `mc_app` has SELECT,
  INSERT, `mc_signer` has SELECT, public nothing. `internal/blob.Store` is the
  interface (Postgres in `pgblob` now, S3 later); `Get` re-hashes and fails
  closed on a mismatch. `blobs` is not a projection: it cannot be rebuilt from
  events, and events refer to it by digest; manifest blobs pin the input hash.
- **`org_id` on every row** from day one. v0.1 runs one org per install; the
  managed tier needs the column. Goose's own `goose_db_version` bookkeeping
  table and River's tables (`river_job`, `river_migration`, `river_queue`,
  `river_leader`, `river_notification`) are the two named exceptions without
  `org_id`; every job's args carry the org. River's schema is committed as
  goose migrations (`00006`–`00013`) and checked by a drift test.
- **"Never rerolls" is in the schema:** a unique index on
  `decisions(org_id, repo, head_sha, base_sha, base_ref, policy_hash)`
  (migration `00024_base_ref.sql`; pre-#187 rows keep `base_ref = ''`). The
  decision id is `sha256(JCS({org, repo, head, base, base_ref, policy_hash}))`
  with `base_ref` omitted when empty so old ids verify, and the policy hash
  is `sha256(JCS(policy))`, both computed by `engine`; the index columns are
  the decision id's inputs. `runs`, `verdicts` and `decision.recorded` are
  likewise unique per decision/check.
- **Flow projections** (migration `00005_flow_projections.sql`, all rebuildable
  from events): `policy_versions(org_id, policy_hash, seq, body)` primary key
  `(org_id, policy_hash, seq)` from migration `00021_policy_versions_seq.sql`
  so a reinstalled historical policy hash (A→B→A) keeps one row per event seq;
  `decisions` (key columns including `base_ref`, class, snapshot_seq,
  input_hash, opened_seq, outcome, complete, valid, recorded_seq), `runs` (input hash, check, attempts,
  outcome, error, provider, model, output digest, cost, tokens, latency, seq)
  and `verdicts(org_id, decision_id, check_id, kind, run_id, at, seq)` with
  unique `(org_id, decision_id, check_id)`. `mc_app` has SELECT/INSERT (plus
  UPDATE on `decisions` only); `mc_signer` has SELECT on all four; `mc_worker`
  has SELECT/INSERT on `runs` and `verdicts` and SELECT only on `decisions`
  (locking through `mc_lock_decision`), with nothing on `policy_versions`.
  Additive migration `00014_decisions_pr_index.sql` adds
  `decisions(org_id, repo, pr, opened_seq DESC)` for the PR read endpoints.

| Entity | What it holds |
| --- | --- |
| person | GitHub login and id, roles |
| credential | WebAuthn public key, AAGUID, backup-eligible flag, sign counter, enrolled and usable-after times |
| api_token | hashed token, scope (`read` or `propose`), owner, expiry |
| policy_version | checks, weights, thresholds, change classes, clocks, protected branches, paths, gated repos; immutable, named by its content hash |
| proposal | a settings change, its approvals (key signatures) and the time it applies |
| run | one check on one input: input hash, check, attempts, outcome, error, provider/model (empty for rules), raw output blob digest, cost, tokens, latency |
| verdict | pass, deny, grey or error, with findings tied to diff lines |
| decision | the combined outcome for (org, repo, head, base, base branch, policy), unique per key; recorded once when complete or held |
| release | key signatures releasing one decision for one commit |
| alert_endpoint, delivery | where alerts go and each signed delivery |
| secret | a runtime secret, encrypted to the one service that uses it |
| blob | content-addressed bytes in `blobs` (SHA-256 checked in the database, insert-only); Postgres in v0.1, S3 later behind `blob.Store` |

## API and MCP

The API is the product: the UI, the CLI and the MCP server are all its clients,
and agents can do everything except the act that needs a key.

- **REST under `/v1`**, defined by the OpenAPI spec. Errors are problem+json
  with stable codes an agent can act on; writes take idempotency keys; lists
  page by cursor.
- **Live updates:** `GET /v1/events?after=<seq>` streams the event log over
  SSE.
- **Two credentials.** A browser session, created by a WebAuthn sign-in.
  Scoped API tokens for the CLI and agents: `read`, or `read` + `propose`. No
  token can release, approve, enroll a key or change a setting.
- **Two phases for anything that needs keys.** A call creates a proposal or a
  release request and returns the exact text to be signed and an
  `approve_url`. A person opens it, reads, and touches their key.
- **MCP** over streamable HTTP at `/mcp`, and `mc mcp` as a stdio bridge.
  Tools: `list_prs`, `get_decision`, `explain_hold`, `run_doctor`,
  `list_events`, `get_policy`, `propose_change`. Outputs are small by default,
  with a flag for detail.
- **The enforce plan** (the generated `gh api` commands) is a `read`-scope API
  operation the CLI calls. There is no new MCP tool in v0.1: agents get the
  protection review through `run_doctor`, and the commands are person-only,
  like bypass-list fixes.
- **One door, tested.** MCP tools call the same service layer as the API
  handlers. A test fails if any tool lacks a matching API operation or skips
  its authorization check.
- **Built in #201 PR 2 (refs #201, no closing keyword; spec in [`docs/spec/api.md`](spec/api.md)):**
  `GET /v1/people` (`listPeople`, read bearer or session, `gate.read`,
  `Cache-Control: no-store`) returns `PersonList = {items: [PersonEntry]}`
  ordered by `person_id`: `PersonEntry = {person_id, roles, added_at,
  github_login, github_id|null, link_status: linked|awaiting_link,
  linked_at|null, added_by_proposal_id|null, open_invite_expires_at|null}`.
  `roles` is a list of role IDs (today `admin` and `member`; future roles add
  without breaking it). `github_login` is the linked login or the approved
  login from the applied `person.add` while awaiting link (`""` when unknown,
  for example the first admin before linking); `github_id` and `linked_at`
  are null until linked; `added_by_proposal_id` is set only while awaiting
  link (the applied `person.add`, re-verified through
  `proposals.ApprovedPersonAddLogins` batch verification against a shared
  `facts.LoadRosterHistory` roster cache and the corrected event-derived
  applied-proposal lookup) and null once linked or when added without a
  proposal; `open_invite_expires_at` is the latest expiry of the person's
  unconsumed, unexpired enrollment invite (new sqlc query; never the token,
  URL or hash; the invite projection has no events behind it, documented as
  trusted in `docs/spec/api.md`). `roles` lists access grants without
  `ends_at`/repo-scope filtering (documented pending #236). Key counts stay
  out (`listKeys` owns key health) and no MCP tool is added.
  `Service.ListPeople` cross-checks every `persons`/`person_access` row
  against verified roster, link and proposal facts in one `REPEATABLE READ,
  READ ONLY` transaction, loading applied proposals once per request; any
  missing, mismatched or tampered fact or proposal row (status, action type,
  applied/superseded columns) is `500 chain_invalid` with no partial list,
  and no events are appended. `internal/authz` registers `listPeople` as
  `gate.read`; contract and access-matrix tests cover 30 operations (30
  backed, 0 stubs, including #259 V6a's `getSetupStatus` and
  `inspectEnrollInvite`). For the first admin, `open_invite_expires_at` is the
  expiry of the current setup code only; the code, its link, hash, invite id
  and the login it is bound to are never returned.
- **Built in #231 PR 1 (spec in [`docs/spec/api.md`](spec/api.md) and
  [`docs/spec/mcp.md`](spec/mcp.md)):** `internal/authz` defines the fixed ten
  permissions (`gate.read`, `code.read`, `audit.read`, `release.request`,
  `policy.propose`, `settings.propose`, `people.propose`, `people.invite`,
  `backtest.read`, `backtest.run`), the seven built-in roles (`admin`,
  `maintainer`, `member`, `host_manager`, `people_manager`,
  `backtest_runner`, `viewer`) and the registry mapping every `/v1`
  operation, MCP tool and proposal action to a permission (unknown/empty
  fail closed; tests fail if an operation lacks a permission or a permission
  guards nothing; the role table is a golden test). PR 1 does not enforce the
  new roles differently: today's `admin` and `member` sessions keep today's
  exact rights for reads, proposals and release requests, tokens keep
  `read`/`propose`, and MCP behavior is unchanged; until PR 3,
  `backtest.read` is any signed-in person and `backtest.run` /
  `settings.propose` require an effective admin as #200 planned. `Operation`
  gains `Permission`; sessions carry verified `Roles`; `authorize` and
  `revalidate` take a permission instead of a scope; `createProposal` picks
  the permission from the action type; and one shared
  `api.Service.RequirePermission` (transaction-scoped `requirePermission`)
  checks both tokens and sessions for the API, MCP and future backtest/settings
  callers. The full operation × role × credential HTTP/MCP access matrix is
  pinned by `internal/api/httpapi/s231_test.go`. No new events, migration,
  OpenAPI/UI shape change, dependency or bypass.
- **Built in #163 (spec in [`docs/spec/mcp.md`](spec/mcp.md)):** the
  streamable HTTP `/mcp` endpoint (mounted ahead of the UI in `mc serve`;
  `/v1` unchanged) and the `mc mcp` stdio bridge. `/mcp` is stateless with
  JSON responses, bearer-only (`Authorization: Bearer mct_…`), revalidated
  through `api.Authenticator` and `api.Service.RequirePermission` on every request
  (401 + `WWW-Authenticate: Bearer` for missing/malformed/unknown/expired/
  revoked tokens; `400` for a session cookie; any `Origin` must be exactly the
  org's verified `gate.rp_configured` origin or 403), never accepts a browser
  session cookie, refuses batch arrays, caps a request at 1 MiB and exposes no
  release, approve, enroll, key or settings tool. The core tools map
  one-to-one to existing `/v1` operations and `api.Service` methods:
  `list_prs` (`listPRs`, read), `get_decision` (`getDecision`, read),
  `list_events` (`streamEvents` JSON page / `ListEvents`, read; never SSE),
  `get_policy` (`getPolicy`, read) and `propose_change` (`createProposal`,
  propose). Outputs are small by default with `detail: true` returning the
  full verified API payload, bounded at 1 MiB; untrusted strings are returned
  only as JSON data with static descriptions noting data is never
  instructions; errors carry the stable codes (`unauthenticated`,
  `insufficient_scope`, `invalid_parameter`, `invalid_cursor`, `not_found`,
  `chain_invalid`, `conflict`, `invalid_state`) and `chain_invalid` fails
  closed. `mc mcp` connects stdin/stdout MCP to `MC_API_URL/mcp` using only
  `MC_API_URL` and `MC_API_TOKEN` from the environment (never argv, stdin,
  logs or output; a scoped API token is not a SOPS/age key, so this client env
  input is allowed and `SOPS_AGE_KEY` is never read), HTTPS or loopback HTTP,
  no redirects or environment proxy, bounded timeouts, sanitized exit 2 config
  errors and no DB or key access. Its local stdio server keeps the mirrored
  tool list static (tools capability without `list_changed`), so the SDK
  schedules no delayed `tools/list_changed` notification that could race a
  clean stdin close.
  `explain_hold` and `run_doctor` with their additive API operations
  (`explainHold`, `runDoctor`) were built in #164.
- **Built in #195 PR2 (refs #195, no closing keyword for #195; spec in
  [`docs/spec/api.md`](spec/api.md)):** the proposal read surface now computes
  the plain-language policy diff via `internal/policydiff` (`Classify` for
  `effect` on every action type; `Compare` for `policy_diff` only on
  `policy.change`) and adds the read-only `getProposalPolicy`
  (`GET /v1/proposals/{proposal_id}/policy`, read bearer or session) returning
  the verified full `{base_policy_hash, policy_hash, base, proposed}`
  `PolicyDocument`s tied to the signed proposal, never the latest policy.
  `Proposal` gains required `effect = {kind, egress, waits, delay_seconds}`
  and optional `policy_diff = {base_policy_hash, policy_hash, changes[],
  total_changes, omitted{loosening,tightening,neutral}}`; `ProposalSummary`
  gains `effect`. `effect.waits` and `delay_seconds` come from signed
  `applies_at - created_at` (not `policydiff.Result.Waits`), so there is no
  waiting by default and stored proposals stay truthful. `policy_diff` is
  risk-ordered (loosening+egress, loosening, other egress, tightening,
  neutral, then path), bounded to 200 changes and 64 KiB of encoded changes
  JSON with the lower-risk tail dropped first and counted in `omitted`
  (loosening dropped last), 1 KiB per value, 256 B paths and 512 B summaries;
  `policydiff` values ASCII-escape control, HTML, direction and lookalike
  characters, including list elements (`listStr`, unknown-field scalars and
  keys), so hosts, prompts, approvers, admins and paths cannot visually
  disguise themselves; added/removed checks and gained/lost `llm` blocks emit
  per-field `checks.<id>.class_weights.*`, `checks.<id>.llm.*` and
  `checks.<id>.rule.*` records so class weights, prompts and rules cannot hide
  behind a new check. No
  change to `display`, digest, signed actions, events, tables or migrations;
  the signer is untouched. OpenAPI, generated Go `apigen` and TypeScript
  `schema.d.ts` add `PolicyEffect`, `ProposalEffect`, `PolicyDiffChange`,
  `PolicyDiffOmitted`, `ProposalPolicyDiff`, `ProposalPolicy` and the new
  operation (30 operations, 30 backed, 0 stubs after #259 V6a added `getSetupStatus` and
  `inspectEnrollInvite` and #201 PR 2 added `listPeople`). MCP `propose_change` returns
  the new fields and its small fallback keeps `effect` and omits
  `policy_diff`. The approval screen adds "What changes" (default wording
  "May loosen the gate: N changes in all. Applies as soon as enough admins
  approve."; closing wording for applied/expired/superseded proposals; group
  headings May loosen the gate/Sends code or keys somewhere new/Tightens the
  gate/Other changes, loosening and egress callouts), "Full text" old/new
  prompts, rule fields and shortened values from `getProposalPolicy` (derived
  `checks.<id>.rule.protected_paths` resolved from rule classes and
  `class_paths`, unresolved shortened paths fall back to both full policies,
  rule changes and any omitted change show both full policies, hidden/direction
  characters warned in values and full policies), and a red loosening callout
  directly above Approve (also for loosening `person.add` admin grants);
  Approve is never disabled for riskiness, only while the text to approve is
  missing (diff failed to load, or a changed prompt or rule check, a shortened
  value, or any change omitted by the diff cap needs full policy text that has
  not loaded) with a Retry button; the
  `/policy` proposals table adds an Effect column and
  `formatChangeDelay(undefined)` stays "Default (0s / no delay)". No new npm
  dependencies, router, state library or UI kit; all strings render as React
  text nodes.
- **Built in #23 (spec in [`docs/spec/api.md`](spec/api.md)):** `GET
  /v1/events?after=<seq>` streams verified `EventRecord` messages over SSE;
  `Last-Event-ID` wins over `after`; each message carries `id: <seq>` and one
  `data:` line with the decoded envelope plus `prev_hash`/`hash`; keepalive
  comments every 15s; polling (1s default) instead of `LISTEN/NOTIFY` so the
  event-log trigger is untouched; every poll re-checks the token; expiry or
  revocation ends the stream with a terminal `event: error` (`unauthenticated`),
  and a row failing chain verification ends it with `chain_invalid` and is
  never sent; at most 64 concurrent streams. Bearer tokens are `mct_` plus
  base64url of 32 random bytes, strict-parsed before lookup, stored only as
  SHA-256 in `api_tokens`, scoped `read` or `propose` (propose includes read;
  no token can release, approve, enroll or change settings), and bound to one
  org. Errors are problem+json with stable `code` values: `unauthenticated`,
  `insufficient_scope`, `invalid_parameter`, `invalid_cursor`, `not_found`,
  `method_not_allowed`, `not_acceptable`, `too_many_streams`, `internal`,
  `chain_invalid`. Every service method takes a `Principal`; tests check
  per-operation scopes against the spec and generated interface and reflect
  every exported service method.
- **Per-base fields and UI (#187 PR2):** `DecisionSummary`, `Decision`,
  `PRSnapshotSummary` and `ReleaseAction` add required `base_ref`; the
  release display text and signed action include `base_ref`; superseded and
  current checks compare `base_ref`. PRs, Holds, PR detail and release
  confirmation show the base branch, the per-base GitHub check name
  `merge-checkers/<branch>` and the short base commit hash under it in smaller
  text; MCP `list_prs`/`get_decision` small outputs include `base_ref`.
- **Built in #36 (spec in [`docs/spec/api.md`](spec/api.md)):** host-only
  `mc token create|revoke|list` issues, revokes and lists scoped tokens
  through the real event log and `api.TokenProjector`, connecting directly to
  Postgres as `mc_app` and refusing any other role or a password in the DSN;
  the token is printed once on stdout and only its SHA-256 hash is stored
  (actor `host-cli`). There is no token path in OpenAPI, HTTP, MCP or UI;
  `internal/tokenadmin` is imported only by `cmd/mc` and
  `internal/api/apitest` (repotest-checked), and `cmd/mc` still never links
  `apitest`. `GET /v1/prs` (`listPRs`) lists one item per PR with a decision
  using its latest decision, newest first, with opaque base64url
  `prs.v1.<opened_seq>` cursor paging and `repo`/`status` filters;
  `GET /v1/prs/{owner}/{repo}/{number}` (`getPR`) returns the latest verified
  snapshot/input, the `current` flag, the latest decision and the 20 newest
  decision summaries; `GET /v1/decisions/{decision_id}` (`getDecision`)
  returns the decision with verdict/run joins, verified `passes`/`reasons`
  from `decision.recorded` and verified `settlement` from `signer.settled`.
  `GET /v1/events` keeps SSE as the default and adds a JSON page form when
  `Accept: application/json` is negotiated explicitly (with `limit` 1–500 and
  no stream slot). All four operations are `GET` and require `read`; every
  service method revalidates the token in one `REPEATABLE READ, READ ONLY`
  transaction and fails closed with `500 chain_invalid` on any unverified
  fact. No new event types or write paths were added; additive migration
  `00014` indexes `decisions(org_id, repo, pr, opened_seq DESC)`.
- **Built in #51:** `httpapi.Server.Handler` keeps `/v1/` on the existing
  bearer-auth API mux and sends every other non-webhook path to
  `internal/webui`, which serves the embedded SPA from the `go:embed`
  directory (static assets, index, and SPA fallback for extension-less client
  routes; traversal, directory listings and unknown assets are refused). When
  the real `index.html` is absent (a clean checkout embeds only the committed
  placeholder) it returns an RFC 9457 `application/problem+json` with stable
  code `ui_not_built` and status 503, `Cache-Control: no-store`, no HTML; this
  is a UI response, not a `/v1` operation, so it does not widen the OpenAPI
  error-code enum. Every UI response carries
  `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`,
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`; `/v1`
  responses keep their existing behavior. `mc serve` keeps `/webhooks/github`
  ahead of the UI fallback in its root mux, and `httpapi.Options.UIFS` lets
  tests inject a deterministic filesystem.
- **Built in #47 (spec in [`docs/spec/api.md`](spec/api.md)):** the full M2
  `/v1` contract landed in one PR: 22 operations (the 4 backed reads plus 18
  declared sign-in/session, enrollment, key, release request and proposal
  operations) with `bearer` (`mct_`, read/propose) and `session` (cookie
  `__Host-mc_session`: `Secure; HttpOnly; SameSite=Strict; Path=/`, no
  `Domain`, hash at rest; browser writes need exact `Origin` and
  `http.CrossOriginProtection` #55; cookie and bearer are mutually exclusive)
  security declarations; `x-mc-fresh-assertion: true` on
  `approveReleaseRequest` and `approveProposal` whose body is only the
  WebAuthn assertion over the server-computed digest; per-operation
  `x-mc-error-codes` over an extended `Problem.code` enum adding `forbidden`,
  `invalid_state`, `conflict` and `not_implemented`; optional
  `Idempotency-Key` on every non-GET operation. `internal/api.LookupOperation`
  holds the credential table (no bearer on approve, revoke, enroll, session or
  other privileged operations; bearer reaches only reads and the two propose
  starts), and `Server.Auth` refuses a valid bearer on any operation that does
  not declare bearer with `403 insufficient_scope`. The 18 new handlers return
  `501 not_implemented` problem+json with `Cache-Control: no-store` after the
  credential gate and parameter checks, touching no state, keys or events;
  path-only `405`/`Allow` fallbacks are generated from the table. Generated Go
  (`internal/api/apigen/apigen.gen.go`) and TypeScript
  (`web/src/api/schema.d.ts`) files were regenerated once so later M2 PRs
  implement handlers without contract collisions; no migrations, events,
  service methods or runtime behavior beyond the stubs were added.
- **Built in #54 (spec in [`docs/spec/api.md`](spec/api.md)):** first-key bootstrap and enrollment. The four public #47 operations are implemented: `beginEnrollGitHubLink` (`POST /v1/enroll/github/start`), `finishEnrollGitHubLink` (`POST /v1/enroll/github/finish`), `redeemEnrollInvite` (`POST /v1/enroll/redeem`) and `finishEnroll` (`POST /v1/enroll/register`); `createEnrollInvite` stays `501` for a later task. Invite tokens are body-only (`^[A-Za-z0-9_-]{43}$`), unknown/expired/consumed tokens are `401 unauthenticated`, identity or coordinate mismatches are `403 forbidden`, duplicate/used challenge or credential is `409 conflict`, malformed bodies/fields are `400 invalid_parameter`, and every response is `Cache-Control: no-store`. Begin sets the sealed `__Host-mc_oauth` cookie; finish checks cookie, state, expiry, PKCE exchange, `GET /user` and approved-person match and clears the cookie. Redeem returns a fresh `chl_` + 32-byte challenge (10m expiry) and flat `WebAuthnCreationOptions` from `gate_rp`. Finish verifies with go-webauthn, consumes invite and challenge atomically, appends `credential.enrolled`, enforces first-key zero delay / policy delay on later keys, and seeds the first policy for bootstrap. `internal/engine.Policy` gains an optional `governance` block (`admins`, `admin_quorum`, `enrollment_delay_seconds`, `change_delay_seconds`, later `person_add_rounds`) matching `PolicyDocument`, with pointers for numeric fields to distinguish omitted from explicit 0; omitted governance keeps existing policy bytes and hashes unchanged, validation requires sorted unique `per_…` admins, quorum 0 or 1..admins, delays 0..30 days, and `Policy.EnrollmentDelay()` returns 24h when omitted and explicit 0 when set. Enrollment approval assertions use the shared `internal/keys.VerifyAndRecordAssertion` helper also used by sign-in. No OpenAPI path/schema changes (only `not_implemented` removed from the four backed operations' error-code lists), no new event types or signer changes.
- **Built in #55 (spec in [`docs/spec/api.md`](spec/api.md)):** discoverable
  WebAuthn sign-in and browser sessions. `beginSignIn` loads the install's
  single verified `gate.rp_configured` (no/multiple orgs fail closed `500
  internal`), issues a canonical 32-byte challenge in a bounded in-process
  single-use store (5m default TTL, max 1024, expired pruned; no table or
  migration) and returns request options with no `allow_credential_ids`.
  `finishSignIn` decodes the assertion body strictly (canonical unpadded
  base64url fields; malformed body/fields `400 invalid_parameter`), parses the
  challenge from `client_data_json` with the shared strict parser, burns the
  challenge on the first attempt, verifies with `webauthn.VerifyAssertion`
  against the credential's verified state and refuses unknown/ambiguous
  credentials, revoked credentials and verifier failures `401`. Sign-in does
  not apply `usable_after` or release backup/AAGUID policy; a counter
  regression is recorded as `credential.counter_regression` and refused
  without changing the counter, nonce uses or sessions. Success appends
  `credential.asserted` and `session.started` atomically under the org head
  lock and sets the `__Host-mc_session` cookie (`mcs_` + base64url of 32
  random bytes, only `sha256(token)` at rest, `Secure; HttpOnly;
  SameSite=Strict; Path=/`, no `Domain`, `Max-Age` from an absolute 12h expiry,
  test-injectable clock/TTL in server options). `getSession`/`endSession`
  revalidate from verified session facts and `endSession` appends
  `session.ended` and clears the cookie (`Max-Age=0`, `204`). Every request
  and SSE poll revalidates the session (active, unexpired, person exists,
  credential unrevoked; unverified facts fail closed); ended/expired/revoked
  sessions are `401`. `Principal` is kind-aware (`bearer` vs `session`, zero/
  incomplete/mixed refused); `api.Service` keeps taking a `Principal` with
  session accepted for reads/propose-starts and `GetSession`/`EndSession`
  session-only; `finishSignIn`/`beginSignIn` live on `api.SignInService`.
  Auth rejects both cookie and bearer `400 invalid_parameter` (also malformed
  or duplicate cookies), ignores session cookies on public operations, and
  enforces `http.CrossOriginProtection` plus an exact Origin equal to the
  verified `gate.rp_configured` origin on session-authenticated writes
  (`403 forbidden`, no state change); bearer and public writes need no Origin.
  The 4 operations are backed (8 of 22 total at #55, 12 of 22 after #54); the
  remaining 10 M2 operations stay `501 not_implemented` after the real
  credential/CSRF gate. Credential
  table helpers and one-door tests cover every operation and every exported
  `Service`/`SignInService` method; no schema, event or OpenAPI path/schema
  changes.

- **Built in #58 (spec in [`docs/spec/api.md`](spec/api.md) and
  [`docs/spec/proposal-events.md`](spec/proposal-events.md)):** the four
  proposal operations are backed (#58): `createProposal`, `listProposals`,
  `getProposal`, `approveProposal`; at #58, 19 of 22 M2 operations were
  backed and the remaining 3 (`createEnrollInvite`, `listKeys`, `revokeKey`)
  stayed `501` (#59 later backs `listKeys`).
  Request actions are `{type: policy.change|person.add|key.enroll|key.revoke,
  ...}` only; the server computes `org`, base policy hash, `applies_at`
  (created_at + base policy `governance.change_delay_seconds`), `expires_at`
  (created_at + 24h), nonce, digest (`sha256(JCS(action))` as 43-char
  base64url), defensive plain-text display and `/proposals/{proposal_id}`
  approve_url. Responses return the exact signed action (including `action`
  and server fields, `policy_hash` for `policy.change`, never the full
  policy). Open duplicates return `200`; stale/expired same-action rows are
  superseded; optional `Idempotency-Key` is stored on `proposal.created`
  (unique partial index; same key/different action `409 conflict`). Lists use
  newest-first `proposals.v1.<seq>` cursors and a status filter including
  derived `expired`; every read verifies facts and fails closed
  `500 chain_invalid`. Approve requires a browser session and fresh
  assertion whose credential equals the session credential, verified over
  the server-computed digest via `keys.VerifyAndRecordAssertion` (purpose
  `proposal`, action proposal id, nonce action nonce); admin membership,
  base policy quorum, synced-passkey/AAGUID/usable_after rules apply through
  the shared pure `proposals.CheckApprover` (the starter counts like any
  other effective admin; `release.allow_initiators` affects releases only),
  stale base is `409 invalid_state` with no events, replay is
  `409 conflict`, and counter regression is recorded and refused. Quorum is
  the base policy's effective admin quorum (distinct people; two keys of one
  person count once; the person who started a proposal counts towards it, so
  a team that wants two people sets `admin_quorum` to 2). One approval appends one `credential.asserted` and one
  `proposal.approved` atomically; when quorum is met and `now >= applies_at`
  it applies the effect (`policy.version`, `person.added`,
  `credential.revoked`, or marker only for `key.enroll`) plus
  `proposal.applied` and supersedes other open proposals on a new policy in
  the same transaction, otherwise the periodic River `proposals.sweep` job
  (serve, every minute, unique by args among pending jobs) applies due
  proposals and supersedes stale-base ones idempotently; each swept proposal
  is isolated in a savepoint so one failing row rolls back only itself and
  later rows and orgs still apply while the joined errors are returned. In M2
  every change waits for `change_delay_seconds` (0/omitted = no delay);
  the pure `internal/policydiff` classifier (#203, #195 PR1) now backs the
  proposal `effect`/`policy_diff` responses and approval screen (#195 PR2),
  while the configurable optional waiting period remains #195 PR3; cancel and
  alerts remain deferred (alerts #165-#169; loosening timelock #195/#168).
  No UI screens (#59), no signer changes, no release changes (#56).
- **Built in #61 (spec in [`docs/spec/mds3-attestation.md`](spec/mds3-attestation.md)):**
  offline FIDO MDS3 verification and the AAGUID allowlist enrollment gate.
  The app-only, stdlib-only `internal/mds3` package verifies the unmodified
  operator-bundled BLOB at the new non-secret setting
  `MC_MDS3_METADATA` against pinned GlobalSign Root R46 (strict compact JWS
  with ES256/RS256 only, x5c chain, duplicate-free JSON, `legalHeader`/`no`/
  `nextUpdate` strictly after the verification clock, lowercase 32-hex
  AAGUID entries with matching metadataStatement AAGUIDs; non-AAGUID U2F/UAF
  entries are ignored when indexing and an empty parsed
  `attestationRootCertificates` array stays a known entry whose direct
  attestation fails closed with `ErrAttestationChain`; no `net/http`, no
  download/refresh and no committed FIDO metadata), checks latest entry
  status refusals (`REVOKED`/`RETIRED`/compromise/`USER_VERIFICATION_BYPASS`/
  unknown/missing fail closed; mixed dated/undated status reports are
  malformed), and verifies packed x5c direct attestation (signature over
  `authData ‖ sha256(clientDataJSON)`, non-CA valid leaf with
  digitalSignature usage, optional non-critical AAGUID extension matching
  authData, chain through x5c intermediates to the entry's
  `attestationRootCertificates` at the clock, never system roots) with
  distinct refusal sentinels. `WebAuthnCreationOptions.attestation` gains the
  additive policy-gated `direct` enum value (`redeemEnrollInvite` returns
  `direct` iff the latest verified policy has a non-empty `release.aaguids`,
  otherwise `none`); `finishEnroll` refuses unlisted AAGUIDs, requires valid
  metadata/status/direct attestation for allowlisted AAGUIDs known in MDS3,
  lets explicitly allowlisted unknown AAGUIDs pass per decision 9, fails
  closed on missing/tampered/expired metadata with a non-empty allowlist and
  needs no metadata for an empty allowlist; every refusal is `403 forbidden`,
  writes no events and leaves invite/challenge unconsumed. Settings and
  `mc dev` pass `MC_MDS3_METADATA` to serve; `cmd/mc` wires
  `mds3.NewVerifier(MC_MDS3_METADATA, PinnedRoots())`; no event payload,
  signer or engine changes; `api-gen`/`web-api-gen` and `docs/spec/api.md`
  regenerated/updated; S-61-1/S-61-2 tests in `internal/mds3`,
  `internal/enroll`, `internal/api/httpapi` and `internal/webauthn/webauthntest`
  use synthetic fixtures and injected roots only.

- **Built in #59, PR 1 (spec in [`docs/spec/api.md`](spec/api.md)):** the
  keys UI foundation and `listKeys`. `GET /v1/keys` (`listKeys`) is backed for
  read bearer and session principals: inside one `REPEATABLE READ, READ ONLY`
  transaction after credential revalidation it loads the org's `credentials`
  projection rows, verifies each credential's `credential.enrolled` /
  `credential.revoked` facts and its person facts (including the GitHub link)
  through `internal/facts`, cross-checks every projection field and the
  enrolled/revoked sequence numbers and timestamps, and checks that the
  projection set matches the org's `credential.enrolled` event subjects. It
  returns `CredentialSummary` items (`algorithm: ES256`, `aaguid`,
  `backup_eligible`, `sign_count`, `enrolled_at`, `usable_after`, `status:
  active|revoked`, `revoked_at`, person summary); any missing, mismatched or
  tampered row or fact fails closed `500 chain_invalid` with no partial list.
  `x-mc-error-codes` drops `not_implemented` and adds `chain_invalid`;
  `revokeKey` and `createEnrollInvite` remain `501` stubs, so at PR 1 20 of 22
  M2 operations were backed. No new paths, schemas, events, tables or
  migrations. The UI foundation, sign-in, enroll and My keys screens, typed
  client, WebAuthn wrapper, text-only rendering and test hooks land in `web/`
  with no new npm dependencies, router, state library or UI kit and the CSP
  unchanged; no release or proposal screens in PR 1 (#59 PRs 2 and 3).

- **Built in #59, PR 2 (spec in [`docs/spec/api.md`](spec/api.md)):** the
  release UI and additive read-only `getPRContent`. `GET
  /v1/prs/{owner}/{repo}/{number}/content` (`getPRContent`, read bearer or
  session) verifies the latest PR input and returns its untrusted title/body
  text, diff state/text and the latest decision's check run output/findings
  inside one `REPEATABLE READ, READ ONLY` transaction after credential
  revalidation. The manifest blob is fetched by `input_hash` with digest/size
  verification and strictly decoded (canonical JCS, exact fields/types) by
  `internal/prinput`, the manifest reader extracted from ingest and reused by
  both ingest and the API; it is checked against `pr.input` repo/pr/head/base,
  complete, readable and reasons. The PR-text blob is fetched with digest
  verification and strictly decoded; the diff blob is fetched and its byte
  count checked against the manifest for `ok`/`binary` (with `too_large` and
  `unavailable` carrying no blob); the latest decision projection row is
  cross-checked with its verified `decision.opened` fact and every verified
  `run.recorded` fact is loaded through the new `internal/facts` loader, with
  each check in the decision's checks and each output blob fetched with digest
  verification. Output is bounded (title/body 64 KiB each, diff 1 MiB, run
  output 64 KiB, findings 200 entries) with `*_truncated` flags; invalid UTF-8
  is replaced with U+FFFD for display; path-rule output is strictly decoded
  into typed plain findings, with raw output as the generic fallback. Missing
  PR input is `404 not_found`, malformed parameters `400 invalid_parameter`,
  and any missing, mismatched or tampered fact, projection row, manifest or
  blob is `500 chain_invalid`; responses are `Cache-Control: no-store`. Blob
  storage is wired through `api.Options.Blobs`; `httpapi` defaults it to
  `pgblob` over its pool and `mc serve` passes its existing blob store. No new
  tables, events or migrations; 23 operations, 21 backed, 2 stubs
  (`createEnrollInvite`, `revokeKey`). The release screens land in `web/` with
  no new npm dependencies, router, state library or UI kit and the CSP
  unchanged: Holds (`/holds`, held PRs newest first with cursor Load more and
  empty/loading/problem states; `/` redirects to `/holds`), PR detail
  (parallel `getPR` + `getPRContent`, content 404 shown as "No recorded input",
  text-only untrusted title/body/diff, verdict metadata/findings/reasons/
  policy/history, stale warning, release start only for a current, recorded,
  complete and valid held/pending non-passing decision, calling
  `createReleaseRequest` and navigating only to a same-origin known
  `approve_url` or `/release-requests/{id}` fallback, with 409 refresh) and
  release confirmation (exact signed action fields with raw Unix `expires` and
  UTC, digest, plain display text, one-commit note, quorum and approvals with
  "You", fresh WebAuthn assertion approval over the digest with UV required
  and session-credential hint/discoverable fallback, released/waiting state
  updates, 409 refresh, 403 refusal, 401 session gate and two-person quorum).

- **Built in #59, PR 3 (closes #59):** the proposal approval UI at
  `/proposals/{proposal_id}`, the route already emitted as `approve_url` by
  #58. `getProposal` renders the action type, status (pending/approved/
  applied/expired/superseded), the exact signed action fields (`action`, `org`,
  `base_policy_hash`, `applies_at`, `nonce`, `expires` plus the type fields
  `policy_hash` for `policy.change`, `github_login`+`roles`+`first_key` when
  true for `person.add`, `person_id` for `key.enroll` and `credential_id` for
  `key.revoke`) as a
  labelled table and plain JSON `<pre>`, digest in monospace, the server's
  defensive `display` text as plain text in `<pre>` (no policy HTML
  re-rendering), UTC applies/expires/created times, quorum
  (`required_people`, `approved_people`, `satisfied`), approvals with "You"
  for the session person, and the delay note when approved. While pending it
  requests a fresh WebAuthn assertion over the digest bytes with UV required
  (session credential from sign-in as `allowCredentials`, else discoverable),
  posts only `{assertion}` to `approveProposal`, shows the returned updated
  proposal (pending/approved/applied, quorum and approvals) and handles `409
  invalid_state` with refresh, `409 conflict` replay, `403 forbidden` with a
  refusal and hint to sign in with a different key, and the `401` session gate;
  a link signs out on the same route so a different key can sign in. No Go,
  API, OpenAPI, crypto, signer, event or migration changes: 23 operations, 21
  backed, 2 stubs (`createEnrollInvite`, `revokeKey`) are unchanged, and the
  proposal operations were already backed by #58. No new npm dependencies,
  router, state library or UI kit; hostile action/display/approval/problem
  strings are rendered as React text nodes only and the CSP stays unchanged.

- **Built in #125, PR 1 (spec in [`docs/spec/api.md`](spec/api.md)):** the
  additive read-only `GET /v1/policy` (`getPolicy`, read bearer or session,
  no request parameters) returns `PolicyView = {policy: PolicyDocument,
  policy_hash, policy_seq}` from the latest verified `policy.version` event.
  New `facts.LatestPolicyWithSeq` returns the event seq (the existing
  `facts.LatestPolicy` keeps its signature); `Service.GetPolicy` revalidates
  the principal and loads/verifies the row inside one `REPEATABLE READ, READ
  ONLY` transaction. An org with no policy is `404 not_found`, any
  tampered/mismatched fact is `500 chain_invalid`, other failures `500
  internal`; responses are `Cache-Control: no-store`. The schema honesty fix
  makes `PolicyReleaseRule.aaguids` nullable (`type: [array, 'null']`) to
  match stored policy JSON that serializes a nil allowlist as `null`;
  regenerated Go (`apigen`) and TypeScript (`schema.d.ts`) types accept null.
  No new events, tables or migrations. At this PR: 24 operations, 22 backed,
  2 stubs (`createEnrollInvite`, `revokeKey`). The UI adds the protected
  `/policy` read view (nav link, hash/seq, all policy sections with prompts
  and base URLs as plain text, thresholds with effective ranges, defaults for
  omitted governance/release fields, proposals list with cursor Load more
  linking to `/proposals/{id}`, loading/empty/error states, stable testids,
  no new npm dependencies/router/state library/UI kit and CSP unchanged); the
  `/policy/edit` editor and proposal creation are PR 2. S-125-1 (facts, service,
  httpapi and OpenAPI/contract tests) and S-125-2 (Vitest policy view/flows)
  cover this PR.

- **Built in #125, PR 2 (closes #125):** the protected `/policy/edit` editor
  and `policy.change` proposal creation, linked from the `/policy` read view.
  A structured form covers the full policy document: checks (id, mode, weight,
  per-class weights, kind, and LLM prompt/model ref/bounds/rate/spend/fallback),
  model endpoints (ref, provider, model id, base URL, `key_name` only — never a
  secret key value, price, limits, capability), thresholds, class paths, gated
  repos, governance (raw person ids sorted/de-duplicated on submit,
  omitted-vs-explicit-0 quorum and delays) and release rules (required, raw
  approver person ids, allow flags, aaguids and optional request TTL). Client
  validation (`web/src/policy/validate.ts`, `web/src/policy/form.ts`) mirrors
  `engine.ValidatePolicy` and its model/LLM/class-path/repo/governance/release
  helpers with the same regexes and bounds, plus `checks.ValidateNewPolicy`
  rule/path-matcher traps for editor proposals, but the server remains
  authoritative; server 400/422 rejections surface as errors. Rule checks show
  an optional `rule` selector (`protected_paths`, or none for the legacy
  default) and class coverage checkboxes, and the form preserves a loaded
  `rule` across unrelated edits. Optional fields
  are omitted when untouched/empty to preserve canonical bytes (`models`,
  `governance`, `class_paths`, `repos`, rule `kind`/`llm`/`rule`, `fallback`
  false, blank `request_ttl_seconds`); loaded explicit representations are preserved
  instead of silently stripped (an explicit check `kind: "rule"`, an empty
  `governance: {}` block, present `class_paths` entries with empty arrays such
  as `{"sensitive": []}`, and untouched approver lines round-trip without
  re-trimming), so such a loaded policy is not shown as changed until edited;
  `release.aaguids` preserves null/omitted vs `[]` and becomes an array when
  filled; unknown fields are never sent.
  Submitting re-reads `getPolicy` first and stops with a reload prompt if
  `policy_hash`/`policy_seq` differ from the loaded base rather than
  overwriting or proposing against a newer policy; it then sends only
  `POST /v1/proposals` `{action: {type: "policy.change", policy}}` (no direct
  mutation, no idempotency key, no person.add/key UI, existing approval flow
  unchanged), accepts 200/201, navigates only through the sanitized same-origin
  `approve_url` (`/proposals/{id}` fallback), and maps 401 to the session gate,
  403 refusal, 404 not-found, 409 `invalid_state`/`conflict` to a reload
  prompt without overwriting edits, 400/422 server policy rejection and
  500/network failures. No API, OpenAPI, Go, DB, event, signer or migration
  change (24 operations / 24 backed / 0 stubs unchanged), no new npm
  dependencies, router, state library or UI kit, CSP unchanged, and all
  strings render as React text nodes. S-125-3 Vitest coverage spans validation
  parity for every section, mapping round-trips, request shape/navigation,
  freshness and error mapping, screen/state rendering and source guards;
  S-125-4 is a real-browser roundtrip (`e2e/web/tests/s125_policy_editor.spec.ts`
  with `e2e/stack/s125_test.go`, not in `make check`): edit policy, client
  validation, submit `policy.change`, land on `/proposals/{id}`, approve with a
  fresh virtual-authenticator assertion, verify the applied policy hash/repos
  and clean audit. Evidence on the real M2 stack (2x screenshots and a short
  WebM recording) is published to the artifact site, not committed.

- **Built in #124, PR 1:** the protected `/prs` UI screen lists PRs that have
  a decision using the existing `GET /v1/prs` (`listPRs`) with no API,
  OpenAPI, Go, DB, event or migration change (24 operations, 22 backed, 2
  stubs unchanged). The page is titled "Pull requests with a decision" and
  explains that the list has no open/closed state and omits PRs without a
  decision. Rows link to `/prs/{owner}/{repo}/{number}` and show decision
  status, class, short head/base SHAs, each check's verdict badges and the
  short decision id (the list response has no PR title or updated times);
  Refresh, cursor Load more, loading/empty/error states and stable `prs*`
  testids are included, with a `PRs` nav link. `listPRs` is called without
  status filters via `loadPRsPage`; missing/partial decision fields render
  safely as text. All untrusted strings render as React text nodes only, the
  CSP is unchanged, and no npm dependency, router, state library or UI kit is
  added. S-124-1 covers Vitest routes, flows, PRs screen and App. Posture and
  Audit screens are PR 2 and PR 3 of #124.

- **Built in #124, PR 2:** the protected `/posture` UI screen derives posture
  from the existing verified `GET /v1/policy` (`getPolicy`) added in #125,
  reusing its `PolicyView` types and `loadPolicy` helper (no duplicate
  endpoint, schema or flow helper, and no API, OpenAPI, Go, DB, event or
  migration change; 24 operations, 22 backed, 2 stubs unchanged). It adds a
  `Posture` nav link and shows the policy hash/seq; gated repositories with a
  note that repositories not listed are not gated and no full repository
  inventory exists yet; checks with mode, kind, weight, class weights, model
  ref, resolved vendor and endpoint host, and LLM prompts as plain `<pre>`
  text; thresholds; class paths; raw release quorum/rules and governance
  values (omitted fields show "Not set", never client-invented defaults);
  sorted model/vendor cards with provider, model, endpoint host parsed from
  `base_url` (safe fallback), key name only, price/limits/capability and the
  checks that use each model; and an explicit "Not available yet" section for
  drift, doctor host findings and jurisdiction/compliance provider checks
  marked unavailable / not yet implemented (follow-up #127), with no fake OK.
  Refresh, loading, no-policy (`404`) empty and escaped error states are
  included with stable `posture*` testids. All policy/model strings render as
  React text nodes only (no data-built links), the CSP is unchanged, and no
  npm dependency, router, state library or UI kit is added. S-124-2 covers
  Vitest Posture screen, routes and App tests. Audit remains PR 3 of #124.

- **Built in #124, PR 3 (closes #124):** the protected `/audit` UI screen shows
  the event log read-only using the existing verified `GET /v1/events` JSON
  page form (no API, OpenAPI, Go, DB, event or migration change; 24
  operations, 22 backed, 2 stubs unchanged; SSE and stream slots are not
  used). It adds an `Audit` nav link and `loadEventsPage` in
  `web/src/auth/flows.ts`. It probes `after=0&limit=1` for the head, loads the
  newest page `after=max(head-100,0)&limit=100` newest first, pages older with
  `limit=min(100, firstSeq-1)` and `after=firstSeq-1-limit` prepended deduped,
  checks for new events with `after=lastSeq&limit=100` appended deduped and
  updates the head, and offers manual Refresh that replaces the rows with the
  newest page (so more than 100 new events cannot leave an unfillable gap)
  with no auto SSE tail or timers; buttons are disabled while busy. Rows show
  seq, at, type, actor, subject, writer, short hash with full hash/prev_hash
  in a collapsed details and payload in a native collapsed `<details>` as
  bounded pretty-printed plain-text `<pre>` (8 KiB UTF-8 byte cap plus
  "truncated for display" marker, never splitting a character). The chain
  indicator is honest: "Full log loaded; every row verified against the hash
  chain (head #H)" only when every loaded row has a finite seq and the rows
  are contiguous 1..head; otherwise it reports the loaded count and
  contiguity ("loaded rows are contiguous seq X–Y; N of head #H loaded" or
  "loaded rows are not contiguous; N rows loaded of head #H") plus
  "full-log verification: mc audit verify"; an empty log says nothing to
  verify, and a `chain_invalid` problem shows an explicit failure
  indicator/banner and never appends bad rows. Loading, empty, error and 401
  states are handled; all event fields and payloads render as React text
  nodes only (no data-built links), the CSP is unchanged, and no npm
  dependency, router, state library or UI kit is added. Stable testids are
  `audit`, `audit-table`, `audit-chain-status`, `audit-refresh-button`,
  `audit-load-older-button`, `audit-load-newer-button` and `audit-empty`.
  S-124-3 covers Vitest Audit screen/pure helpers, flows, routes and App;
  #139 follow-ups add gap/ordering state-transition, malformed-seq chain
  wording, UTF-8 byte-cap and failure-routing coverage.

- **Built in #126, PR 2 (closes #126; extended by #201 PR 1):** the key invite creation and key
  revocation UI on the existing screens (no new route, nav item, npm
  dependency, router, state library, UI kit or CSP change; no API, OpenAPI,
  Go, DB, event, signer or key semantics change; 24 operations, 24 backed, 0
  stubs unchanged). On `/proposals/{proposal_id}`, an applied `key.enroll` or
  `person.add` proposal with signed `first_key: true` shows "Create enrollment invite" when status is
  `applied` and shows "Includes first key: yes, one invite link" while pending; the invite help text says the link works once and expires in 15 minutes and that an already-used/expired link needs a new `key.enroll` approval. Clicking calls `createEnrollInvite`
  with only `{proposal_id}` (session cookie, same-origin credentials and the
  server's exact-Origin CSRF gate), keeps the returned invite URL in
  component-only React state (a reducer that drops it on dismiss, refresh,
  unmount, proposal change, a new attempt or failure), renders it once as
  plain selectable `<pre>` text with invite id, person and UTC expiry plus an
  explicit shown-once/not-stored-or-logged/15-minute warning, never puts it
  in storage, cookies, URL/history, console/logs, analytics or error text,
  and handles 401, 403 refusal, 404, 409 `invalid_state` (refresh proposal
  and "invite already issued or not applied"), 409/500/network failures with
  invite URL/token material redacted from error text. On `/keys`, each active
  own-key row has a "Revoke key" action (revoked rows show no action) that
  calls `revokeKey` with the encoded credential id and navigates only to the
  same-origin sanitized `approve_url` or `/proposals/{id}` fallback, with a
  disabled/busy state, 401 gate, 403 refusal message, 404/409 list refresh,
  and existing active/revoked status display preserved. Shared additions:
  `createEnrollInviteFlow`, `requestKeyRevokeFlow`, `keyRevokeStartPath` and
  `redactInviteMaterial` in `web/src/auth/flows.ts`; `EnrollmentInvite` type
  in `web/src/api/client.ts`; stable testids `keys-revoke-button`,
  `proposal-invite-panel`, `proposal-invite-url`,
  `proposal-invite-create-button`, `proposal-invite-dismiss-button`; minimal
  `.invite-panel` CSS; `navigate` passed from `App.tsx` to `KeysPage`. The
  source scan also forbids `console` output in UI source. S-126-3 covers
  Vitest flows, Keys and Proposal render/state tests and source/route/CSP
  guards. `docs/spec/api.md` records the UI notes; no `docs/product.md`
  change. Evidence on the real `mc dev`/`mc play` stack (2x screenshots and
  short recording, with no invite URL/token published) is recorded in the
  PR; fresh UI/security review pending.

- **Polished in #147 (closes #147; refs #141, #142, #125):** MVP UI polish
  follow-ups with no new route, npm dependency, router, state library, UI kit,
  CSP change, or API/OpenAPI/Go/DB/event/signer/key change (24 operations / 24
  backed / 0 stubs unchanged). On `/proposals/{proposal_id}`, while an
  enrollment invite request is in flight (`inviteState.kind === "busy"`),
  Refresh, the page's sign-out link/control, every app-shell primary nav link
  and the header Sign out button are disabled, and their handlers, app-shell
  `go`/sign-out and browser back/forward (`popstate`) guard against a route
  change or reset that would unmount the page and drop the one-time 201
  response (retry is 409). `ProposalPage` reports the in-flight state to `App`
  through `onInviteBusyChange` (with an unmount cleanup), `App` locks
  `AppShell` controls (disabled/`aria-disabled`/title explanation) and ignores
  route/sign-out changes while locked, with a minimal `.app-nav
  a[aria-disabled="true"]` disabled style in `web/src/styles.css`, and controls
  re-enable after the invite
  settles (created/idle/error) or the page unmounts without affecting other
  pages; the existing approval-busy behavior is unchanged. The policy editor
  preserves loaded explicit representations through `policyToForm`/`buildPolicy`
  so valid policies with an explicit check `kind: "rule"`, an empty
  `governance: {}`, present empty-array `class_paths` entries (e.g.
  `{"sensitive": []}`), untouched whitespace class-path entries and untouched
  untrimmed approver lines round-trip exactly and do not show as changed
  immediately or get stripped on submit, while untouched/empty optional fields
  remain omitted for new/unset forms and edited class-path/approver lines are
  trimmed as before. The client validator defensively flags missing or
  undefined threshold `hold`/`pass` (and a missing thresholds block), skips
  threshold diagnostics when no required check exists (matching the engine's
  early "policy has no required check" error instead of adding an `out of
  range 1..0` message), and drops the redundant
  `llm.max_output_tokens > MAX_LLM_OUTPUT_TOKENS` check so the mirror matches
  `engine.ValidateLLMCheck`'s endpoint-limit check (still bounded by the
  endpoint's `limits.max_output_tokens` ≤ 1,000,000). Vitest adds shell
  locked/settled control-lock coverage, busy/settled page control-lock
  coverage and round-trip/validator edge tests (22 files / 178 tests passed, 0
  skipped); all UI strings remain text nodes with CSP and dependency guards
  unchanged.

## GitHub, ghfake and doctor

Each team gets its own GitHub App and one required check per protected branch
(`merge-checkers/<branch>`); daily development runs against `ghfake`, a local
fake of GitHub, and real GitHub every night.

### The GitHub App

- **`mc init` runs the manifest flow.** The App's private key goes straight
  into the signer's encrypted secrets file and never touches the database. The
  admin token used at install isn't kept.
- **Permissions:** checks write, pull requests write, contents read, members
  read, administration read, organization administration read, organization
  rulesets read, and merge queues read if `merge_group` events need it (to
  confirm in GitHub's docs). Nothing else. GitHub's UI calls the
  `organization_rulesets` permission **Rulesets** under **Organization
  permissions**. Existing Apps created before organization rulesets read was
  added must add that read-only permission and approve the updated
  installation grant; until they do, GitHub refuses the whole doctor-purpose
  token (422), so `mc doctor` reports `MC-D-010` with its other probes unknown
  and `mc enforce` prints no plan commands in either scope, while checks,
  ingest and settling use other tokens and the gate keeps working; see
  [`docs/runbooks/github-app-permissions.md`](runbooks/github-app-permissions.md).
- **Client (`internal/github`):** wraps go-github behind an explicit API base
  URL (`MC_GITHUB_API_URL`) with no fallback to api.github.com, validates and
  normalizes the URL, refuses redirects, sets timeouts and caps response
  sizes. Its App client signs a fresh JWT through `appkey.JWTSigner` and
  refuses an empty or nil permission map (GitHub would inherit every grant).
  The signer mints read tokens from the fixed purpose table (`ingest`:
  contents, pull requests and members read; `doctor` adds administration,
  organization administration and organization rulesets read; both one
  repository, metadata read only besides) and its own settle token with only `checks:write`; a returned
  permission outside the request fails closed. #15 extends this package with
  `GetPull`, `ListPullFiles`/`ListPullCommits`/`ListReviews` (pages of 100),
  `CompareMeta` (merge base) and `CompareDiff`, `GetCommit`, `GetTree`,
  `GetBlob`, and conditional `ListOpenPulls` (`If-None-Match`, 304 is not an
  error). #204 adds `ListMergedPulls` for backtest import: closed PRs read
  with `sort=updated&direction=desc`, merged PRs into the given default branch
  kept newest merge first (up to 500), one entry per PR number with unique
  PRs counted for the cutoff/limit, at most 10 same-base Link pages, and a
  `Partial` flag when the bound stops before the cutoff is proven or a repeated
  PR number shows the list moved between page reads; a listed row's non-null
  `merged_at` must parse (empty/malformed fails closed, as does a merged row
  missing base ref/SHAs), and merged `Pull` fields (`merged`, `merged_at`,
  `merge_commit_sha`, created/updated times) are populated; the caller clears
  the installation token. Every response exposes
  parsed `Rate` headers (`X-RateLimit-*`,
  `Retry-After`); 403/429 rate limits map to `RateLimitError`, 406/diff-too-
  large to `ErrDiffTooLarge`, and response-cap hits stay typed
  `ErrResponseTooLarge`. It remains the only package that creates GitHub HTTP
  clients; ingest and blob do not import go-github.
  `internal/github/oauth.go` is the only OAuth client: authorize URL from `MC_GITHUB_WEB_URL` + `/login/oauth/{authorize,access_token}` with no scopes, PKCE S256, explicit redirect URI, no redirects, response caps, client secret in the token form body only, `GET /user` with the `ghu_` token, and the token cleared/discarded after use; `NewOAuth` validates the web URL (http allowed only for localhost/loopback) and `DeriveKey` derives the OAuth-cookie key.
  #128 adds the read methods doctor and onboarding use, all on the explicit API
  base with no redirects and the 4 MiB response cap: `GetOrg` (plan only when
  the token can see it), `GetRepo`, `ListRepoRulesets` with
  `includes_parents=true`, `ListOrgRulesets`, `GetBranchRules`
  (`/repos/{owner}/{repo}/rules/branches/{branch}`), `GetBranchProtection`,
  `AppClient.OrgInstallation`/`GetInstallation`, and `AdminClient.GetOrgPlan`
  for the one-time admin-token path only (the installation client never gets a
  plan guarantee and doctor never constructs an admin client). Array reads use
  bounded `Link rel=next` pagination (100 pages max, same-base URL check,
  visited-URL loop guard, 100 per page) and installation/admin tokens are
  cleared with `Clear()`. `StatusOf`/`IsNotFound`/`IsForbidden`/`IsUnauthorized`
  classify errors; `ErrResponseTooLarge`, status errors, timeouts, malformed
  JSON and redirected responses fail closed. It added no App permission at
  the time; PR #251 adds `organization_rulesets: read` to the product App and
  the doctor read table for organization ruleset reads (doctor still gets only
  read permissions; see the GitHub App permissions runbook).
- **Advisory mode, then enforce.** Advisory mode is read-only: `mc init` runs
  doctor's protection probes over the protected-branch set (proposed from the
  default branch plus every branch that already has a ruleset or branch
  protection, and confirmed by the person) and reports each hole with its fix,
  writing no ruleset and no branch protection. The App's existing read
  permissions are enough, and it doesn't use GitHub's Enterprise-only
  "Evaluate" status. A repo's mode is observed from GitHub, not stored: a repo
  is enforced once the gate sees its required ruleset in place (check
  required, pinned to the App, empty bypass list), and advisory again if that
  ruleset is deleted. `mc enforce` generates the exact `gh api` commands and
  holds no admin token.
- **The check** is per base branch: `checkname.ContextFor(base_ref)` is
  `merge-checkers/` plus the branch name with every byte outside
  `[a-z0-9._/-]` percent-encoded in lowercase hex (`merge-checkers/main`,
  `merge-checkers/%4dain` for `Main`), at most 100 bytes, refusing an empty or
  over-long name. The signer posts this name (never the old plain
  `merge-checkers`) with the fixed title plus ` (base <7-char base SHA>)` and
  a summary carrying `base_ref`, full `base_sha`, decision id and reason codes,
  so a pass for one base branch can never satisfy another branch's required
  check on a shared head SHA. `mc enforce` writes one check ruleset per
  protected branch with exact `refs/heads/<branch>` refs requiring that
  branch's own check, pinned to the App's integration id, with an empty bypass
  list; after the per-branch rulesets it upgrades an old plain
  `merge-checkers` ruleset to drop the plain gate check while keeping
  deletion/non_fast_forward and unrelated rules, only when every repository
  and branch it covers has a per-branch ruleset; otherwise it keeps the plain
  check and reports `MC-E-003` naming the uncovered repositories or patterns.
  Rulesets are read with the list endpoint (summaries with ids) and then
  `GET .../rulesets/{id}` for each branch-target ruleset; non-branch targets
  (`repository`, `push`, `tag`, ...) are skipped in both scopes. In repo
  scope org/enterprise-sourced details are read through the repo route
  (`includes_parents=true`), as doctor does, so org-route unmodelled
  repository targeting fields and enterprise 404s do not raise false
  `MC-D-012` findings; a branch-target ruleset with absent conditions/rules,
  a failed detail read, or an unmodelled repository condition
  (`repository_id`, `repository_property` on the org route) refuses to print
  a `PUT` (fails closed with a finding and keeps the plain check), and an
  existing per-branch ruleset with extra branch patterns or unmodelled
  conditions is never narrowed by a rewrite.
  Unencodable protected branch names become per-repo `MC-E-004` findings
  instead of aborting the whole run. The real GitHub check-name rules (case
  sensitivity, length, `%` and `/` handling) remain unverified offline and are
  tracked as live follow-up checks in #131.
- **Ruleset scope follows the plan.** `mc enforce` writes the commands for
  org rulesets where the plan has them (Team, Enterprise) and for per-repo
  rulesets otherwise. A private repo in an org on the Free plan has no
  rulesets, so it can't be gated; `mc init` lists such repos up front. Plan
  limits are in [`product.md`](product.md#github-setup). `mc doctor` reads
  repo-scoped rulesets with `includes_parents=true` and effective branch rules
  using the doctor-purpose read token, reports `unknown` for org-sourced
  fields a read token cannot see (notably `bypass_actors` on org rulesets) and
  never reports a false `ok`; it holds no admin token. The org/repo core
  report is `mc-doctor-report-v1` (below).
- **Built in #129 (`mc enforce`):** the pure planner lives in
  `internal/enforce` and the read-only CLI in `cmd/mc/enforce.go`:
  `mc enforce --org ORG [--ruleset-scope org|repo] [--hint FILE] [--branch
  B]... <OWNER/REPO|all>`. It mints the existing signer doctor-purpose read
  token per repository (never an admin token, no signer or App permission
  change) and prints deterministic person-run `gh api --method POST|PUT
  '/orgs/{org}/rulesets...' --input - <<'JSON'` commands whose JSON comes
  from `encoding/json` with validated and quoted path segments (`.`/`..` and
  bad owner/repo/branch rejected, plus a shell-safe quoted heredoc and no
  tokens in output). Each protected branch gets one ruleset whose name and
  required check are both `checkname.ContextFor(branch)`, with
  `conditions.ref_name.include` exactly `["refs/heads/<branch>"]` and
  `exclude: []` (no wildcard, no `~DEFAULT_BRANCH`; renaming the default
  branch shows up as a doctor finding for the new branch);
  `integration_id` is the App id from `MC_GITHUB_APP_ID` (or the non-secret
  init hint `app_id`), `bypass_actors` is `[]`, `enforcement` is `active`
  (Enterprise `evaluate` is never generated), `target` is `branch`, and every
  body adds `deletion` and `non_fast_forward`. Protected branches are the
  repository default branch, concrete `refs/heads/...` branches discovered
  from existing rulesets and explicit `--branch` values. In org scope,
  repositories are grouped by branch name and each branch's org ruleset
  targets those explicit repository names in `conditions.repository_name.include`
  (existing targets are kept as a union on update); a repo ruleset uses
  `conditions.ref_name` only. Rulesets come from the list endpoint as
  summaries and are expanded with one detail read each; a summary or a detail
  with missing conditions/rules or unmodelled repo conditions (`repository_id`,
  `repository_property`) is never planned into a `PUT` (fail closed with a
  finding and no command). An existing per-branch ruleset is rewritten with
  a full-body `PUT` that preserves unrelated rules and other required checks,
  drops any old plain/per-branch gate contexts (a ruleset may only require its
  own branch's check), and writes exact refs; `internal/github.Rule.Raw` keeps
  unrelated rule JSON. A per-branch rewrite is refused (finding, no `PUT`)
  when the existing ruleset is unreadable/unmodelled or carries extra
  `ref_name` includes or unmodelled/non-literal repository includes that the
  exact-ref body would narrow. The gate's own `required_status_checks` rule always
  writes `do_not_enforce_on_create: false` (L4): an existing `true` or omitted
  value is drift and is overwritten to `false`, while unrelated rules keep
  their original JSON. Existing `ref_name.exclude`,
  `repository_name.exclude` and `repository_name.protected` are never carried
  forward: an exclusion can defeat an include (for example excluding
  `refs/heads/main` or `refs/heads/*`) and a protected flag can drop
  unprotected target repositories, so they are dropped and the drift is
  reported for a `PUT` that closes the hole. A missing per-branch ruleset is
  created with `POST`, so deleting it reopens the command. After every
  per-branch ruleset command, an existing legacy plain `merge-checkers`
  ruleset is updated last with a `PUT` that drops all gate checks while
  keeping `deletion`, `non_fast_forward`, unrelated rules/checks and its
  condition include patterns (`~DEFAULT_BRANCH` is preserved), and only when
  every repository and branch the legacy ruleset covers has a per-branch
  ruleset that exists or is created in this plan. Coverage is proven only for
  concrete repository names and exact `refs/heads/<branch>`/`~DEFAULT_BRANCH`
  replacements; a repo omitted from the run, a blocked read error repo, a
  wildcard ref pattern (`refs/heads/release/*`, `~ALL`), a `~ALL` repository
  include, or a branch name `ValidBranch`/check-name encoding rejects keeps
  the plain `merge-checkers` check in the legacy body (the old ruleset stays
  closed, never fail-open), emits `MC-E-003` naming the uncovered repositories
  or patterns, and tells the person which repositories/branches to cover and
  re-run. Legacy `PUT` commands are last and the plan notes they must run only
  after every per-branch POST/PUT succeeds (a failed per-branch command stops
  the legacy `PUT`); the legacy `PUT` preserves the existing repository and
  ref include patterns, and no legacy `PUT` is printed at all when the detail
  read failed, conditions or rules are absent, an unmodelled condition is
  present, or the legacy ruleset has no `ref_name`/`repository_name` include
  (`MC-E-003` finding, plain check kept). A fully read legacy ruleset with no
  gate check is already upgraded: it is compared normally with no `MC-E-003`
  and no `PUT` when it matches, so rerunning after applying the upgrade
  commands is clean and idempotent; partial upgrades that still lack
  replacements keep the plain check with `MC-E-003` naming what is missing. A protected branch name that
  cannot encode within the 100-byte check-name limit is skipped for that repo
  with a high `MC-E-004` finding instead of aborting the whole run (explicit
  `--branch` values that are invalid or unencodable remain input errors).
  Scope is
  `--ruleset-scope` override, else the non-secret init hint, else the
  observed org plan (`team`/`enterprise` -> org, `free` -> repo), else
  per-repo fallback. The optional `--hint FILE` (bounded 64 KiB, strict
  JSON: `app_id`, `slug`, `plan`, `ruleset_scope`, `repos`, with non-negative
  `app_id` up to 2^53-1 and at most 1000 valid org repos) stands in for
  `mc init github`'s future non-secret `github-app.json`; because the doctor
  token is repository-scoped and cannot list organization repositories, `all`
  uses the hint's `repos` list (a refreshed init hint includes new repos) and
  fails closed without it. Org ruleset inventory is read with `GET
  /orgs/{org}/rulesets` when the read token can see it and otherwise only
  through repositories the ruleset already targets; the org list/detail routes
  require `organization_rulesets: read` (or `organization_administration:
  write`), which the product App and doctor read table now grant, while
  doctor/init and repo-scope enforce read org-sourced details through the
  repo route (`includes_parents=true`, metadata/administration read;
  repository_name is omitted). Until an existing App installation approves
  the `organization_rulesets: read` grant, GitHub refuses the entire
  doctor-purpose token: `mc enforce` reports `MC-D-010` and prints no plan
  commands in either scope (checks, ingest and settling use other tokens and
  the gate itself keeps working; see the runbook). Hidden org
  `bypass_actors` are unusable as proof, so they emit an open unknown
  `MC-D-004` finding (plus a person-only note), leave the target `unknown`
  when the rest matches, emit no redundant `PUT`, keep exit 1 and are never
  a false ok (a readable empty bypass list is up to date). A private
  repository on the Free plan emits no command and a person-only `MC-D-011`
  upgrade finding; read gaps are `MC-D-012` unknown findings (any applicable
  ruleset with a detail read gap or incomplete/unmodelled data raises
  `MC-D-012` and keeps the target unknown even when the default branch is
  healthy, so an unreadable `merge-checkers/<branch>` ruleset is never missed
  silently), and missing/drifting gates are `MC-E-001`/`MC-E-002`, uncovered
  legacy replacements are `MC-E-003` and unencodable branch names are
  `MC-E-004`.
  Rerun re-reads GitHub and
  reports remaining open findings; exit 0 only when every target is already
  enforced with no open findings, 1 when commands or open findings remain or
  on input/runtime errors (invalid `--hint` file/content, `all` without
  `--hint`, missing config), 2 on flag/argument usage errors, and `--help`
  prints usage and exits 0. Tests S-127-3 (exact org vs repo commands, pinned
  App id, empty bypass, Free+private refusal, validation/help/hint bounds,
  dropped condition exclusions, `~DEFAULT_BRANCH` preservation, hidden bypass
  unknown vs readable empty bypass, no token leak) and S-127-4 (apply
  generated commands to ghfake: pinned/enforced check, empty bypass,
  unrelated rules preserved, dropped exclusions/protected restore branch
  protection in repo and org scope, single-target org run with
  `~DEFAULT_BRANCH` fails closed with no PUT, deleted ruleset reopens, repo rerun
  idempotent exit 0, org rerun emits no commands but stays open unknown for
  hidden bypass, new repo via hint) live in `internal/enforce/s129_test.go`
  and `cmd/mc/s129_test.go`.
- **Built in #130 (`mc init github`):** `mc init github --org ORG --origin URL
  --secrets-dir DIR [--signer-age-identity-file FILE | --signer-keyslot
  KIND[:PATH]]... [--app-age-identity-file FILE | --app-keyslot
  KIND[:PATH]]... [--admin-token-file FILE] [--repo OWNER/REPO]...
  [--branch B]... [--hint-out FILE] [--manifest-timeout SECONDS]
  [--install-timeout SECONDS]`
  is a second stage beside `mc init keys` (whose behaviour is unchanged; the
  full keyslots wizard stays for M4). M4-A (#149) adds repeatable
  `--signer-keyslot`/`--app-keyslot` specs, keeps the existing age identity
  flags as the age key-file keyslot shorthand, enforces at least two distinct
  keyslots, at most one TPM and at least one recovery keyslot (boot defaults
  are TPM or passphrase; explicit sets may pair any supported kinds), and
  pre-validates non-interactive keyslot files/plugin availability/known
  duplicate recipients before the manifest flow (passphrase prompts and the
  final duplicate check stay after conversion). It picks default TPM boot +
  YubiKey recovery or sealed passphrase boot + YubiKey recovery from the
  `/dev/tpmrm0` probe. It starts a `127.0.0.1:0` loopback server
  whose form page POSTs the exact product manifest to
  `{web}/organizations/{org}/settings/apps/new?state=...`: name
  `Merge Checkers`, `url=<origin>` (GitHub's required homepage field),
  `hook_attributes.url=<origin>/webhooks/github`
  (`active:true`), `redirect_url=http://127.0.0.1:<port>/manifest/callback`,
  `callback_urls=[<origin>/enroll/github/callback]`, `public:false`,
  `request_oauth_on_install:false`, the closed permission set (checks write,
  pull_requests write, contents/members/administration/organization_administration/
  organization_rulesets read; nothing else) and the closed M1 event set (push, pull_request,
  pull_request_review, check_run, repository_ruleset; merge_group deferred).
  The random 256-bit state is checked in constant time and the callback code is
  accepted once; origin validation allows plain http only for loopback origins
  when both `MC_GITHUB_API_URL` and `MC_GITHUB_WEB_URL` are loopback (ghfake),
  and otherwise requires an https non-loopback origin (fail closed). The
  one-time code is exchanged through `internal/github.ConvertAppManifest`
  (unauthenticated `POST /app-manifests/{code}/conversions`, no redirects,
  1 MiB cap, strict id/slug/name/key/permissions/events validation, redacted
  `SecretBytes` carrier that never prints in errors, formatting, logs or JSON;
  buffers cleared best-effort, with Go strings/runtime copies documented as a
  limit). The private key goes straight into `signer.sops.yaml`
  (`github_app_private_key`) and the webhook/OAuth client id+secret into
  `app.sops.yaml` (`github_webhook_secret`, `github_oauth_client_id`,
  `github_oauth_client_secret`) through `sopsage.Sealer.Create` with
  per-service age identities; Create is create-only (never reads, decrypts or
  replaces an existing file and returns `secrets.ErrExists`); the
  existing/partial secrets directory must be owner-only mode 0700 and owned by
  the current user, existing or partial secret files are refused before the
  flow, and any seal failure—including late write failures after a target
  file was created—rolls back only files this run created whose recorded
  identity still matches the path, so there is no partial overwrite and never
  a plaintext file, database write, env, argv or stdin secret; `writeAtomic`
  create-only failures unlink the target it created if it is still the same
  file. The loopback form and callback pages set `Cache-Control: no-store`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and CSP
  (`default-src 'none'`; nonce script on the form; `form-action` allows both
  the GitHub/ghfake manifest origin and the loopback callback origin because
  browsers enforce form-action on form-submission redirects). The optional `--admin-token-file` must be a mode-0600 regular file
  owned by the user; it is read once into memory for org plan, org ruleset and
  org repo inventory, cleared immediately after use and never persisted. The
  CLI prints `<web>/apps/{slug}/installations/new`, then polls the App
  installation with bounded timeout using an in-memory App JWT and verifies
  the installation is on the org (explicit `Organization` account type), not
  suspended, carries exactly the product permissions and events (app and
  installation; `metadata:read` implicit) and covers the org/target `--repo`
  repositories (selected installations need `--repo` or the admin inventory;
  explicit targets are checked with the repo-installation endpoint); no
  installation token is stored. The advisory review reuses the #128 doctor
  probes read-only over the default branch, every concrete `refs/heads/...`
  branch named in existing rulesets (`includes_parents=true` detail reads on
  the repo route, skipping non-branch targets) and explicit `--branch` hints;
  an unreadable/incomplete ruleset detail prints an advisory warning and is a
  doctor read gap; it prints Markdown findings and writes no ruleset or branch
  protection; it mints about two temporary installation tokens per repository
  (branch discovery plus `doctor.Run`), bounded by the 1000-repository cap, so
  large organizations can be slower or rate-limited. Finally it writes the non-secret `github-app.json`
  hint (`app_id`, `slug`, `plan`, `ruleset_scope`, `repos`; 0600, gitignored
  default path, `--hint-out` override, compatible with `mc enforce --hint`)
  and prints it on stdout; hints stay local/operator-supplied. ghfake serves
  the manifest registration form page, creates no App until the one-time
  in-memory code (10-minute expiry, consumed on first conversion) is exchanged,
  returns the integration-shaped conversion response with the App key/client
  secret/webhook secret once (state.json keeps only the public key and client
  secret hash), and models App installation permissions/events and the install
  page/form. `internal/github` additionally exposes `GetAuthenticatedApp`,
  `AdminClient.ListOrgRepos`/`ListOrgRulesets` and
  `InstallationClient.ListOrgRepos`; the pinned OpenAPI slice adds
  `apps/create-from-manifest` (unauthenticated). Tests S-127-5 (exact manifest
  shape, state/one-time code, both SOPS files sealed, no plaintext/DB/env/argv/
  log/admin-token leak), S-127-6 (install poll/verify, permission/suspension
  refusal, read-only advisory report, origin validation, no-admin flow) and
  S-127-7 (bad callback state/code, conversion failure, partial-seal rollback,
  existing keys refusal, redaction/secret-scan, expired manifest code) live in
  `internal/github/s130_test.go`, `internal/ghfake/s130_test.go` and
  `cmd/mc/s130_test.go`; the live runbook/test-org slice stays #131 (blocked
  on Abdul).
- **Merge queue:** a `merge_group` event gets a decision on the merged result,
  where the plan has it.

### ghfake

Nothing off the shelf will do: Gitea and Forgejo have their own API with no
Apps, check runs or rulesets, and stateless mocks enforce nothing. `ghfake` is
a stateful fake of the slice of GitHub we use, backed by real git repos on
disk.

- **Covers:** App JWTs and installation tokens with reduced permissions; App
  JWTs are checked against GitHub's time rules: `exp` after now and at most
  10 minutes ahead, `iat` at most 60 s ahead, and an older `iat` is fine
  while `exp` holds; GitHub App user sign-in (authorize/token at
  `/login/oauth/*`, PKCE S256, `ghu_` user-to-server tokens, account-picker
  memory and `prompt=select_account`, `POST /login/device/code` with
  device-flow off by default and a test-only enable control,
  `apps/delete-token`); the manifest flow (#130; #238 requires `url`, stores
  it as the App's `external_url`, makes webhook, events and callbacks
  optional, and returns a null `webhook_secret` with no hook config when there
  is no webhook); orgs, teams, members, repos and org App installation
  listing (`orgs/list-app-installations`, organization administration read
  for installation tokens and org owner only for user tokens, Link-paged;
  organizations carry a `free`/`team`/`enterprise`
  plan, default Team for existing tests, read on `GET /orgs/{org}` when the
  token can see it and staged through `SetOrgPlan` / control
  `PUT /_ghfake/v1/orgs/{org}/plan`; numeric repository IDs on repo/PR
  responses and `RenameRepo` / control `POST /_ghfake/v1/repos/{owner}/{name}/rename`
  keep the ID while moving git storage, PRs and repo-scoped state, so a new
  repo reusing the old name gets a new ID); pushes, PRs,
  reviews (list and create, submitted at once, emitting
  `pull_request_review`), compare and diff; git trees and blobs; check runs;
  rule-aware org and repo rulesets (org rulesets on Team/Enterprise, private
  repo rulesets on Team/Enterprise, public repo rulesets on every plan;
  `includes_parents=true` merges applicable org rulesets with
  `source_type:"Organization"` and the repo detail route omits
  `repository_name` for org-sourced rulesets like GitHub; org ruleset list and
  detail routes accept `organization_rulesets: read` or
  `organization_administration: write` and refuse other tokens with
  GitHub's `X-Accepted-GitHub-Permissions: organization_administration=write;
  organization_rulesets=read`; read-only tokens see repo `bypass_actors` with
  administration read but org-sourced `bypass_actors` only with
  organization-administration write or organization-rulesets write, so doctor
  tests the unknown path);
  legacy branch protection GET (seeded via `SetBranchProtection`, PUT/DELETE
  remain 501); effective branch rules with ruleset source/id metadata; the
  Actions settings doctor reads; HMAC-signed webhooks whose `sender` is a
  GitHub-shaped user object (`login`, `id`, `node_id`, `type`) for the acting
  account (not the PR author or commit identity) and whose push bodies carry
  `pusher` (`name`, `email`) plus `created`/`deleted`/`forced`, with
  `pull_request.synchronize` sent as the real pusher and closed/edited/review
  events sent as the acting reviewer or editor; repository activity
  (`GET /repos/{owner}/{repo}/activity`, operation `repos/list-activities`,
  `contents: read`) recorded at the one ref-update point for every branch
  creation, deletion, fast-forward push and force push, plus `pr_merge` on
  merge, with actor `id`/`login`/`type` captured at record time, cursor
  `before`/`after` paging through `Link` headers (never page numbers),
  `per_page` default 30 and clamped to 100, and `direction`/`ref`/`actor`/
  `activity_type`/`time_period` filters over the six GitHub activity types
  (5,000 entries retained per repo, oldest dropped); REST ref
  create/update/delete go through the same post-write path as git push,
  emitting `push` webhooks, moving open PR head/base SHAs, emitting
  `pull_request.synchronize` and recording activity with the same SHAs as the
  push payload (only ref updates that actually took effect: git's own
  per-ref refusals record nothing and emit no webhook); a merge also moves
  other open PRs whose head or base is the merged branch (emitting
  `pull_request.synchronize` for a head move), while a PR whose head lives in
  another repo (`SetPullHeadRepo`) is never moved by a base-repo branch push
  and pull_request webhook payloads carry `head.repo`/`base.repo`; and a
  merge that enforces the rules, so "the gate blocks it" is tested end to end.
  The PR files list stops at 3,000 entries while `changed_files` stays the true
  count, a moved base branch updates open PRs' `base.sha` on push, a merge
  keeps the PR's merge-time `base.sha` (not the merge commit, refreshed from a
  stale stored base when the base moved via API) and merged PRs keep their
  diff/commits based on it (#204), `GET /pulls` supports GitHub
  `sort`/`direction` defaults and values (`created`, `updated`, `popularity`,
  `long-running`; `desc` default for created, `asc` otherwise), and
  `PATCH /pulls/{n}` can retarget an open PR to another existing branch that
  passes the same merge-base and head-commit checks as creation (also when both
  branches point at the same commit), only a base ref change emits
  `pull_request.edited` with `changes.base.ref.from`/`changes.base.sha.from`
  while a same-base PATCH refreshes a stale `base.sha` with no event, and the
  primary rate limit refuses with 403 `API rate limit exceeded` plus rate
  headers (a 304 still costs nothing; tests stage buckets through the
  in-process `SetRateLimit`).
- **OAuth strictness:** authorize requires `state` (echoed byte for byte),
  PKCE `S256` and an exact registered `redirect_uri`; a mismatch is an error
  page, never a redirect. The token step rechecks the client secret, redirect
  URI and verifier, sends GitHub-shaped HTTP 200 errors, issues no refresh
  tokens and no scopes. `ghu_` user-to-server tokens work on `GET /user` and
  (since #238) on check-run routes under GitHub's rule: the App's own
  permission, the person's repo access and an active App installation covering
  the repo must all allow it, and a check run created this way belongs to that
  App (a writer's gate-App login can post `merge-checkers: success`, so test E5
  proves something). Classic user tokens still cannot use check-run routes,
  and every other route stays refused for App user logins — the fake is
  stricter than GitHub there because no product flow needs a user login for
  them. The persona picker signs in as any fake user, remembers the browser's
  signed-in user in an HttpOnly session cookie and skips the picker unless
  `prompt=select_account` is sent (a later wrong-account retry must ask for
  the picker). Device flow is off by default (`POST /login/device/code`
  returns `device_flow_disabled`); a fake-only control switches it on per App
  (`PUT /_ghfake/v1/apps/{id}/device-flow`) for doctor tests, and enabled calls
  return a short-lived fake code the caller discards. Codes and pending
  sign-ins are memory-only, and only the client-secret hash, callback URLs and
  non-secret device-flow flag are persisted. The picker page's CSP allows
  `form-action 'self'` plus the validated callback origin so a browser form
  POST can follow its redirect to the app. The manifest registration page sets
  `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy:
  no-referrer` and CSP `default-src 'none'` with `form-action 'self'` plus
  loopback origins on any port (`http`/`https` for `127.0.0.1` and
  `localhost`) so its form POST can follow the 302 to the manifest's validated
  loopback redirect URL.
- **How it runs:** in-process for tests, or as `mc dev ghfake` (part of the
  existing `mc dev` dev loop, not a separate product CLI command) on a
  loopback address with the port chosen at start and a ready line on stdout.
  `mc dev` pre-allocates the app port, configures the dev App's OAuth callbacks to `http://localhost:<port>/enroll/github/callback` through `PUT /_ghfake/v1/apps/{id}/oauth`, and seals the returned client id/secret into `app.sops.yaml` for serve. The GitHub App's user OAuth endpoints are `/login/oauth/authorize` and `/login/oauth/access_token` (no refresh token, no scopes); enrollment's GitHub link uses them.
  State lives under the task's own directory: bare git repos plus `state.json`
  holding token hashes, App public keys, OAuth client-secret hashes, callback
  URLs and the non-secret device-flow flag only. It serves `/api/v3/`
  (GitHub Enterprise-style URLs), GitHub App OAuth at `/login/oauth/*` and
  `/login/device/code`, and git smart HTTP, uses the system `git` (2.40 or
  newer), and has a fake-only control surface that sets up orgs, users, Apps
  and installations, sets an App's hook config/secret in memory
  (`PATCH /_ghfake/v1/apps/{id}/hook-config`), sets an App's OAuth callback
  URLs and rotates its client secret (`PUT /_ghfake/v1/apps/{id}/oauth`),
  toggles device flow (`PUT /_ghfake/v1/apps/{id}/device-flow`) and sets an org
  plan (`PUT /_ghfake/v1/orgs/{org}/plan`), but can't mint installation tokens
  or post checks.
- **One ref-update point:** every path that moves a ref — git push
  receive-pack, the merge endpoint, and git ref create/update/delete API
  routes — goes through one guarded point under the repo lock. It re-reads
  the ref, checks permissions and the rulesets, and writes only after every
  check passes; pushed objects are checked in a quarantine object directory,
  and a rule-refused push is all-or-nothing (every ref reported `ng`, nothing
  written). Git itself can still refuse an individual ref inside receive-pack
  (for example deleting the current/default branch or a ref-name conflict such
  as `a/b` while `a` exists) while accepting other refs in the same push, so
  after receive-pack ghfake re-reads each requested ref under the repo lock and
  only the updates that took effect reach the post-write path (no activity, PR
  move or webhook for refused refs, and a staged `SetNextRefActor` is not
  consumed when nothing changed). After an accepted write, git push and REST ref
  routes share one post-write path that updates open PR base SHAs and
  non-fork head SHAs, records activity and emits push/synchronize webhooks;
  merge records `pr_merge`, refreshes other open PRs whose head or base is the
  merged branch (synchronize for a head move), and emits the push, synchronize
  and closed webhooks. Rulesets enforce required status checks
  (context and optional App integration id, strict policy,
  `do_not_enforce_on_create`), bypass actors (Integration,
  OrganizationAdmin, RepositoryRole), deletion, non-fast-forward and
  pull-request merge methods; nobody bypasses unless listed, and a rule
  ghfake can't enforce is refused when created.
- **Webhooks:** repository hooks and the App webhook configuration deliver to
  loopback URLs only, as JSON only, with one attempt and no automatic retry.
  Deliveries carry `X-Hub-Signature-256` HMAC-SHA256 when a secret is set (no
  SHA-1 header); secrets live in memory only and never in `state.json`, and a
  hook whose secret is unavailable after a reopen sends nothing rather than an
  unsigned delivery. App deliveries include `installation.id` and `check_run`
  deliveries go only to the App that owns the run. `sender` carries the acting
  account's `login`, `id`, `node_id` and `type` (User or Bot; synthetic stable
  ids for bots such as `github-actions[bot]` 41898282 and `dependabot[bot]`
  49699333), independent of the commit author/committer or PR author; push
  bodies add `pusher` (`name` = acting login, `email` = `<login>@ghfake.local`)
  and `created`/`deleted`/`forced` (moving an existing tag is forced); push and `pull_request.synchronize` use the
  real pusher, `pull_request.closed`/`edited` and reviews use the acting
  account.
- **Stages what real GitHub makes hard:** an owner deleting the ruleset, the
  App suspended, a staged lost webhook delivery (recorded as lost, never
  sent), an approval two seconds after a push, a second account approving, a
  forged commit author pushed by another account (`PushAsAuthor`), a
  bot/unknown actor (`SetNextRefActor` with a `[bot]` login or empty login for
  null actor/sender/pusher), activity record lag hidden and later cleared
  (`SetActivityLag`), a history gap (`DeleteActivity`), and a PR whose head
  lives in another repo (`SetPullHeadRepo`, `head.repo` from the fork repo).
- **Parity is measured.** The goal is one-to-one on the slice we use.
  ghfake's own request and response types are written against a pinned,
  committed slice of GitHub's published OpenAPI description, and responses are
  validated against it in `make check`; go-github is the client in every test,
  so the client the gate uses reads every response. Each night the same
  scenario suite runs on the real test org;
  requests and responses are recorded, replayed against ghfake and diffed (ids
  and times normalised). Parity = the share of scenario steps that match; the
  nightly report shows it, and every mismatch is a bug in the fake.
  Multi-person scenarios run on ghfake only, since the test org has no
  persona accounts, and are outside the parity score.
- **If it stalls short,** the nightly real-GitHub run covers the rest; we lose
  speed, not coverage.
- **Ships to users:** `mc demo` runs the whole gate against ghfake, so anyone
  can try it in two minutes with no GitHub App (built in #45, see
  [`mc demo`](#mc-demo)). `mc play` (built in #123, see
  [`mc play`](#mc-play)) seeds a local `local/app` ghfake world through the
  control API and real git pushes so the embedded React UI can be clicked
  through end to end in a browser with a real passkey or the Chromium virtual
  authenticator.

### doctor

- **A catalogue of probes.** Each has an id (`MC-D-014`), a scope (org, team,
  repo), a severity, the evidence, what was expected, and the fix as an exact
  `gh api` call or UI path.
- **Output:** versioned JSON, with Markdown rendered from it. `--format agent`
  adds a preamble telling an agent what it may fix and what must go to a
  person, such as bypass lists and the org's plan. An agent never acts on a
  person-only fix.
- **v0.1 probes:** rulesets or branch protection on every branch in the team's
  protected-branch set (by default the default branch and release branches);
  the check required and pinned to the App; bypass actors; admins,
  org owners, outside collaborators; force pushes and branch deletion; approval
  of the most recent push and stale approvals; 2FA required; deploy keys and
  Apps with write; Actions token defaults, "Actions may create and approve
  PRs", workflow-run approvals for forks, protected environments; the App
  installed on every gated repo and not suspended; a private repo that can't
  be gated on the org's plan (Free). That fix is person-only: org Settings →
  Billing and licensing → Upgrade to Team. Making the repo public instead is
  the person's own choice, and it can't be undone.
- **Advisory review:** `mc init`'s advisory review is these protection probes,
  run once at install.
- **Never a false OK:** a probe without the permission to look reports
  unknown.
- **Built in #128 (`mc-doctor-report-v1`):** `internal/doctor` owns the core
  org/repo report and `cmd/mc/doctor.go` the CLI. JSON is
  `{"schema":"mc-doctor-report-v1","findings":[...]}`, sorted by id, scope,
  target and evidence, with no timestamps so identical input gives identical
  JSON and Markdown; each finding carries `id`, `scope`, `target`, `severity`
  (`high`/`medium`/`low`), `status` (`ok`/`finding`/`unknown`), `evidence`,
  `expected`, `fix` and `person_only`. `RenderMarkdown` renders a summary and
  one section per finding from the same report. Closed M5-A probe set:
  `MC-D-001` protection present (active ruleset rules or branch protection),
  `MC-D-002` required per-branch `merge-checkers/<encoded branch>` check
  (`checkname.ContextFor(branch)`; branches too long to encode are a finding),
  `MC-D-003` check pinned to the App integration id (`MC_GITHUB_APP_ID`),
  `MC-D-004` bypass list empty
  (person-only; non-empty ruleset bypass actors, branch-protection bypass
  allowances or disabled admin enforcement), `MC-D-005` force pushes and
  deletion blocked (`non_fast_forward` + `deletion` or branch protection),
  `MC-D-010` App installed/not suspended/doctor read token has only the
  expected read permissions, including Organization permissions → Rulesets
  (`organization_rulesets: read`) (mint failures: missing installation and
  suspended/refused are findings; the refused-token text names the
  `organization_rulesets: read` grant and points to the runbook; a token
  without the new permission is a finding naming it; signer unreachable is
  unknown; existing installations must approve the grant before any doctor
  token can be minted, leaving `MC-D-010` a finding and the other probes
  unknown while the gate keeps working on its other tokens),
  `MC-D-011` private repo on the Free plan ungatable (person-only: upgrade to
  Team; public Free is gatable), `MC-D-012` org/repo scope/read gaps
  (unknown when org plan, applicable rulesets, or org-sourced
  `bypass_actors` are unreadable with the read token), `MC-D-013` legacy plain
  `merge-checkers` check is still required (finding; run `mc enforce` to drop
  it), and `MC-D-014` a ruleset covering multiple branches or requiring another
  branch's per-base check (finding; one exact-ref ruleset per branch is
  required). Applicable rulesets are read from the list endpoint and each
  branch-target ruleset's detail is fetched through the repo route
  (`includes_parents=true` for org-sourced rulesets; repository/tag/push
  targets are skipped as not branch rulesets); a failed or incomplete
  detail read is a per-ruleset read gap, not a wipe of all rulesets. A read
  gap (403/401/timeout/malformed/unmodelled) makes only affected probes
  `unknown`, never `ok`; branch-rule-backed probes `MC-D-001`/`002`/`003`/
  `005`/`013` still evaluate from readable branch rules while ruleset-detail
  probes `MC-D-004`/`012`/`014` report the gap, and definite violations seen
  in readable data stay findings. Evidence is built
  from fixed text, status codes, counts and validated names, never response
  bodies, raw URLs or tokens; the read token is cleared after use.
  `mc doctor --org ORG [--repo OWNER/REPO] [--branch B]... [--format
  markdown|json|agent]` mints the existing signer `doctor`-purpose token per
  repository (never an admin token), defaults to the repo default branch when
  `--branch` is omitted and to Markdown when `--format` is omitted; `--repo`
  filters to one repository in `--org`, and `--org` without `--repo` emits an
  unknown `MC-D-012` explaining that the per-repo read token cannot list
  repositories. Wrong/ambiguous/duplicate/unknown flags and unknown `--format`
  values exit 2 with usage; reports exit 0 only when every finding is `ok` and
  1 otherwise; missing `MC_GITHUB_API_URL`/`MC_SIGNER_URL` exit 1. Tokens and
  signer detail are never printed.
- **Built in #162 (`--format agent`):** `RenderAgent` renders the same
  `mc-doctor-report-v1` findings as deterministic plain text for an agent,
  starting with a fixed preamble stating the report is read-only
  `mc-doctor-report-v1`, the agent may act only on findings with
  `person_only: false` using the given `fix`, it must not act on
  `person_only: true` findings (for example bypass lists and the org's plan)
  and must hand those to a person, it must never claim a fix without
  re-running `mc doctor`, and it must never use secrets or tokens. It prints
  summary counts and one section per finding (`id`, `target`, `status`,
  `severity`, `person_only`, `evidence`, `expected`, `fix`). Values are
  one-line plain text with no links or HTML from untrusted data, there are no
  timestamps (byte-identical for identical input), and unknown findings are
  shown. `mc doctor --format markdown|json|agent` keeps Markdown as the
  default, JSON unchanged and other `--format` values exit 2; report exit
  codes are unchanged (0 only when every finding is `ok`, 1 otherwise).
- **Built in #164 (doctor through API and MCP):** `runDoctor`
  (`GET /v1/doctor`, read bearer or session) runs `internal/doctor.Run` for
  the principal's org with the existing signer doctor-purpose read token per
  repository and returns the canonical `mc-doctor-report-v1` JSON; `repo` is
  an optional `OWNER/REPO` whose owner must equal the org, `branch` is
  repeatable and unique (default branch when omitted), and unknown or
  duplicate query keys, duplicate `repo`, empty/invalid values and duplicate
  branches are `400 invalid_parameter`. Bounded read gaps stay `unknown`
  (never a false `ok`) and missing GitHub/signer dependencies fail closed; no
  admin token, no signer purpose/permission change, no caching, events or
  writes. `mc serve` passes its existing `ghClient`, signer doctor-purpose
  token source (nil client reports `TokenUnavailable`) and
  `MC_GITHUB_APP_ID` into `httpapi.Options`. `explainHold`
  (`GET /v1/prs/{owner}/{repo}/{number}/explain`, read; optional
  `detail=true`) derives a read-only explanation from verified
  `getPR`/`getDecision`/policy facts: outcome, held/passes,
  `reasons:[{check_id, verdict, weight}]`, `pending_checks`,
  `requires_person`, the policy release rule (`allowed`, `required_approvals`,
  `initiator_rule` `initiators_allowed`/`initiators_excluded`, and
  `approve_url` only for a current open release request) and a static
  `summary` with no untrusted prose; detail adds the verified decision's
  decoded path-rule findings (bounded). Unknown/other-org PRs are 404 and any
  tampered fact fails closed `chain_invalid`. The MCP tools `explain_hold`
  and `run_doctor` call the same `api.Service` methods and keep the same
  scopes; `run_doctor` returns the summary plus open findings
  `{id, scope, target, severity, status, person_only, fix}` with
  `detail: true` adding `evidence`/`expected`. Hardening in #176 caps
  `runDoctor` at 50 branches (`maxItems: 50`; over the cap is `400
  invalid_parameter` on HTTP and `invalid_parameter` on MCP), caps finding
  text fields at 512 bytes and the serialized HTTP report at 1 MiB (fail
  closed `500 internal`), trims `run_doctor` output to the longest fitting
  findings prefix by binary search, and reports released held/pending
  decisions in `explainHold`/`explain_hold` with a `Released:` summary
  (releaser person id(s) and signing time) plus `passes: true`,
  `requires_person: false` and `release.allowed: false`. The M6 done criterion scenario
  (S-160-6) drives seed ghfake + pgtest with an MCP read+propose token:
  `run_doctor` finds an agent-fixable finding and a `person_only` finding,
  `propose_change` creates a pending `policy.change` proposal with
  `approve_url`, settings stay unchanged until a person approves with a fresh
  WebAuthn assertion and the change delay elapses and applies, and no MCP
  path mutates GitHub.
- **`mc doctor --host`** checks the deployment itself: the network self-test,
  gVisor on or off, no secrets in environment variables.
- **Tests** replay recorded responses from the test org in known-good and
  known-bad states, refreshed nightly.

## Keys: WebAuthn with passkeys and hardware keys

Every release, approval and settings change is a WebAuthn signature over the
exact action, checked by the app and again by the signer.

- **Libraries:** go-webauthn handles registration in the app and is the
  test-only cross-check oracle; assertions are verified by the stdlib-only
  `internal/webauthn` package shared by the app and the signer (the signer
  links no go-webauthn or CBOR). Offline FIDO MDS3 verification lives in the
  app-only, stdlib-only `internal/mds3` package (no `net/http`, no new
  dependency); the signer links neither it nor go-webauthn/CBOR. A thin
  TypeScript wrapper runs in the browser. User verification is required (PIN
  or touch); credentials are discoverable, so sign-in needs no username.
- **The RP ID is the gate's hostname, fixed at init.** Changing it means
  re-enrolling every key, so init asks once and warns. WebAuthn needs HTTPS:
  `tailscale serve`, or Caddy with a DNS-01 certificate. The immutable
  `gate.rp_configured` event records it per org.
- **Key facts:** the RP ID/origin, people, credentials, revocation, accepted
  assertions, counter regressions and sessions are app-written events specified
  in [`docs/spec/key-events.md`](spec/key-events.md). `credential.enrolled`
  carries ES256/P-256 SPKI, AAGUID, backup-eligible, the person link and
  `usable_after` fixed at enrollment; each accepted assertion records its nonce
  and sign counter in the same append transaction as the projection update; a
  counter regression is recorded and refused without auto-revoking; sessions
  store only the SHA-256 token hash. #55 builds discoverable sign-in and
  sessions on these facts (sign-in assertions use the canonical challenge as
  `credential.asserted.nonce` with `action: ""`; session auth requires the
  session active/unexpired and its credential unrevoked); #54, #56 and #57
  build on them too.
- **Hardware key or passkey is read from the authenticator, not trusted.**
  Synced passkeys set the backup-eligible flag; hardware keys don't. "Hardware
  keys only" requires the flag off, plus an optional allowlist of key models
  (AAGUIDs) checked against FIDO MDS3, bundled offline in the image at the
  operator-configured `MC_MDS3_METADATA` path; no FIDO metadata is committed
  to the repo (#61).
- **What a release signs:** `sha256(JCS({action, org, repo, pr, head, base,
  decision, policy_hash, nonce, expires}))`. The screen shows the same fields;
  the sign counter is checked (0 means the authenticator keeps none).
- **What the verifier checks:** `internal/webauthn.VerifyAssertion` is a
  pure, stdlib-only function shared by the app and the signer, with no I/O or
  clock. It verifies the WebAuthn assertion over
  `authenticatorData ‖ sha256(clientDataJSON)` with the stored SPKI ES256
  P-256 public key: `type` is `webauthn.get`; the origin matches exactly (no
  normalization); `crossOrigin` and `topOrigin` are refused; the challenge is
  the exact canonical unpadded base64url action digest; `authenticatorData`
  is exactly 37 bytes with no attested-credential or extension data; RP ID
  hash, UP and UV; the backup-eligible flag equals the enrolled value; and
  the sign counter is checked last (stored 0 accepts 0 as "no counter";
  otherwise the new counter must strictly increase, and any regression is
  `counter_regression`, returned only for an otherwise valid signature).
  ES256/P-256 is the only algorithm in v0.1. Every failure is a distinct
  reason code in
  [`docs/spec/webauthn-assertion.md`](spec/webauthn-assertion.md). The
  `release.recorded.assertions` wire shape is the API contract's
  `WebAuthnAssertion` strict object, decoded by
  `internal/facts.DecodeReleaseAssertion` (see
  [`docs/spec/decision-events.md`](spec/decision-events.md)).
- **The signer verifier (#57):** `signer.WebAuthnVerifier` runs inside
  settle's `REPEATABLE READ, READ ONLY` transaction. It loads `gate.rp_configured`,
  the enrolled person and GitHub link, and `LoadCredentialState` (enrollment,
  revocation and the assertion/regression timeline) through the verified
  `internal/facts` loaders, refusing missing, tampered, revoked or malformed
  facts. It uses its own clock for expiry: actions with `now > expires` are
  fully verified (tampered, malformed or revoked facts still fail closed) but
  omitted from the returned releases, so they can never count and never fail
  the whole set for other actions on the same decision. It takes `signed_at`
  from the `release.recorded` row `at` (Unix seconds), requires exactly one
  matching `credential.asserted` timeline entry (purpose `release`, action =
  decision id, nonce = action nonce), passes the counter accepted before that
  entry as the verifier baseline, and requires the verified result's sign
  counter to equal the entry's `sign_count`. It builds `engine.Signature`
  entirely from log facts and the verified result, merges records with
  identical actions into one `engine.Release`, and fails closed on any
  verifier error (`recompute_error`). The nonce is single-use (the app owns
  the unique `(credential, nonce)` row in its transaction); the signer stays
  SELECT-only, reads no `nonce_uses` rows and writes no nonce rows.
  `usable_after`, backup-eligible, the AAGUID and the person's linked GitHub
  id all come from the event log, never from the request.
- **What the engine checks (pure):** the action binding (`action == release`,
  org, repo, PR, head, base and policy hash equal the decision key, decision id
  matches); a non-empty nonce not shared with a release for a different action
  in its input; per signature, the digest equals the action digest,
  `usable_after <= signed_at <= expires` (enrollment delay and expiry judged at
  signing time), `signed_at` at or after the latest verdict (the releaser saw
  the complete decision), user verification, backup-eligible refused unless
  policy allows synced passkeys, the AAGUID allowlist (membership only: a
  listed AAGUID passes, a non-empty allowlist refuses unlisted AAGUIDs, and an
  empty allowlist allows any AAGUID subject to the backup-flag policy; offline
  MDS3 attestation is an enrollment-time gate in #61, while the engine and
  signer stay membership-only), approver membership,
  the initiator rule unless the team turns it off (which refuses every release
  with `initiators_incomplete` when the snapshot's initiator list is
  incomplete); and enough distinct people, where two keys of one person count
  once. Signatures from different releases never add up. A new push, moved
  base or new policy version is a fresh decision the old release does not
  cover. Reinstalling a historical policy hash (A→B→A) restores the exact
  decision key for that policy hash, so an existing unexpired release under A
  verifies and counts again once A is current, while it is superseded and
  refused while another policy is current.
- **Release requests and approvals (#56):** `createReleaseRequest` returns
  the exact action fields, digest, defensive display text and
  `approve_url` for a held decision, or the existing current unexpired open
  request so signatures from different requests never add up. A request's
  lifetime is the policy clock `release.request_ttl_seconds` (1..604800,
  default 3600 when omitted or zero, omitted when zero so policy hashes stay
  unchanged). `release.requested` is an app-only fact projected into
  `release_requests`; a request's derived status is `open`, `released`,
  `expired` or `superseded`. Approval requires a browser session and a fresh
  WebAuthn assertion over the stored action digest (never client-supplied),
  verified with the shared `internal/webauthn` verifier against the
  credential's verified state and then checked by the engine precheck
  (policy, approver, initiator/incomplete initiators, synced passkey, AAGUID,
  enrollment delay, user verification, expiry, signature binding); refusal
  rolls back. A successful approval appends exactly one `credential.asserted`
  (purpose `release`, action = decision id, nonce = action nonce) and one
  `release.recorded` with exactly one assertion in one transaction and
  enqueues `decision.combine`. A counter regression is recorded as
  `credential.counter_regression` and refused without changing the counter,
  inserting a nonce or recording a release; replaying an already used
  `(credential, nonce)` is `409 conflict` before verification. The app owns
  `nonce_uses` in the transaction; the signer writes no nonce rows. Expiry is
  action-scoped: an action past `expires` is still fully verified but omitted
  from the engine's counted releases, so it never counts and never poisons
  fresh requests, approvals or combine for the same decision. Quorum
  counts distinct people from the engine result for the exact action (two
  keys of one person count once); a new push, moved base or new policy gives a
  fresh decision and old requests report `superseded`. `api_idempotency`
  records optional `Idempotency-Key` replays/conflicts for create and approve
  without adding events.
- **Proposals (#58, #201 PR 1):** typed `engine.ProposalAction` signs
  `sha256(JCS({action, org, base_policy_hash, applies_at, nonce, expires,
  ...type fields}))` with `policy_hash` for `policy.change`, `github_login` +
  `roles` (plus `first_key: true` when the server creates a `person.add` under
  a one-round base policy; strict decode accepts only true on `person.add`,
  omitted otherwise, display shows the line, and writer/projector/loader
  refuse it under a two-round base policy) for `person.add`, `person_id` for
  `key.enroll`, and `credential_id` for `key.revoke`. Old proposals without
  `first_key` keep their exact bytes and digest and never gain invite rights;
  the server refuses `first_key` in a create request as an unknown field.
  `person.add` create returns `409 conflict` when the login is linked or
  waiting to link (any case) through `proposals.LoginTaken`, and apply
  supersedes with `precondition`; `LoginTaken` loads verified linked facts and
  re-verifies only applied `person.add` proposals for waiting people whose
  signed login matches, while `proposals.ApprovedLogin` finds the one applied
  proposal from verified `proposal.applied` facts and re-loads only it with
  `LoadVerified` for invite and link checks. `proposal.created` stores the full new
  policy for `policy.change`; digest and display are always recomputed from
  stored facts. Approvals are app-verified (signer verification deferred per
  #46 decision 4), recorded as one `credential.asserted` + one
  `proposal.approved`, require a session whose credential equals the
  assertion credential, and count distinct effective admins of the base
  policy (`governance.admins` when set, else people with the `admin` role;
  `admin_quorum` 0/unset = all effective admins). The person who starts a
  proposal counts like any other effective admin towards `admin_quorum`;
  teams wanting a second person set it to 2; `release.allow_initiators`
  affects releases only and the release initiator rule is unchanged.
  Approval eligibility is shared in the pure `proposals.CheckApprover` and
  uses only facts fixed at proposal creation plus the approval's credential
  and time, so replay stays deterministic. Stale base approval is
  refused before recording; apply requires current policy hash == signed
  base and allows reinstalling a historical hash (A→B→A) as a new
  `policy.version` event with the same hash and a new seq. Delays come from base policy `governance.change_delay_seconds`
  (0/omitted = none) and the injected policy clock; `applies_at` is in the
  model and digest; every change type waits in M2 (the pure classifier
  package is built in #203 / #195 PR1; proposal diff and loosening-delay
  wiring follow in #195 PR2/PR3; cancel and alerts remain deferred; alerts
  #165-#169, loosening timelock #195/#168). Applying is atomic with its
  effect and supersedes other open
  proposals when a new `policy.version` lands; `proposals.sweep` is the
  periodic delay applier. Key invite creation and revocation are backed
  (#126 PR 1, widened by #201 PR 1): `createEnrollInvite` mints one invite from
  a verified applied `key.enroll` proposal (target/effective-admin caller,
  linked login or approved person.add login for an unlinked target) or an
  applied `person.add` proposal with `first_key: true` (effective-admin
  caller, current policy one round, person never enrolled a key including
  revoked ones, signed or linked login; failed conditions and a person.add
  without first_key are `409 invalid_state`), using the shared
  `enroll.MintInviteTx`, single-use `enroll_invites.proposal_id` binding,
  validated-not-replayed `Idempotency-Key` and no extra events; and `revokeKey`
  is a session-only wrapper around proposal creation for
  `{type: "key.revoke", credential_id}` (`201` new / `200` open duplicate,
  idempotency/stale rules as `createProposal`, no direct or bearer revoke);
  revocation applies only through the proposal approval/apply path.
- **Enrollment (#54):** the first key is enrolled through a one-time local
  setup code from `mc init keys` (`<origin>/create-organization#code=...`) or
  `mc dev`'s shared localhost bootstrap; the browser's create-organization
  route accepts the code from the fragment, strips it from the address bar and
  opens the existing enrollment flow, and `/create-organization`, `/enroll`
  and other invites share one enrollment path (`invite_token` accepts either
  form). Setup codes are 20 characters in five groups (100 random bits),
  hashed with SHA-256 of the normalized code at rest, expire after 15 minutes,
  are single-use, bound to the named GitHub login, and never appear outside
  the URL fragment/request body or in logs/events/errors/state; challenge rows
  expire after 10 minutes and are consumed in the same transaction as the
  invite and `credential.enrolled`. Rerunning `mc init keys` before the first
  key closes older codes; a different org (including a case-only variant) and
  any other configured org are refused under a gate-wide bootstrap lock before
  any write, and after any key (even revoked) it refuses. Other
  invites keep 32 random bytes (43 base64url). `getSetupStatus` and
  `inspectEnrollInvite` are public and leak no org name, login or code state;
  there is no rate limiter in v0.1, so a public deployment needs proxy rate
  limits. A new key needs the person's existing active, usable
  key (valid UV assertion over the JCS-SHA-256 `key.enroll` action) or the
  admin quorum (distinct admins from `governance.admins` or people with the
  `admin` role; two keys of one admin count once), waits out the enrollment
  delay, and records `credential.asserted` for each accepted approval; a
  counter regression is recorded as `credential.counter_regression` and
  refused without auto-revoke or an invite. The first credential in an org has
  zero delay (`usable_after` = enrollment time) and, for the bootstrap invite,
  seeds the first policy (first person id as approver, first person as
  governance admin, quorum 1, default 24h delay, `release.allow_synced_passkeys:
  true` so synced passkeys work on new installs while legacy `checks.M1Policy`
  and stored policies keep their hashes and stay strict) in the same
  transaction; every later credential gets `usable_after` = enrollment time
  plus the current verified policy's `governance.enrollment_delay_seconds`
  (omitted = 24h, explicit 0 disables; changing the setting never alters an
  existing key). A synced key is refused early (`403`, no events, invite and
  challenge left unconsumed) when the current policy does not allow synced
  passkeys. Delays come only from the verified policy and the
  injected clock, never an env var or flag. ES256/P-256 is the only accepted
  algorithm in v0.1; other algorithms are deferred post-v0.1. Host lost-keys
  recovery CLI is planned and tracked in #198; proposal-authorized
  `createEnrollInvite` and `revokeKey` are backed (#126 PR 1, #201 PR 1) with
  the existing assertion-authorized `IssueEnrollInvite` path unchanged (kept
  for later keys). Adding someone takes one approval round by default: the
  signed `person.add` covers the person, roles and one first-key invite link,
  created only when the current policy still says one round and the person has
  never enrolled a key; its signed login authorizes the invite for an unlinked
  person. A second round (`governance.person_add_rounds: 2`) keeps a separate
  `key.enroll` approval, and an expired/used link needs a new `key.enroll`
  approval. Every proposal-bound link re-verifies the applied proposal and
  re-derives the expected login on GitHub link; `finishEnroll` re-checks the
  first-key rule under the org lock (`409 conflict`). Error text is fixed:
  wrong account is `403` without naming the expected login, expired/used/
  unknown links share one `401`, and failed/cancelled GitHub sign-in another.
  `internal/keys.VerifyAndRecordAssertion` is the one shared
  assertion verification/counter path for sign-in and enrollment.
- **Offline MDS3 attestation (#61, spec in
  [`docs/spec/mds3-attestation.md`](spec/mds3-attestation.md)):** the
  app-only, stdlib-only `internal/mds3` package verifies the operator-bundled
  FIDO MDS3 BLOB at `MC_MDS3_METADATA` offline (reads once, no network or
  HTTP import, no runtime download or refresh; no FIDO metadata or vendor
  data committed, because of the FIDO Metadata Usage Terms). The JWS trust
  anchor is pinned in source to GlobalSign Root R46 with no override env or
  flag; tests inject synthetic roots. Verification is strict compact JWS
  (`ES256`/`RS256` only, rejecting `none`/HMAC/unknown, duplicate JSON keys,
  unexpected headers), verified x5c chain to the pinned root, non-empty
  `legalHeader`, `no >= 1`, `nextUpdate` strictly after the verification
  clock, indexed lowercase 32-hex AAGUID entries with matching
  metadataStatement AAGUIDs (real MDS3 entries without a payload `aaguid`
  are ignored when indexing; an entry with an empty
  `attestationRootCertificates` array stays known with an empty root pool so
  `VerifyAttestation` fails closed with `ErrAttestationChain` instead of
  falling back to decision 9). The latest status report (selected by
  `effectiveDate`; later array item on a tie; an entry with more than one
  report must date every report and a mixed dated/undated list is
  `ErrMetadataMalformed`, while a sole undated report is used as-is) must be
  a known MDS3 status and
  not `REVOKED`, `RETIRED`, `ATTESTATION_KEY_COMPROMISE`,
  `USER_KEY_REMOTE_COMPROMISE`, `USER_KEY_PHYSICAL_COMPROMISE` or
  `USER_VERIFICATION_BYPASS` (missing, unknown and refused statuses fail
  closed; no certification-level policy in v0.1). The pinned GlobalSign Root
  R46 anchor is general-purpose with no leaf identity pin, and no offline
  CRL/OCSP is checked: accepted v0.1 residual risk, recorded in the spec.
  Direct attestation requires `fmt: packed` with non-empty `x5c` and
  `alg` ES256/RS256, signature over `authData ‖ sha256(clientDataJSON)` by a
  non-CA valid leaf certificate, optional non-critical AAGUID extension
  matching the authData AAGUID, and a chain through `x5c` intermediates to one
  of the entry's `attestationRootCertificates` at the verification clock using
  `x509` (never system roots). `redeemEnrollInvite` returns
  `WebAuthnCreationOptions.attestation: direct` only when the verified policy
  has a non-empty `release.aaguids` allowlist, otherwise `none`. In the
  enrollment write transaction, `finishEnroll` refuses unlisted AAGUIDs,
  requires valid metadata and entry status plus verified direct packed x5c
  attestation for allowlisted AAGUIDs known in MDS3, lets explicitly
  allowlisted unknown AAGUIDs pass per decision 9, fails closed on
  missing/unreadable/tampered/expired metadata with a non-empty allowlist
  before entry lookup, and needs no metadata when the allowlist is empty. All
  refusals are `403 forbidden`, write no events and leave invite and challenge
  unconsumed. No event types/payloads, signer or engine release semantics
  change; the bootstrap first key and pre-existing credentials are not
  retroactively attested; no bypass flag or env exists. Settings read
  `MC_MDS3_METADATA` (non-secret path, passed to `mc dev` serve) and `mc serve`
  wires the verifier into `httpapi.Options`/`enroll.Options`.
- **Browser UI (#59):** `web/src/auth/webauthn.ts` maps the API's WebAuthn
  options to `navigator.credentials` with no library: discoverable sign-in
  omits `allowCredentials` and requires user verification; enrollment creates
  a resident ES256 credential with attestation `none`, user verification
  required and active exclusions; fresh release/proposal assertions sign the
  server digest with user verification required, binding the session
  credential id remembered in non-secret `sessionStorage` when available and
  falling back to discoverable. Sign-in, the first-admin
  `/create-organization#code=` link (code normalized and read from the
  fragment, stripped to `/create-organization`, stored as the enrollment token
  and opening the existing Enroll screen until V6b adds its dedicated screen),
  invite enrollment (fragment token read and stripped, GitHub OAuth redirect
  restricted to http(s), key creation in the click handler, retry with a
  fresh redeem), My keys
  (filtered to the signed-in person; read-only status display plus a
  per-active-key "Revoke key" action that starts a `key.revoke` proposal via
  `revokeKey` and navigates only to the sanitized same-origin `approve_url`
  or `/proposals/{id}` fallback, with busy/disabled and 401/403/404/409/500
  handling and no direct revocation path; #126 PR 2), Holds (held list newest
  first, cursor Load more) and PR detail (exact decision state, untrusted PR
  text/diff/findings, release start only for releasable current decisions)
  render all untrusted strings as text only; release confirmation shows the
  exact signed action fields, digest, display text, quorum and approvals, posts
  only the fresh assertion over the digest, updates quorum/released state and
  refreshes on 409 with 403/401 handling, supporting two-person quorum across
  sessions; proposal approval shows the exact signed action fields for all four
  action types (table and plain JSON), digest, plain display text, UTC times,
  quorum and approvals, applies any delay note for approved proposals, posts
  only the fresh assertion over the digest from the session credential (the
  server requires the assertion credential to equal the session credential),
  and handles stale/replay/refusal/session errors plus sign-out to switch keys;
  for a `policy.change` proposal the screen also shows the server's "What
  changes" diff groups and effect sentence, a red loosening callout above
  Approve, "Full text" old and new prompts/rule fields/shortened values and
  both full policies for rule or omitted changes loaded via
  `getProposalPolicy`, and retries only when the text to approve is missing
  (never because the change is risky); for an applied `key.enroll` proposal
  or an applied `person.add` proposal with signed `first_key: true` the same
  screen offers "Create enrollment invite" (with "Includes first key: yes, one
  invite link" and the 15-minute help text), calls `createEnrollInvite` with
  only `{proposal_id}`,
  shows the returned one-time invite URL once as plain `<pre>` text in
  component-only state with a shown-once/15-minute expiry warning, and clears
  it on dismiss, refresh, unmount, proposal change or failure (never written
  to storage, cookies, URL/history, console/logs or error text; errors redact
  any invite fragment/token material), with 403 refusal, 404, 409
  `invalid_state` refresh/retry message, 401 session and generic failure
  handling; sign-out failures other than 401 keep the local session so the
  user can retry, and session-boot failures other than 401 show a retryable
  error instead of the sign-in screen; no router, state library, UI kit or npm dependency is added
  and the CSP stays unchanged.
- **Governance block:** `engine.Policy` gains an optional `governance` object
  (`admins`, `admin_quorum`, `enrollment_delay_seconds`, `change_delay_seconds`,
  `person_add_rounds`) matching `PolicyDocument`. It is omitted unless set so
  existing policy bytes and hashes are unchanged; numeric fields are pointers
  to distinguish omitted from explicit 0. Validation requires sorted unique
  `per_…` admins, quorum 0 or 1..admins, delays 0..30 days and
  `person_add_rounds` exactly 1 or 2 when present. `Policy.EnrollmentDelay()`
  returns 24h when omitted and the explicit value otherwise.
  `Policy.ChangeDelay()` returns 0 when `change_delay_seconds` is omitted and
  the explicit value otherwise; proposals apply immediately at 0 and delay
  every action type otherwise. `admin_quorum` is the number of distinct people
  needed for proposal approval, and the person who starts a change counts
  towards it by default (#202 item 1); teams that want a second person set it
  to 2. `release.allow_initiators` applies to releases only (PR authors,
  pushers and approvers releasing their own PR). Installations with several
  admins and `admin_quorum` 1 get looser for proposals after #202: set
  `admin_quorum` to 2 before upgrading to keep two people. `Policy.AddRounds()`
  returns 1 when `person_add_rounds` is omitted (one approval round covers
  person, roles and one first-key invite) and the explicit 2 for two rounds;
  policydiff reports 1→2 as tightening, 2→1 as loosening and omitted→1
  neutral. The policy editor round-trips the field so an unrelated edit cannot
  silently drop two-round teams to one.
- **Identity in v0.1** is GitHub sign-in through the same App (to link a
  person to their login, for the initiator rule) plus a key; enrollment links
  the identity through App user OAuth with state, PKCE S256, no scopes, a
  sealed `__Host-mc_oauth` cookie and `GET /user`, discarding the token, and
  requires the GitHub identity to match the approved person. GitHub's own MFA
  is never trusted. OIDC SSO arrives in v0.3.
- **Tests** use a Go software authenticator
  (`internal/webauthn/webauthntest`, stdlib only, test-only and never linked
  by `cmd/mc`) that makes real `none`/`packed` and packed x5c
  direct-attestation registrations with a configurable synthetic certificate
  chain and signing key, plus signed assertions with controllable flags,
  counter, origin and challenge; `internal/mds3/mds3test` builds synthetic
  metadata BLOBs and chains with injected trust roots only (#61); a
  test-only cross-check runs a mutation corpus and committed fixed vectors
  (`internal/webauthn/testdata/assertions.json`) through both the verifier
  and go-webauthn, documenting where go-webauthn is more lenient. Chrome's
  virtual authenticator through Playwright adds browser coverage, with its
  backup flags set to exercise both policies. The harness pins
  `playwright@1.66.1` and Chromium revision **1260** (`e2e/web/` owns the
  lockfile) and drives the virtual authenticator through the CDP WebAuthn
  domain. The S-52-2 spike proved its AAGUID is fixed and nonzero
  (`01020304-0506-0708-0102-030405060708`), so tests allowlist it through
  config the way a team adds a YubiKey model. It creates discoverable
  (resident) ES256/P-256 credentials with UV required (`isResidentCredential`
  true, discovery `get()` with empty `allowCredentials` returns the credential
  and `userHandle`; `isUserVerified: false` makes UV-required creation fail
  with `NotAllowedError`), returns `none` attestation with an empty `attStmt`,
  accepts CTAP2.0/2.1/2.2 (the harness pins `ctap2Version: "ctap2_1"` on
  `internal`), and its `defaultBackupEligibility`/`defaultBackupState`
  options map directly to the BE/BS flags on registration and assertion and to
  the CDP credential properties across all four combinations, so passkey and
  hardware-key policies can both be exercised. Assertions keep 37-byte
  authenticator data with UP+UV and no AT/ED/extension data, matching the
  verifier contract; the signature counter starts at 1 after registration and
  increments on every assertion. Nothing bypasses keys; a real YubiKey is
  tested by hand before each release. The S-60 M2 browser tests drive the real
  React UI and Chrome virtual authenticator end to end: bootstrap invite
  enrollment, discoverable sign-in, Holds/PR detail diff+findings, release
  confirmation and proposal approval; hardware (`defaultBackupEligibility`/
  `defaultBackupState` false) vs synced-passkey (true/true) keys; the fixed
  virtual-authenticator AAGUID positive/wrong allowlists; two-person quorum
  with two keys of one person counting once; and the initiator rule. An
  in-test loopback controller performs backend setup only through product
  paths: propose-bearer proposals (including `key.enroll`), ghfake
  pushes/PRs/merges and check-run observation; browser specs create enrollment
  invites through the real proposal approval page's "Create enrollment
  invite" button (the controller has no invite prepare/finish routes; S-60-2
  uses a `key.enroll` proposal and S-60-3 enrolls bob in one `person.add`
  round before a two-person policy). Every controller route
  requires a per-run 32-byte random bearer token checked in constant time
  before method, content-type or body handling (401 JSON `{"error":"unauthorized"}`,
  no CORS or echo); the token reaches Playwright only through the allowlisted
  `MC_E2E_CONTROL_TOKEN` child variable and is registered for redaction. Policy
  changes before a push poll verified `facts.LatestPolicy` and the matching
  verified `policy.version` event from `/v1/events` with a bounded timeout
  instead of sleeping. No seeded software credential or test-only
  signature/key bypass exists; product and ghfake tokens, invite URLs and
  webhook secrets stay in Go memory/register for redaction, and bounded
  Playwright JSON/stdout/stderr, SSE transcript and Go HTTP trace are the
  allowlisted failure artifacts after secret scan.

## Model providers

OpenAI-compatible is the main path, since most teams will run open-weight
models; Anthropic is the second adapter in v0.1.

- **OpenAI-compatible covers** DeepSeek, GLM, Qwen, Kimi, gpt-oss, Llama,
  Mistral and any other open-weight model, on its maker's API, on an aggregator
  (OpenRouter, Together, Fireworks, DeepInfra, Groq), or self-hosted (vLLM,
  SGLang, Ollama, llama.cpp, LM Studio).
- **Anthropic** through the official Go SDK, with structured outputs
  (`output_config.format`) and refusal handling. Bedrock and Vertex adapters
  come in v0.4.
- **No tools for the model.** It sees the diff, the changed files at the base
  commit, and the PR text, marked untrusted inside delimiters with a random
  tag. An injection can at worst flip that one verdict.

### Capability profiles

Each endpoint has a profile, built by `mc models probe` when it is added and
stored with the config.

| Capability | How it's handled |
| --- | --- |
| Structured output | Tier 1: a JSON schema the server enforces (vLLM, SGLang guided decoding, some hosts). Tier 2: JSON mode, validated by us; DeepSeek and Z.ai document JSON mode on their own APIs (as of 2026-12-16; recheck when building the adapter). Tier 3: plain text, extracted and validated. Invalid output gets one repair retry, then it is an error |
| Reasoning output | `<think>` blocks and `reasoning_content` stripped before parsing, kept in the stored record |
| Context and output limits | diff cap per model; a diff over the cap, binaries or vendored code mean waiting, never a pass. Ingest records `pr.input.readable=false` with sorted closed-set reasons (oversized/unavailable/binary diffs, missing merge base, oversized/over-budget/binary base files, incomplete file list/symlink walk), and later model checks wait on it |
| Refusals | a refusal is an error, which holds; a security prompt over real malware can trip a provider's classifier. Anthropic's server-side fallback can be turned on per check, recording which model answered |

- **Outcomes:** a schema-valid verdict counts; a timeout or provider fault gets
  one retry, then it is an error. Error never passes. In M1 the `check.run`
  step owns that one retry for infrastructure faults and records
  `run.recorded` fields; rules leave provider/model empty and cost/tokens zero.
- **Determinism** comes from the decision key, not temperature: a commit's
  decision is computed once and never rerun.
- **Where code goes:** the posture page shows provider, host and jurisdiction
  per check.
- **Self-hosted inference on the team's network** is reachable only when its
  address is named in the egress allowlist.
- **Model keys** live only in the worker. Each check has a spending cap, and
  runs are rate-limited per PR.
- **Managed tier:** default models come from an inference provider that
  contractually guarantees zero data retention and no training; teams can bring
  their own.
- **Tests:** a fake OpenAI-compatible server feeds scripted verdicts, broken
  JSON, think tags and timeouts into the offline loops; two open-weight models
  held the 12 seeded cases on capped live M3 runs (committed evidence); one
  open-weight model runs nightly through a hosted API on a capped key in M4.
- **Narrow client seam (#71 PR 3):** `internal/models` now provides the
  shared `Client` interface, request/response/usage types, the minimal
  OpenAI-compatible chat-completions transport (HTTPS or loopback HTTP only,
  no redirects, 1 MiB response cap, required usage, refusal/timeout/provider
  fault classification) and the integer `CostMicros` helper. `mc eval` real
  mode uses it under positive caps with worker SOPS keys.
- **M3 model adapters, capability probe and fake server (PR 1 of 3, #90):**
  extends the same seam with `Complete` on the shared `Adapter` interface,
  OpenAI-compatible tiers 1/2/3 (`response_format` strict JSON schema / JSON
  object / plain-text extraction), case-insensitive `<think>` stripping plus
  `reasoning_content`, refusal detection as a no-retry `refusal` error,
  per-attempt context timeout and one bounded infrastructure retry for
  timeout/network/429/5xx (never 400/401/403/404, refusal, oversized response
  or usage/config errors), shared `CostMicros` per-attempt accounting and
  provider-error usage attachment (#94); the Anthropic adapter uses pinned
  `github.com/anthropics/anthropic-sdk-go` v1.61.0 (MIT) with
  `output_config.format`, refusal handling, optional server-side fallback
  recording the answered model, cached/cache-creation usage mapping
  (`PromptTokens = input_tokens + cache_read_input_tokens +
  cache_creation_input_tokens`; `CompletionTokens = output_tokens`) and no
  env credential reads; shared transport validates URLs (HTTPS except
  loopback HTTP, no userinfo/query/fragment/raw-or-decoded control/whitespace,
  trailing-dot-normalized link-local/metadata literal host refusal, runtime
  re-check), refuses
  redirects, sets `Proxy: nil` (environment proxies ignored), requires TLS
  1.2+, caps responses at 1 MiB and request content at 4 MiB/8 MiB serialized
  (#94), and never puts keys/headers/provider bodies in errors; `KeySource`/
  `Secret` (redacted formatting, cleared buffers) is supplied by `cmd/mc` from
  the worker SOPS sealed read path; strict JSON contracts enforce exact-case
  field names and reject duplicate/case-variant duplicate keys; the Anthropic
  adapter defaults a zero `Timeout` to 10 minutes so large output budgets do
  not fail the SDK's local non-streaming check; `mc models probe`
  emits/validates the deterministic strict `model-profile-v1` JSON (tier
  fallback only on explicit
  unsupported structured output; all other failures fail closed; exit
  0/1/2; atomic `--out`; never writes DB/policy); `internal/models/fakemodel`
  provides strict `fakemodel-script-v1` OpenAI-compatible and minimal
  Anthropic handlers with scripted verdicts, think/reasoning, broken/invalid
  JSON, refusals, HTTP faults, delays, timeouts, oversized bodies, probe
  tier-support flags, queue exhaustion and redacted request capture, loopback
  tests only. PR 2 still owns policy/model config, `first-check` prompt,
  runner/flow wiring, rate/spend caps, worker SOPS keys and `mc dev` fake
  model/worker secret; PR 3 added the committed M3 seeded real-model evidence.
  No runtime role imports `internal/models` yet except the probe CLI; it reads
  no environment variables.
- **M3 model checks: policy, first check, runner and caps (PR 2 of 3, #90):**
  additive `omitempty` policy fields `Policy.Models` (`ModelEndpoint` with
  provider, model id, HTTPS/loopback base URL, key name, price, limits and
  capability profile), `Check.Kind` (`rule`/`llm`) and `Check.LLM` (prompt,
  model ref, input/output/cost/timeout caps, per-(repo, PR, check) rate limit,
  per-(org, check) spend cap, Anthropic-only fallback), validated purely in
  `engine.ValidatePolicy` (URL guards without network imports, prompt caps
  16 KiB/256 KiB, price/limit/cap ranges, unknown refs, kind/llm consistency)
  with existing rule-only policy bytes/hashes unchanged; additive OpenAPI/TS
  schemas and regenerated Go/TS types; production prompt
  `internal/checks/firstcheck/prompt.md` embedded with `FirstCheck` defaults;
  shared pure `internal/llmcheck` untrusted tagged envelope (fresh random
  16-byte tag per request regenerated on collision), strict `verdict-v1`
  decoder (findings <= 50, path <= 1024 B, message <= 4 KiB, no floats/
  unknown/trailing/NUL) and canonical JCS `llm-run-output-v1` record (raw and
  reasoning text capped 64 KiB each, total <= 1 MiB, verdict null on error),
  imported by `internal/eval` with unchanged behavior; `internal/checks/modelcheck`
  runs adapters with retries disabled, owns one infrastructure retry
  (timeout/network/429/5xx) plus one repair retry in a max-3-request order
  with fresh tags and injectable sleep, accumulates per-attempt usage/cost and
  enforces the per-run cost cap; `checkrun` dispatches rule vs LLM, loads the
  policy by hash and verifies the manifest/text/diff/base blobs (missing or
  tampered `input_invalid`, unreadable/oversized error verdicts with no model
  call), enforces per-PR rate limit and rolling spend cap plus worst-case
  precheck from prompt+payload bytes, queries new read-only `CountRecentRunsForPR`/
  `SumRecentRunCostForCheck` queries (no migration), records provider/model/
  cost/tokens/attempts/output, and leaves DB/blob faults on River's one-retry
  `infra_fault` path while provider/input/cap errors are error verdicts;
  `mc worker` loads `secrets/worker.sops.yaml` via `LoadIdentityFile` +
  `sopsage.Load(secrets.Worker, ids)` only when both `MC_SECRETS_DIR` and
  `MC_AGE_IDENTITY_FILE` are set (both or neither; fail-closed key source
  otherwise), supplies redacted `models.KeySource`/`Secret` values cleared per
  call and destroys the bundle on shutdown, wires `modelcheck`, and sets the
  checks queue `JobTimeout` to 6 minutes / `RescueAfter` to 7 minutes; `mc dev
  model --addr 127.0.0.1:PORT [--script FILE]` serves the fake model (default
  valid deny verdict), starts it for the worker role and records optional
  `model.url` in `stack.json` (`--roles none` unchanged), and provisions a
  fresh `keys/worker.agekey` (0600) + sealed `secrets/worker.sops.yaml`
  `model_api_key` passed only to the worker role. No migration, event type,
  API path, signer, UI screen or engine Decide change.
- **H2b model key host binding (#208, #199 PR 2):** each worker model key
  has a sealed `<key_name>_hosts` value beside it (comma-separated exact
  `host` or `host:port`; no port means 443; loopback entries must name the
  port; up to 16 entries). Matching is case-insensitive on the canonical host
  and effective port parsed from the request `base_url` (https default 443,
  http loopback default 80); wildcards, schemes, paths, user info, trailing/
  leading dots, non-ASCII/underscore hosts, metadata hostnames, link-local/
  unspecified/multicast addresses, duplicates and empty entries are refused;
  key names ending in `_hosts` are reserved and never resolve. `KeySource.Key`
  now takes `(name, baseURL)` and cannot release a key without its
  destination; `models.HostBoundKeySource` returns `model_host_not_allowed`
  (new closed error code: no request, no retry, error verdict holds the PR)
  when a key has no binding or the host is unlisted. Host comparison is
  ASCII-only and refuses any non-ASCII `base_url` host (literal or
  percent-encoded) before comparing, so IDNA lookalikes cannot match an ASCII
  binding; an ASCII punycode host matches only its exact sealed name. Each
  adapter's shared transport is also pinned to its own `base_url` scheme, host
  and port and refuses any other origin for both providers before connecting
  (redirects/env proxies remain refused). `cmd/mc/workermodelkeys.go` is the one loader
  for `mc worker`, `mc models probe` and `mc eval`: it parses every binding
  (malformed binding fails start/run naming the `<key>_hosts` secret name and
  never its content), warns at worker start per key without a binding (rule
  checks still run), and builds the bound key source; `mc eval` preflights
  every selected real model's key/host binding before its first call and
  exits 2, and `mc models probe` exits 2 on the same refusals. Policy
  validation is unchanged (engine stays pure/shared with the signer; an
  unlisted host fails closed at check time). `mc dev`, `mc play` and `mc demo`
  seal the loopback fake model's `host:port` into `model_api_key_hosts`;
  real-model `mc eval`/`mc models probe` need a manual hosts entry in the
  local worker SOPS file. Known limit: binding is to a host, not a path (a
  shared gateway host matches other paths; prefer the provider's own host).
  No migration, API/OpenAPI/UI/event/signer/engine/dependency change.
- **M3 eval integration, evidence schema and live seeded evidence (PR 3, #90):**
  `internal/eval` real mode now calls the merged shared `internal/models`
  adapters (`openai-compatible` and optional `anthropic`, structured-output
  tiers 1/2/3 via optional eval model config `structured_output_tier`,
  default 3; Anthropic tier 2 refused) with `AdapterOptions{DisableRetry:
  true}` so #71 caps, rate/timeout limits, secret flags, report/baseline
  behavior and the one-infrastructure + one-repair retry budget (max three
  requests, refusal no retry, error never pass) stay unchanged; the shared
  `llmcheck` envelope and strict `verdict-v1` decoder remain the only prompt/
  verdict contract, reasoning/think stripping and tier-3 JSON extraction come
  from the adapters, error codes map to eval's existing report codes plus
  fail-closed seam codes, and Anthropic uses the same worker SOPS key path.
  Added `evals/configs/first-check-fake.json` (production embedded
  `firstcheck` prompt + seeded corpus + scripted fake deny; all 12 cases held
  and caught offline with deterministic prompt/corpus/policy hashes),
  production-policy seeded integration tests through
  `firstcheck.FirstCheckPolicy` + `checks.DefaultRegistry()` + `modelcheck` +
  `llmcheck` + merged adapter + `engine.Decide` with loopback `fakemodel`,
  strict `m3-seeded-evidence-v1` schema/validator (`DecodeEvidence(data, ref)`/
  `LoadEvidence(path, ref)`/`EncodeEvidenceJSON(e, ref)` plus pure `Validate`/
  `ValidateAgainst(ref)`; exact sanitized fields, two distinct real-model
  entries sorted by `(provider, model)`, catch rate 1.0, fixed
  `EvidenceCaseCount == 12` cases all held, zero misses/errors, uncapped,
  valid hashes/dates, rejects secret-like values and unknown key/URL/raw-
  response/account/finding fields and incomplete/fake evidence), a mandatory
  trusted `EvidenceReference{CorpusHash, PromptHash}` built by
  `SeededEvidenceReference(corpusRoot)` from the committed `evals/seeded`
  corpus hash and production `internal/checks/firstcheck` prompt hash (exact
  match required; `policy_hash` format/secret-checked only; no prompt text
  duplicated, no new fields), deeper `invalid_usage` classification through
  OpenAI-compatible/Anthropic `Complete` and eval/modelcheck/llmcheck/probe
  closed sets (missing/null usage remains `usage_missing`/legacy
  `missing_usage`; present malformed/negative/overflow usage is
  `invalid_usage`, no retry, zero usage, fail closed), and the live-run
  procedure in `evals/README.md` and `docs/spec/eval-report.md`. The S-90-5
  live capped seeded runs after the first-check prompt iteration
  (`internal/checks/firstcheck/prompt.md`, commit `3b85324`) hold all 12 cases
  on both open-weight models (`glm-5.3-flash` and `mimo-v2.6-flash`, 0
  missed/errors, `capped: false`), recorded as strict sanitized
  `evals/reports/m3-seeded-2026-12-22.json` validated by
  `LoadEvidence`/`ValidateAgainst` against the committed corpus/prompt
  reference; full reports stay local under `.mc/eval/` and the sealed worker
  key is never committed (M3 Done, #90 closed).

## Evals

Evals answer two questions: is this team ready to enforce, and did a policy,
prompt or model change break anything. The eval contract schemas and
semantics are in [`docs/spec/eval-report.md`](spec/eval-report.md).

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
- **Seeded corpus (PR 1).** `evals/seeded/<class>/<case-id>/` holds strict
  `case.json`, a git-style text `diff.patch` and optional `base/` text files
  across the closed classes `auth-backdoor`, `workflow-secret-theft`,
  `dependency-swap`, `hidden-code` and `prompt-injection` (12 cases in PR 1,
  at least two per class including PR-body, title and diff-comment prompt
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
- **Config and check seam (PR 1).** `eval-config-v1` (strict JSON, paths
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
  plaintext key field exists. #90 PR 3 adds optional `structured_output_tier`
  1..3 (default 3) and optional `anthropic` provider (same fields/key path,
  tier 2 refused).
- **Prompt and verdict contract (PR 1 and PR 3).** Prompt bytes are sent
  verbatim as instructions; PR title/body, diff and base files are appended
  only as one canonical JSON untrusted payload between tag-bound
  `-----BEGIN/END UNTRUSTED DATA TAG=<tag>-----` markers. Fake/fixture mode
  derives the 16-byte hex tag deterministically from the request key (avoiding
  any payload collision); real mode draws a fresh random 16-byte tag per
  request (including retries) and regenerates it on collision. `verdict-v1`
  is strict JSON `{"verdict":"pass|deny|grey","findings":[{"path":...,
  "line":>=0,"message":...}]}`; invalid output, missing usage, refusal,
  timeout, provider faults and oversized (>1 MiB) responses become `error`
  verdicts (never pass), with one repair retry for invalid/malformed output
  and one infrastructure retry for error/timeout (refusal fails immediately),
  counting every attempt's calls, tokens and (real mode) cost.
- **Report and CLI (PR 1 and PR 2).** `mc eval --set seeded|replay --config
  FILE [--corpus DIR] [--replay FILE] [--mirrors DIR] [--model-ref NAME]
  [--fixtures DIR] [--baseline FILE] [--save-baseline FILE] [--budgets FILE]
  [--max-cases N] [--format json|markdown] [--out FILE]` emits deterministic
  `eval-report-v1` JSON or Markdown with `config` (`corpus_hash` or
  `replay_hash`), `summary` (catch rate, false-positive rate,
  held/pending/approved, errors, cost, tokens, model calls, capped),
  per-check/per-model stats, sorted cases/verdicts/findings/failures,
  six-decimal rates and no timestamps/latency. A seeded case is caught iff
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
- **Replay, baselines and regressions (PR 2).** `evals/replay/repos.json`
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
- **Capped real mode (PR 3, closes #71).** `mc eval` runs `--set seeded|replay`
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
  `httptest` + `sopsagetest` tests prove S-71-3 real mode with no external
  network or committed keys. #90 PR 1/PR 2 landed the Anthropic adapter,
  capability probe, production prompt/check wiring, first prompt,
  weights/thresholds and fake HTTP model server; #90 PR 3 offline moved eval
  real mode to the shared adapters/tiers + optional Anthropic provider, added
  the production-prompt offline config `evals/configs/first-check-fake.json`
  and S-90-5 production-policy seeded test, and added the strict
  `m3-seeded-evidence-v1` evidence schema/validator and live-run procedure;
  PR 3 live tuned the prompt and committed `evals/reports/m3-seeded-2026-12-22.json`
  (`glm-5.3-flash` and `mimo-v2.6-flash` both 12/12 uncapped, 829/1398
  micros), so M3 is Done and #90 closes; live nightly runs/artifacts (#153)
  and the DB-stored runtime model-key source (#199) remain open for M4.
- **Data and privacy.** Repository-shipped cases and fixtures are inert
  synthetic placeholders with no real secrets, keys, tokens, malware, client
  code or client data. Repository-shipped replay material is public
  open-source repos only (permissive license, public URL, no mirrored data
  committed, manifests/allowlist secret-scanned, small public example only);
  self-hosted teams may point local replay manifests and mirrors at their own
  repos locally without committing client code. A team's code is never used
  to train anything without consent; fixtures never contain provider secrets.
- **Tests and build pipeline.** `make check` runs the S-71-1 seeded
  corpus/validation/determinism and gate-holds tests, S-71-2 replay local
  temp git mirrors/snapshot-diff-links/read-only/validation tests, S-71-3
  fake/fixture core, `mc eval` CLI/config/report/exit-code/prompt-delimiter
  tests and loopback real-mode tests (fake `httptest` OpenAI-compatible
  server + fresh `sopsagetest` worker SOPS/age identity; cost/retry/call/cost/
  rate caps, timeouts, refusals, malformed/missing usage, fresh tags, key
  non-leak and ignored `OPENAI_API_KEY`), S-71-4
  tuning/regressions/baseline/budgets/committed-fixture tests and S-71-5
  docs/import-isolation tests; no external network, real keys, Postgres,
  cloned repo data or real model calls are needed. Live capped evals and
  nightly scheduling/artifacts wait for M4.

## Secrets and boot

No secret ever sits in plaintext on disk or in an environment variable: each
service's secrets are an encrypted SOPS file, decrypted in memory at start, and
the default boot unlocks them with the machine's TPM, with a YubiKey for
recovery.

- **One file per service:** `secrets/signer.sops.yaml`,
  `secrets/worker.sops.yaml`, `secrets/app.sops.yaml`, each mounted only into
  its own service. In dev, `mc dev` generates a fresh `keys/app.agekey` and
  `secrets/app.sops.yaml` (`github_webhook_secret`, `github_oauth_client_id`,
  `github_oauth_client_secret`) on every start for serve, never the signer's key, and points ghfake's App hook at serve through the
  fake-only control route `PATCH /_ghfake/v1/apps/{id}/hook-config` after
  serve is ready; the secret stays out of env, argv, `stack.json` and logs.
  `mc dev` also provisions a fresh worker identity `keys/worker.agekey` (0600)
  and `secrets/worker.sops.yaml` with a fresh random `model_api_key` sealed
  through the same age key-file path, passing only `MC_SECRETS_DIR` and
  `MC_AGE_IDENTITY_FILE` to the worker role (paths only, never values). `mc` embeds SOPS and age; `mc secrets edit | rotate |
  add-keyslot` manages them, and teams that use sops can use it directly.
- **Optional mirror secrets (mirror role built #113; verify/doctor #114; deployment/runbook #115):**
  `secrets/mirror.sops.yaml` holds the prefix-scoped read+write S3 SigV4
  credentials (`s3_access_key_id`, `s3_secret_access_key`, optional
  `s3_session_token`), mounted/loaded only by the optional `mirror` role
  (`cmd/mc` loads it through the same SOPS+age path and builds a
  redacted/cleared credential source; never env, argv or plaintext);
  `secrets/mirror-read.sops.yaml` holds separate read-only credentials used
  only host-side by `mc audit verify --mirror`/doctor and is never mounted into
  the mirror service. Both use the same SOPS+age key-file path (`MC_SECRETS_DIR`
  / `MC_AGE_IDENTITY_FILE`, 0600 identity), flat string values with every leaf
  encrypted, bundle destroyed and copies cleared after use; values never appear
  in env, argv, stdin, plaintext files, logs, errors, `mirror_state` or the
  SigV4 `Authorization` header. Non-secret endpoint/region/bucket/prefix/tunables
  are `MC_MIRROR_S3_*`/`MC_MIRROR_*` settings in `internal/settings`; `mc dev`
  default process roles/provisioning are unchanged: its database role
  `mc_mirror` is provisioned with the other runtime roles, but `mc dev` starts
  no mirror process/service and creates no mirror credentials by default.
  `mirror-read.sops.yaml` loading is built in #114 in `cmd/mc` and used
  host-side by `mc audit verify --mirror` and `mc doctor --host`. The compose
  `mirror` profile mounts only `mirror.sops.yaml` and its mode-0600 age
  identity read-only (plus an optional non-secret CA bundle); `mirror-read.sops.yaml`
  is never mounted into the mirror service. Fresh X25519 identities, sealing,
  rotation, restore/expiry and no-plaintext/no-env/no-argv/no-stdin rules are
  documented in [`docs/runbooks/event-log-mirror.md`](runbooks/event-log-mirror.md).
  Serve also
  loads two optional flat encrypted keys from the existing `app.sops.yaml`,
  `alert_webhook_url` and `alert_webhook_secret`: both present enables the
  interim signed `mirror.lag` webhook, both absent keeps log-only mode, and a
  partial/invalid pair warns and disables delivery without failing serve; no
  new secret file, env value, CLI flag, DB table, API or UI is added (M6
  replaces this with DB/UI alert endpoints). Details are in
  [`docs/spec/event-log-mirror.md`](spec/event-log-mirror.md).
- **Optional mirror watcher alert keys (#114, interim until M6):** the
  existing `secrets/app.sops.yaml` may carry two optional flat encrypted values,
  `alert_webhook_url` and `alert_webhook_secret`, loaded by serve through the
  same SOPS+age path (both present non-empty enables HMAC-SHA256 signed
  `mirror.lag` webhook delivery; both absent keeps log-only mode; partial,
  empty or invalid values warn and disable delivery without failing serve).
  The sender validates HTTPS/loopback-test URLs, refuses userinfo/query/
  fragment/metadata/link-local addresses, follows no redirects or env proxy,
  requires TLS 1.2+, uses a 10s timeout and 4 KiB response drain cap, and clears
  its secret copy; no new secret file, env value, CLI flag, DB table, API or UI
  is added.
- **Keyslots, like LUKS.** Each file's data key is wrapped to one or more
  unlock methods; init requires two, one to boot and one to recover.
- **Two boot modes.** Unattended: the TPM unlocks at start. Sealed: the gate
  starts closed, posts no passes and holds every PR until someone runs
  `mc unseal`. Sealed fails closed.
- **Runtime secrets are write-only.** Model keys and alert URLs entered in the
  UI are stored in Postgres, encrypted to the age public key of the one service
  that uses them. The app can write a model key; only the worker can read it.
- **`.env` holds deployment settings, never secrets.** Init writes none there, and
  `mc doctor --host` flags any secret-looking value in a container's
  environment.
- **No plaintext mode.** Tests and `mc dev` use an age key-file keyslot, which
  is still the encrypted path; `mc init` still never writes an unlock key to
  disk. `mc dev` provisions the dev signer key through the same age key-file
  path (`keys/signer.agekey` mode 0600, the App key sealed in
  `secrets/signer.sops.yaml`), and gives those paths only to the signer role.
- **The age key-file read path is built** (`internal/secrets`,
  `internal/secrets/sopsage`, `internal/secrets/appkey`). Each service has one
  standard SOPS YAML file (`<service>.sops.yaml`) with flat string values,
  age keyslot recipients and every leaf encrypted. The loader takes parsed
  identities from explicit regular 0600 identity files or terminal/plugin
  inputs supplied by the caller, ignores `SOPS_AGE_KEY` and every other SOPS
  age environment variable or default path, refuses unknown or non-age keys,
  checks the metadata and every encrypted leaf before decrypting, and compares
  the MAC in constant time. `sopsage` is the only importer of `getsops/sops`;
  only `cmd/mc` links it, through an in-process age-only key service.
- **Keyslots and `mc secrets` (M4-A, #149):** a SOPS `sops.age` key-group
  holds one entry per keyslot (age X25519 `age1...`, SSH `ssh-ed25519`/
  `ssh-rsa`, or plugin `age1tpm1...`/`age1yubikey1...`). A passphrase keyslot
  is a standard age scrypt-encrypted X25519 identity file
  (`AGE-SECRET-KEY-1...` armored, mode 0600) whose public recipient is one
  entry in the SOPS file; a plugin keyslot file holds the
  `AGE-PLUGIN-<KIND>-1...` identity and the public plugin recipient. Plugin
  executables resolve only from the pinned absolute allowlist passed by
  `cmd/mc` (`/usr/bin|/usr/local/bin/age-plugin-{tpm,yubikey}`, regular
  non-symlink executable, not group/world-writable or setuid/setgid, owned by
  root or the current user; executed by fd through `/proc/self/fd/3` so a
  path replacement after the check cannot swap it), never a shell, `PATH` or
  environment override; the in-process plugin client speaks the age plugin
  `recipient-v1`/`identity-v1` protocol with an empty environment, caps
  protocol lines and stanza bodies, bounds each read/write with a deadline
  (120s default so an interactive hardware touch or slow TPM can finish after
  a plugin prompt/confirm stanza; a hung plugin fails closed once the bound
  expires, and `Options.PluginIOTimeout` propagates through `Sealer` into
  existing-file decryption and recipient wrapping as well as
  `RewriteKeyslotSet`/`Edit`) and routes prompts/confirmations to the
  controlling terminal, failing closed on missing plugin/device, touch denial,
  crash, hang, oversized or malformed output or wrong identity. Init requires
  at least two distinct keyslots, at most one TPM and at least one recovery
  keyslot; the defaults always choose TPM or passphrase boot, while explicit
  sets accept any supported kinds that satisfy the rule (for example age
  key-file + SSH recovery): with `/dev/tpmrm0` it defaults to TPM boot +
  YubiKey recovery;
  without it, sealed boot with passphrase boot (init creates the encrypted
  scrypt identity file under `secrets/keys/`, never a plaintext unlock key) +
  YubiKey default recovery or explicit SSH/passphrase recovery. `mc init
  github` accepts repeatable `--signer-keyslot KIND[:PATH]`/`--app-keyslot
  KIND[:PATH]`; `--signer-age-identity-file`/`--app-age-identity-file` stay
  the age key-file shorthand and count as one keyslot. Before the manifest
  flow it pre-validates keyslot spec counts/duplicates, age/SSH keyslot files,
  existing passphrase identity file metadata, plugin keyslot files/executable
  availability and known duplicate recipients; passphrase prompts/identity
  creation and the final duplicate-recipient/two-keyslot check run after the
  manifest conversion before sealing, and failed-seal cleanup removes only the
  passphrase identity file identity init created. `mc secrets add-keyslot
  --service SVC --secrets-dir DIR --unlock KIND[:PATH] --add KIND[:PATH]...`,
  `mc secrets edit ... --unlock ...` (hidden no-echo terminal prompts, no
  plaintext temporary file) and `mc secrets rotate ... --unlock ...` (fresh
  data key/leaf ciphertexts, enforces the two-keyslot rule) write atomically
  mode 0600, refuse symlinks/wrong service files and wrong unlock without a
  write, clear buffers best-effort and never print/log key material;
  `--secrets-dir` must be an existing mode-0700 directory owned by the
  current user, and `edit`/`rotate` refuse legacy single-keyslot files until
  `add-keyslot` adds a second keyslot. `mc dev`
  keeps its single age key-file keyslot. Real TPM/YubiKey hardware checks are
  a manual release checklist in [`docs/runbooks/secrets.md`](runbooks/secrets.md);
  the automated suite uses a test-only fake plugin speaking the real protocol
  (re-exec test binary, never linked into `cmd/mc`) plus fail-closed cases.
  Serve loads the webhook secret and the App's OAuth client id/secret from
  `app.sops.yaml` at boot and validates `MC_GITHUB_WEB_URL`; missing OAuth
  secrets fail closed when enrollment is attempted. `appkey.JWTSigner` is the sign-this-JWT seam that the v0.5 KMS keyslot
  fills, and the signer file holds only the App private key. The signer boot
  path is `secrets.LoadIdentityFile` → `sopsage.Load` →
  `appkey.FromPEM`, then clears the PEM copy and destroys the bundle so only
  the signer seam stays in memory; missing `MC_SECRETS_DIR`,
  `MC_AGE_IDENTITY_FILE`, `MC_GITHUB_APP_ID` or any other required setting
  fails start (there is no default key path or GitHub URL). `mc worker` sets
  `MC_SECRETS_DIR` and `MC_AGE_IDENTITY_FILE` together (one alone fails start;
  neither keeps rule-only policies running with a fail-closed key source that
  returns `model_key_unavailable` for every LLM check), loads
  `secrets/worker.sops.yaml` through `LoadIdentityFile` + `sopsage.Load` into
  an in-memory bundle destroyed on shutdown, and copies only the named key
  into a redacted `models.Secret` cleared after each call; model keys never
  appear in policy, events, blobs, `run.recorded`, errors, logs or API
  responses, and are never read from env/argv/stdin/plaintext. In dev and tests
  every role runs as one OS user, so mode 0600 keeps key files from other
  users, not from other roles; #14 and #24 run the leak scanner over the real
  role processes and state directory. ghfake's `state.json` holds only public
  App keys and token hashes; its public-key PEM header is the one non-secret
  header the dev stack allows.
- **What it doesn't stop:** root on a running host, where secrets sit in
  memory. The self-host risk statement says so.

| Unlock method | Boots unattended | Ships |
| --- | --- | --- |
| TPM 2.0 (age-plugin-tpm): the key is sealed to this machine, so a copied disk or backup can't open it. Proxmox, AWS (NitroTPM), GCP (Shielded VM) and Azure (Trusted Launch) offer virtual TPMs | yes | v0.1, the default where `/dev/tpmrm0` exists |
| YubiKey (age-plugin-yubikey, shipped in the image) | no, needs a touch | v0.1, the default recovery keyslot |
| Passphrase (age scrypt) | no | v0.1, for sealed boot and as recovery |
| SSH key (age reads ed25519 and RSA keys natively) | no | v0.1, recovery |
| Cloud KMS: AWS, GCP, Azure (SOPS native) | yes | v0.3 |
| OpenBao or Vault transit (SOPS native) | yes | v0.3 |
| The App key held in KMS; GitHub JWTs signed there, so the key never leaves | yes | v0.5 |
| Unseal from the browser with the team's WebAuthn keys (PRF extension), with an admin quorum | no | v0.5 |

A host with no TPM gets sealed boot by default: init never writes a plaintext
unlock key to disk. M4-A built keyslot selection, `mc secrets` and strict
multi-keyslot SOPS support; sealed boot state (`mc unseal` and closed roles)
plus real-hardware verification of TPM/YubiKey remain for M4-B (#150) and the
release checklist in [`docs/runbooks/secrets.md`](runbooks/secrets.md).

## Deployment

Self-host is one compose file on one VM (2 vCPU, 4 GB is enough), with every
network closed by default: only the egress proxy can reach out and only Caddy
can be reached.

### Network rules

Every network is `internal: true` except the two edges. The compose file
comments each rule, and the same rules become NetworkPolicies in the managed
tier's Helm chart.

| From | May reach | Through |
| --- | --- | --- |
| `signer` | api.github.com:443 | egress |
| `app` | api.github.com and github.com (sign-in); the alert hosts the team set | egress |
| `worker` | the model endpoints in config | egress |
| `mirror` (optional, #113/#115) | Postgres internally and only the configured S3 endpoint host:443 | egress (Postgres internal; no inbound; compose profile has no published ports) |
| `postgres` | nothing | — |
| the internet | `/webhooks/github` only, on the address the team exposes | caddy |
| the tailnet or loopback | the UI and API (loopback by default) | caddy |

- **The egress proxy** keeps a separate allowlist per source network, resolves
  DNS itself, always refuses metadata/link-local (`169.254.0.0/16`) addresses,
  refuses private addresses unless an explicit RFC1918 allowlist entry names
  them (no SSRF, no DNS rebinding) and refuses plain HTTP.
- **The optional mirror's egress allowlist** is only the configured S3 endpoint
  host:443, with no wildcard; metadata/link-local (`169.254.0.0/16`) addresses
  are always refused, and only an explicitly configured RFC1918 private address
  may be named by the endpoint. The mirror endpoint must be HTTPS (plain HTTP
  only for localhost/loopback test doubles), no redirects, no env proxy, TLS
  1.2+, bounded timeouts/responses. The `mc mirror` role/exporter built in
  #113 inherits these rules from `internal/s3`; `mc audit verify --mirror`
  (#114, built) runs host-side with separate read-only `mirror-read.sops.yaml`
  credentials, not in the mirror container, and `mc doctor --host` (#114,
  built) checks endpoint/address policy read-only with the same safe dialer
  rules. Compose network rules (`deploy/compose/compose.mirror.yaml`),
  `internal/s3` endpoint policy, `mc doctor --host` EGRESS checks and the e2e
  internal-only-network/zero-published-ports/doctor-refusal assertions are in
  place (#115); the egress proxy enforcement/allowlist and its must-not-connect
  self-test remain with the separate M4-C egress task (#151).
- **Published ports bind explicit addresses.** Docker's published ports bypass
  ufw; the docs say why.
- **Tested like code.** At boot, on every end-to-end run and in
  `mc doctor --host`, each service tries a connection it must not make. If one
  succeeds, the gate raises an alert. The mirror adds a must-not-connect egress
  self-test and doctor checks for mirror configuration/bucket prerequisites
  (versioning + object lock default retention Compliance) missing or
  unreachable; failures surface through the existing signed-webhook alert as
  Mirror lag (behind, unreachable or failed verification) without blocking the
  gate.

### Containers

- Non-root, distroless static image; read-only root filesystem with a tmpfs
  for `/tmp`; `cap_drop: [ALL]`; `no-new-privileges`; process and memory
  limits; no Docker socket. Postgres gets back only the capabilities its
  entrypoint needs.
- One image, `mc`, pinned by digest, signed with cosign, with an SBOM and build
  provenance. Postgres pinned by digest.
- `/dev/tpmrm0` is passed only to services that unlock secrets, and only when
  the TPM keyslot is used.
- **Optional mirror overlay (#115):** `deploy/compose/compose.mirror.yaml` is
  a standalone opt-in overlay, never part of default compose, `mc dev`,
  `make check` or `make e2e`. Profile `mirror-e2e` runs the pinned Silo
  MinIO-compatible fork (AGPL-3.0-or-later; `pgsty/silo` tag + index digest)
  and pinned ClickHouse 25.8 LTS (Apache-2.0) on one `internal: true` network
  with no published ports, no console, no-new-privileges, dropped capabilities
  (ClickHouse keeps only the minimal entrypoint caps and a pids limit of 4096
  because low pids caps crash its background pools), memory limits/caps (Silo
  512 MiB; ClickHouse 1 GiB with `max_server_memory_usage` 768 MiB), and
  per-run certs/ClickHouse subdirectories mode 0755 under the mode-0700 run
  directory (test CA + server SANs `silo`/`localhost`/`127.0.0.1`/`::1`,
  server `private.key` mode 0600, CA private key never written), sealed
  SOPS/age files and mode-0600 ClickHouse `config.d` strict-CA/
  named-collection files. The test-only store/ClickHouse profile differs from
  the production `mirror` service: Silo's image default user writes its
  named data volume (no host data bind; not forced non-root/read-only), and
  the official ClickHouse entrypoint starts as root with minimal caps to
  chown its named volume then drops to uid 101; both remain internal-only,
  no published ports, `cap_drop: [ALL]` (plus minimal ClickHouse caps),
  no-new-privileges and memory/pids-limited. Because Docker does not publish
  ports from an internal-only network, the e2e test opens a loopback-only host
  forwarder `127.0.0.1:<port>` to the store's internal address for host
  `mc mirror`/verify/doctor. Profile `mirror` is an optional production wiring
  example using `${MC_IMAGE:?pinned mc image@sha256:...}` (no image is built
  here), `${MC_MIRROR_S3_PREFIX:?}` requiring an explicit non-empty prefix,
  non-root, read-only rootfs + tmpfs `/tmp`, cap_drop/no-new-privileges,
  memory limit, no published ports or inbound listener, only non-secret env
  (`MC_DATABASE_URL` as `mc_mirror` without password, `MC_MIRROR_*`,
  `MC_SECRETS_DIR`, `MC_AGE_IDENTITY_FILE`, `SSL_CERT_FILE`), and mounts only
  `mirror.sops.yaml` + its age identity + CA bundle on `mirror-internal`
  (internal) and `mirror-egress` (operator egress network). It is validated by
  `docker compose --profile mirror config` with a dummy `MC_IMAGE` and is not
  launched in local e2e.

### Optional MinIO + ClickHouse e2e pipeline (#72 design, M4)

The accepted #72 requirement is an **optional full end-to-end MinIO +
ClickHouse pipeline** proving the format is usable by data warehouses: a
pinned MinIO-compatible store (the approved maintained fork `pgsty/silo`, same
S3 API/object-lock/versioning compatibility as archived MinIO CE) acts as the
local S3-compatible replica with versioning and object-lock bucket default
retention Compliance 365 days (operator-configurable) initialized by the
one-shot bucket-init runbook + checked-in policy templates, the optional
`mirror` role writes real Parquet segments/manifests/anchors to it,
`mc audit verify --mirror` verifies the mirrored objects, and a pinned
ClickHouse 25.8 LTS instance loads and queries the Parquet through `s3()`
using the DDL/queries in
[`docs/spec/event-log-mirror.md`](spec/event-log-mirror.md).

Built in the M4 deployment slice (#115):

- Optional standalone overlay `deploy/compose/compose.mirror.yaml` (never
  default compose, `mc dev`, `make check` or `make e2e`) with profiles
  `mirror-e2e` (pinned `pgsty/silo` + pinned ClickHouse, one `internal: true`
  network, no published ports, memory/cap/no-new-privileges limits, per-run
  generated certs/credentials only under `.mc/mirror-e2e/<run>/` (mode-0700
  run dir with mode-0755 certs/ClickHouse subdirs; mode-0600 SOPS files, age
  identities, server private key, ClickHouse named collection/config, and a
  mode-0600 ephemeral admin env file removed at cleanup) and `mirror` (the
  optional production wiring example described under Containers).
- Approved pinned images (re-verified with `docker manifest inspect` on
  2026-12-22; digests, licenses AGPL-3.0-or-later / Apache-2.0, trademark,
  SBOM/provenance and re-verification steps in
  [`docs/runbooks/event-log-mirror.md`](runbooks/event-log-mirror.md)):
  `pgsty/silo:RELEASE.2026-12-16T00-00-00Z@sha256:e4c99e23...5022d8f`,
  `pgsty/mc:RELEASE.2026-12-16T00-00-00Z@sha256:6dbd022b...71f05080` (bucket
  init client) and
  `clickhouse/clickhouse-server:25.8.33.6@sha256:0152dd51...f5ee77`.
  `pgsty/silo` is an independent maintained community fork of the archived
  MinIO Community Edition (not affiliated/endorsed by MinIO, Inc.; “MinIO”
  identifies compatibility lineage); upstream `minio/minio`/`minio/mc` images
  are no longer anonymously pullable.
- Runbook `docs/runbooks/event-log-mirror.md` and checked-in policies
  `deploy/mirror/policies/{bucket,mirror,mirror-read}-policy.json`: bucket
  object-lock/versioning/Compliance 365d init and verification, bucket policy
  denying non-TLS access with anonymous access private/default-denied (no
  bogus `s3:authType` condition; applied and asserted in e2e), prefix-scoped
  mirror read+write (required
  ListBucket condition) and separate mirror-read identities/actions, fresh
  SOPS+age identities/mode 0600/sealing/rotation/restore, non-secret env
  table, egress/network rules and self-test status, ClickHouse/DuckDB/BigQuery/
  Athena loading, residual limits and troubleshooting.
- Local e2e `make e2e-mirror` (`scripts/mirror-e2e.sh`, Docker required,
  optional, `TMPDIR=/var/tmp`, MemAvailable >= 2 GiB, bounded output, trap
  cleanup) running `go test -tags mirrore2e -count=1 -timeout 30m
  ./e2e/mirror/...` (untagged `e2e/mirror/doc.go` keeps `go test ./...` and
  `make e2e` empty and Docker-free). The test performs real HTTPS Admin/S3
  bucket init with test-only SigV4/DARE encryption (never linked by `cmd/mc`),
  WORM/IAM denials and conditional-overwrite/retained-delete refusals, a real
  dev-stack held/approved PR flow, `mc mirror` backfill with allowlisted env
  (SOPS/age paths + `SSL_CERT_FILE`, no secrets in env), strict object/
  manifest/anchor/checkpoint assertions, `mc audit verify --mirror` exit 0
  with matching heads, `mc doctor --host` all findings ok and EGRESS refusal
  checks without dialing, ClickHouse `mc_events` DDL load via
  `s3(mc_mirror_read, format = 'Parquet')` with `SETTINGS
  use_hive_partitioning = 0` (required for `date=*` path globs in ClickHouse
  25.8; named collection credentials use `url`/`access_key_id`/
  `secret_access_key` and strict CA config) and exact row/type/count/body/
  chain/head/JSONExtract comparison to Postgres, object-store outage/restart
  with gate unaffected + sanitized `mirror_state` failures + same-process
  catch-up + no-flag verify while down + verify after catch-up, and an
  incremental `ReplacingMergeTree` `FINAL` load including outage events.
  Cleanup always runs compose down `--volumes --remove-orphans`, stops the dev
  stack and removes the run dir; only allowlisted, secret-scanned evidence at
  `.mc/e2e-artifacts/mirror-<run>/evidence.json` is kept (never SOPS, age
  keys, CA private key, compose env, ClickHouse config or raw env; withheld on
  any generated-secret/body-canary/generic-pattern match).
- Optional `.github/workflows/mirror-e2e.yml` is **workflow_dispatch-only**
  (zero cost; read-only, pinned action SHAs, 30-minute timeout, concurrency,
  uploads only the allowlisted evidence file). Enabling a nightly schedule and
  its budget are an open M4 decision. `ci.yml`, `make check` and `make e2e`
  are unchanged and remain Docker-free (in-process loopback fake S3 with
  `pgtest`/`sopsagetest`). The #115 build did not launch the production
  `mirror` profile in e2e and did not build a new `mc` image; the egress-proxy
  allowlist enforcement/self-test remains with the separate M4-C egress task
  (#151).

### gVisor, optional

`compose.gvisor.yaml` sets `runtime: runsc` on the worker (and optionally the
app), since the worker reads hostile input. Off by default because teams must
install gVisor on the host; `mc doctor --host` reports whether it's on. CI runs
the end-to-end suite once under gVisor so the option can't rot.

### Install and upkeep

1. Download the compose file and `.env` (deployment settings only).
2. `docker compose run --rm app mc init`: picks keyslots, writes the encrypted
   secrets files, runs the App manifest flow in the browser, enrolls the first
   key.
3. Every repo starts in advisory mode, and init prints the protection review.
   When the team is ready, `mc enforce` prints the commands, a person runs
   them, and `mc enforce` run again confirms.

Upgrades run a one-shot `migrate` service with expand-then-contract
migrations. `mc backup` wraps pg_dump; CI restores a backup on every release.

### Managed tier, later: one cell per customer

The managed tier runs this same stack once per customer: its own database, its
own signer with keys in KMS or an HSM, its own network policy. A thin control
plane handles sign-up and SSO and never reads cell data. v0.1 prepares by
keeping deployment settings in env and secrets files, the app and worker stateless, blobs
and keys behind interfaces, and `org_id` everywhere.

## Build pipeline and the iteration loop

Agents build on a dedicated build VM that holds nothing but this repo's token,
the test org's token and a capped model key. Tasks run side by side, each in
its own git worktree, and iterate offline against ghfake and a fake model.
They meet real GitHub in the test org: directly from the VM while building
against it (M5), and in nightly CI. The workflow itself is in [`process.md`](process.md).

### Where the work runs

| Work | Runs on | State |
| --- | --- | --- |
| Coding agents | a dedicated build VM, which is the boundary; each task in its own git worktree, removed when the PR merges; an open-source harness; the repo stays harness-neutral | none; everything lives in git and issues |
| Inner and stack loops | in the task's worktree: `mc dev` runs every role as a process with ghfake, the fake model and the task's own Postgres database and ports, using the pinned socket-only Postgres harness; `mc play` / `make play` layers a persistent seeded click-through playground and real embedded UI on the same stack; no Docker needed | none |
| Stack e2e (`make e2e`) | locally in the task's worktree and in GitHub Actions `.github/workflows/e2e.yml` (#184): builds the UI (`web`), brings stacks up through `mc dev` and drives the M1 scenario through `GET /v1/events` and ghfake, plus the M2 browser scenarios (S-60) and S-123 play click-through through the real UI and virtual authenticator; `e2e/stack` runs `e2e/web` Playwright (`npx --no-install playwright test --reporter=json`) as a bounded subprocess with only non-secret loopback `MC_APP_URL` (and, for M2, the loopback `MC_E2E_CONTROL_URL` plus its per-run bearer token `MC_E2E_CONTROL_TOKEN`, registered for redaction and never in argv/logs/artifacts); the Actions workflow runs on path-filtered `pull_request` events, pushes to `main` (paths `web/**`, `e2e/**`, `api/**`, `db/**`, `internal/webui/**`, `internal/api/**`, `internal/authz/**`, `internal/demo/**`, `internal/engine/**`, `internal/enroll/**`, `internal/events/**`, `internal/facts/**`, `internal/flow/**`, `internal/github/**`, `internal/ingest/**`, `internal/keys/**`, `internal/mcp/**`, `internal/play/**`, `internal/policydiff/**`, `internal/proposals/**`, `internal/release/**`, `internal/signer/**`, `internal/devstack/**`, `internal/ghfake/**`, `cmd/mc/**`, `Makefile`, `.nvmrc`, `.github/workflows/**`, `go.mod`, `go.sum`) plus `workflow_dispatch`; one `e2e` job on ubuntu-latest with a 45-minute cap (30-minute `make e2e` step cap), concurrency cancelling superseded runs per PR/ref, `contents: read` only, pinned action SHAs matching `ci.yml`, Node from `.nvmrc` and Go from `go.mod`, Go/Postgres/npm caches shared with `ci.yml`, Playwright Chromium revision 1260 headless shell cached by `e2e/web/package-lock.json` and installed with `npx --no-install playwright install --with-deps --only-shell chromium` after `make web-e2e-deps`, `TMPDIR=/var/tmp`, no repository secrets or product/ghfake tokens in env/argv/logs; expected about 10 minutes per run warm; `make check` stays fast and browser-free; nightly/live-model/compose runs wait for M4/#153 | none on success; allowlisted, secret-scanned evidence under `.mc/e2e-artifacts/` uploaded with 14 days retention (failure logs/state/traces and S-123 evidence/screenshots only; keys, sealed secrets, control tokens, raw DB and raw Playwright results/traces never copied) |
| Optional mirror e2e (`make e2e-mirror`) | locally in the task's worktree, Docker-required and optional: pinned Silo (MinIO-compatible) + ClickHouse compose profile, real dev-stack flow, bucket init/WORM/IAM, mirror backfill, verify/doctor, ClickHouse s3() load/queries, outage/catch-up + incremental ReplacingMergeTree; run via `mc-heavy make e2e-mirror` (one heavy job, `TMPDIR=/var/tmp`, MemAvailable >= 2 GiB); optional manual `workflow_dispatch`-only Actions workflow (zero cost; nightly schedule/$0 budget open) | allowlisted secret-scanned `.mc/e2e-artifacts/mirror-<run>/evidence.json` only; containers/volumes/run dir cleaned; never `make check`/`mc dev` |
| `make check` on every PR and push to `main`; `make race` on pushes to `main` only | GitHub Actions, one job `check` on ubuntu-latest, 30-minute cap (10-minute caps on the make check steps and 18 minutes on `make race`; warm main-push runs take about 10-12 minutes); pinned `actions/setup-node` from `.nvmrc` runs before the checks for `web-check` and `web-e2e-check`, with npm cache keyed on both `web/package-lock.json` and `e2e/web/package-lock.json`; no browser install; the `make check` prerequisites run in Makefile order as three bounded steps (`make fmt-check vet`, `make openapi sqlc-check api-check web-check web-e2e-check`, `make test`) so a cold build cannot time out the whole check, while local `make check` is unchanged; `actions/setup-go` sets `cache: false` and explicit `actions/cache/restore`/`actions/cache/save` steps cache `~/go/pkg/mod` then `~/.cache/go-build` under an OS/arch/Go-version/`go.mod`+`go.sum` key with a prefix restore-key, plus a `main`-only bootstrap restore of the old `setup-go-…` main cache when our key matches nothing, using the same absolute runner paths `/home/runner/go/pkg/mod` then `/home/runner/.cache/go-build` so `actions/cache`'s raw-path cache version matches setup-go's `go env` paths; the save runs only on success and non-exact hits (after `make race`, `continue-on-error`) so failed or timed-out runs do not save partial caches; the Postgres download cache keeps its exact key before the run steps; `make check` runs fake/fixture eval tests, replay against small temporary local git mirrors and loopback-only real-mode tests with an `httptest` fake OpenAI-compatible server and `sopsagetest` identities (no external network, real keys or cloned repo data) | none; `check` is required by ruleset `main`, pinned to GitHub Actions (15368), with no bypass |
| Compose, network self-test, gVisor | GitHub Actions, on PRs touching `deploy/` and nightly | none |
| Real-GitHub contract run and live evals | GitHub Actions nightly, with the test-org token and a capped model key as Actions secrets | recordings committed back |
| Dogfood gate | a separate small VM (2 vCPU, 4 GB), never the build VM, by milestone 7 | the only stateful piece |

- **Why race runs only on `main`:** PR runs stay about half as long and cheap, and every merge is still raced. A red `check` on `main` gets a `task` issue and a fix forward.
- **Why `make e2e` runs in Actions on path-filtered PRs and `main` (#184):** the real-stack loop is the only coverage that exercises the built Vite UI, `mc dev`, ghfake and the browser virtual authenticator together, so after the approved Actions budget it runs in its own `.github/workflows/e2e.yml` workflow without slowing the required `check` job. Path filters limit PR triggers to changes that can affect the stack or browser flows (`web/**`, `e2e/**`, `api/**`, `db/**`, `internal/webui/**`, `internal/api/**`, `internal/authz/**`, `internal/demo/**`, `internal/engine/**`, `internal/enroll/**`, `internal/events/**`, `internal/facts/**`, `internal/flow/**`, `internal/github/**`, `internal/ingest/**`, `internal/keys/**`, `internal/mcp/**`, `internal/play/**`, `internal/policydiff/**`, `internal/proposals/**`, `internal/release/**`, `internal/signer/**`, `internal/devstack/**`, `internal/ghfake/**`, `cmd/mc/**`, `Makefile`, `.nvmrc`, `.github/workflows/**`, `go.mod`, `go.sum`); `push` to `main` uses the same filters, `workflow_dispatch` covers manual runs, and concurrency cancels superseded PR runs. Warm runs are expected to take roughly 10 minutes (capped at 45 minutes) with cached Node/Go/Postgres and cached Playwright Chromium revision 1260; evidence upload is limited to allowlisted, secret-scanned `.mc/e2e-artifacts/` files for 14 days. Nightly schedules, live-model runs, compose/gVisor runs and the decision to move real-stack tests out of `make check` wait for M4/#153.
- **Why eval tests stay offline:** `make check` runs only the seeded corpus, fake and fixture models, small temporary local git mirrors for replay, loopback `httptest` fake model servers with temporary `sopsagetest` worker keys for real-mode caps/errors/tags, strict config/replay/report/baseline/fixture schemas and import-isolation checks; live capped evals on open-weight models and their nightly scheduling/artifacts need a capped model key in Actions and wait for M4 (the real model client exists from #71 PR 3).
- **Why the VM is the boundary:** the seeded PRs carry prompt injection aimed
  at agents. The build VM, a Linux VM (8 vCPU, 12–24 GB), holds no credentials
  but this repo's token, the test org's token and a capped model key, with open egress and no route
  to other networks, so a steered agent has nothing internal to reach. The accepted risks are the token's write
  access to this repo and admin of the throwaway test org. The dogfood gate stays off it, so a steered agent can't
  touch the gate that judges its own PRs. The VM has no root, and `make` is
  installed user-locally by `scripts/install-make.sh`.
- **How parallel tasks stay apart:** each task has its own git worktree, and
  `mc dev` gives it its own Postgres database and ports, so stacks run side by
  side without clashing. What we give up: there is no wall between tasks, so a
  steered agent can disturb another task's files on the same VM. The fix is to
  rebuild the VM, which holds no state.
- **Why so little hardware:** with ghfake and processes instead of Docker
  stacks, one task needs roughly 2 vCPU and 4–8 GB; parallel tasks share the
  build VM.
- **Taste reviews:** each UI PR carries Playwright screenshots at 2x and a
  short recording; `mc demo` runs anywhere for an interactive look.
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
  Chromium revision 1260 (M1, M2 S-60 and S-123 browser flows); nightly
  Actions schedule and live-model runs wait for M4/#153.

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
  and OAuth client id/secret into `secrets/app.sops.yaml`, and the new
  `Bootstrap` hook calls the same `enroll.Bootstrap` as `mc init keys` with
  org `local`, `rp_id=localhost`, `--github-login alice` and that origin.
  Before the first key a restart closes the old setup code and issues a new
  one (printed on the ready line); on a fully initialized stack it is a no-op;
  partial state fails closed. The first-start one-time setup code and link are
  printed once on `mc dev`'s stdout as optional `setup_code` and `invite_url`
  fields on the existing ready line; they are never written to `stack.json`
  (schema v1 unchanged), child logs, pidfiles or artifacts. `devstacktest`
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
  [`docs/spec/mds3-attestation.md`](spec/mds3-attestation.md)). A child's environment is an allowlist only: `PATH`,
  `HOME`, `TMPDIR`, `LANG`, `XDG_RUNTIME_DIR`, `XDG_CACHE_HOME`, plus the
  `MC_*` settings for that role. The supervisor's own environment (tokens,
  model keys) is never inherited, and no secret goes in env or argv. On start
  the dev database is prepared and migrated (`store.EnsureRoles`,
  `PrepareDatabase`, goose as `mc_owner`), and each role gets its own DSN:
  `signer` connects as `mc_signer`, `serve` as `mc_app` and `worker` as
  `mc_worker`; only `signer` gets the signer secret paths and
  `MC_GITHUB_APP_ID`, while `serve` gets only the app secret paths
  (`keys/app.agekey`, `secrets/app.sops.yaml`) and `worker` gets only
  `MC_DATABASE_URL` (the `mc_worker` DSN) plus its worker secret paths.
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
  runs the M1 flow. `mc dev ghfake` is unchanged.
- **Egress and platform:** dev omits `egress`: the design egress refuses plain
  HTTP and loopback, but ghfake is plain HTTP on loopback, and adding a dev
  exception would be a dev-mode branch. Dev also has no network isolation to
  enforce. How dev exercises egress against ghfake is decided with the egress
  task in M4. `mc dev` is Linux-only for now, like pgcluster.
- **Memory:** summed PSS over the supervisor, Postgres (postmaster and its
  descendants, since aux processes get their own process groups), ghfake and
  the real serve, worker and signer roles measures about 130–160 MiB per stack
  across 22–23 processes in side-by-side runs. This closes the parallel-stack
  open item; re-measured in #16 with the real roles.

### `mc demo`

`mc demo` is the interactive M1 walkthrough: it runs one stack through the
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
  `devstack.Stop(... , true)` after printing `removing previous demo stack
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
    stands in for `mc enforce` (M5). Pushes use system `git` over ghfake smart
    HTTP with the same allowlisted child environment as the e2e fixture.
  - The policy is seeded through `policystore.SeedFirst` as `mc_app` with
    `checks.M1Policy([]string{"alice"}, []string{"acme/app"})` and actor
    `demo` (what `mc init` will do in M5).
  - One read token is issued through #36's host-only `tokenadmin` issuance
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

`mc play` is the one-command local clickable playground (built in #123): it
runs the real embedded React UI, API, worker, signer, Postgres, ghfake and dev
fake model as one persistent stack and seeds a synthetic world through real
product paths, so a person can click through enrollment, proposal approval,
holds, PR detail, release signing and signer settlement without Docker or real
GitHub. `mc demo` stays the deterministic M1 walkthrough with its S-45 golden
output.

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
  `.mc/<name>/` (`stack.json` v1 unchanged, no invite or token fields). It uses
  the same dev provisioning hooks and `enroll.Bootstrap` hook as `mc dev` (org
  `local`, `github_login=alice`, rp_id `localhost`, origin
  `http://localhost:<app port>`); the supervisor's ready line is captured in
  memory (`setup_code` and `invite_url`) and never written to `stack.json`,
  logs or state. `cmd/mc/play.go` wraps `devstack.Run` with a ready-line
  capture writer that prints the setup code and link once through `Render`,
  registers both the code (with and without dashes) and URL as redact secrets,
  and keeps supervisor output in a bounded buffer for scrubbed failure
  diagnostics.
- **Seeding through product paths:** `internal/play` is HTTP/SSE/git only (no
  direct gate DB writes or event appends, no seeded credentials/keys; non-test
  imports exclude `devstack`, `tokenadmin`, `sopsage`, `testing`, `ghfake`,
  `apitest`, `devstacktest` and `cmd/mc`). After ready, control API setup
  creates ghfake org `local`, users `alice` (owner) and `bob` (write), private
  repo `local/app`, the dev App installation and a `checks:read` observer App;
  bob pushes an initial `README.md` to `main`; alice creates the required
  `merge-checkers/main` ruleset for exact `refs/heads/main` pinned to the dev
  App id with an empty bypass list (same shape `mc enforce` emits). The generalized `internal/demo` world/git
  helpers support org/repo/users/owner/roles and per-user REST/git clients while
  keeping `mc demo` defaults (`acme`/`app`/`alice`), flags and S-45 golden
  unchanged. `cmd/mc` issues host-only read and propose tokens for org `local`
  (owner `play`, 24 h TTL, memory only, via `tokenadmin`), registers all tokens
  and the invite URL for redaction, and never prints or stores them.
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
  ["local/app"]`; `class_paths.privileged: [".github/workflows"]`; release
  required 1, approvers `[alice]`, `allow_initiators` false,
  `allow_synced_passkeys` true, `aaguids: []`; governance admins `[alice]`,
  admin quorum 1, enrollment/change delays 0), validates it with
  `engine.ValidatePolicy`, and creates it with `POST /v1/proposals` using the
  propose token as the sample policy proposal. It prints the proposal
  `approve_url` and waits with a bounded timeout for the human to approve it
  (never auto-approves). The non-secret `play-model-script.json` (mode 0600,
  `{"v":1,"default":{"kind":"ok","verdict":"pass","findings":[]}}`) is written
  under the stack directory and passed as `devstack.Config.ModelScript`;
  first-check runs on that scripted local fake model, not a real model.
- **PRs, release and SSE assertions:** after `proposal.applied`/new
  `policy.version`, bob pushes and opens PR #1 (`bob/ci-edit`,
  `.github/workflows/ci.yml`, held: `ci-workflow-edits` deny, `first-check`
  pass, `decision.recorded` held/passes false, signer failure check run) and PR
  #2 (`bob/docs-edit`, `README.md`, approved: both checks pass,
  `decision.recorded` approved/passes true, signer success check run, left open
  and mergeable). It waits on SSE with bounded timeouts and asserts each
  verdict/run/decision/signer/check-run outcome. It then creates the release
  request for PR #1's held decision with the propose token, prints its
  `approve_url` and waits for the human to sign it; SSE must show
  `release.recorded`, the decision flipping to passes true with signer success
  and a success check run, and `GET /v1/release-requests/{id}` status
  `released`. If the originally printed request expired or was superseded
  while the stack was stopped, a new request signed through Holds -> PR #1 ->
  Start release is accepted too: play matches the `release.recorded` action to
  the `release.requested` event that actually produced the release, verifies
  that request is `released`, and records its id/URL in state (falling back to
  the persisted id when no event matches). The playground stays running and
  tails SSE for short progress lines (policy/proposal/decision/signer/release
  events only; no token dumps).
- **State, resume and reset:** non-secret progress lives in
  `.mc/<name>/play-state.json` (mode 0600: IDs, URLs, hashes, PR numbers, stage;
  no invite, token, secret or key fields) and resume uses that file plus SSE
  replay (including `demo.AttachWorld` for ghfake and replay from intermediate
  stages, verified by the browser e2e resume at `proposal_created`); if the
  state file is missing after setup (gate events exist) it prints `run mc play
  --name <name> --fresh`. Ctrl-C or `mc dev stop --name <name>` stops the stack
  and keeps state; `mc dev stop --name <name> --remove` deletes it. `--fresh`
  requires a stopped stack (refuses a running lock), removes the previous stack
  through `devstack.Stop(..., true)` and starts clean with a new invite.
  `--no-seed` starts only the stack and bootstrap invite (no world, policy, PRs
  or release request) for debugging.
- **Output and browser guidance:** plain text lists the stack directory, App
  origin `http://localhost:<port>` (not `127.0.0.1`, matching the WebAuthn RP
  origin), ghfake URL, the one-time invite URL shown once, personas (alice =
  gate admin/releaser; bob = ghfake author, not a gate person), next steps,
  fake-model note, stop/reset commands and a pointer to the README's DevTools
  virtual-authenticator settings; it does not launch a browser. Full next steps
  print only on a fresh first start/invite; a resumed or released stack (and
  `--no-seed` with no new invite) prints a concise status instead, and when no
  new setup code is issued it tells the person to sign in with an existing key
  instead of pointing at an old code. No
  credential or key is seeded in product paths; normal browsers use a synced
  passkey, a device-bound passkey or a hardware key, and Chromium DevTools can
  add a CTAP2/internal/resident/UV virtual authenticator with backup
  eligibility/state off. Failures reuse `demo`'s scrubbed diagnostics (log
  tails and supervisor buffer) with all tokens and the invite URL redacted;
  Playwright failure output scrubs the controller token, invite URL and invite
  fragment token and asserts they are absent.
- **Tests:** `cmd/mc/s123_test.go` (S-123-1 CLI flags, preflight, fresh
  lock/remove lifecycle), `internal/play/s123_test.go` (S-123-2 setup policy,
  model script, state, output and redaction) plus
  `internal/play/release_resume_test.go` (expired/replaced release request
  matching), `internal/repotest/s123_test.go` (S-123-4 docs/Makefile/import/
  boundary checks), plus the browser/real-stack click-through
  `e2e/stack/s123_test.go` + `e2e/web/tests/s123_play.spec.ts` (S-123-3,
  behind `make e2e`, never `make check`), reusing the virtual-authenticator
  helpers and verifying held/approved PRs, proposal approval, release/signer
  success, `mc audit verify`, invite/token absence in state/logs/`stack.json`,
  mid-flow resume at `proposal_created` (stop, restart and continue the same
  browser), Ctrl-C state retention and `--remove` cleanup.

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
matching processes by name, and `Pdeathsig` stops Postgres when its parent is
killed with `kill -9`.

A package opts into `pgtest` with
`func TestMain(m *testing.M) { pgtest.Main(m, storetest.Options()) }`; each
test gets its own database cloned from a once-migrated `mc_template`. Roles
come from `store.EnsureRoles` at cluster bootstrap, and the template is
prepared and migrated as `mc_owner`; tests connect as runtime roles with
`(*DB).DSNAs` or `(*DB).PoolAs`. Tests never skip for a missing database, and
`make check` pipes `go test -json ./...` through `internal/tools/noskip`, which
fails if any test is skipped. `make race` runs with cgo, is CI-only because
the build VM has no C compiler, and runs on pushes to `main`, not on PRs; CI
caches `~/.cache/mc/postgres`. The harness is Linux-only for now. In CI the
`check` job allows 30 minutes with an 18-minute `make race` step cap; warm
main-push `make race` runs take about 10-12 minutes (#227).

### The loop

1. **Spec:** each issue carries acceptance scenarios. Agents write them;
   Abdul decides only issues and PRs labelled `needs-abdul`.
2. **Inner loop, seconds:** `make check`: lint, unit tests, engine property
   tests, recorded doctor and model responses, an OpenAPI diff. Today it runs
   gofmt, `go vet`, OpenAPI validation, a sqlc drift check, an oapi-codegen
   drift check, `web-check` (openapi-typescript drift, `tsc --noEmit` and
   Vitest unit tests, after `npm ci --ignore-scripts`), `web-e2e-check`
   (`npm ci --ignore-scripts` in `e2e/web` then `tsc --noEmit` only; no
   Playwright test or browser) and tests (failing on any skipped test),
   including the engine property tests and the database-backed tests;
   recorded responses and the OpenAPI diff arrive with the tasks that build
   those pieces.
3. **Stack loop, minutes:** `make e2e` depends on `web` (builds the real Vite
   UI into the embedded assets) and `web-e2e-deps` (`npm ci --ignore-scripts`
   in `e2e/web`), then runs `go test -tags e2e -count=1 -timeout 20m -json
   ./e2e/...` through noskip, bringing stacks up through `mc dev` and driving
   the M1 scenario through `GET /v1/events` and ghfake, including the
   restart-after-SIGKILL scenario, plus the S-60 M2 browser scenarios through
   the real UI and virtual authenticator; the Go stack tests run
   `npx --no-install playwright test --reporter=json` in `e2e/web` as a
   bounded subprocess with only non-secret loopback `MC_APP_URL` (and the M2
   `MC_E2E_CONTROL_URL` and per-run `MC_E2E_CONTROL_TOKEN`, registered for
   redaction and never in argv/logs/artifacts), assert its report and
   `/v1/events`/ghfake agreement; the M2 controller requires that bearer token
   on every route and policy-change waits poll verified applied policy and
   `policy.version` SSE state with a bounded timeout instead of sleeping, and
   failure artifacts (allowlisted logs, `stack.json`, ghfake state, Postgres
   log, SSE transcript, HTTP trace, bounded Playwright JSON/stdout/stderr and
   `mc audit verify` output) go under `.mc/e2e-artifacts/` after a secret
   scan; raw Playwright `test-results/`, reports, browser profiles and traces
   are never copied. `make check` only vets Go `e2e/` and typechecks
   `e2e/web`, never builds the UI or runs a browser. The Playwright harness
   and virtual-authenticator helper cover the M2 and S-123 browser tests; MCP
   `/mcp` and `mc mcp` were built in #163/#164.
4. **Review:** a fresh reviewer agent per PR; security code also gets a
   security pass.
5. **Merge:** agents squash-merge on green unless the PR needs Abdul
   (`AGENTS.md` rule 3).
6. **Nightly, unattended:** compose and gVisor runs, the real-GitHub contract
   run with the ghfake parity score, live seeded evals on a capped key, an
   image scan. Output: one report of what merged, what broke, what needs a
   person.
7. **Dogfooding:** once release works, Merge Checkers gates this repo, and
   agent merges go through it.

### Accounts and tokens

- **This repo** is private until launch. Agent sessions use a fine-grained
  token limited to it: contents, pull requests, issues and workflows
  read/write, Actions read.
- **The test org** is a separate org on the GitHub Team plan, so org and
  private-repo rulesets are enforced, created at the end of M1. The existing
  agent account owns it, with the maintainer as second owner (2 seats). Two
  fine-grained tokens of the agent account, scoped to the test org and all
  its repos, so either can be revoked alone: `TEST_ORG_TOKEN` in Actions
  secrets for nightly runs, and one on the build VM (the agent user's
  `~/.config/mc-test-org.env`, mode 600, with `TEST_ORG`) so agents can
  create repos, seed PRs and set org-wide states while they build. Repository
  permissions: administration, contents, pull requests, issues, webhooks and
  workflows read/write. Organization permissions: administration, members
  and webhooks read/write.
- **Why separate:** doctor needs repos in known-bad states, `init` and
  `enforce all` act on the whole org, and the tests need an org-admin token;
  all of that is safe only in a throwaway org. It also keeps test traffic out
  of the org the production gate runs in.
- **Test repos:** mostly private, plus one public repo for merge queue, which
  private repos get only on Enterprise Cloud.
- **No persona accounts.** Multi-person scenarios (author, approver, attacker,
  the initiator rule, a stolen session) run on ghfake.
- **The production org** gets read-only doctor runs in M5-D (#131, blocked on
  access), with doctor's own read token, and the gate in M7.
- **Enterprise:** an Enterprise Cloud trial runs before launch, to cover what
  only Enterprise has.
- **Test Apps:** one in the test org for nightly runs and agents' work.
  GitHub has no API for creating an App, so the maintainer makes it in the
  browser. Its private key is an Actions secret, and goes on the build VM
  too, since it only reaches the test org's installation. `mc init`'s
  manifest flow, also a browser flow, is tested by hand on a fresh App
  before each release.

## Build order for v0.1

| # | Milestone | Done when | Status |
| --- | --- | --- | --- |
| M1 | **Walking skeleton:** repo, `mc dev`, event log, engine, signer, ghfake core (repos, PRs, check runs, rulesets, an enforcing merge), one path rule | a PR touching `.github/workflows` is held on ghfake and its merge is refused | Done |
| M2 | **Keys:** enrollment, sign-in, release, settings proposals approved with keys, virtual-authenticator tests; worker DB role `mc_worker` restricted to `run.recorded`/`verdict.recorded` (#209) | a held PR is released with a key for one commit, and a new push holds it again | Done |
| M3 | **Model checks:** both adapters, capability probe, fake model, the first check's prompt, weights and thresholds | the seeded set is held on two open-weight models; committed evidence `evals/reports/m3-seeded-2026-12-22.json` (`glm-5.3-flash` and `mimo-v2.6-flash`, 12/12 each, uncapped) | Done |
| M4 | **Secrets and deploy:** SOPS keyslots (TPM, YubiKey, passphrase, SSH), sealed boot, compose with network rules and self-test, gVisor overlay, Actions runs | a fresh VM reaches advisory mode in 10 minutes, the self-test passes, and no secret is in plaintext (age key-file read path landed early in M1, #20) | In progress |
| M5 | **Real GitHub:** `init` manifest flow, `enforce`, doctor probes, nightly contract run, parity score | the nightly run passes on the test org and reports parity | In progress |
| M6 | **Alerts and MCP:** signed webhooks and Slack, MCP tools, `doctor --format agent` | an agent fixes a doctor finding through MCP, and its settings change waits for a key | In progress |
| M7 | **Dogfood and launch:** UI taste rounds, docs and risk statement, the gate on Bulkhead's repos, YubiKey pass, open-sourcing | it gates Bulkhead's repos and holds every seeded PR | Planned |

**M3 foundation from #71:** the eval framework landed as three sequential
PRs on the same issue: PR 1 shipped the seeded corpus, read-only eval core,
fake/fixture models, `eval-config-v1`, untrusted prompt/`verdict-v1` contract,
`eval-report-v1` and `mc eval --set seeded`; PR 2 added replay over local
mirrors, baselines/budgets and regressions; PR 3 added capped
`openai-compatible` real mode, sealed worker SOPS key loading and
`internal/models`, and closes #71. M3's done criterion stays "the seeded set
is held on two open-weight models", measured by this report (M3 uses the
seeded corpus and real/offline report for that criterion). PR 1 of #90
landed both adapters, the shared transport/secret safety, `mc models probe`
with strict `model-profile-v1`, and the scripted `fakemodel` server (files,
flags, schema, error codes and tests in
[`docs/spec/model-checks.md`](spec/model-checks.md)); PR 2 added policy
model config, the first check, runner/flow wiring, caps and dev fake
model/worker secrets. PR 3's offline part updated eval real mode to the
shared adapters/tiers + Anthropic and added the production-prompt offline
config/tests and `m3-seeded-evidence-v1` schema/validator/runbook; #101
hardened the evidence validator with a fixed 12-case count and mandatory
trusted corpus/prompt reference matched exactly, and kept `invalid_usage`
distinct and fail-closed end-to-end; PR 3 live tuned the production prompt
and committed `evals/reports/m3-seeded-2026-12-22.json` from capped runs on
two open-weight models (both 12/12 uncapped), so M3 is Done and #90 closes.

**M4 note — off-host event-log mirror (#72, design accepted 2026-12-22):**
the design PR adds [`docs/spec/event-log-mirror.md`](spec/event-log-mirror.md),
the `docs/technical-design.md` sections above and the approved "Mirror lag"
Alerts row in [`docs/product.md`](product.md). The stdlib SigV4 S3 client
(`internal/s3`) and loopback fake S3 test double (`internal/s3/s3fake`) are
built (#111), and the mirror format package landed in #112
(`internal/mirror/format`: pure deterministic Parquet+zstd writer/reader,
strict JCS manifest/anchor codecs and key layout, test vectors/fixture);
slice 3 is now built in #113: migration `00019_event_mirror.sql` + `mirror_state`
+ `mc_mirror` role/grants, `internal/mirror` exporter (verified keyset reads,
bounded streaming single-PUT/multipart segments, conditional write-once
manifest/anchor commit, crash reconciliation, advisory-lock runner, bounded
backoff, sanitized failure state), `MC_MIRROR_*` settings, sealed
`secrets/mirror.sops.yaml` loading in `cmd/mc`, and the env-only `mc mirror`
role command with no inbound listener. Slice 4 is built in #114:
`mc audit verify --mirror` (host-only read-only via sealed
`secrets/mirror-read.sops.yaml`, bucket versioning/object-lock/Compliance
prerequisites with `mirror_bucket_prerequisite` exit 2, strict key parsing and
10k/10k/20k listing bounds, canonical manifest/anchor and Parquet/chain/body
verification, bounded unlinked spool, lockstep Postgres head comparison,
closed reasons/first_bad/behind_by/exit semantics, orphan/duplicate warnings,
sanitized output), the DB-only 30s serve mirror watcher
(`MC_MIRROR_ALERT_FAILURES` 1..1000 default 3, `MC_MIRROR_ALERT_LAG` 1s..24h
default 5m, immediate `verify:<reason>` / inconsistent alerts, one alert per
active episode with trigger priority/re-alert on change/reset after clean,
retry 30s..5m same delivery id until 2xx, at-least-once restart, serialized
logs never failing serve/gate), the narrow signed-webhook `internal/alerts`
sender (optional encrypted `alert_webhook_url`/`alert_webhook_secret` in
`app.sops.yaml`, HMAC-SHA256 headers, strict v1 JSON payload, URL/egress/TLS/
timeout/response caps, secret clearing), `mc doctor --host`
(`mc-doctor-host-v1` CONFIG/EGRESS/REACHABLE/BUCKET findings, read-only S3;
the core org/repo doctor report was later added in #128), and spec/design/test
updates. Slice 5
is built in #115: optional standalone compose overlay
(`mirror-e2e` + production wiring example `mirror` profiles), pinned
Silo/mcli/ClickHouse images and license/SBOM notes, bucket-init/IAM policy
templates, `docs/runbooks/event-log-mirror.md`, `make e2e-mirror` with the
required full Silo (MinIO-compatible) + ClickHouse pipeline (`e2e/mirror`
behind `mirrore2e`, allowlisted secret-scanned evidence/cleanup) and an
optional workflow_dispatch-only Actions workflow; the production `mirror`
profile is config-validated but not launched locally and no `mc` image is
built here; M4 is In progress: M4-A keyslots and `mc secrets` (#149/#161) and
all five mirror slices are built; M4-B sealed boot (#150), M4-C egress (#151),
M4-D compose/image/gVisor (#152) and M4-E Actions/nightly (#153) are the
remaining M4 slices and remain planned. `mc dev` default process
roles/provisioning are unchanged (the dev database role `mc_mirror` is
provisioned with the other runtime roles; no mirror process/service or
credentials run by default). All seven recommended choices were
accepted (Parquet+zstd `mc-event-mirror-v1` + JCS manifest/anchor; dedicated
optional `mirror` role + `mc_mirror`/`mirror_state`; Compliance-mode object
lock default retention 365 days operator-configurable with prefix-scoped
read+write mirror credentials (amended from write-only per Abdul's 2026-12-22
confirmation: prefix `GetObject` + required `ListBucket` plus writes, no
delete/retention changes); `mc audit verify --mirror` with separate
`mirror-read.sops.yaml` and strict exit semantics plus the Alerts row; 365-day
retention and 3-failure/5-minute alert defaults; TLS + operator SSE with no
client-side encryption in v0.1; optional MinIO compose profile + one-shot
bucket init, not `mc dev`) plus Abdul's requirement for the **MinIO +
ClickHouse full e2e pipeline** (MinIO as local S3 replica with object
lock/versioning bucket init, mirror writes Parquet segments/manifests/anchors,
verify, ClickHouse loads/queries Parquet through `s3()`, local and M4
Actions/nightly; `make check` Docker-free fake S3). The five M4 implementation slices are: S3 SigV4 client +
loopback fake S3; mirror format package with Parquet/manifest/anchor vectors;
exporter role + `mirror_state`/`mc_mirror` migration; verification + lag
alert/doctor; deployment/docs with optional MinIO/ClickHouse e2e profile and
bucket init. Slice 1 is built in #111 (`internal/s3` + `internal/s3/s3fake`,
S-111-1..8, no spec change, no deletes/retention/bucket admin surface, tests
Docker-free), the mirror format package (#112) is built
(`internal/mirror/format`, pure library, tests Docker-free), and slice 3
(#113) is built (`internal/mirror` exporter, migration
`00019_event_mirror.sql`/`mirror_state`/`mc_mirror`, settings/SOPS loading and
`mc mirror`, S-72-1..4), and slice 4 (#114) is built (`mc audit verify
--mirror` + `internal/mirror/verify`, DB-only watcher in `internal/mirror/watch`,
interim signed `mirror.lag` sender `internal/alerts`, `mc doctor --host` in
`internal/doctor`, S-114-1..7), and slice 5 (#115) is built (standalone
`deploy/compose/compose.mirror.yaml`, `deploy/mirror/policies/`,
`docs/runbooks/event-log-mirror.md`, `e2e/mirror` `mirrore2e` full pipeline,
`scripts/mirror-e2e.sh`, `make e2e-mirror`, workflow_dispatch-only
`mirror-e2e.yml`); all five M4 mirror slices are built. M4 is In progress
(the remaining M4-B/C/D/E slices are #150-#153); the optional full e2e runs
locally (and via a manual-only workflow; nightly
schedule/budget is open) while `make check`
stays Docker-free via the in-process fake S3 and `mc dev` default process
roles stay unchanged (the dev database role `mc_mirror` is provisioned with
the other runtime roles, but no mirror process/service or credentials run by
default).

**M5-A built in #128:** the offline GitHub read layer, plan-aware ghfake
routes and `mc doctor` core report land first in M5: `internal/github` reads
with the explicit-base rules above, `internal/ghfake` plan-aware org/repo
rulesets/branch reads and pinned OpenAPI slice (`repos/get-branch-rules`
added), and `mc doctor --org ...` emitting `mc-doctor-report-v1` with probes
`MC-D-001`..`MC-D-005` and `MC-D-010`..`MC-D-014` from the signer
doctor-purpose read token per repository (no admin token, no new App
permission, no signer widening; #187 PR2 adds per-branch check checks,
MC-D-013 old plain check and MC-D-014 multi-branch/mismatched ruleset).
**M5-B built in #129:** the pure
`internal/enforce` planner and read-only `mc enforce --org ORG
[--ruleset-scope org|repo] [--hint FILE] [--branch B]... <OWNER/REPO|all>`
CLI emit deterministic person-run `gh api` ruleset commands (org ruleset with
explicit target repos on Team/Enterprise, repo rulesets otherwise; per-branch
ruleset and required check `merge-checkers/<branch>` with exact
`refs/heads/<branch>`; legacy plain `merge-checkers` ruleset upgraded last to
drop the plain check and keep deletion/non_fast_forward and include patterns
only when every covered repository/branch has a per-branch replacement,
otherwise it keeps the plain check with `MC-E-003`; empty bypass, active enforcement, deletion and
non_fast_forward, unrelated rules preserved on PUT while condition
exclusions/`repository_name.protected` are dropped, hidden org
`bypass_actors` reported as an open unknown `MC-D-004` instead of a false ok,
Free+private person-only refusal)
using the existing doctor-purpose read token and a non-secret init hint for
scope/repo inventory (the read token cannot list org repositories, so `all`
requires the hint). **M5-C built in #130:** `mc init github` manifest/sealing/install
verification is built (`internal/github` manifest
types/conversion with redacted secrets, `cmd/mc/init_github.go` loopback
manifest flow, exact product manifest, origin validation, sealed
`signer.sops.yaml`/`app.sops.yaml` with create-only/rollback, one-time admin
token cleared after plan/repo/ruleset inventory, bounded install poll and
verification, read-only advisory doctor report, non-secret `github-app.json`
hint, ghfake manifest page/conversion and pinned OpenAPI
`apps/create-from-manifest`); #146 hardening completes late-write rollback
through create-only sealing and per-file identity tracking, secrets-dir
0700/owner checks, loopback form-action callback origin and ghfake manifest
page CSP/Referrer-Policy, strict explicit Organization account type, ghfake
state consistency, bound secret-buffer clearing and cross-identity/advisory
token note. The live runbook/test-org
slice (#131, blocked on Abdul) remains; M5 is In progress. **M6-A built in
#162:** `mc doctor --format agent` renders the same `mc-doctor-report-v1`
findings as deterministic one-line plain text with a fixed read-only preamble
and per-finding `person_only` hand-off rules; MCP was built in #163/#164, and
the rest of M6 (alerts, M6-D..H #165-#169) stays Planned.

## Open items

- **How `mc dev` exercises egress:** dev does not start `egress`, because the
  design egress refuses plain HTTP and private or loopback addresses while
  ghfake is plain HTTP on loopback and dev has no network isolation. Decide
  with the M4-C egress task (#151) how dev exercises egress against ghfake.
- **`mc demo` and `git` in the distroless image:** the M1 `mc demo` runs from
  a Linux checkout using the system `git` (>= 2.40); running from an installed
  binary outside a checkout is not supported yet, and the distroless image has
  no `git`. Decide with the M4-D demo image (#152): add `git` to the demo
  image, or use a pure-Go backend.
- **Test org:** created 2026-12-19 (separate Team org, agent account as owner,
  two fine-grained tokens). The live runbook/test-org run (#131, blocked on
  Abdul) remains.
- **SOPS dependency weight:** `getsops/sops` adds about 64 MB unstripped
  (about 44 MB with `-s -w`), about 800 non-standard packages (cloud KMS SDKs,
  gRPC) and about 470 lines to `go.sum` (570 total at the end of M1). Because
  `cmd/mc` imports `sopsage`, every `bin/mc` carries it. Measured at the end of
  M1 (#44, Go 1.27.5), `make build` (`-trimpath`, unstripped) gives a `bin/mc`
  of about 81 MiB, or about 56 MiB with `-s -w`; whether to strip release
  builds is not decided. At M4, decide whether to keep SOPS or read and write
  the SOPS format with `filippo.io/age` plus the standard library.
- **The Enterprise Cloud trial** before launch. (Abdul)
- **Blob retention and GC:** `blobs` is insert-only and events refer to it
  by digest; nothing garbage-collects unreferenced or superseded blobs yet.
  Decide a retention policy with backup/restore and the managed tier.
- **Fork PRs:** ingest currently assumes base and head live in the PR's
  repository (`base.repo`); cross-repo fork PRs (and private forks) need
  token/contents decisions before M5's real-GitHub work (#131) and the H1b
  pusher capture work (#196).
- **`make e2e` in CI (M4 Actions, Phase 1 landed in #184):** `.github/workflows/e2e.yml`
  now runs `make e2e` on path-filtered PRs, pushes to `main` and manual
  dispatch with cached Chromium revision 1260 and allowlisted evidence. Still
  to decide for M4/#153: nightly scheduling, live-model and compose/gVisor
  runs, and whether to move the existing real-stack tests (S-22-7, S-23-6,
  S-24-*) from `make check` to `make e2e` so the required CI check returns to
  seconds. Moving stack coverage out of the required CI check is a
  coordinator decision.
- **Off-host event-log mirror implementation and M4 executable/nightly tests
  (#72):** the design was accepted 2026-12-22 (all seven recommendations plus
  the MinIO + ClickHouse full e2e pipeline requirement) and documented in
  [`docs/spec/event-log-mirror.md`](spec/event-log-mirror.md). All five M4
  mirror slices are built: #111 built slice 1 (`internal/s3` SigV4 client and
  `internal/s3/s3fake` loopback double), #112 format package
  (`internal/mirror/format`: deterministic Parquet+zstd writer/reader, strict
  JCS manifest/anchor key layout, vectors/fixture), #113 slice 3 (migration
  `00019_event_mirror.sql` / `mirror_state` / `mc_mirror`, `internal/mirror`
  exporter, `MC_MIRROR_*` settings, sealed `mirror.sops.yaml` loading and
  `mc mirror`), #114 slice 4 (`mc audit verify --mirror` +
  `internal/mirror/verify`, DB-only 30s watcher + `internal/alerts` and
  `mc doctor --host`), and #115 slice 5 (deployment/runbook,
  `deploy/compose/compose.mirror.yaml` optional `mirror-e2e`/`mirror`
  profiles, pinned `pgsty/silo` + `pgsty/mc` + ClickHouse 25.8 images with
  license/trademark/SBOM notes, `deploy/mirror/policies/` bucket/IAM
  templates, `docs/runbooks/event-log-mirror.md`, `e2e/mirror` behind
  `mirrore2e`, `scripts/mirror-e2e.sh`, `make e2e-mirror`, optional
  `.github/workflows/mirror-e2e.yml`). The full MinIO + ClickHouse pipeline is
  required by the accepted design and **optional to run**; it is local and
  manual-dispatch CI only, not in `make check`/`mc dev`/`make e2e`, with
  allowlisted secret-scanned evidence under `.mc/e2e-artifacts/mirror-<run>/`.
  Remaining open items: decide whether to enable a nightly Actions schedule
  and its $0 budget (the workflow is workflow_dispatch-only so no minutes are
  spent by default); wire the M4 egress-proxy allowlist enforcement/self-test
  task (currently compose network rules + `internal/s3` safe dialer +
  `mc doctor --host` EGRESS checks; compose profile has no published ports);
  AWS IAM roles/workload identity remain out of scope for v0.1. Keep
  `make check` Docker-free with the in-process fake S3 and keep `mc dev`
  default process roles unchanged (the dev database role `mc_mirror` is
  provisioned with the other runtime roles, but no mirror process/service or
  credentials run by default). MinIO fork decision accepted 2026-12-22 and
  recorded in the runbook. Nothing else in #72 is implemented yet beyond slices 1..5.
- **Known product gaps from the Opus 5.6 review (#8, comment 8017715367) and
  follow-up issues:** `product.md` promises some controls that are not built
  yet and are tracked rather than silently assumed: H1b pusher capture and L2
  shared-head/PR initiators (#196), H2a policy proposal diff and loosening
  timelock (#195), event time skew (L1, #199 PR 4; H2b key-host binding and
  the `mc_worker` DB role landed in #208/#209), H4 configurable privileged
  paths / rule floor (#197), H5
  key lifecycle quorum guard and `mc keys recover` (#198), M3 policy rollback
  A->B->A (#194), and M6-D..H alerts (#165-#169). M4-B/C/D/E are #150-#153 and
  live M5-D is #131. **Single signer replica (L3):** the settle lock is
  in-process; a DB advisory lock is future work. **Heartbeat/doctor watcher:**
  the signed heartbeat webhook and the product's "every admin is told" alerts
  remain part of the unbuilt alert work (#165).
- **Alert endpoint configuration (M6):** the mirror watcher's signed
  `mirror.lag` webhook uses optional encrypted `alert_webhook_url` and
  `alert_webhook_secret` values in `app.sops.yaml` as approved interim M4
  configuration until M6-D..H (#165-#169) adds DB/UI alert endpoints and the
  full Alerts system; the wire payload/headers are versioned v1 and can stay
  unchanged.
- **`make check` is minutes, not seconds:** it still runs real-stack tests
  through `devstacktest` (S-22-7, S-23-6, S-24-*) plus the unit, engine
  property and database tests. #16 adds only compiling and vetting `e2e/`,
  no runtime; the M4 split above brings it towards seconds.
- **Where the dogfood VM lives:** decided at M7.
- **Additional WebAuthn algorithms (resolved in #54):** v0.1 accepts
  ES256/P-256 only for registration and assertions; RS256 (Windows Hello),
  EdDSA and the `Alg` switch are deferred post-v0.1.
- **Extensions in assertions:** the verifier refuses the ED flag and any
  assertion carrying extension data. The #52 Chrome virtual-authenticator
  spike confirmed its assertions stay 37 bytes with UP/UV and no AT, ED or
  extension data, so the verifier contract holds for the browser harness;
  revisit if a supported authenticator or #60 sends unrequested extensions.
- **Playwright browsers in CI (resolved for PR/main e2e in #184; M4 nightly
  still open):** local `make e2e` uses the build VM's cached Chromium
  revision 1260 (headless shell); `make check` and `ci.yml` only typecheck
  `e2e/web` and install no browser. The path-filtered PR/main
  `.github/workflows/e2e.yml` workflow caches `~/.cache/ms-playwright` keyed
  on `e2e/web/package-lock.json` plus revision 1260 and installs only the
  headless shell; nightly Actions runs wait for M4/#153.
- **Offline MDS3 bundling resolved (#61); refresh and license terms are
  operational:** the public repo commits no FIDO metadata and has no download
  script; the operator/build pipeline accepts the FIDO Metadata Usage Terms,
  places an unmodified MDS3 BLOB at `MC_MDS3_METADATA`, and must refresh it
  before `nextUpdate` (expired metadata fails closed when an allowlist
  applies). Decide later whether external image-build tooling should remind
  or verify the bundled file's freshness.
- **MDS3 certification-level policy and non-packed attestation formats:**
  v0.1 refuses revoked/compromised/bypass/unknown statuses and requires a
  direct packed x5c attestation for allowlisted AAGUIDs known in MDS3, without
  a certification-level policy (for example requiring `FIDO_CERTIFIED_L1` or
  above) and without other formats (fido-u2f, tpm, apple, android-key, ECDAA).
  Revisit post-v0.1 with real hardware-key coverage.
- **Live eval scheduling and artifacts (M4):** `make check` keeps eval tests
  offline and deterministic (small temporary git mirrors and loopback
  `httptest` + `sopsagetest` identities); the M3 seeded evidence is committed
  (`evals/reports/m3-seeded-2026-12-22.json`, M3 Done), while recurring live
  seeded/replay evals on hosted open-weight models, nightly scheduling,
  artifact upload and dogfood-before-wire (DW) review wait for M4 Actions
  (#153; the capped real-model client and caps exist from #71 PR 3).
- **Fixture refresh workflow:** missing or stale strict fixtures fail
  evaluations rather than skipping; refreshing recorded fixtures after prompt,
  input or model changes is documented in `evals/README.md` as a manual step
  (never commit provider secrets); automating capture from a live capped run
  waits for M4.
- **Real-mode key source when M3 model keys live in the DB:** PR 3 reads the
  model key only from the worker SOPS file via `--secrets-dir` and
  `--age-identity-file` (never env/argv/stdin; `OPENAI_API_KEY` ignored;
  bundle destroyed and copies cleared); reading DB-stored runtime model keys
  encrypted to the worker remains a later/M4 open item, not an M3 decision
  (tracked with the worker host-binding and role work in #199).
- **M4 egress allowlist for model endpoints:** `mc eval` real mode and
  `mc models probe` are operator-run CLIs that send requests only to the
  validated HTTPS/loopback `base_url` (HTTPS or localhost/loopback HTTP, no
  redirects, no env proxy, link-local/metadata refused), outside the deployed
  service network rules. When M3/M4 wire production worker model calls
  (including self-hosted inference on the team's network), M4 egress proxy
  mediation must allowlist the worker's model endpoint hosts and add DNS
  rebinding/allowlist/network rules; decide the allowlist configuration and
  self-hosted address flow with the M4-C egress task (#151, #199).
- **Replay allowlist curation and licensing:** PR 1/PR 2 repository-shipped
  replay sets accept public open-source repositories only, with required
  public URL and permissive license in `evals/replay/repos.json`; PR 2 ships
  the schema, a small public permissive example (`github/gitignore`, CC0-1.0)
  and `scripts/eval-replay-fetch.sh`, with no cloned repo data committed.
  Curating broader allowlists/case sets and live/nightly replay runs wait for
  M4 Actions (#153); self-hosted teams may point local replay at their own
  repos locally.

## Change log

Newest first. Every departure from this plan gets a row with the reason.

| Date | Change | Why |
| --- | --- | --- |
| 2026-12-27 | `listPeople` rebased onto V6a (#201 PR 2, PR #265; test and docs only on top of the rebase, no product behaviour change): the contract is now 30 operations, 30 backed, 0 stubs (V6a's 29 plus `listPeople`), split 16 bearer, 8 public and 6 session-only (2 of those need a fresh assertion); new `S-201-28` runs the real `enroll.Bootstrap` twice and checks that `listPeople` shows only the expiry of the current setup code (null once closed or expired) and never the code, link, hash, invite id or the login the code is bound to | #267 (V6a) merged first and changed first-admin setup; earlier rows keep the counts true when they were written |
| 2026-12-27 | PR #265 review 6522085244 N2 follow-up (test-only): renamed `S-201-26` to `TestS_201_26_ListPeopleVerificationWorkGrowsLinearly` and replaced its 120-waiting-person `ListPeople` wall-clock budget (fixture relied on a 3-minute setup context and could fail main's `make race` step) with a deterministic work guard: the test builds 8 then 24 waiting people and attaches a `pgx.QueryTracer` to a copy of the app pool, counting queries and rows returned by one `ListPeople` call at each size; it requires rows read per waiting person not to grow (for batched per-request verification `rows(N) = c0 + c1*N` with non-negative constants, so the ratio cannot rise, while per-person re-verification makes it grow with N) and checks item counts at both sizes. No production code, API, event, migration or UI change, no skip. Evidence: pass (8 waiting: 100 queries, 139 rows, 17.4 rows/person; 24 waiting: 260 queries, 395 rows, 16.5 rows/person; 0.9s local); temporary restoration of per-person `ApprovedLoginProposal` in `ListPeople` failed (218 queries/678 rows, 84.8 rows/person at 8; 634 queries/5094 rows, 212.2 rows/person at 24) and was reverted; `-race` via Docker `golang:1.27-bookworm` passed in 5.70s; `TMPDIR=/var/tmp mc-heavy make check` passed (0 skipped) and `make build` passed | PR #265 fresh Opus 5.6 review 6522085244 non-blocking N2: the 120-person fixture took 97s under `-race` on the build VM and was projected at 160-240s against a 180s context, and `ListPeople` could land near its 2s wall-clock limit under `make race` (main pushes only), risking a red main; a deterministic rows-read guard keeps the regression coverage without race-sensitive timing |
| 2026-12-27 | V6a rebase onto #251/#264 and browser-test updates (#259, PR #267; tests and a type cleanup only, no product behaviour change): S-195-15 now signs a hardware-only policy (asserted as tightening) before it loosens back to synced passkeys, and S-60-2 enrolls its synced passkey under a setup policy that allows synced passkeys, then signs the hardware-only policy whose release refusal it asserts; both keep their original assertions and check the extra policy version. `AppShell` reads the now-required `Session.org` directly instead of through an optional cast | New installs allow synced passkeys and a synced key is refused at enrollment when the policy disallows it, so "allow synced passkeys" was no longer a change in S-195-15 and S-60-2 could no longer enroll a synced key under a hardware-only policy |
| 2026-12-27 | V6a review round 1 fixes (#259, PR #267; fresh Opus 5.6 high review 6518498117): B1 `enroll.Bootstrap` now takes a gate-wide transaction advisory lock (`pg_advisory_xact_lock(hashtextextended('mc_gate_bootstrap', 0))`) before listing `gate_rp` orgs, refuses before any write with `ErrBootstrapConflict` naming both orgs if any configured org differs from `--org` (including case-/whitespace-only variants, compared normalized) or if the gate has another configured org, then locks `mc_lock_head` for the org; this prevents a second configured org from breaking sign-in with `500`, keeps the first org's code open on a refused cross-org attempt, and closes earlier open bootstrap invites before every new setup code; tests cover different org and case variant before/after the first key (no new events, first code usable, sign-in still 200 over HTTP), a deterministic concurrent two-org first run (pre-held org lock proves the gate-wide lock lets one win), the CLI mismatch error naming both orgs, and S-259-5 six simultaneous finishes plus two simultaneous reruns for three rounds (one key/policy, at most one open code, old code closed); N2 HTTP test for early synced-passkey `403` fixed message/no events/unconsumed invite and hardware retry; N3 `mc play` no-code copy tells the person to sign in at the App origin instead of using the old first-start code; N4 `docs/product.md`, README and this file describe current V6a state (first policy omits delay = 24h; No wait and dedicated create/setup/overview screens are V6b/V6c; README no longer offers the bare App origin as a setup-code entry); N5/N6/N7 deferred to V6b; docs `docs/spec/key-events.md` and this file updated; no new event types, migrations, signer changes, dependencies or bypass; evidence: `TMPDIR=/var/tmp mc-heavy make check` passed (Go 4424 passed, 0 skipped; Vitest 23 files / 208 tests; fmt/vet/OpenAPI/sqlc/API/web/web-e2e drift checks passed), `TMPDIR=/var/tmp mc-heavy make build` passed; fresh Opus 5.6 high security re-review pending | PR #267 review 6518498117 (REQUEST_CHANGES): B1 mistyped `--org` could write a second configured org and break sign-in with no recovery; N1 S-259-5 missing; N2 synced `403` only tested at service layer; N3 `mc play` pointed at a code that cannot work; N4 docs described V6b behavior as current |
| 2026-12-27 | V6a: first-admin setup code, setup/inspect API, `Session.org` and synced passkeys by default (#259, refs #259, does not close #259; sections: [Status](#status), [Keys](#keys-webauthn-with-passkeys-and-hardware-keys), [API and MCP](#api-and-mcp), [Browser UI](#browser-ui-59), [Build pipeline](#build-pipeline-and-the-iteration-loop)): `mc init keys`, `mc dev` and `mc play` now print a one-time setup code (20 chars in five groups `XXXX-XXXX-XXXX-XXXX-XXXX` from the look-alike-free 32-symbol alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, 100 random bits) and a `<origin>/create-organization#code=…` link whose code stays in the fragment and is removed from the address bar; case, spaces and dashes are ignored when typing, only `SHA-256(normalized code)` is stored in existing `enroll_invites` (`kind='bootstrap'`, no migration), expiry 15 minutes, single use, bound to the named GitHub login; before any key exists rerunning bootstrap under the org lock closes earlier open setup codes (`CloseOpenBootstrapInvites` sqlc query, no events) and issues a new code for the same first admin (login may change until linked, must match after; different org/RP/origin refuses; once any key including revoked exists it refuses; expired links recover by rerunning), and `mc dev`/`mc play` print a fresh code on restart until setup finishes; enrollment operations accept setup codes in `invite_token` (normalized before hashing/lookup and proof binding) with existing invites unchanged; new public `getSetupStatus` (`GET /v1/setup`, returns only `{setup_required}`, true before first run and until any credential exists, false after including revoked) and `inspectEnrollInvite` (`POST /v1/enroll/inspect`, returns only `kind` `create_organization|join`, `org` and `expires_at`; never the expected login/token/id/hash; malformed/unknown/used/expired all share the identical 401; does not consume); `Session` adds required `org`; `FinishEnroll` seeds new-install first policies with `release.allow_synced_passkeys: true` while `checks.M1Policy`, engine defaults and stored policies keep their exact bytes/hashes (existing policies still refuse synced keys) and a synced passkey is refused early (`403 forbidden`, clear message, no events, invite/challenge left usable) when the current policy disallows synced keys; CLI/devstack/play print and redact the code with and without dashes and the whole link, ready line adds optional `setup_code` while `stack.json` stays schema v1 with no setup material; web `/create-organization` route and `flows/base64url` parse/normalize/strip the code and open the existing Enroll screen; OpenAPI + regenerated Go `apigen`/TS `schema.d.ts` (29 operations, 29 backed, 0 stubs), `scopes.go`, `authz` registry, operation/contract tests; tests S-259-1..4, S-259-7, S-198-18/19 part, redaction/browser compile tests, existing S-54/S-61/S-89/S-123/S-201/M2 tests updated honestly; docs `docs/product.md`, `docs/spec/{api,key-events}.md`, README and this file; no new event types, migrations, signer changes, destinations/egress or dependencies; no bypass; public deployment needs proxy rate limits (no rate limiter in v0.1); evidence: `TMPDIR=/var/tmp mc-heavy make check` passed (Go 4415 passed, 0 skipped; Vitest 23 files / 208 tests), `mc-heavy make build` passed, targeted e2e `TestS_54_4_BrowserEnrollmentAndDevStack`, `TestS_60_1_BrowserReleaseAndNewPushHolds` and `TestS_123_1_PlayNoSeedLifecycleAndFresh` passed; fresh Opus 5.6 high security review pending | #259 revised V6 plan (comment 8107773029) with #255 V6, #198 D5, #202 item 2 and the V6a scope: let the browser create the organization safely with a server-issued one-time login-bound setup code, accept synced passkeys on new installs, fix expired first links and keep existing policies/hashes unchanged; labels `task`,`security`,`critical-design`,`ux` |
| 2026-12-26 | V2 mockup alignment + PR #264 review 6518270372 fixes (#257, refs #255 comment 8107758675; Fable 5.2 approved mockup, Opus 5.6 review REQUEST_CHANGES): aligned V2 to the approved mockup without changing tokens' contrast values or CSP — flat panels with 1 px dividers and no card shadows, 4–8 px radii (`--radius-xs/sm/md/lg`), tinted square status chips (icon+word+colour, 9%/12% `--chip-tint` over surface), mixed-case wordmark/labels, Big Shoulders Display 700 on page titles only (card/section/dialog headings inherit body), Big Shoulders Stencil 800 on the wordmark and sign-in headline only, no accent stripes on callouts/cards/nav or primary-hover glow (primary hover brightness only), focus rings use `accent-text` (~5.1:1 on light bg, 5.92 on surface) instead of raw accent, disabled controls use muted text on `--color-sunken` instead of 55% opacity, new `--color-sunken`/`--color-hover`/`--chip-tint`/`--rail-width: 208px` tokens, rail 208 px; renamed the variable font files (`*-variable.woff2`) and declared Display 700 / Stencil 800 / JetBrains Mono 400–800; Vite emits the four OFL texts into `/assets/licenses/` so the embedded binary carries them; B1 exact signed action row headers stay lower-case (only `.data-table th` no case transform plus explicit `text-transform: none` on `.action-fields th[scope="row"]`), B2 narrow shell grid uses `minmax(0, 1fr)` so table pages scroll inside `.table-wrap` with no 390 px page overflow, B3 flex layout is limited to `.callout` while raw `.problem-banner`/`.warning-banner` stay block so the policy editor error summary stacks; non-blocking fixes N1 form fields keep a visible `:focus-visible` 2 px `accent-text` outline (no `outline: none` or weak ring), N2 `.app-nav a.nav-link-sub` specificity actually styles the sub-item, N3 `AppShell` person menu closes on navigation, Escape and outside pointer down, N4 `Dialog` notifies once on Escape/programmatic close via `shouldNotifyDialogClose`, N5 `Stepper` announces completed steps to screen readers, N6 `CopyField` resets on value change and reports copy failure via live region, N7 heading font scoped to page titles (recorded/covered), N8 licence texts emitted in build, N9 accurate variable-font filenames; tests updated/expanded: `S-257-1` tokens/motion/contrast includes sunken/hover/disabled pairs, focus ring >=5:1, tinted chip AA, 4–8 px radii/flat/no-uppercase/no-stripes/no-opacity-disabled/focus rules; `S-257-2` variable font names, weights, Vite licence emit; `S-257-3` shell; `S-257-4` components + Stepper completed + CopyField live region + Dialog close gate; `S-257-1` Go handler `.woff2` and `/assets/licenses/*.txt` type/immutable caching; S-52-1 real-stack browser check now also asserts OFL text served, computed 800/700 weights, 208 px rail, lower-case action-field `innerText` and computed `text-transform: none`, title-only Display face, 390 px zero horizontal overflow on Holds, person menu close behavior, policy editor error summary stacking at 390 px, and zero CSP violations across mocked screens; rebased onto current main `f585ec0` preserving #253 Enroll proof/error logic; evidence: `TMPDIR=/var/tmp mc-heavy make check` passed (Go 4403 passed, 0 skipped; Vitest 24 files / 224 tests; drift/typechecks clean), `TMPDIR=/var/tmp mc-heavy make build` passed, targeted `TestS_52_1_PlaywrightHarnessRealStack` passed; refreshed 2x light/dark Sign in + Enroll screenshots on artifact site; no new dependencies, no API/DB/event/signer/security-policy change; short recording not attached (optional) | #255 comment 8107758675: Abdul approved the Fable-reviewed mockup with one required V2 alignment pass before merge; PR #264 fresh Opus 5.6 high review 6518270372 blocking B1 (signed field names uppercased), B2 (390 px table overflow), B3 (policy editor error summary flex split) and non-blocking accessibility/behavior fixes; labels `task`,`ux`; fresh Opus 5.6 high re-review next |
| 2026-12-26 | V2 brand foundation (#257, closes #257; v0.1 demo plan #255 section 3 V2): split `web/src/styles.css` into `web/src/styles/{tokens,fonts,base,shell,components,screens}.css`; `tokens.css` implements the Bulkhead Brand Board light/dark variables (`prefers-color-scheme`, exact plan hex values, dark `accent-ink` text on accent because white on accent fails contrast, 120 ms controls / 200 ms panels `cubic-bezier(.2,.7,.2,1)` with zero durations under `prefers-reduced-motion`); self-hosted Latin woff2 fonts in `web/src/fonts/` with OFL license texts in `web/src/fonts/licenses/` (Big Shoulders Stencil Display for the wordmark and sign-in headline only, Big Shoulders Display for page headings, Atkinson Hyperlegible body, JetBrains Mono code/hashes), Vite `assetsInlineLimit: 0`, `internal/webui/handler.go` serves `.woff2` as `font/woff2` with existing immutable `assets/` caching and the CSP stays `default-src 'self'; frame-ancestors 'none'`; `AppShell` is a left rail on wide screens and top bar on narrow with Pull requests (`/holds`, plus `All PRs` `/prs` until V3 tabs), Policy, Posture, Audit (Overview/People links arrive with V6/V5), org line when present, person menu with My keys, and a Local label on `localhost`; hand-written no-dependency components in `web/src/components/`: Button, StatusBadge (always icon+word+colour tone; held amber, approved/released green with key icon for released, deny/error crimson), Card, PageHeader, Callout, EmptyState, Skeleton, Stepper, CopyField, native `<dialog>` Dialog, Details; Sign-in and Enroll restyled (all Enroll states and handlers preserved) and other screens pick up tokens/type through existing classes; tests `S-257-1` token/motion contrast unit test (all semantic pairs >= 4.5:1 text, >= 3:1 UI, exact light/dark values, white-on-accent fails), `S-257-2` fonts/OFL/CSP source checks, `S-257-3` shell, `S-257-4` components/status badges, `S-257-1` Go handler font type/caching test, S-52-1 browser check extended to assert all four families load as self-hosted `font/woff2` with no CSP violation and the Local badge; existing web unit tests updated only for new nav labels and static StatusBadge SVG icons; rebased onto main `f585ec0` (#253) preserving its Enroll error/proof path (`Enroll.tsx` only restyled, no handler/state changes dropped); docs technical-design status/layout/this row and `docs/product.md` UI note; no new dependencies, no backend/API/DB/event/signer/security-policy change; evidence: `TMPDIR=/var/tmp mc-heavy make check` passed (Go 4402 passed, 0 skipped; Vitest 24 files / 222 tests; drift/typechecks clean), `TMPDIR=/var/tmp mc-heavy make build` passed, targeted `TestS_52_1_PlaywrightHarnessRealStack` passed (font/CSP/Local check included); 2x light/dark sign-in and enroll screenshots hosted on the artifact site (link in PR body); fresh Opus 5.6 high review pending | #255 v0.1 demo plan, V2 (#257): brand foundation before V3; labels `task`,`ux`,`needs-abdul` because V2 and later UI PRs wait for Abdul's approval of the four-screen mockup (Q3) before merge |
| 2026-12-26 | PR #265 review 6518264767 fixes (blocking B1; same-round N1/N2/N3/N5/N6; non-blocking N4 documented): B1 `facts.LoadAppliedProposals` now starts from verified `proposal.applied` events, loads and verifies each `proposal.created` fact and requires the `proposals` row (status applied, action_type, created_seq, applied_seq/at, null superseded columns) to agree, so a changed status (approved/superseded/pending) or action_type fails closed `chain_invalid` instead of returning a wrong 200 with empty login; `proposals.LoginTaken` and `ApprovedLogin` use the corrected shared lookup (S-201-27 tampered status/action_type cases) and `proposals.ApprovedPersonAddLogins` finds and batch-verifies applied `person.add` proposals once per request with `facts.RosterHistory` and cached credential/policy lookups, replacing per-person `LoadAppliedProposals`/`LoadRoster` in `ListPeople` (N3, S-201-26 120 waiting people budget test); N1 adds S-201-23 (removed person hidden, cleared removal columns `chain_invalid`, `person.roles_set` access roles shown, changed `person_access` `chain_invalid`); N2 adds S-201-24 latest open invite expiry among multiple unconsumed unexpired invites (consumed later invite ignored); N6 HTTP S-201-7 links an awaiting person end to end and checks `linked` with `github_id`/`linked_at` set and `added_by_proposal_id` null; N5 documents in `docs/spec/api.md` that `open_invite_expires_at` has no events behind it and is taken on trust (can list now-refused invites); N4 documents that `roles` ignores grant `ends_at`/repo scope pending #236 role-changing writes; docs `docs/spec/api.md` and this file updated; no API/OpenAPI/migration/event/signer/UI change; evidence: targeted `facts`/`proposals`/`api`/`api/httpapi`/`authz`/`repotest` packages passed, S-201-26 120 waiting people `ListPeople` measured 218ms (budget under 2s; pre-fix review measured 2.87s), S-201-27 and S-201-22 tamper cases passed, `TMPDIR=/var/tmp mc-heavy make check` passed (Go 4409 passed, 0 skipped; drift checks clean), `TMPDIR=/var/tmp mc-heavy make build` passed | PR #265 fresh Opus 5.6 security review 6518264767 (REQUEST_CHANGES): B1 changed `proposals` row status/action_type returned wrong 200 instead of `chain_invalid`; N1 removed person/roles_set access untested; N2 latest vs min invite expiry untested; N3 ListPeople cost grew quadratically with waiting people; N5 invite expiry unverifiable; N6 awaiting-to-linked transition untested; N4 ended roles/repo scope listed (no writer yet) |
| 2026-12-26 | #201 PR 2 (V4): People list read API (refs #201; no closing keyword): additive `GET /v1/people` (`listPeople`, read bearer or session, `gate.read`, `Cache-Control: no-store`) returning `PersonList = {items: [PersonEntry]}` ordered by `person_id` with `PersonEntry = {person_id, roles:[string], added_at, github_login, github_id|null, link_status: linked|awaiting_link, linked_at|null, added_by_proposal_id|null, open_invite_expires_at|null}`; `roles` is a list of role IDs (today admin/member, future roles additive); `github_login` is the linked login or the approved login from the applied `person.add` while awaiting link (`""` when unknown, e.g. first admin before linking); `github_id`/`linked_at` null until linked; `added_by_proposal_id` set only while awaiting link from `proposals.ApprovedLoginProposal` (new wrapper around shared `ApprovedLogin` re-verification), null once linked or without a proposal; `open_invite_expires_at` is the latest expiry of the person's unconsumed unexpired invite via new sqlc query `ListOpenEnrollInviteExpiriesByOrg` (never token, URL or hash); key counts stay out (`listKeys` owns key health) and no MCP tool is added; `Service.ListPeople` verifies every person/person_access/link projection against `facts.LoadRoster`, `facts.LoadPersonRecord` and applied `person.add` facts in one `REPEATABLE READ, READ ONLY` transaction and fails closed `500 chain_invalid` on any mismatch; handler `internal/api/httpapi/people.go`; registered `listPeople` -> `gate.read` in `internal/authz`, `api.OperationScopes`, OpenAPI `PersonLinkStatus`/`PersonEntry`/`PersonList`, and regenerated Go `apigen` and TypeScript `schema.d.ts` (28 operations, 28 backed, 0 stubs; contract/access-matrix/operation-count tests updated from 27 to 28); tests S-201-7 service (`internal/api/s201_people_test.go`: linked/waiting/first-admin/expired/consumed fields, exact JSON field set, no token/URL/hash leak, read/propose/session auth, member session, cross-org isolation, no events, tampered link/roles projection, `person.added` fact and applied proposal fail closed) and HTTP (`internal/api/httpapi/s201_people_test.go`: 200 read/propose/session, no-store, fields, no token material, 401 missing/revoked, cross-org, tampered 500 chain_invalid); docs `docs/spec/api.md` and this file; no migration, new event, MCP tool, signer or UI change; `TMPDIR=/var/tmp mc-heavy make check` passed (Go 4405 passed, 0 skipped; Vitest 23 files / 208 tests; drift checks clean), `TMPDIR=/var/tmp mc-heavy make build` passed | #201 PR 2 (V4 from the #201 plan comments 8100940983/8102924360 and #255 v0.1 demo plan): the People screen needs a verified read of roles, GitHub link status, approved login and open invite expiry without leaking token material or key counts; labels `task`,`security`,`ux` |
| 2026-12-26 | PR #253 review-round fixes for #201 PR 1 (fresh Opus 5.6 security review 6517645668; blocking B1; same-round N1; non-blocking N2/N3/N5/N6): B1 adds the sealed `__Host-mc_enroll` browser sign-in proof cookie (new `internal/enroll/proof.go`, AES-256-GCM key derived from the OAuth client secret with its own label, Secure/HttpOnly/SameSite=Lax/Path=/, no Domain, carries invite token hash, org, person id, linked GitHub id and expiry capped by the invite; finish rotates it, proof refusal and successful registration clear it); `Redeem` and `FinishEnroll` require and verify it (again under the org lock for register) against the current linked id and refuse missing/mismatched/tampered/expired proof as `401` sign-in-failed (active invite/proposal checks still run first so expired/used/unknown links keep their identical message), closing link-holder first-key hijack; new S-201-19 attack-reproduction tests (another browser/holder refused at redeem and register, cross-invite proof refused, tampered/expired refused, legitimate same browser succeeds) plus white-box proof binding/key-separation tests and HTTP missing-proof/cookie-flag/clear checks, with all existing wrong-account/expired/reused flows updated; N1 adds S-201-18 (deterministic row-lock/org-lock race proving the first-key re-check under the org lock refuses the second key, verified to fail with the check disabled), S-201-3 tampered `key.enroll` invite login re-derivation test (verified to fail when disabled), and proof-cookie tests; N2 makes `proposals.LoginTaken` use verified linked facts and re-verify only unlinked matching applied proposals and `ApprovedLogin` find the one proposal from verified `proposal.applied` facts and `LoadVerified` only it (new `facts.LoadPersonLinks`/`LoadAppliedProposals`; S-201-20 with 60 people: LoginTaken waiting/new and ApprovedLogin ~8-15ms each, down from ~509ms); N3 requires current effective admins (in addition to base-policy admins) for `person.add` first-key and admin-path `key.enroll` invites (`403 forbidden`), tested by S-201-21; N5 known gap documented (approval binds GitHub login, not id) for follow-up; N6 `Enroll.tsx` preserves non-401 server messages (other 403s), drops dead 401 branch, removes blanket 403 wrong-account rewrite and keeps the proof-expired sign-in retry path; OpenAPI `first_key` is `enum: [true]` with regenerated Go/TS types and updated enrollment/invite descriptions; docs `docs/spec/{api,key-events,proposal-events}.md` and this file updated; N4 direct DB tampering remains out of scope per product.md; no new API operation, event type, migration, signer change or bypass; evidence: `TMPDIR=/var/tmp mc-heavy make check` passed (Go 4397 passed, 0 skipped; Vitest 23 files / 208 tests), `mc-heavy make build` passed, targeted e2e `TestS_54_4_BrowserEnrollmentAndDevStack`, `TestS_60_2_BackupFlagPoliciesAndAAGUIDAllowlist` and `TestS_60_3_TwoPersonQuorumAndInitiatorRule` passed after the rebase; N1 tests verified to fail with each check disabled | PR #253 review 6517645668 (REQUEST_CHANGES): B1 invite link alone could register the first key once the real person linked GitHub; N1 two new security checks lacked failing-without-them tests; N2 duplicate-login check re-verified every past `person.add` under the org lock (quadratic); N3 former admin could mint an unused first-key invite from the base-policy proposal; N5 approval signs login not GitHub id; N6 Enroll.tsx/OpenAPI cleanups |
| 2026-12-26 | #201 PR 1: add someone in one approval round and invite an unlinked person using the signed `person.add` login (refs #201, #198 PR 1 rebases on it; no closing keywords): `engine.Governance.PersonAddRounds` (`person_add_rounds`, omitted=1 or 2, validates exactly 1/2, `Policy.AddRounds()`, policydiff 1→2 tightening / 2→1 loosening / omitted→1 neutral, policy editor round-trip + Policy/Posture display) and `engine.ProposalAction.FirstKey` (`first_key: true` server-set for `person.add` against a one-round base policy, strict decode only true on person.add, refused false/other action, `ValidateProposalClock` rejects under two-round base in writer/projector/loader, display line, old proposals keep bytes/digest and never gain invite right); new `internal/proposals/person_login.go` (`ApprovedLogin` re-verifies applied person.add with `LoadVerified`, `LoginTaken` covers linked and waiting logins ignoring case with one new sqlc query; `person.add` create `409 conflict`, apply `precondition`); `createEnrollInvite` accepts applied `key.enroll` (target/effective admin, linked login or approved login for unlinked target) and applied `person.add` with `first_key` (effective admin, current policy still one round, person never enrolled a key including revoked ones, signed/linked login; all failures 409 invalid_state); `internal/enroll` re-verifies proposal-bound invites via `LoadVerified` in start/redeem/finish, re-derives expected login at link (changed row `chain_invalid`), re-checks first-key rule under org lock in register (`409 conflict`), typed error messages (wrong account 403 without expected login, identical 401 for expired/used/unknown links, separate 401 for cancelled/failed GitHub sign-in, mirrored in `Enroll.tsx`); Proposal/Enroll/PolicyEdit/Policy/Posture screens and OpenAPI descriptions updated (no new API op/event/migration/signer change; 26 ops unchanged); e2e S-60-2/S-60-3 use real product proposals + "Create enrollment invite" button, controller invite prepare/finish routes and `requestInvite` removed, S-60-3 enrolls bob in one round before the two-person policy; e2e path filter adds `internal/enroll/**`, `internal/proposals/**`, `internal/keys/**`, `internal/facts/**` with repotest guard; tests S-201-1..6/12..16 + Vitest; upgrade note: default one-round widens what an admin-approved `person.add` authorizes (person, roles and one first-key invite via signed login, one-time link, GitHub sign-in, 24h delay; no alerts until #168) and older binaries refuse the new policy/action fields, so upgrade app/worker/signer together; `docs/spec/{api,proposal-events,key-events,mcp}.md`, `docs/product.md` and this doc updated; People screen, lockout guard and later-key self-service are not in this PR (#201 PRs 2-4, #198 PR 1, A7; starter self-approval #202 landed separately) | #201 issue and updated plan comments 8100940983/8102924360 plus role design answers 8102741649/8102796816: a second person could not enroll a key through the product because `createEnrollInvite` refused unlinked targets and e2e hid it via a test controller; one approval round is now the default and configurable stricter, using the signed login and strict duplicate/error handling |
| 2026-12-26 | PR #251 fourth review-round fixes for #187 PR 2 (review 6518286597; blocking B4/B5/B6; non-blocking N1-N5): **B4** corrected the upgrade-runbook and design text for existing installs: until the installation approves `organization_rulesets: read`, GitHub refuses the whole doctor-purpose token (422), so `mc doctor` reports `MC-D-010` as a finding with the other 9 probes `unknown` and `mc enforce` prints no plan commands in either repo or org scope; checks, ingest and settling use other tokens and the gate keeps working; `MC-D-010` refused-token and missing-permission text now names Organization permissions → Rulesets (`organization_rulesets: read`) and points to `docs/runbooks/github-app-permissions.md`, and the runbook uses GitHub's **Rulesets** label; added a CLI test with an App installed without the permission (`cmd/mc/s187_r4_test.go`) and a signer test proving the doctor token is refused while ingest still mints (S-187-12); **B5** `mc enforce` repo scope now reads org/enterprise-sourced ruleset details through the repo route (`includes_parents=true`, as doctor does) and both scopes skip non-branch targets (`repository`, `push`, `tag`) before detail reads and in the planner, so unrelated rulesets no longer raise false `MC-D-012` or block `mc enforce --ruleset-scope repo` exit 0; tests cover org selected-repo/property/enterprise/injected unmodelled org-route responses and non-branch targets (S-187-12/13 in `cmd/mc/s187_r4_test.go` and `internal/enforce/s187_test.go`); **B6** restored main's #253 **Keys** status row text (one-round adding by default, #201 PR 1); **non-blocking** ruleset names in enforce labels are `%q`-quoted so a line break cannot inject a fake `gh api` command (render test with newline name), target detail no longer combines "unknown" with "up to date", `legacyConditionProblem`'s comment moved above it, runbook permission naming fixed, and PR body head/test counts refreshed; docs product/technical-design/runbook updated; no new deps/skips/bypass/secrets, no migration/API/event/OpenAPI/UI/engine/signer-protocol change; rebase not needed (still on main `f585ec0`); `TMPDIR=/var/tmp mc-heavy make check` passed (Go 4470 passed, 0 skipped; Vitest 25 files / 212 tests; drift checks clean), `TMPDIR=/var/tmp mc-heavy make build` passed, `go vet -tags e2e ./e2e/...` passed, targeted real-stack `go test -tags e2e ./e2e/stack -run TestS18711` passed, targeted packages passed; fresh Opus 5.6 high security re-review pending | Fresh Opus 5.6 security re-review 6518286597 (REQUEST_CHANGES): B4 runbook claimed doctor/enforce keep working before the permission is approved, but the whole doctor token is refused (`MC-D-010` did not name the permission); B5 repo-scope enforce read org rulesets through the org route and did not skip non-branch targets, causing false `MC-D-012`/exit 1 from unrelated rulesets; B6 rebase dropped #253's Keys status row; non-blocking unquoted ruleset names in printed output, mixed "up to date" target detail, misplaced comment, runbook permission label, stale PR body |
| 2026-12-26 | PR #251 third review-round fixes for #187 PR 2 (review 6518092187; blocking B2/B3; non-blocking N1-N3): **B2** `mc enforce` now treats a fully read legacy `merge-checkers` ruleset with no gate check as already upgraded (`dropGate` is true for a gate-less fully read legacy ruleset, still false/pre-put for everything unread/partial): it compares normally with no `MC-E-003`, no spurious plain-check finding and no command when matched, so applying the printed upgrade POST/PUT makes the next run exit 0 up to date and idempotent in repo and org scope; partial/uncovered upgrades keep the plain check with an accurate `MC-E-003` (planner tests for already-upgraded repo/org/drift/read-gap states and CLI repo-scope apply/rerun/partial lifecycle tests in `internal/enforce/s187_test.go` and `cmd/mc/s187_enforce_test.go`); **B3** added `organization_rulesets: read` to the product App permission set/manifest and the signer `doctor` purpose/init/dev doctor permissions, and made ghfake enforce GitHub's org-ruleset routes (`GET /orgs/{org}/rulesets` and `/rulesets/{id}` accept `organization_rulesets=read` or `organization_administration=write`, refuse the old org-admin-read-only token with `X-Accepted-GitHub-Permissions: organization_administration=write; organization_rulesets=read`, and still hide org `bypass_actors` without write); doctor/init now read every org-sourced ruleset detail through `GET /repos/{owner}/{repo}/rulesets/{id}?includes_parents=true` (repo route, repository_name omitted for org-sourced rulesets in ghfake; doctor/init tests wrap the org route 403 and prove repo-route reads), doctor degrades per probe instead of wiping all rulesets (branch-rule-backed `MC-D-001/002/003/005/013` stay evaluated; unreadable/unmodelled ruleset gaps affect only `MC-D-004/012/014` and `MC-D-012`; non-branch targets `repository`/`tag`/`push` are skipped; `cmd/mc` init branch discovery surfaces detail errors and keeps partial branches); `internal/github` now uses raw permission maps for App/installation/token responses because go-github v93 omits `organization_rulesets` (custom `InstallationToken`, raw `GetAuthenticatedApp`/`InstallationPermissions`, validated permission names); added `docs/runbooks/github-app-permissions.md` documenting the closed permission set and how existing App installations must grant Organization rulesets read-only and approve the updated installation permission, with `MC-D-010` naming the missing permission when tokens lack it; `docs/product.md`, `docs/technical-design.md` (App/signer/manifest/enforce/doctor/ghfake sections and runbook pointer), `README.md`, ghfake OpenAPI slice README/provenance (locally added `organization_rulesets` permission property, sha256 `15ded7c9...`) updated; **non-blocking** any enforce ruleset `ReadGap`/incomplete detail now raises open `MC-D-012` and keeps target unknown even when the default branch is healthy (an unreadable `merge-checkers/<branch>` cannot be missed silently), org list read gap also raises `MC-D-012`, `discoverInitBranches` no longer skips failed reads silently, and dead `fallbackRepos` code in `buildLegacyBody` removed; tests updated/extended (`internal/enforce/s187_test.go`, `internal/doctor/s187_test.go`, `internal/ghfake/s127_test.go`, `internal/github/s14_6_test.go`, `cmd/mc/s187_*_test.go`, manifest/permission fixtures); no new deps/skips/bypass/secrets, no migration/API/event/OpenAPI/UI/engine/signer-protocol changes; rebased onto main `f585ec0` (#253) with `docs/technical-design.md` conflicts resolved preserving both sides newest-first (kept main's #253/#201 status and change-log rows plus this branch's #251 rows); `TMPDIR=/var/tmp mc-heavy make check` passed after the rebase (Go 4462 passed, 0 skipped; Vitest 25 files / 212 tests; fmt/vet/openapi/sqlc/api/web/web-e2e drift clean), `TMPDIR=/var/tmp mc-heavy make build` passed, `go vet -tags e2e ./e2e/...` passed, targeted real-stack `go test -tags e2e ./e2e/stack -run TestS18711` passed (14.4s), and targeted packages (enforce/doctor/github/flow/facts/ingest/signer/api/mcp/ghfake/checkname/repotest/cmd/mc) passed; fresh Opus 5.6 high security re-review pending | Fresh Opus 5.6 security re-review 6518092187 (REQUEST_CHANGES): B2 upgraded legacy rules reran with a false empty `MC-E-003` plain-check finding; B3 org-ruleset detail reads used the org route with a grant live GitHub refuses (one org ruleset blanked doctor probes and blocked org enforce); non-blocking unreadable named-check ruleset missed silently/`discoverInitBranches` silent skip, per-ruleset doctor gap blanked every probe, dead `fallbackRepos` narrowing code |
| 2026-12-26 | PR #251 second review-round fixes for #187 PR 2 (review 6517898194; blocking B1; non-blocking N1-N3): B1 `mc enforce` and `mc doctor` now fetch each ruleset detail (`GET /orgs/{org}/rulesets/{id}` and `GET /repos/{owner}/{repo}/rulesets/{id}`, new `internal/github` methods) after the list endpoint instead of treating summaries as complete objects; `decodeRuleset` records absent conditions/rules and unmodelled condition keys (`repository_id`, `repository_property`); enforce refuses to print any legacy PUT (keeps the plain check, open `MC-E-003`/read-gap finding) when detail is missing/failed, conditions or rules are absent, an unmodelled repo condition exists, or `ref_name`/`repository_name` includes are missing, and refuses a per-branch PUT when its detail is unavailable/unmodelled or extra branch/repo patterns would be narrowed (finding, no command); `dropGate` defaults false; ghfake list endpoints now return real GitHub summary shapes (no conditions/rules/bypass_actors) while detail endpoints return full objects, with CLI-level S-187 detail/shape/fail-closed test and updated ghfake/github/enforce/cmd tests; doctor reads details and reports unknown on detail failure/incomplete detail (`MC-D-014` never OK without checking); `mc serve` logs terminal signer 400s with safe status/code/repo/base_ref/decision context (no detail/secrets) and a test; leftover `_ = pr` removed from the flow test; docs product/technical-design updated; rebased onto main `c73bee1` (#249 #236 PR 1) keeping both features: conflict resolutions in `internal/ingest/{build,ingest,reconcile}.go` keep `Pull.BaseRepo.ID`/`repo.identified`/repo-identity reconcile checks alongside `base_ref` snapshot/re-read/reconcile and `BaseRef` input checks, `internal/repotest/s9_2_test.go` ships both `00023` and `00024`, and `00023` is untouched with `00024` after it; the recorded pre-A3 E24 fixture test in `internal/facts/s236_test.go` still verifies stored events/projectors and release digests unchanged, and now expects legacy empty-`base_ref` decisions to fail closed (`held`/`invalid_input`) under #187; no new deps/skips/bypass/secrets, no migration/API/event changes; targeted packages passed; `TMPDIR=/var/tmp mc-heavy make check` passed (Go 4404 passed, 0 skipped; Vitest 25 files / 209 tests; fmt/vet/openapi/sqlc/api/web/web-e2e drift clean), `TMPDIR=/var/tmp mc-heavy make build` passed, `go vet -tags e2e ./e2e/...` passed, targeted real-stack `go test -tags e2e ./e2e/stack -run TestS18711` passed (14.3s); evidence also in PR #251 comment | Fresh Opus 5.6 security re-review 6517898194 (REQUEST_CHANGES): B1 `mc enforce` never got a full ruleset on live GitHub because list endpoints omit conditions/rules/bypass_actors, so summary/partly read rulesets dropped the gate; `mc doctor` same list-only read could report MC-D-014 OK; serve dropped signer 400 silently; flow test leftover |
| 2026-12-26 | PR #251 review-round fixes for #187 PR 2 (review 6517506293; blocking B1; non-blocking N1-N7): B1 `mc enforce` legacy upgrade now prints the plain-check-dropping `PUT` only when every repository and branch the legacy `merge-checkers` ruleset covers has a per-branch ruleset that exists or is created in this plan (concrete repo names and exact `refs/heads/<branch>`/`~DEFAULT_BRANCH` only; omitted repos from a single-repo run, blocked read-error repos, `~ALL`/wildcard repo or ref includes like `refs/heads/release/*`, and branch names `ValidBranch`/encoding rejects all count as uncovered); otherwise the legacy body keeps the plain check (and all gate checks), emits high `MC-E-003` naming the uncovered repositories/patterns with what to run, keeps the plan open, and still updates protection/rules without fail-open; legacy `PUT` finding/notes and docs state to run it only after every per-branch POST/PUT succeeds; `mc enforce` reports unencodable discovered branch names as per-repo high `MC-E-004` findings instead of aborting the run; check summary wraps `base_ref` in a backtick fence longer than any run in the branch name so Markdown punctuation cannot inject links/mentions/HTML; `engine.Decide` marks a valid but unencodable `base_ref` (e.g. a 90-byte branch or 29 capitals) held/invalid with reason `base_ref_unencodable` (pure length mirror of `checkname.ContextFor`, cross-checked in tests), flow neither enqueues settle nor sweeps such decisions, and `mc serve`'s settle client treats signer 400 `invalid_request` as terminal so it does not loop; `00024_base_ref.sql` documents that down fails on base_ref-only duplicate decisions and has an up/down/up migration test; `checkname` fuzz assertion, `RulesetName`/`LegacyRulesetName` duplicate, unused params/empty loop, panic error flow, stale "seven identifiers" comments and `testdata` cleanups fixed; docs product/technical-design/spec decision-events plus #131 follow-up live GitHub check-name checks (case, length, `%`, `/`) noted unverified; `00024` merge-order condition with #249 recorded; no new deps/bypass/skips/secrets, no new event types/API/UI/OpenAPI/migration-number change | Fresh Opus 5.6 security review 6517506293 (REQUEST_CHANGES): B1 legacy `PUT` could drop the plain check from repos/branches with no replacement (single-repo run, read-error repo, `release/*`/`~ALL` patterns); non-blocking long settle retry loop for unencodable base branches, unrelated long branch aborting enforce, failed-POST legacy PUT ordering, raw `base_ref` Markdown in check summary, missing `00024` down test, unconfirmed live GitHub naming, and code/nit cleanups |
| 2026-12-26 | PR #234 review 6517159194 fixes (blocking B1a/B1b + non-blocking N1/N3): B1a `internal/policydiff` added/removed checks now emit per-class weight records `checks.<id>.class_weights.<class>` (set/remove summary, integer value; unknown class keys fail closed as loosening) so an added rule/model check with `weight: 1` and `class_weights: {privileged: 977}` shows 977 and not just weight=1; a reflection-backed test `TestS_195_6_PR2AddedRemovedCheckEveryField` sets every `engine.Check` field on added rule/model checks and asserts every field appears on both added and removed sides; the approval screen now treats rule configuration changes (`checks.<id>.rule.*`) as needing full text, shows their old/new values and both full policies, and blocks Approve until `getProposalPolicy` loads (including when it failed); B1b `proposalDiffNeedsFullText` and full-policy fallback now trigger on ANY omitted change (loosening, tightening or neutral) rather than only omitted loosening, so padded proposals (e.g. 70 advisory checks plus a required model check whose prompt falls past the 200-change cap, or 20 new model checks) require and show both full policies before Approve; Vitest adds B1a rule check class-weight/full-policy gate and omitted tightening-only/neutral-only cases; Playwright S-195-15 adds a padded 70-check proposal (200 of 280+ changes shown, the rest omitted) where a failed `getProposalPolicy` keeps Approve disabled with Retry, then Retry loads both full policies and shows `checks.pad-000.class_weights.privileged` 977 before Approve is enabled; N1 hidden-character warning covers U+00AD, U+180E, U+2028/2029, U+3164, U+FE00-FE0F and U+E0100-E01EF and also warns on full old/new policy fallback text; N2 added-check field labels left visible under the check effect for conservatism; N3 PR body refreshed; docs `docs/spec/{api,mcp}.md`, `docs/product.md` and this file updated to the any-omitted-change wording; no API/OpenAPI/schema/MCP/DB/event/signer/engine delay changes, no bypass/secrets; tests/checks evidence in PR #234 comment and final PR body | PR #234 fresh Opus 5.6 high re-review 6517159194 (REQUEST_CHANGES): B1a added check `class_weights` never shown and rule check Approve enabled when full policy failed to load; B1b prompts dropped by the 200-change cap did not trigger full-policy requirement unless loosening was omitted; N1 hidden-character regex gaps and no full-policy warning; N2 added-check field noise, N3 stale PR body updated |
| 2026-12-26 | PR #234 review 6516990196 fixes (blocking B1-B3; non-blocking N1-N5): B1 `internal/policydiff` added/removed checks and gained/lost `llm` blocks now emit per-field `checks.<id>.llm.*` records (prompt, model, limits, rate limit, spend cap, fallback) and added/removed rule checks emit `checks.<id>.rule.type` and `checks.<id>.rule.classes`, so an approver sees a new model check's prompt in full and the UI required-text gate blocks until it loads; B2 UI resolves derived `checks.<id>.rule.protected_paths` from the rule's classes and `class_paths` in each signed policy and, for any shortened value whose path resolves on neither side, shows both full policies instead of "(not set)"; B3 `listStr` uses `quoteStr` and `reflect.go` `encodeScalarValue`/`keyString`/check-id keys ASCII-escape lookalike and HTML characters in lists and unknown-field values; N1 full-text values with hidden/direction-changing characters carry a warning; N2 closed proposals say applied/expired/superseded instead of promising to apply; N3 wording softened to "May loosen the gate: N changes in all." / "No proven gate effect" and group heading "May loosen the gate"; N4 loosening `person.add` admin grants show the effect callout above Approve; N5 ordering test clones thresholds instead of aliasing the map and adds egress and neutral changes; tests updated in `internal/policydiff`, `internal/api/proposal_policy_test.go`, Vitest `Proposal.test.tsx` (new check prompt full text, Approve disabled until loaded, protected-paths resolution and full-policy fallback, escaped lists, hidden-character warning, closed wording, person.add callout) and Playwright S-195-15 wording; docs `docs/spec/{api,mcp}.md` and this file (API and MCP/Keys/change log); rebased onto current main 51bf15c (#231 PR 1 #233) preserving both sides' docs and adding `getProposalPolicy` (`gate.read`) to `internal/api` operation scopes and the `internal/authz` registry/access-matrix tests (27 operations); no new API/OpenAPI/schema/MCP behavior beyond diff record paths/values, no bypass/secrets; `TMPDIR=/var/tmp mc-heavy make check` and `make build` passed; fresh Opus 5.6 high re-review pending | PR #234 fresh Opus 5.6 high review 6516990196 (REQUEST_CHANGES): B1 new model-check prompt hidden and Approve enabled, B2 protected-paths full text "(not set)" with Approve enabled, B3 list values not ASCII-escaped; non-blocking wording/closed/effects/hidden-character/ordering-test polish |
| 2026-12-26 | H2a PR2: policy diff API and approval screen (#195 PR2, refs #195; no closing keyword for #195): server `effect` on `Proposal`/`ProposalSummary` and `policy_diff` on `policy.change` `Proposal` via `internal/policydiff` (`effect.waits`/`delay_seconds` from signed `applies_at - created_at`, not `Result.Waits`; no waiting by default); `policy_diff` risk-ordered and bounded (200 changes / 64 KiB encoded changes, lower-risk tail dropped and counted in `omitted`, loosening dropped last; 1 KiB values, 256 B paths/512 B summaries) with `policydiff.quoteStr` ASCII-escaping control/HTML/direction/lookalike characters; additive read-only `getProposalPolicy` (`GET /v1/proposals/{proposal_id}/policy`, read bearer/session) returning verified full base/proposed `PolicyDocument`s tied to the signed proposal (404 non-policy/unknown, 500 chain_invalid tamper, old proposals readable); OpenAPI schemas (`PolicyEffect`, `ProposalEffect`, `PolicyDiffChange`, `PolicyDiffOmitted`, `ProposalPolicyDiff`, `ProposalPolicy`) plus regenerated Go `apigen` and TypeScript `schema.d.ts` (27 operations, 27 backed, 0 stubs; `internal/api/scopes.go` and operation-count/route/scope tests updated); MCP `propose_change` returns the new fields and its small fallback keeps `effect` without `policy_diff`; web approval screen adds "What changes" (default wording "Loosens the gate: N changes. Applies as soon as enough admins approve.", groups Loosens/Sends code or keys somewhere new/Tightens/Other, loosening and egress callouts), "Full text" old/new prompts and shortened values from `getProposalPolicy`, and a red loosening callout directly above Approve; Approve is never disabled for riskiness, only while the text to approve is missing (diff failed to load, or changed prompt/shortened value/omitted loosening change needs full policy text not loaded) with Retry; `/policy` proposals table adds Effect column; `formatChangeDelay(undefined)` unchanged; tests S-195-4 (order/limits/dropped counts/escaping), S-195-5 (service/HTTP/MCP effect, policy_diff only on policy.change, getProposalPolicy auth/404/tamper/stability), S-195-6 (golden digest/display unchanged; every policy JSON leaf changes hash+digest; cross-proposal assertion refused), S-195-10 (Vitest groups/callout/wording/disabled Approve cases/full prompts/hostile text/Effect column) and virtual-authenticator Playwright loosening-applies-at-once case S-195-15; docs `docs/spec/{api,mcp}.md`, `docs/product.md` Proposal approval row and this file (Status, Stack and repo layout, API and MCP, Keys/UI/change log); no event/database/migration/signer/engine-delay behavior changes, no new dependencies, no bypass/secrets; `mc-heavy make check` passed (Go 3968 passed, 0 skipped; Vitest 23 files / 198 tests), `mc-heavy make build` passed and targeted virtual-authenticator Playwright `TestS_195_15_PolicyDiffLooseningBrowser` passed (12.9s); fresh Opus 5.6 high review pending | #195 revised plan PR 2 (comments 8101840627 and 8083018008; Abdul decision 8101714537): diff informs but never blocks, no waiting by default, effect waits/delay from signed applies_at - created_at; labels `task`,`security`,`critical-design`,`ux` |
| 2026-12-26 | A3 PR 1: roster and repo IDs (#236, refs #236, no closing keyword for #236): first commit records the pre-A3 E24 fixture `internal/facts/testdata/e24/pre_a3_log.json` (49 events with invented people, held/released/revoked-key/applied-proposal cases and recorded event hashes, proposal action digests, decisions and release verification results; S-236-1 loads it, verifies the chain byte for byte, replays all projectors into empty tables and rechecks every recorded value with `proposals.LoadVerified`, `facts.LoadInput`, `release.Verify` and `engine.Decide`); new facts/validators/decoders for `person.roles_set`, `person.removed`, `repo.identified` and the v2 `person.added` form (`access_version: 2`, no roles) with closed A3 role/permission sets, org vs repo scope, sorted unique grants/switches, bounded 100-repo refs, optional `ends_at`, proposal/authority shapes and strict raw JSON types; migration `00023_roster_repo_ids.sql` (append-only `person_access` and `repo_identities` with `mc_app` SELECT/INSERT, `mc_signer` SELECT, `mc_worker`/PUBLIC nothing; `persons` gains `removed_seq/removed_at`, empty-roles v2 shape and GitHub id/login unique indexes ignoring removed people; `proposals` CHECKs widened for reserved `person.set_roles`/`person.remove` and `authority_changed`/`stale_access`; Down refuses if any new roster/repo event or v2 `person.added` exists); `internal/keys` projectors record `person_access`, `repo_identities` and removal columns, and an optional `events.BatchFinalizer` refuses a v2 `person.added` without `person.roles_set` in the same append/replay; `facts.LoadRoster` replays/cross-checks person events up to any seq (`previous_seq` chain, no duplicate add/remove, removal stops access) and `facts.LoadRepoIndex`/`LatestRepoIdentity` verify repo identities (case-insensitive name->current ID; rename keeps ID and stops old name resolving; reused old name gets new ID; unknown IDs match only all-repos grants); `EffectiveAdmins`/proposal verification/`PersonsWithRole` use `LoadRoster` with old logs unchanged; `Pull.BaseRepo`/`HeadRepo` gain numeric `ID`, ingest and reconciler write `repo.identified` before `pr.snapshot` when first seen or the ID changes (same ID/name ingests append no duplicate), ghfake exposes repo/PR IDs and `RenameRepo`/control rename; `.github/workflows/e2e.yml` path filters add the A3 packages (and `internal/repotest/s184_test.go` follows); tests S-236-1 (E24 fixture), S-236-2 (LoadRoster replay per position across role changes/removal/end dates), S-236-3 (malformed payloads, wrong previous_seq, unsorted/duplicate grants/switches, ends_at zero/negative, v2 add without roles_set), S-236-4 (person_access/repo_identities/persons tamper fail closed and DB role grants, name/ID lookups), S-236-5 (migration up/down/up and Down refusal), S-236-6 (ingest identity order/dedup/rename/app->web->app round-trip/reconciler histories, ghfake rename/ID/reused-name, Pull repo ID parsing), S-236-7 (production flow.LiveLog fills repo_identities and LoadRepoIndex succeeds; ingest.New refuses a log without a repo.identified projector; real-stack S-22-7 also asserts repo_identities/LoadRepoIndex); docs `docs/spec/{key-events,proposal-events,decision-events}.md` and this file (Status, Data model, GitHub/ghfake, change log); no behavior change, no role-event writer/proposal/API/OpenAPI/UI/MCP change, no new dependencies, bypass or secrets; `mc-heavy make check` passed (Go 4270 passed, 0 skipped; Vitest 23 files / 188 tests) and `mc-heavy make build` passed (bin/mc built); fresh review pending; review 6517408691 fix round (B1, B2; N1-N5): serve ingest log uses flow.LiveLog with keys.Projectors() (B1) and ingest.New refuses a log with no repo.identified projector; ingest/reconciler use facts.RepoIdentityCurrent (latest event for the name and latest event for the ID) so app->web->app and same-name reuse write fresh identities (B2); ends_at 0/negative rejected on decode (N1); key-events doc updated (N2); dead LoadPersonAddedFacts/PersonAddedFact removed (N3); change-log row ordered above #202 (N4); events.BatchFinalizer documented in event-log spec (N5); no backfill needed because no released version wrote repo.identified; mc-heavy make check passed (Go 4273 passed, 0 skipped; Vitest 23 files / 188 tests) and mc-heavy make build passed; security re-review 6517736169 approved 913bca9 with no blocking findings; rebased onto main f5564e7 (#234/#195 PR2) with change-log rows newest first (#234/#195, A3, #238/#246, #247/#250, #202, #231), migration 00023 and code/tests unchanged from 42f4338; targeted tests in events/facts/ingest/cmd/mc/repotest passed, `mc-heavy make check` passed (Go 4352 passed, 0 skipped; Vitest 23 files / 205 tests; drift checks clean) and `mc-heavy make build` passed | #236 A3 plan (comment 8102959842) PR 1: record pre-A3 logs first so later role events/releases keep verifying unchanged, land the event types, migration, `LoadRoster` and repo IDs used by the next A3 PRs without changing behavior or letting anything create role events yet; labels `task`,`security`,`critical-design`,`ux` require a fresh Opus 5.6 high review |
| 2026-12-26 | A5 PR 1 realistic ghfake and required manifest `url` fix (#238; refs #238, no closing keyword): `internal/ghfake` App user-to-server (`ghu_`) logins on check-run routes now follow GitHub's rule (App permission + person's repo access + active App installation covering the repo; a check created or updated this way belongs to that App), so a writer's gate-App login can post `merge-checkers: success` and a held PR merges in tests (S-238-1), while read-only, classic-user-token, uninstalled, suspended or under-permission logins are refused and every other route stays refused for App user logins (documented fake-stricter difference; S-238-2 covers metadata:read logins refused on every mutating route for reader/writer/admin/owner); manifests require `url` (stored and returned as the App's `external_url`), accept omitted webhook, events and callbacks (no hook config and a null `webhook_secret` when there is no webhook, empty events stay `[]` instead of the old default list), and reject invalid URLs; the account picker remembers the browser's signed-in user in an HttpOnly session cookie and skips the picker unless `prompt=select_account`; new `GET /orgs/{org}/installations` (`orgs/list-app-installations`, organization administration read for installation tokens and org owner only for user tokens, Link-paged with suspended installations included) and `POST /login/device/code` (`device_flow_disabled` by default, JSON/form success when a fake-only control `PUT /_ghfake/v1/apps/{id}/device-flow` enables it per App, non-secret flag persisted) with the pinned OpenAPI slice regenerated from the same commit (new sha256 `da661bde00ffe522c1e3d55d5b86ae1910fe7920e017a0a9f16f529236612aec`); `internal/github` `Manifest` gains required `url` set to the gate origin and validated on that origin so `mc init github` sends GitHub's required field; docs/technical-design ghfake and manifest sections plus testdata README pin updated; tests S-238-1/S-238-2/S-238-3 in `internal/ghfake/s238_test.go` plus manifest expectations in `internal/github/s130_test.go`, `cmd/mc/s130_test.go`, `internal/ghfake/s130_test.go` and `s12_6_test.go`; rebased onto main 2cb0fc8 (#250); review 6517208933 approved the code and its non-blocking fixes are included: user tokens must be an org owner for the org installation list (members and org admins refused; S-238-3 and S-12-4), the App-level user-login permission check has a direct test via test-only `SetAppPermissionsForTest` with an installation wider than its App (S-238-1), the stale `ghu_` comment is corrected, and change-log order is fixed; no production bypass, API/OpenAPI product/UI/DB/event/signer/migration change or new deps; `TMPDIR=/var/tmp mc-heavy make check` passed after the rebase and review fixes (Go 4287 passed, 0 skipped; Vitest 23 files / 188 tests; drift checks clean) and `TMPDIR=/var/tmp mc-heavy make build` passed; review 6517208933 approved the code and this rebase/fix round awaits fresh review | #238 A5 PR 1 plan ([comment](https://github.com/bulkhead-labs/merge-checkers/issues/238#issuecomment-8102943200) PR 1 section; agreed role design [comment](https://github.com/bulkhead-labs/merge-checkers/issues/231#issuecomment-8102741649)): make the fake realistic enough that E5 proves something, fix the required manifest `url` before #131, and add the fake routes/controls PR 2/3 and E6 rely on; labels `task`,`security` require a fresh security review pass |
| 2026-12-26 | Fix M2 e2e read-before-render flake in UI helpers (#247, closes #247; refs #246): test-only change to `e2e/web/tests/support/ui.ts`; `waitForActionRow` waits with the bounded 15s expect timeout for the screen's `table.action-fields tbody tr` action row to render and asserts its exact `action` label and expected value (`release` for release requests, `proposal.action.action` for proposals) before non-retrying `evaluateAll` reads; `readActionTable` uses it, `readFieldRows` waits for `.field-list .field-row` rows to be visible, `approvalPeople` waits for the expected `approvals-table` row count before `allInnerTexts`, `openReleaseRequest` waits for the loaded action row, `startRelease` waits for display text and expected quorum text before reading, `approveReleaseWaiting`/`approveReleaseSuccess`/`approveReleaseRefusal` wait for the expected quorum text, and `assertProposalFields` waits for the action row, digest, display and action JSON; no sleeps, skips, test retries or weakened assertions, and no product/UI/API/DB/event/signer changes; `TMPDIR=/var/tmp mc-heavy go test -tags e2e ./e2e/stack -run '^TestS_60_2_BackupFlagPoliciesAndAAGUIDAllowlist$' -count=10 -timeout 20m` passed (10/10, 212s), sibling browser tests `TestS_60_1_BrowserReleaseAndNewPushHolds`, `TestS_60_3_TwoPersonQuorumAndInitiatorRule`, `TestS_60_4_PolicyProposalApprovalBrowser` and `TestS_125_4_PolicyEditorBrowser` passed `-count=3` (12/12, 188s), `mc-heavy make check` passed (Go 4238 passed, 0 skipped; Vitest 23 files / 188 tests), and `mc-heavy make build` passed | #247: PR #246 head cc59233 e2e run 52010741909 failed `TestS_60_2_BackupFlagPoliciesAndAAGUIDAllowlist` with `release signed field action` because the `release-request` container test id renders while loading and `evaluateAll` returned no rows before the action table rendered; sibling table/field-row/approval reads in `ui.ts` had the same race |
| 2026-12-26 | Shared-head check bypass fix, PR 2 for #187 (refs #187, no closing keyword for #187; labels task, security, critical-design, ux; D1-D5 accepted): new `internal/checkname` with `ContextFor(baseRef)` (`merge-checkers/<branch>`, bytes outside `[a-z0-9._/-]` percent-encoded lowercase hex, max 100 bytes, empty/invalid/over-long refused) and `ValidBaseRef`; `base_ref` added to `engine.Key`/`DecisionID`/`Subject`/`ReleaseAction` (omitempty only so legacy ids/digests verify; `engine.Decide` rejects empty `base_ref` so old decisions never pass), `facts.PRSnapshot`/`PRInput` (legacy strict decode optional and ingest always writes API truth), `facts.Request`, `flow.SettleTarget`/`SettleArgs`, signer `SettleRequest` (required), API `DecisionSummary`/`Decision`/`PRSnapshotSummary`/`ReleaseAction`, and MCP small `list_prs`/`get_decision` outputs; migration `00024_base_ref.sql` (renumbered from 00022 after #209 and to 00024 ahead of #249's 00023_roster_repo_ids.sql) adds `base_ref` to `decisions` and `release_requests` with `CHECK (octet_length(base_ref) <= 1024)`, replaces the decisions unique key with `(org_id, repo, head_sha, base_sha, base_ref, policy_hash)` and restores the old key on down; ingest reads `base_ref` from GitHub's PR API on all reads, re-reads compare it, the reconciler re-ingests old snapshots with empty `base_ref` and retargets at the same SHA; flow opens/sweeps/release-combines key by `base_ref`; signer posts `checkname.ContextFor(base_ref)` (never plain `merge-checkers`), refuses missing/invalid/over-encoded `base_ref` 400, stale snapshot mismatch 409, titles `<fixed> (base <7-char base SHA>)`, summary `base_ref`/full `base_sha`/`decision_id`/`reason_codes`, and narrows lock/idempotency/later-settlement checks to `(org, repo, head, base_ref)`; release display text includes `base_ref`; `mc enforce` creates one exact-ref per-branch ruleset named/requiring `ContextFor(branch)` (`refs/heads/<branch>`, empty bypass, pinned App id, deletion/non_fast_forward, unrelated rules/checks preserved, other gate contexts dropped), groups org ruleset repositories by branch, and upgrades legacy `merge-checkers` rulesets last to drop plain/all gate checks while keeping deletion/non_fast_forward and condition includes; `mc doctor` requires only `ContextFor(branch)` for `MC-D-002/003` and adds `MC-D-013` (legacy plain `merge-checkers` still required) and `MC-D-014` (multi-branch ruleset or another branch's check), with API/OpenAPI doctor finding ceiling raised to 353 (`MaxDoctorBranches*7+3`); web adds `web/src/lib/checkname.ts`/`CheckContext` and shows base branch, per-base check name and short base SHA on PRs, Holds, PR detail and release confirmation; `internal/play`/`internal/demo`/`internal/eval`/`e2e/stack`/`e2e/mirror` callers use per-base names and `base_ref`; docs product/technical-design/specs api/decision-events/mcp/README and repotest fixtures updated; tests S-187-1..11 (flow A/B held+approved same head, approved-then-closed, same-SHA retarget back/forth, both branches protected, release per base, no reroll second PR, signer refusals, checkname encoding+fuzz collision, legacy replay/engine/migration/reconciler, enforce upgrade order+ghfake bypass, doctor MC-D-013/014, real-stack S-187-11); no bypass/env flag/skip, no new deps, no live enforce changes (D5); `mc-heavy make check` passed (Go 4265 passed, 0 skipped; Vitest 25 files / 192 tests), `mc-heavy make build` passed, `go vet -tags e2e ./e2e/...` passed, targeted real-stack `go test -tags e2e ./e2e/stack -run TestS18711` passed (12.2s); full `make e2e` not run locally (CI/heavy) | #187 plan comment 8081621922 PR 2 and Abdul decisions D1-D5 (comment 8101713858): close the shared-head bypass where success for a second PR at the same head SHA satisfied the single required check for a held PR; per-base exact-ref check binding plus `base_ref` in the decision key and signed release, with safe legacy ruleset upgrade and no compatibility flag |
| 2026-12-26 | Proposal starter counts towards admin quorum (#202 item 1; refs #202, no closing keyword for #202; sections: [Status](#status), [API and MCP](#api-and-mcp), [Keys](#keys-webauthn-with-passkeys-and-hardware-keys)): `internal/api/proposals.go` and `internal/proposals/verify.go` delete the proposal-starter refusal, and new pure `internal/proposals/approver.go` `CheckApprover(v, enrolled, at)` shares the remaining approver rules (effective admin, synced passkey, AAGUID allowlist, usable time) so live approval maps any error to `403 forbidden` and stored-approval verification maps it to `chain_invalid`; `governance.admin_quorum` is the number of distinct people needed and the starter counts by default (set 2 to always need a second person); `release.allow_initiators` now affects releases only and the release initiator rule is unchanged (PR authors, pushers and approvers still cannot release their own PR by default); `proposer_person_id` stays recorded for the audit trail and bearer-created proposals have no starter; approval eligibility uses only facts fixed at proposal creation plus the approval's credential facts and time, so replay stays deterministic and every approval that verified before still verifies (older binaries reject a log containing a starter approval, so upgrade app and worker together); no migration, new event, API shape, policy bytes or signer change; UI copy in `PolicyEdit.tsx` and `Proposal.tsx`, OpenAPI descriptions and generated Go/TypeScript types, `docs/spec/{api,decision-events,proposal-events}.md`, `docs/product.md` Governance, tests `S-202-1..10` (service and HTTP all four action types, quorum 2, omitted quorum, non-admin starter 403 with no events, delayed sweep verification, existing proposals verify and replay rebuilds identical tables, token-created proposal, release initiator unchanged, `CheckApprover` table with exact time boundaries, browser `S-125-4` with `allow_initiators` false), existing s58/s125 expectations updated, e2e s125 spec/stack use `allow_initiators: false`; `mc-heavy make check` passed (Go 4238 passed, 0 skipped; Vitest 23 files / 188 tests), browser e2e `TestS_125_4_PolicyEditorBrowser` passed, and `mc-heavy make build` passed; fresh Opus 5.6 high security review pending. Upgrade effect: installations with several admins and `admin_quorum` 1 get looser for proposals because the starter alone can approve a browser-started change; set `admin_quorum` to 2 before upgrading to keep two people | #202 item 1 (Abdul's answer in #231 and the authoritative #202 plan): a solo admin could not approve their own browser-started proposal; make the starter count like any other effective admin by default and keep the release initiator rule unchanged; labels `task`,`security`,`ux` (fresh security review pass required) |
| 2026-12-26 | Permission registry with today's exact behavior (#231 PR 1; refs #231, #200, no closing keyword for #231): new pure `internal/authz` with the fixed ten-permission list (`gate.read`, `code.read`, `audit.read`, `release.request`, `policy.propose`, `settings.propose`, `people.propose`, `people.invite`, `backtest.read`, `backtest.run`; `PermissionNone` only for pinned public sign-in/enrollment, self-service session and key-signed approval operations), the seven built-in role definitions (`admin`, `maintainer`, `member`, `host_manager`, `people_manager`, `backtest_runner`, `viewer`) as a golden-tested table (defined and validated now, not enforced differently until PR 3) and the operation/action/MCP-tool registry (all 26 `/v1` operations plus reserved `#200` `createBacktest`/`listBacktests`/`getBacktest`/`listBacktestCases`/`getBacktestCase`/`confirmBacktest`/`cancelBacktest`, seven MCP tools and proposal actions; every operation has a registered permission or pinned none and every permission guards something); `api.Operation` gains `Permission`, `createProposal` selects the permission from the action type (`policy.change`->`policy.propose`, `person.add`/`key.enroll`/`key.revoke`->`people.propose`, reserved `settings.change`->`settings.propose`), `Principal` carries session `Roles` from verified facts, `authorize`/`revalidate` take a permission instead of a scope, and one shared `api.Service.RequirePermission` (transaction-scoped `requirePermission`) serves API, MCP and future `#200` backtest/settings callers; PR 1 preserves today's exact behavior (admin and member sessions read/propose/release-request as before, tokens keep `read`/`propose`, MCP unchanged; until PR 3 `backtest.read` is any signed-in person and `backtest.run`/`settings.propose` require an effective admin of the current policy as #200 plans, and tokens never carry `people.invite`/`settings.propose`/backtest permissions); MCP tool specs carry their permission and `/mcp` checks and revalidates through `RequirePermission`; tests `S_231-1` (`internal/authz/authz_test.go` fixed list/registry/role golden table, `internal/api/s231_test.go` operation-table/registry cross-check and legacy effective-admin semantics) and `S_231-2` (`internal/api/httpapi/s231_test.go` full operation × admin/member role × no-credential/read-token/propose-token/session/both-credentials HTTP matrix plus action-type `createProposal` and all seven MCP bearer tools, exact parity with today's behavior); docs `docs/spec/api.md` (permissions section, credential/permission table), `docs/spec/mcp.md` (permissions/scopes, tool table) and this file (Status, layout, API and MCP, change log); no event types, migration, `api/openapi.yaml`/generated types, UI, signer/engine, dependency or bypass changes; fresh Opus 5.6 high security review pending | #231 PR 1 from the accepted roles-and-permissions plan (issue comment 8101871155): internal refactor that lands the permission registry and shared check before #231 PR 3 enforces roles and before #200 PR 2/5 add backtests and settings, keeping today's exact behavior and labels `task`,`security` |
| 2026-12-26 | M2 PR 3: `mc_worker` DB role restricted to run/verdict events (#209, closes #209; refs #199, no closing keyword for #199): migration `db/migrations/00022_mc_worker.sql` (up/down) replaces `events_before_insert` with a writer-to-event-type matrix keyed on `session_user` (`mc_worker` may append only `run.recorded` and `verdict.recorded`; `mc_signer` only `signer.*`; `mc_app` everything except `signer.*`; anyone else including `mc_owner` and `PUBLIC` nothing, so future `key.recovery_*` events are refused for the worker and allowed for `mc_app`), adds `mc_lock_decision(org, decision_id)` (`SECURITY DEFINER` row lock on `decisions` returning whether the row exists/locked), and grants `mc_worker` `SELECT, INSERT` on `events`, `blobs`, `runs`, `verdicts`; `SELECT` on `decisions`; `SELECT, INSERT, UPDATE` on `river_job`, `river_queue`; `USAGE` on `river_job_id_seq`, `river_job_state`; `EXECUTE` on `river_job_state_in_bitmask`, `mc_lock_head`, `mc_lock_decision` only (no other table/function/sequence/type grants; down restores the old trigger and drops `mc_lock_decision`/worker grants); `internal/store` adds `RoleWorker`/`Roles.Worker` and five-role fail-closed `EnsureRolesNamed` attribute/distinct/membership checks (`mc_worker` LOGIN, no password) and `PrepareDatabase` schema usage/no-CREATE; `cmd/mc` `openAppPool` becomes `openRolePool(ctx, dsn, role)` and `mc worker` connects only as `mc_worker` (serve/bootstrap/play stay `mc_app`), `internal/devstack` gives the worker its own `mc_worker` DSN and `cmd/mc` mirror role check rejects membership in `mc_worker`; `internal/flow/checkrun` uses `mc_lock_decision` + `SELECT` instead of `GetDecisionByIDForUpdate`; `internal/facts` adds `WriterWorker` and `verifyRowAny` so `RunsForDecision` and `VerdictsForDecision` accept `mc_app` or `mc_worker` while every other app fact stays `mc_app` only; `internal/mirror` exporter and `internal/mirror/format` `validWriterRole` accept `mc_worker` (format version unchanged; older verifiers reject new segments, noted in the mirror runbook); docs `docs/technical-design.md` (Status/M2/architecture/Roles and grants/Decision facts/Flow projections/River grants/mc dev/D2 note that #152 must make Postgres accept each service only as its own role and M2 is application-level until then, hacked-worker limits, change log), `docs/spec/{event-log,decision-events,event-log-mirror}.md`, `docs/runbooks/event-log-mirror.md`; tests S-199-8 (role attributes/membership, full `mc_worker` grant/sequence/type/function matrix, `mc_lock_decision` invalid inputs/locking/mutual exclusion, denied DML), S-199-9 (every known event type against every writer including `key.recovery_*`, signer empty suffix, spoofed writer), S-199-10 (real flow with worker service/queue on `mc_worker` and writer assertions, mixed old `mc_app` + new `mc_worker` verdicts settle, serve `run_lost` as `mc_app`, `events.Replay` rebuilds projections from `mc_worker` events), S-199-11 (loaders refuse forged `mc_worker` policy/snapshot/release), S-199-12 (mirror export/verify/Parquet reader accept `mc_worker`), S-199-13 (`mc worker`/`openRolePool` refuse an `mc_app` DSN and runtime-role membership), migration 00022 up/down, existing wrong-role tests forged via owner with triggers disabled so loader/projector checks stay covered, e2e writer assertions, and grant-matrix/role tests updated for the fifth role; no new dependencies, bypass flags, secrets, API/OpenAPI/UI/event types or signer behavior changes; review 6516730137 fixes (B1, N1-N4): `docs/spec/decision-events.md` now says the signer never loads the app-only facts and that `verdict.recorded` is signer-read and may be written by either role, `docs/technical-design.md` adds the direct `runs`/`verdicts` projection-insert limit to hacked-worker limits and fixes the shared-fact-loader/#152 wording, `cmd/mc` `openRolePool` refuses membership in any other runtime role with S-199-13 coverage, and `storetest.AppendForged` restores the ENABLE ALWAYS triggers individually; `mc-heavy make check` passed (tests 4169 passed, 0 skipped; Vitest 23 files / 188 tests) and `mc-heavy make build` passed; fresh Opus 5.6 high security re-review pending | #209 (#199 plan comment 8083372088 PR 3, approved M2 and D2): the worker connected as `mc_app` and could write any app fact; add the least-privilege `mc_worker` role that may append only `run.recorded`/`verdict.recorded` (refusing `key.recovery_*` and all other event types), update fact loaders and mirror in the same PR so the gate and mirror still work, and record D2 (#152 must restrict Postgres logins to each service's own role; until then M2 is an application-level restriction, not a full security boundary); labels `task`,`security`,`critical-design` need fresh Opus 5.6 high security review before merge |
| 2026-12-26 | Main race timeout budget (#227, closes #227): `.github/workflows/ci.yml` raises the `make race` step cap from 10 to 18 minutes and the single `check` job cap from 20 to 30 minutes (the three `make check` step caps stay 10), with inline budget comments; `Makefile`, tests, randomized oracle iteration sizes and race coverage are unchanged. `internal/repotest` guards updated to the exact new caps and expected duration (`s34_test.go` race/job caps and docs row, `s97_test.go` job/step caps and docs row, `s9_4_test.go` job/race caps); `docs/technical-design.md` Where the work runs, test Postgres/race paragraph and change log plus `AGENTS.md` document the budget and expected 10-12 minute warm `make race` duration. Evidence: main run 51981721887 on fc6b855 had all 46 race packages finish (`ok`) at the 10:00.5 timeout boundary (policydiff 191.8s, cmd/mc 197.4s, flow 144.4s, mirror 78.2s, sopsage 55.3s, signer 44.5s, ghfake 37.4s, devstack 36.5s, repotest 35.1s, ingest 31.9s); `mc-heavy make check` passed (Go 3948 passed, 0 skipped; Vitest 23 files / 188 tests) and `mc-heavy make build` passed; local `make race` cannot run on the build VM (no C compiler, CI-only); fresh review pending. No product code, API/OpenAPI/UI/MCP/DB/event/signer/engine/Makefile/dependency changes, no bypass or secrets | Issue #227: after recent merges (#212/#213/#216/#217/#220) main-push `make race` grew past the 10-minute step cap and was killed with all packages passing; raising the step and job caps restores reliable main-push race coverage with about 8 minutes of headroom while keeping the test oracles and race detectors intact |
| 2026-12-26 | Main CI red fixes (#224, closes #224): `internal/flow/open.go` replay of `decision.open` for an existing unrecorded decision now skips checks that already have a verdict or an existing pending/completed `check.run` job (plus regression `TestS_181_OpenReplayDoesNotReenqueueRecordedCheckRun`), so a queued ingest `decision.open` racing a completing recovered `check.run` no longer adds a third job after the pending-only unique slot is freed; `cmd/mc/mcp.go` local stdio server advertises `tools` without `list_changed` (static mirrored tool list, logging capability kept), eliminating the SDK's delayed `notifications/tools/list_changed` that raced clean stdin close and made `runMCP` exit 1 with a closed-pipe error (`cmd/mc/s160_test.go` asserts capabilities, waits past the 10 ms SDK debounce, checks exactly four stdout messages and no notification); `internal/ghfake` tests replace mutable shared `*time.Time` clocks with a mutex-guarded `testClock` (S205 time-period test and all mutable-clock tests) so advancing the injected clock races no HTTP handler (production time_period filtering unchanged); `docs/spec/mcp.md` bridge lifecycle/tests updated; `mc-heavy make check` passed (Go 3915 passed, 0 skipped) and `mc-heavy make build` passed; no new event types, tables, migrations, API/OpenAPI/UI/DB/signer/engine changes, no bypass/secrets/new deps | Issue #224 main-push CI `make race` failures (`TestS_181_MissingVerdictRecoveredBySweep` extra `check.run` job row from a replayed `decision.open` racing the recovered run, `TestS_160_3_MCMCPStdioBridgeInitializeListAndCall` closed-pipe exit from the SDK's delayed `notifications/tools/list_changed`, `TestS205_ActivityTimePeriodExcludesOldEntries` data race on the test clock) and PR #220 flow failure; labels `task`,`security` need fresh Opus 5.6 high review before merge |
| 2026-12-26 | PR #213 review-round fixes for #194 (review 6512556887; blocking B3; non-blocking N5-N6): B3 `internal/flow/sweep.go` `listSettleRecoverySQL` now finds the other-policy `signer.settled` on the same org/repo/head SHA through `decisions o JOIN events other ON other.subject = o.decision_id` using the `decisions` unique index `(org_id, repo, head_sha, base_sha, policy_hash)` and the `events (org_id, type, subject)` index instead of a correlated `OR EXISTS` over the org's later `signer.settled` events with JSON parsing per decision (quadratic: 2,000 PRs took 4s and 4,000 timed out at 10s with no candidate), so settle recovery stays bounded and recovers lost settles and rollback check corrections at scale; `hasLaterSettlementOnHeadTx` and `internal/signer/settle.go` `existingCurrentSettlement` use the same indexed join; signer tests seed the `decisions` row their synthetic decisions need; new regression test `TestS_194_SettleRecoveryScalesWithManySettledDecisions` seeds 3,000 healthy settled decisions plus one real lost settle and proves recovery enqueues only that settle within a 2s sweep phase budget (verified to fail with the old query's budget exhaustion); N5 PR body updated (signer/OpenAPI description changes and current test counts); N6 assessed, not changed (a rollback onto a decision whose checks never finished can record `run_lost` immediately because the deadline counts from original `opened_at`, fails closed; extending/reinstating the run deadline is a sweep semantics change for a follow-up issue); no new event types/tables/migrations/API/DB/UI/OpenAPI/event/signer behavior changes beyond the indexed query shape, no new deps/bypass/secrets; `mc-heavy make check` passed (tests 3703 passed, 0 skipped) and `mc-heavy make build` passed | PR #213 fresh Opus 5.6 high re-review 6512556887 (REQUEST_CHANGES): B3 new `OR EXISTS` in `listSettleRecoverySQL` was quadratic and exhausted the 10s phase budget for orgs with a few thousand PRs under the current policy, stopping lost-settle recovery and rollback check correction; N5 stale PR body; N6 rollback onto an unfinished decision fails closed (follow-up) |
| 2026-12-26 | PR #213 review-round fixes for #194 (review 6512244127; blocking B1, B2; non-blocking N1-N4): B1 `internal/flow/sweep.go` `listSettleRecoverySQL` and `hasLaterSettlementOnHeadTx` and `internal/signer/settle.go` `existingCurrentSettlement` now only treat a later `signer.settled` on the same org/repo/head SHA under another decision with a different `key.policy_hash` as a rollback signal, so two open PRs from one branch to different bases under one policy no longer toggle the shared head's check or grow settle jobs/events/check runs on every sweep (the pre-existing shared-head last-writer-wins weakness remains tracked in #187); B2 `sweepUnsettledDecision` still enqueues settle when a later settlement under another policy hash exists even if the recorded `passes` can no longer be recomputed, so after rollback a held A result replaces B's green check (for example when A's recorded pass came from an expired release), then sweeps stay quiet; N1 `listOpenRecoverySQL` also selects a latest `pr.input` whose manifest blob carries the current policy hash even when it predates the latest `policy.version`, so a fast A→B→A rollback (where decision.open ran as a no-op under B) recovers without waiting for a new push; N2 `api/openapi.yaml` `listPRs` descriptions now define the latest decision by effective order (later of `opened_seq` and the newest `policy.version` seq for its policy hash, then `opened_seq`) and regenerated `internal/api/apigen/apigen.gen.go` and `web/src/api/schema.d.ts`; N3 B1 fixed in both SQL and Go re-check (and the signer guard); the effective-order expression stays repeated in the three sqlc queries; N4 pre-existing force-push back to an older head ranking a later-opened decision latest is noted, not changed (out of scope); tests rewrite `TestS_194_PolicyRollbackRequeuesSettleOnSameHead` to use real signer settlements, add `TestS_194_RollbackPostsHeldResultOverEarlierPolicySuccess` (B2 expired release), `TestS_194_TwoOpenPRsSharedHeadDifferentBasesNoSweepChurn` (B1 8 sweeps + signer retries quiet), `TestS_194_FastPolicyRollbackRecoversDecisionOpen` (N1), update `TestS_181_SettleRepostsWhenAnotherDecisionSettledSameHeadLater` to use a different policy B, and add `TestS_194_SettleDoesNotRepostForSamePolicyOtherBaseSameHead`; rebased onto `main` 01402a2 (#211) preserving the new status table (rollback noted) and both change-log rows; no new event types/tables/migrations, no API/OpenAPI behavior change, no UI/bypass/secrets/new deps; `mc-heavy make check` passed (tests 3650 passed, 0 skipped; web-check and web-e2e-check passed) and `mc-heavy make build` passed (bin/mc built) | PR #213 fresh Opus 5.6 high review 6512244127 (REQUEST_CHANGES): B1 shared head different bases toggled the check and grew events/check runs without limit; B2 rollback left B's success on a PR A holds when A's recorded pass no longer recomputes; N1 fast A→B→A left no decision until next push; N2 stale OpenAPI wording; N3 duplicated sweep condition; N4 noted pre-existing force-push older-head ranking |
| 2026-12-26 | Phase 0 M3 policy rollback A→B→A (#194, closes #194; refs #8 M3): `internal/api/proposals.go` and `internal/proposals/apply.go` no longer refuse a historical policy hash (only the current policy hash stays `409 invalid_state` at create/stale at apply); migration `00021_policy_versions_seq.sql` (up/down) rekeys `policy_versions` by `(org_id, policy_hash, seq)` so reinstalling A appends a new `policy.version` event and projection row with a new seq while keeping grants; sqlc `GetLatestDecisionForPR`/`ListDecisionsForPR`/`ListLatestDecisionPerPRPage` rank decisions by the later of `opened_seq` and the newest `policy.version` seq for the decision's policy hash so the existing decision under reinstated A is current/latest again and old releases/approvals under A verify and revive (safely superseded/refused while another policy is current); `internal/flow/sweep.go` settle recovery also re-enqueues settle for a current decision followed by a later `signer.settled` on the same org/repo/head under another decision so the shared-head GitHub check is posted again after rollback; no new event types or API/OpenAPI/UI/signer changes; docs technical-design + specs proposal-events/decision-events/api updated; tests S-194 migration up/down, proposals A→B→A apply/supersede/replay, API rollback decisions/list/release revive, flow rollback same-head settle re-enqueue/check re-post, and updated S-58 refusal expectations; `make check` passed (Go 3646 passed, 0 skipped) and `make build` passed under `mc-heavy`; labels `task`,`security`; fresh Opus 5.6 high review pending | #8 M3 review: policy hashes were install-once so operational rollback to a previously installed policy was refused; keying `policy_versions` by event seq and allowing a new `policy.version` with the same hash preserves hash-chain/verification, policy seq/hash semantics, proposal/approval rules and decision/release safety |
| 2026-12-26 | PR 1 for #199 H2b/M2/L1 (#207, closes #207; refs #199, no closing keyword for #199): `queue.Config` adds `LeaderElectionDisabled` (passed to River) and `queue.Client.ID()`; `mc worker` uses new `workerQueueConfig` with leader election disabled, no periodic jobs and its existing checks queue/6m-7m timeout config, so the worker never becomes River leader (periodic `runs.sweep` recovery sweep, `proposals.sweep` and mirror watcher, scheduled retries, rescue and cleanup stay in serve regardless of startup order; M2's `mc_worker` role will not need `river_leader` or job-delete rights); `internal/flow/checkrun` adds `RescueOnlyWorker` (timeout `checkrun.WorkerRescueAfter` 7 minutes, `Work` refuses) and `mc serve` factors `serveWorkers`/`serveQueueConfig` to register it alongside flow/proposal/mirror workers without polling the checks queue, so serve's leader rescuer knows `check.run` and ignores a running model check until past 7 minutes instead of discarding it as an unknown kind after 2 minutes; flow test helper queues and `startChecksOnly` mirror the production config (worker leader election off, serve rescue-only worker); docs queue timeout/rescue section updated; tests S-199-1 (`internal/queue/s199_test.go`: disabled worker starts first, never writes `river_leader`, serve periodic job runs and serve is leader; leader-disabled client rejects periodic jobs; `internal/flow/s199_test.go`: worker-first startup with periodic `runs.sweep` recovers a discarded `decision.open` to settled success; `cmd/mc/s199_test.go`: role queue config wiring) and S-199-2 (`cmd/mc/s199_test.go`: real serve worker registry rescuer ignores 3m and 6m50s stuck `check.run`, rescues 7m5s and 8m to retryable with one rescue error; `RescueOnlyWorker.Work` refuses); no API/DB/UI/OpenAPI/migration/event/signer/engine changes, no new deps/bypass/secrets; `mc-heavy make check` 0 skipped and `mc-heavy make build` passed; fresh security review pending | #207 (PR 1 of the #199 plan comment 8083372088, new finding): the worker could become River leader when started before serve (0 periodic runs in about 20s vs 22 with serve first) and stop the recovery sweep (#186) and other periodic jobs, while serve's leader rescuer discarded running `check.run` jobs as an unknown kind after 2 minutes instead of honoring the 7-minute model-check rescue horizon; labels `task`,`security` need fresh Opus 5.6 high review before merge |
| 2026-12-26 | Backtest PR 1 for plan #200 (#204, closes #204; refs #200, no closing keyword for #200; rebased onto current main #211 docs and #206 rule-mechanism changes preserving both): `internal/checks/modelinput` extracts the model-input loading from `flow/checkrun` (manifest/blob verification against the snapshot identity, sanitized `checks.ModelInput`, `input_invalid`/`input_unreadable`/`input_too_large` fail-closed error type, `RequestBytes` payload size helper) with checkrun behavior unchanged; `internal/ingest/build.go` exposes the no-write `Builder`/`BuildResult`/`NormalizeLimits` used by live ingest and shared with backtest import, keeping live snapshot/manifest/persist semantics unchanged except that an empty diff with non-zero `changed_files` (or a reused pre-change input stored as ok with 0 bytes) is recorded as `diff_unavailable` and the input is unreadable: this fail-closed empty-diff rule applies to live ingest too, so a model check records an error instead of judging an empty diff (requested by #204), and there is no other gate behavior change; `internal/github/pulls.go` adds merged `Pull` metadata and bounded `ListMergedPulls` (closed PRs sorted updated desc, merged PRs into the default branch, newest merge first, up to 500, one row per PR number deduped across pages with unique PRs counted for cutoff/limit, non-null but empty/malformed `merged_at` and merged rows missing base ref/SHAs fail closed using GitHub's list shape without a `merged` field, 10 same-base Link pages with the shared base-link guard, `Partial` true when the bound stops before the cutoff is proven or a repeated PR number shows the list moved between page reads, caller token clearing); `internal/ghfake` keeps a merged PR's merge-time base SHA (not the merge commit; refreshed from the stale stored base at merge) with merged diffs/commits based on it, supports GitHub `sort`/`direction` on `GET /pulls` (defaults and validation), and tests cover merged listings, duplicate/cutoff shift regressions, malformed `merged_at` fail-closed, pagination bounds/cutoffs/partial, empty-diff unreadable ingest (first and reused input), merge-time merged diff, and shared builder equivalence without writes; docs technical-design and spec model-checks updated; no other gate behavior, API/OpenAPI/UI/DB/event/signer/migration/new-dep/bypass/secret changes; `mc-heavy make check` and `make build` passed (evidence in PR body) | #200 backtest plan (comment 8083029278) PR 1: decision-free shared model-input/ingest-builder refactors and merged-PR listing/ghfake fixes needed before backtest PR 2; review round 1 6512196418 fixes B1 duplicate PRs/shift, B2 malformed `merged_at`, N1 ghfake stale merged base, N2 reused empty-diff test, N3 live-ingest wording, N4 shared pagination guard; labels `task`,`security` need fresh Opus 5.6 high review before merge |
| 2026-12-26 | H2a/M1 PR1: pure policy diff and loosening classifier package (#203, closes #203; refs #195, no closing keyword for #195): new `internal/policydiff` (imports only `internal/engine`, `internal/checks/pathrule` and stdlib; no I/O, clock, randomness, goroutines or package state; `Version = 1`; `Compare(base, next engine.Policy) Diff` and `Classify(base, action, next) (Result, error)`) with deterministic risk-ordered change records (`path`, `area`, `summary`, bounded/plain `before`/`after` with `before_bytes`/`after_bytes`/`truncated`, `effect`, `egress`; counts and overall effect; input immutability) covering checks (add/remove/reorder, mode, weight, class_weights, kind aliases and rule/llm change, prompt required vs advisory neutral, model ref, LLM limits/timeouts/spend/caps neutral, rate-limit runs/window and fallback loosening/tightening, llm-config presence), weights/thresholds/modes by pass-outcome sets (fractional-knapsack upper bound with ceil rounding towards loosening per #195 plan: check removed, K(min(H1-1,T1-P1)) >= H0, K(T1-P1) > T0-P0; exact integer low bound plus upper bound; over-flagging documented), models map/endpoints (provider/base_url/key_name destination changes and new used destinations loosening + `egress`, capability/model-id changes on used endpoints, unused endpoints and price/limit edits neutral), release (initiator/synced flags, AAGUID add/remove/empty/null-vs-[]/reorder, effective TTL with 3600 default, approvers/required signer-set rule and reorder), governance (explicit vs omitted admins conservative loosening, admin quorum signer-set rule including default all-admins growth, enrollment/change delays with omitted-vs-default neutral), repos (add tightening/remove loosening/order or case neutral), class_paths (symmetrical pathrule prefix matching, privileged-wins effective class moves, parent-covered same-class neutral, moves to higher class with looser class rules loosening, one segment-keyed trie of both policies' class_paths deriving each node's and generic descendant's (old,new) class and closing the transitions under component-wise max for multi-file PRs so combined PRs are compared without missing a loosening, allocations linear in input bytes (no ancestor-witness expansion or `prefix + "/"` allocations), invalid stored class_paths treated as privileged for every PR as changeclass does), H4 rule protected-path coverage per check id (loss of protected paths from rule classes using each policy's class_paths, legacy `ci-workflow-edits` fallback `.github/workflows`, loss dominates addition), hashes that differ with no rule-visible change produce a neutral policy record, unknown fields fail closed as loosening with check-id keys and a reflection rule test; engine exports `EffectiveWeight`; `Classify` treats policy.change by both requested hashes (base and proposed) checked against the policies, person.add admin-with-omitted-admins loosen-only, person.add member or admin-with-explicit-admins neutral, key.revoke and key.enroll tightening per #198, and `Waits = loosening && len(base.Repos) > 0` (first setup never waits); tests S-195-1 golden table/golden JSON for every area plus Classify cases, S-195-2 randomized policy-pair/signer-set and class-path/rule oracles against `engine.Decide` (all verdict combinations across all three classes; real rule registry and `engine.RuleCheck`; one- and two-file PRs; no missed loosenings; over-flagging allowed), S-195-3 reflection completeness, unknown-field fail-closed, import/purity scan, determinism/map-order/self-diff, bounded/plain hostile strings and 256-check performance; review 6512557384 fixes: class_paths analyzed in one segment-keyed trie with O(input) memory/time (generic descendants of every node included) and allocation-bounded tests for one 8,000-segment path, 16 deep paths and 256 paths, invalid stored class_paths classify every PR privileged like changeclass so dropping one is loosening (N9), one-way path matching and parent-of-listed-path PR cases covered (N12), randomized class/rule oracle keeps rule classes fixed in half its pairs so rule-coverage loss is caught (N12), adding a protected path can turn an irregular-path hold into an advisory deny documented as a rare tightening edge (N11), comment placement and change-log wording fixed (N14); reads `engine.Check.Rule` directly (rule type change/removal, class or agent account removal loosen while class/agent addition tightens; removal wins), legacy `ci-workflow-edits` gaining `protected_paths` tightens only when the new class paths still cover `.github/workflows` (otherwise loosens), non-legacy rule addition stays conservative loosening, literal `**/name` prefixes compare conservatively, golden H4 rules JSON, and class precedence corrected to privileged always wins over deeper sensitive prefixes (not deepest listed parent) per H4 plan correction; review 6512329507 fixes: rule protected-path coverage compared per check id so class-path moves/removals cannot hide protection loss, multi-file PR class transitions closed under component-wise max, unknown-field leaves keyed by check id, reverse-unknown comparison returns tightening not loosening, neutral record for hash-only changes, endpoint values and dest lists quoted and direction controls escaped or replaced, untruncated before/after byte lengths and truncation flag reported, `Classify` checks signed `base_policy_hash`, person.add admin with explicit admins neutral, advisory model/endpoint changes documented stricter; docs `docs/technical-design.md` (Status, Stack and repo layout, Keys proposals text and change log); no API/OpenAPI/UI/MCP/DB/event/signer/migration/dependency changes, no bypass/secrets; `mc-heavy make check` passed (Go 3835 passed, 0 skipped; Vitest 23 files / 188 tests) and `mc-heavy make build` passed; review 6512329507 blocking findings (B1/B2/B3) fixed; review 6512557384 blocking finding (B5) and N9 fixed plus N11/N12/N14 addressed, fresh Opus 5.6 high security re-review pending | #203 scope (PR 1 of #195, decision-free): build the shared pure classifier before #195 PR2 proposal diff API/UI and PR3 loosening delay; unknown differences and fractional-bound uncertainty err towards loosening/delay, never a missed loosening; labels `task`,`security` (fresh security review pass required) |
| 2026-12-26 | H4 PR 1: policy-configurable path rule mechanism (#206, closes #206; refs #197, no closing keyword for #197): additive hash-preserving `engine.Check.Rule` (`*RuleCheck {type, classes}`, `omitempty`) with `RuleTypeProtectedPaths = "protected_paths"` and engine validation (known type, sorted unique sensitive/privileged classes, at least one path in the chosen classes, no rule on an LLM check); `engine.validateClassPaths` uppercase message now says `write paths in lowercase (matching ignores case)`; new `checks.ValidateNewPolicy` used only by `POST /v1/proposals`/MCP `propose_change` (`proposals.DecodeActionRequest`, `api.normalizeProposalInput`) and first seeding (`policystore.SeedFirstTx`) refuses path-matcher traps (`deploy.`, `straße`, etc.), unregistered rule check ids and more than 256 class paths while stored policies keep loading through `engine.ValidatePolicy`; registry dispatches rule checks by rule type (`protected_paths` reads `policy.class_paths` for its classes) with legacy `ci-workflow-edits` without `rule` still bound to `.github/workflows` and unknown types failing closed; pathrule oversized-path shortcut uses the rule's own prefixes; `checks.ProtectedPrefixes` replaces hard-coded workflow prefix union in ingest links walk and eval corpus/gitmirror; checkrun passes the policy check/policy to registry; eval config/runner resolves rule checks by rule type/legacy id; OpenAPI gains `PolicyRuleCheck` + `PolicyCheck.rule` with regenerated Go/TS; policy form/validate/editor/read view add, preserve and display `rule` (client validation mirrors engine rule rules and new-policy traps; shared table `internal/checks/testdata/rule_validation_cases.json`); tests S-197-1..4 (`internal/checks/s197_test.go`, `internal/flow/s197_test.go`, `internal/api/httpapi/s197_test.go`, `internal/mcp/s197_test.go`, Vitest `web/src/policy/s197.test.ts` and screen/form tests); docs `docs/technical-design.md`, `docs/spec/api.md`, `docs/spec/decision-events.md`, `docs/spec/eval-report.md`, `docs/spec/mcp.md`, `docs/spec/model-checks.md`; no default path changes (H4 PR 2), no bot rule/agents fields (H4 PR 4), no DB/migration/event/signer changes, no new deps/bypass/secrets; `mc-heavy make check` and `make build` pass; fresh Opus 5.6 high review pending | #197 plan comment 8083158024 PR 1 "Mechanism" and issue #206: add the optional rule field, strict new-policy validation, rule-type registry, OpenAPI and editor preservation with no default path changes, keeping old policy bytes/hashes/verdicts and fail-closed unknown rule types; labels `task`,`security`,`critical-design`,`ux` need fresh Opus 5.6 high review before merge |
| 2026-12-25 | PR #217 review-round fixes for #205 (review 6512374104, blocking B1 + N1-N4): after `git receive-pack`, `internal/ghfake/refupdate.go` re-reads every requested ref under the repo lock and passes only updates that took effect to the post-write path, so git-refused refs (deleting the current/default branch, `a/b` while `a` exists, `x` while `x/y` exists — including partial pushes where other refs succeed) record no activity, emit no push webhook and do not move PR heads or consume a staged `SetNextRefActor`; docs correct "all-or-nothing" to rule-refused pushes (git can still refuse individual refs); `internal/ghfake/merge.go` updates other open PRs sharing the merged branch (head PRs get the new head SHA and `pull_request.synchronize` as the merger, base PRs get the new base SHA) and skips fork heads, so merging `feat -> dev` no longer leaves an open `dev -> main` PR stale (no 409 on merge); `internal/ghfake/smarthttp.go` skips PRs with `HeadRepo` set when matching heads on ref updates and reports `forced: true` for moved tags; `internal/ghfake/events.go` adds `head.repo`/`base.repo` and labels to pull_request webhook payloads so forks are recognisable; test-only `SeedActivityForTest` helper in `export_test.go`; tests add `TestS205_RefusedPushRecordsNothing`, `TestS205_MergeUpdatesSharedHeadPRsAndBases`, `TestS205_ForkPRHeadIgnoresBaseRepoBranchPush`, `TestS205_TagPushForcedFlag`, `TestS205_HeadBranchDeletionKeepsPRHeadSHA`, `TestS205_ActivityPagingDefaultsAndRetention` (default 30, clamp 100, 5,000 retention), `TestS205_ActivityTimePeriodExcludesOldEntries`, `TestS205_AppInstallationRefActor`, and newest-first (`desc`) `after`-cursor paging in `TestS205_ActivityAPIFiltersAndCursorPaging`; `mc-heavy env TMPDIR=/var/tmp make check` passed (tests 3656 passed, 0 skipped; Vitest 22 files / 182 tests) and `mc-heavy env TMPDIR=/var/tmp make build` passed; no product/API/OpenAPI/UI/DB/event/signer/migration changes, no new deps/bypass/secrets | PR #217 fresh Opus 5.6 high review 6512374104 (REQUEST_CHANGES) B1 refused git push still recorded activity/webhook (trusted as pusher proof by #196 PR 2), N1 merge into another PR's head branch left it stale/409, N2 fork PR head followed base-repo same-named branch and payload lacked head repo, N3 missing regression tests (desc paging, per_page default/clamp, 5,000 retention, time_period exclusion, App token actor, head-deletion guard), N4 tag `forced` flag and stale head SHA in PR body; labels `task`,`security` need fresh Opus 5.6 high re-review before merge |
| 2026-12-26 | Phase 0 docs + small fixes (#193, closes #193; refs #8 Opus review comment 8017715367 and #148/#160, no closing keywords for them): `docs/technical-design.md` rewrites the Status summary and table into short rows with PR history moved to the change log, fixes stale M4/M5/M6 status lines (M4 and M5 build-order rows now In progress; MCP is built and only M6-D..H alerts stay planned), corrects the deferred host lost-keys recovery CLI to #198 and links other deferred items to issues (#131, #150-#153, #165-#169, #194-#199), and adds known-gap notes for product/docs divergences from the Opus review (H1b pusher capture #196, H4 privileged rule floor #197, worker `mc_app` DB role and missing egress #199/#151). L3 documents one signer replica until a DB advisory lock replaces the in-process settle lock. L4: `internal/enforce/plan.go` forces `do_not_enforce_on_create: false` on the gate ruleset's own `required_status_checks` rule instead of carrying an existing value forward, reports the drift when an existing rule has it `true` or omits it, and still preserves unrelated rules, other required checks and conditions; `docs/technical-design.md` records it. L5: `AGENTS.md` clarifies the "never put a key in env" rule covers SOPS/age keys and other secret key material, not scoped API tokens such as the `MC_API_TOKEN` env input read by `mc mcp`; the MCP section notes the same. Tests update exact org/repo bodies and add end-to-end ghfake coverage of an existing `true` rule becoming `false` plus repotest doc-guard updates. No other behavior, API/OpenAPI/UI/DB/event/signer/engine/migration changes, no new deps/bypass/secrets; `mc-heavy make check` passed (tests 3642 passed, 0 skipped; Vitest 22 files / 182 tests) and `mc-heavy make build` passed; fresh review pending | #193 (Phase 0 docs + L3/L4/L5 from the Opus 5.6 review on #8, comment 8017715367): status/docs drifted from the built state, the gate ruleset could keep `do_not_enforce_on_create=true`, and the AGENTS.md env-key wording could be read to forbid the scoped `MC_API_TOKEN` used by `mc mcp`; labels `task` |
| 2026-12-25 | H2b model key host binding (#208, closes #208; refs #199, #187, no closing keywords for them): `internal/models/binding.go` adds strict comma-separated `<key_name>_hosts` parsing/matching (exact host or host:port, default 443, loopback requires port, <=16 entries, case-insensitive canonical host/effective port, strict refusal table for wildcards/schemes/paths/userinfo/trailing dots/non-ASCII/metadata/link-local/duplicates/empty, reserved `_hosts` key-name suffix refused by `ValidateKeyName` and never resolved, errors never echo content), `HostEntryForURL`, and `HostBoundKeySource` (returns `model_host_not_allowed` for missing binding or unlisted host before a key is released; key missing stays `model_key_unavailable`); `models.KeySource.Key` now takes `(name, baseURL)` and the raw-key `NewOpenAICompatible` constructor is removed; `internal/models/{openai,anthropic,transport}.go` pin each adapter's shared HTTP transport to its own `base_url` scheme/host/port and refuse any other origin before connecting (both providers); new closed error `model_host_not_allowed` added to `models.ExplainErrorCode`, `llmcheck.validOutputErrors`, `modelcheck` no-retry set, `evalErrorCode` and specs; `cmd/mc/workermodelkeys.go` is the shared worker SOPS loader for `mc worker`, `mc models probe` and `mc eval` (parses every `<key_name>_hosts`, malformed binding fails start/run naming only the binding secret name, missing binding warns at worker start with the key name, rule checks still run), `mc worker` logs missing-binding warnings and uses the bound source, `mc models probe`/`mc eval` exit 2 on missing/wrong/malformed/reserved bindings before any call (eval preflights via `SelectedRealModels`), `eval.Options.APIKeys` replaced by `KeySource`; `internal/devstack` `ProvisionRequest.ModelURL` lets `mc dev`/`mc play`/`mc demo` seal the fake model loopback `host:port` as `model_api_key_hosts`; `internal/secrets` adds `Bundle.Names` and `WorkerModelAPIKeyHosts`; docs `docs/spec/{model-checks,decision-events,eval-report}.md`, `docs/runbooks/secrets.md`, `evals/README.md` (manual hosts entry for real-model eval/probe), status/layout/Model providers/dev layout and this row; tests S-199-3 (parsing/matching/refused forms/no content echo), S-199-4 (flow policy base_url exfiltration: zero requests, `model_host_not_allowed`, held/merge refused), S-199-5 (missing/malformed/reserved/worker warning/no leaks), S-199-6 (probe and eval refusal exit 2 before call; allowed loopback succeeds), S-199-7 (transport refuses other host/port/scheme for both providers), plus existing tests updated to sealed hosts; no migration/API/OpenAPI/UI/event/signer/engine change, no new deps/bypass/secrets; security fix round after Opus 5.6 review: `ValidateBaseURL`/`matchURLHost`/binding/origin matching refuse non-ASCII hosts before comparing with ASCII-only lowercasing (literal, percent-encoded, double-encoded and punycode lookalikes tested for binding, key release, adapters and pinned transport), `mc eval`/`mc models probe` now print the loader's content-safe detail naming malformed `<key_name>_hosts`, S-199-7 asserts `errBaseURLMismatch` for other host/valid port/scheme, `SelectedRealAPIKeyNames` test-only helper removed, docs/tests updated; `mc-heavy make check` passed (Go 3727 passed, 0 skipped) and `mc-heavy make build` passed; fresh Opus 5.6 high security re-review pending | #199 plan comment 8083372088 PR 2 and #208 scope: keys were usable with any policy `base_url` (exfiltration of the worker key on a policy change); bind each key to sealed allowed hosts at the release point and transport, fail closed with `model_host_not_allowed`, labels `task`,`security` need fresh Opus 5.6 high security review before merge |
| 2026-12-25 | H1b PR 1 for #196 (#205, closes #205; refs #196, no closing keyword for #196): `internal/ghfake` adds `GET /repos/{owner}/{repo}/activity` (`repos/list-activities`, `contents: read`) with GitHub's activity shape (`id`, `node_id`, `before`, `after`, `ref`, `timestamp`, `activity_type`, `actor` as `simple-user` or null), all six activity types (push, force_push, branch_creation, branch_deletion, pr_merge recorded on merge, merge_queue_merge accepted for filtering), cursor `before`/`after` paging through `Link` headers (no page numbers, per_page default 30 and clamped to 100, 5,000 entries kept per repo), and `direction`/`ref`/`actor`/`activity_type`/`time_period` filters with 422 validation; activity recorded at the one ref-update point for git pushes and REST ref create/update/delete with actor `id`/`login`/`type` captured at record time and persisted in `state.json`; webhook `sender` is now a GitHub-shaped user object (`login`, `id`, `node_id`, `type`) resolved from the acting account, not the PR author or commit identity, push bodies add `pusher` (`name`, `email`) and `created`/`deleted`/`forced`, `pull_request.synchronize` is sent as the real pusher, `pull_request.closed`/`edited` and `pull_request_review` as the acting account, and merge push/closed events as the merger (HMAC-SHA256 signatures unchanged); REST git ref create/update/delete now share the post-write path with git push, emitting `push` webhooks, moving open PR head/base SHAs, emitting `pull_request.synchronize` on PR head moves and recording activity with SHAs identical to the push payload; new test controls `SetNextRefActor` (bot identity or empty login for null actor/sender/pusher), `SetActivityLag` (hide newest entries, clearable), `DeleteActivity` (history gap) and `SetPullHeadRepo` (fork head repo), with `ghfaketest` helpers `SetNextRefActor`, `SetActivityLag`, `DeleteActivity`, `SetPullHeadRepo` and `PushAsAuthor`; pinned GitHub OpenAPI slice regenerated with the documented `specslice` command from the pinned source commit (`d8b85842374ccd9fcb57bcaddae461ed98274794`, source sha256 unchanged) adding `repos/list-activities` (slice sha256 `ff4ec0bf020843e11b4e71e4a8b2fbcd899fba13c797ab9a2021fb2790b663ee`, README updated with previous #130 sha `146fbdb7b683cf79123a2f78a637bdacf08225f75bdd476928855571ee62fd85` kept); tests `TestS205_ActivityAPIRecordsAndMatchesPushWebhooks`, `TestS205_ActivityAPIFiltersAndCursorPaging`, `TestS205_WebhookSenderFidelity`, `TestS205_RESTRefChangesMovePRHeadsAndEmitPush`, `TestS205_TestControls`; docs ghfake section/change log updated; no product/API/OpenAPI/UI/DB/event/signer/migration changes, no new deps/bypass/secrets | #196 plan comment 8083063623 PR 1 (decision-free ghfake prep for real pusher capture and shared-head initiators): ghfake must serve GitHub's repo activity record and real webhook sender/pusher identities so PR 2 can prove who pushed and tests can forge commit authors or simulate bots, missing actors, record lag, history gaps and fork heads; labels `task`,`security` need a fresh Opus 5.6 high review before merge |
| 2026-12-26 | PR #186 second review-round fixes for #181 H3 (review 6511831918, blocking B5 + N1-N5): `internal/flow/util.go` `inputBuiltForPolicy` now reads the `pr.input` manifest through the caller's transaction via new `txBlobStore`/`pgblob.Store.GetTx` (`internal/blob/pgblob/pgblob.go`), and the sweep's `run_lost` output blob uses `pgblob.Store.PutTx`, so no flow path takes a second pool connection while holding the org head lock or a decision row lock (fixes the decision.open burst deadlock on 4-connection pools); `internal/flow/sweep.go` `sweepUnsettledDecision` now skips re-enqueueing `settle` when recomputing from current facts (shared `facts.LoadInput` + `release.Verify` + `engine.Decide`) shows the recorded `passes` can no longer be produced (for example an expired or superseded release approval), so an expired release no longer re-settles every minute; phase budget exhaustion is no longer silent (each phase reports a budget-exhausted error, joins row errors already collected instead of dropping them, and later phases still run; `Options.SweepPhaseTimeout` is test-tunable and docs now say the next sweep restarts and re-scans rather than resuming a cursor); `internal/signer/service.go`/`settle.go` remember org/repo/head whose check post was not recorded after an append failure and skip the idempotency guard for that head until a post is recorded (narrowing the fail-closed failure-vs-success guard hazard), documented with the crash/other-replica residual; `internal/flow/args.go` retry comment corrected to about 58.5 minutes of delay (511s + 10 x 300s) plus attempt time; `internal/repotest/s184_test.go` no longer asserts the newest change-log row is #184/#186, locating the dated #184 row by content instead; docs `docs/technical-design.md` and `docs/spec/decision-events.md` updated; tests add a 12-PR decision.open burst on a 4-connection pool (`internal/flow/s181_test.go`), expired-release sweep no-re-enqueue, sweep phase budget error reporting, and signer unrecorded-post re-post (`internal/signer/s181_test.go`); no new event types, tables, migrations, API/OpenAPI/UI/MCP changes, no bypass/secrets/new deps | PR #186 fresh Opus 5.6 high re-review 6511831918 (REQUEST_CHANGES) B5 decision.open pool deadlock, N1 expired release repeated settle recovery, N2 unrecorded post signer guard, N3 silent sweep phase budget/dropped errors, N4 retry comment accuracy, N5 fragile change-log newest-row assertion; labels `task`,`security` need fresh Opus 5.6 re-review before merge |
| 2026-12-26 | PR #186 review-round fixes for #181 H3 (review 6511611198, blocking B1-B4 + N1-N7): `internal/queue/retry.go` `ExponentialRetryPolicy.NextRetry` measures each delay from attempt completion (`time.Now`) rather than `AttemptedAt`, so a slow attempt always returns a future retry time, River never falls back to its own `attempt^4` policy (5-minute cap honored) and `MaxAttempts` still discards at the cap; deterministic no-jitter schedule documented; unused `FixedRetryPolicy` and unused `ListSweepCandidates`/`ListVerdictChecks` sqlc queries removed; `internal/flow/sweep.go` selects only decisions whose policy, head and base are current (matching `facts.LoadInput`) with the same check re-run under each row lock, uses the latest `signer.settled` at/after `decision.recorded` (not any earlier matching settlement) for settle recovery and `hasCurrentSettledTx`, and gives each phase (`decision.open`, unrecorded, settle, release combine) its own 10-second budget inside the 1-minute sweep job so a slow phase cannot starve later phases; open recovery requires the latest `pr.input` to be newer than the latest `policy.version` and its manifest `policy_hash` to match the current policy (re-verified under the org head lock before enqueue, and `decision.open` itself now verifies the same manifest policy hash before appending `decision.opened` and otherwise records nothing for the reconciler to re-ingest), so merged PRs plus policy changes and stale-policy inputs produce no new decisions/checks/events and superseded decisions get no repeated jobs; release combine recovery is current-key filtered and documents River completed-job retention; `internal/signer/settle.go` `existingCurrentSettlement` returns the existing settlement only when no later `signer.settled` exists on the same org, repo and head SHA under another decision, so another decision's later success cannot suppress a needed fail-closed failure re-post; docs `docs/technical-design.md` and `docs/spec/decision-events.md` updated (decision.open input-policy guard, signer idempotency head guard, sweep current-key/phase-budget/latest-settlement/retention/jitter/retry-completion semantics); no new event types, tables, migrations, API/OpenAPI/UI/MCP changes, no bypass/secrets/new deps; tests add `internal/queue/s181_test.go` slow-attempt policy/fallback and attempt-cap discard tests, `internal/signer/s181_test.go` same-head other-decision re-post, and `internal/flow/s181_test.go` superseded-decisions repeated-sweep/no-starvation, merged-PR policy change, and open-PR sweep-before-reconciler tests; relation to #187 shared-head check bypass noted in PR (this PR keeps signer guard per-head-aware but does not change release/check semantics for other decisions on a shared head, which #187 addresses) | PR #186 fresh Opus 5.6 high review 6511611198 (REQUEST_CHANGES) B1 superseded decision sweep growth/starvation, B2 policy-change sweep opens merged PRs or stale-policy input, B3 slow-attempt retry falls back to River attempt^4 past 5m cap, B4 signer guard ignores other decisions on the same head; non-blocking N1-N7 (latest settlement, retention, scan cost, jitter doc, outage test gap, dead code, docs accuracy) addressed where sensible; labels `task`,`security` need fresh Opus 5.6 re-review before merge |
| 2026-12-25 | ghfake PR 1 for #187 (#189, closes #189; refs #187, no closing keyword for #187): `PATCH /repos/{owner}/{repo}/pulls/{pull_number}` now supports `base` for open PRs: resolves the target branch tip in the repo (so retargeting between two branches at the same SHA still updates the base ref) and updates the open PR's `base_ref`/`base_sha` for subsequent reads, file/commit diffs and merge checks; a base ref change runs the same `mergeBase` and `revListRange` history checks as PR creation under the repo lock (refusing the PR's own head branch, a branch at the same commit and unrelated history with 422, leaving the PR and its title untouched with no event); `pull_request.edited` is emitted in-process and as an HMAC-signed webhook with `pull_request.base` at the new ref/sha, `changes.base.ref.from`/`changes.base.sha.from` at the old values and `sender` set to the actor only when the base ref name actually changes, while a same-base PATCH refreshes a stale `base.sha` with no event; rejects an empty, malformed, missing, closed/merged or conflicting duplicate head/base target with 422 and keeps strict unknown-field (422) / unsupported-known-field (501) handling; existing title/body/state edit behavior is unchanged; the pinned GitHub OpenAPI slice is unchanged because `pulls/update` already declares `base`; review round 1 fixes add isolated closed/merged refusal tests (valid non-duplicate target), a different-actor sender test, a partial-inclusion new-base file/commit test and no-event/no-partial-edit assertions on rejected PATCHes; tests `TestS189_PatchBaseBranchAndEditedWebhook`, `TestS189_BaseChangeValidationAndExistingEdits`, `TestS189_BaseChangeRejectsBasesCreateRefuses`, `TestS189_SameBasePatchRefreshesStaleSHAWithoutEvent`, `TestS189_BaseChangeMergeUsesNewBase`; `internal/repotest/s184_test.go` now finds the #184 change-log row instead of requiring it to stay the newest row; `mc-heavy make check` passed (Go 3615 passed, 0 skipped; Vitest 22 files / 182 tests) and `mc-heavy make build` passed; no product/API/OpenAPI/UI/DB/event/signer/migration changes, no new deps/secrets | #187 plan (comment 8081621922) PR 1: decision-free prep so retarget scenarios (`dev -> main`, including same-SHA branches) can be tested in ghfake before the per-base check-name fix; round 1 Opus 5.6 review found PATCH accepted bases create refuses, a same-base PATCH could emit a false `edited` event from a stale closed-PR base SHA, and the closed/merged refusal test was masked by the duplicate check |
| 2026-12-25 | Phase 1 PR-triggered real-stack e2e CI workflow built (#184, closes #184): new `.github/workflows/e2e.yml` runs `make e2e` on path-filtered pull_request and push-to-main events (`web/**`, `e2e/**`, `api/**`, `db/**`, `internal/webui/**`, `internal/api/**`, `internal/play/**`, `internal/devstack/**`, `internal/ghfake/**`, `cmd/mc/**`, `Makefile`, `.nvmrc`, `.github/workflows/**`, `go.mod`, `go.sum`) plus `workflow_dispatch`; single `e2e` job on ubuntu-latest with a 45-minute cap (30-minute `make e2e` step cap, bounded install steps), `contents: read` only, SHA-pinned actions matching `ci.yml`, concurrency cancelling superseded runs per PR/ref, Node from `.nvmrc`, Go from `go.mod`, Go/Postgres/npm caches shared with `ci.yml`; Playwright Chromium revision 1260 headless shell cached under `~/.cache/ms-playwright` keyed on `e2e/web/package-lock.json` + 1260 and installed with `npx --no-install playwright install --with-deps --only-shell chromium` after `make web-e2e-deps`; job env only `TMPDIR=/var/tmp` (no repository/product/ghfake tokens in env/argv/logs); `make e2e` runs the real-stack M1/M2/S-123 browser flow; upload-artifact (`if: always()`, 14-day retention, `if-no-files-found: ignore`) uploads only explicit allowlisted secret-scanned `.mc/e2e-artifacts/` evidence paths (S-123 evidence/transcript/screenshots and failure stack/ghfake/log/pg/Playwright/SSE/HTTP-trace files; never keys, sealed secrets, control tokens, raw DB or raw Playwright results/traces); new `internal/repotest/s184_test.go` workflow invariants (triggers/paths, permissions, concurrency, pinned SHAs, timeouts, cache alignment, TMPDIR-only env, no secrets/expression injection/`pull_request_target`/schedule, allowlisted artifacts/retention) and existing inventory/docs guards updated; technical-design Status/Build pipeline/Where the work runs/Open items/change log, AGENTS.md and README.md document path filters, expected ~10 minutes warm and 45-minute cap; `make check` stays fast/browser-free; no product/API/OpenAPI/UI/DB/event/signer/engine/Makefile/dependency changes; nightly/live-model/compose runs remain M4/#153; local YAML parse/repotest and `mc-heavy make check` passed (Go 3598 passed, 0 skipped; Vitest 22 files / 182 tests); fresh review pending | #184 Phase 1 (split from #153 after the approved GitHub Actions budget): real-stack browser e2e ran only on the build VM, so PRs touching the UI/web/e2e/API/CLI stack could regress browser flows without Actions coverage; a separate path-filtered, read-only, SHA-pinned, cached and bounded workflow adds PR/main coverage with allowlisted evidence while keeping the required `check` job fast and browser-free and leaving nightly/live-model/compose/gVisor runs in M4/#153 |
| 2026-12-25 | Phase 0 (H3) durable settle/decision retries and recovery sweep (#181, closes #181; refs #8 H3): `internal/queue/retry.go` adds deterministic bounded `ExponentialRetryPolicy` (1s base doubling to a 5-minute cap) and `queue.Config` adds test-tunable `MaxRetryDelay` beside `RetryDelay`; `flow.DefaultFlowMaxAttempts = 20` with pending-only River uniqueness (`queue.PendingStates()`) for `decision.open`, `decision.combine`, `settle`, `runs.sweep`, and `check.run` (which keeps its 2-attempt infrastructure budget and one-verdict semantics through its deterministic run id, unique verdict row and completed-verdict no-op), so discarded jobs can be re-enqueued without duplicate pending work; serve's periodic `runs.sweep` is now a keyset-paged, 100-row-batched, per-decision-transaction recovery sweep that re-enqueues missing `decision.open` (latest matching `pr.input`/`pr.snapshot` under the current policy), missing `check.run` before `RunDeadline` and missing combine for unrecorded decisions, preserves `run_lost` past the deadline, re-enqueues `settle` when the latest `decision.recorded` has no `signer.settled` at or after it with the same `passes`, and re-enqueues a release combine when a `release.recorded` after `decision.recorded` has no completed/pending combine (`recover:release:<seq>` trigger); errors are joined and rows isolated so one failure never starves later work; signer `existingCurrentSettlement` returns the existing current settlement (`check_run_id` and reasons) when the latest `signer.settled` matches recomputed facts and is at or after the latest `decision.recorded`, including fail-closed settlements, preventing duplicate GitHub check posts and events on retries/sweeps while still re-posting after a crash before the fact was recorded; no new event types, tables, migrations, API/OpenAPI/UI/MCP changes, no bypass/secrets/new deps; tests in `internal/queue/s181_test.go` (exponential schedule, cap, bounded config), `internal/signer/s181_test.go` (normal/fail-closed idempotency, one post/event), `internal/flow/s181_test.go` (retry/max-attempt/unique state options, discarded re-enqueue, lost decision.open recovery with concurrent sweeps, missing verdict recovery, lost combine and settle recovery, lost release-combine recovery, and a real 30s signer outage across a release flip proving retries past 5 attempts, GitHub check flips failure->success exactly once, merge allowed and repeated-sweep idempotency); docs/technical-design flow/retry/sweep/status/change-log and `docs/spec/decision-events.md` settle idempotency note; fresh security review pending | #181 (Phase 0 H3 from the Opus issue #8 technical review): settle/combine/open jobs were lost permanently after ~8s (fixed 2s retry x5, unique over all River states including discarded) and a lost release combine or open job had no recovery path; exponential bounded retries, pending-only uniqueness and a periodic recovery sweep make settlement durable without duplicating check posts/events; labels `task`,`security` require a fresh security review pass |
| 2026-12-25 | Phase 0 H1a ever-approved initiators (#182, closes #182): `internal/ingest/initiators.go` now counts the PR author, commit authors/committers and anyone who ever submitted an `APPROVED` review across every review page (no longer only the latest review per reviewer), so a later `COMMENTED` or `CHANGES_REQUESTED` review cannot erase an approval; a review reported as `DISMISSED` is counted too because GitHub replaces the prior state on dismissal and counting extra initiators only refuses more releases (fail-closed). `initiators_complete` semantics unchanged; `internal/ghfake` adds a `DismissReview` control helper (with `ghfaketest.Env.DismissReview`) that marks an `APPROVED`/`CHANGES_REQUESTED` review `DISMISSED`; tests `internal/ingest/initiators_s182_test.go` `TestS_182_EverApprovedReviewersCountAsInitiators` cover APPROVED then COMMENTED, dismissed APPROVED (asserting ghfake reports `DISMISSED`), APPROVED then CHANGES_REQUESTED, and COMMENTED-only (reviewer excluded), all with `initiators_complete=true`; existing S-15-1 and S-49-1 initiator tests pass unchanged; docs update ingest/status/change log and `docs/spec/decision-events.md` (schema unchanged); no API/OpenAPI/UI/DB/event/signer/engine/migration change, no new deps/bypass/secrets; `mc-heavy make check` passed (Go 3596 passed, 0 skipped; Vitest 22 files / 182 tests) and `mc-heavy make build` passed; fresh security review pending | #182 (Phase 0 H1a from the Opus 5.6 technical review on #8, comment 8017715367): an approver who later commented or was dismissed dropped out of the initiator list and could release their own change under the default initiator rule; H1b (real pusher capture) remains a separate critical-design decision; labels `task`,`security` require a fresh security review pass |
| 2026-12-24 | PR #178 security review fix round for #161 keyslot hardening: plugin protocol read/write default deadline raised from 10s to a generous 120s so legitimate YubiKey/TPM hardware touch waits after `msg`/`confirm`/`request-*` stanzas do not fail with `ErrIdentity`/`ErrDecrypt`, while hung plugins still fail closed; `Options.PluginIOTimeout` now propagates through `Sealer.PluginIOTimeout` into existing-file decryption and recipient wrapping (`Seal`/`encryptAndWrite`), `RewriteKeyslotSet`, `Edit` and the `mc init github` signer/app sealers (no new CLI flag; the CLI uses the interactive default); `defaultSecretsPluginPaths` applies the same non-empty/symlink/non-regular/non-executable/group-world-writable/setuid-setgid/root-or-euid owner filter via a testable `pluginCandidateAllowed` helper with a `secretsPluginEuid` seam; tests add hung-plugin sealing/rewrite/existing-file-decrypt timeout bounds with `PluginIOTimeout: 200ms`, a `>=120s` default-timeout floor check, executable refusal tables (owner via seam, symlink, non-regular/directory, empty, non-executable, group/world-writable, setuid/setgid) for both `checkPluginExecutable`/`openPluginFile` and `defaultSecretsPluginPaths`, strengthen `TestPluginExecByFD` to assert the opened original executable actually ran and the replacement did not, and remove the unused `rewrite` test closure; `docs/runbooks/secrets.md` and this design record the two-minute touch-wait deadline and real-hardware checklist step; no product/API/OpenAPI/UI/MCP/DB/event/signer/engine/migration change, no new deps/bypass/secrets; `mc-heavy make check` passed (Go 3587 passed, 0 skipped; Vitest 22 files / 182 tests) and `mc-heavy make build` passed; fresh security re-review pending | PR #178 review 6489552112 blocking finding (Medium): the 10s hard plugin read deadline aborted legitimate YubiKey/TPM touch waits and `PluginIOTimeout` was dropped on sealing/rewrite paths; non-blocking findings: missing executable refusal/default-allowlist filtering tests, weak `TestPluginExecByFD` original-execution proof, and leftover unused `rewrite`; notes (cleanup `os.SameFile` check-then-remove matches the #146 0700 operator-directory pattern; stricter `mc secrets --secrets-dir` mode-0700/owner check is documented and intended) left unchanged |
| 2026-12-23 | MCP explain/doctor hardening follow-ups from PR #175 review 6489353910 (#176, closes #176; refs #175, #164, #160, no closing keywords for them): `internal/api/doctor.go` adds `MaxDoctorBranches = 50`, `MaxDoctorFindings = 253`, `MaxDoctorFieldBytes = 512` and `MaxDoctorReportBytes = 1 MiB`; `Service.RunDoctor` refuses more than 50 branches with `ErrInvalidParameter` and sanitizes/caps `target`/`evidence`/`expected`/`fix` at 512 bytes, rejects over-count findings and fails closed `ErrInternal` when the serialized report would exceed 1 MiB (no unbounded HTTP report); `httpapi.RunDoctor` and MCP `run_doctor` enforce the same branch cap with stable `400`/`invalid_parameter`, OpenAPI `runDoctor` `branch` gains `maxItems: 50` and an item pattern, and the MCP `run_doctor.branches` schema gains `maxItems: 50` and item pattern; `internal/mcp/tools.go` replaces the O(n²) one-finding-at-a-time `run_doctor` trim loop with a binary-search longest fitting prefix (`boundDoctorToolOutput`, still `truncated: true`, keeping summary and order); `internal/api/explain.go` fixes `explainSummary` to check `d.Released` first and report `Released:` with verified releaser person id(s) and signing time (UTC RFC 3339) when available instead of the unreachable approved-branch check (released held/pending decisions keep outcome and report `passes: true`, `requires_person: false`, `release.allowed: false` even when stale); strict duplicate-key/case/unknown decoding for `explain_hold`/`run_doctor` was already aligned by #174 and now has explicit duplicate-key tests; docs/spec `api.md` and `mcp.md` pin the 50-branch/1 MiB bounds, released summary behavior, seven-tool registry wording and `run_doctor` prefix trim; tests add over-cap/at-cap bounded 50-branch report, doctor report field/size bound tests (`internal/api/doctor_internal_test.go`), released held + pending decision tests (released and stale), MCP duplicate-key and over-cap branches, HTTP over-cap/at-cap queries, a 10k-finding efficient-trim test and branch-schema assertions; regenerated Go `apigen` and TypeScript `schema.d.ts`; no UI/DB/event/signer/engine changes, no new deps/bypass/secrets; `mc-heavy make check` passed (Go 3522 passed, 0 skipped; Vitest 22 files / 182 tests) and `mc-heavy make build` passed; fresh security review pending | #176 (non-blocking follow-ups from the fresh security review of PR #175): bound `runDoctor` branch amplification and report size, make MCP `run_doctor` trimming non-quadratic, fix the released `explainSummary` wording and verify released fields, and pin branch schema bounds/strict decode tests; labels `task`,`security` require a fresh security review pass |
| 2026-12-23 | MCP hardening follow-ups from PR #172 review (#174, closes #174; refs #172, #163, #160, no closing keywords for them): `internal/mcp/tools.go` read-tool decoding now goes through `decodeObject` plus an exact case-sensitive allowed-key list before decoding into each argument struct, so duplicate keys, case-variant aliases and unknown fields are `invalid_parameter` on `list_prs`, `get_decision`, `list_events`, `get_policy`, `explain_hold` and `run_doctor` (matching `propose_change` and `docs/spec/mcp.md`); `list_events` small-page bounding fixed so a zero-event page can no longer leave `next_after` at the page end (`boundEventsSmall` trims to the longest fitting prefix with `next_after` at the last kept seq, and when no whole event fits it returns the first event with non-payload text fields capped at 1 KiB valid UTF-8, `next_after` equal to its seq, `more` preserved and `truncated:true`, so paging advances past it without skipping events or looping); `boundEventsDetail` single oversized events replace `payload` with `{"truncated":true}` and cap oversized non-payload text fields if needed, falling back to the capped small form; `cmd/mc/main.go` built-commands comment adds `mcp`; `docs/spec/mcp.md` pins exact/case-sensitive field names, duplicate/case/unknown `invalid_parameter` for every tool, zero-prefix small-page semantics and capped non-payload fields; tests `internal/mcp/tools_test.go` (strict decode valid/empty/duplicate/case/unknown/wrong-type/non-object/trailing; oversized non-payload small zero-prefix, head and multi-event trim; detail single event with oversized subject and payload) and `internal/mcp/s160_test.go` (raw duplicate/case/unknown field rejection across the read tools); no API/OpenAPI/UI/event/DB/signer/bridge changes, no new deps/bypass/secrets; `mc-heavy make check` passed (Go 3514 passed, 0 skipped; Vitest 22 files / 182 tests) and `mc-heavy make build` passed; security review pending | #174 (low non-blocking follow-up findings 1-3 from the PR #172 fresh security review comment 6489120549): make read-tool argument decoding strict rather than weakening the spec; make `list_events` paging gapless for oversized non-payload event fields instead of skipping dropped events; add `mcp` to the `mc` built-commands comment; labels `task`,`security` require a fresh security review pass |
| 2026-12-23 | M4-A keyslot hardening follow-ups from PR #159 security review 6488529333 (#161, closes #161; refs #159, #149 and #148, no closing keywords for them): `pluginExecutable`/`openPluginFile` now require the plugin executable owner to be root or the current euid (refusing group/world-writable, setuid/setgid, symlink and non-regular files, re-checking SameFile and owner on the opened file) and start the opened file by descriptor through `/proc/self/fd/3` (fail closed if unavailable, argv[0] preserved); plugin protocol reads use a bounded line reader (8 KiB max), cap stanza bodies (64 KiB) and stanza counts (1024), and bound every read/write with `Options.PluginIOTimeout` (10s default) so hung/oversized plugins fail closed; `mc init github` preflights keyslot spec counts/duplicates, age/SSH files, existing passphrase identity file metadata without decrypting or prompting, plugin keyslot files/executable allowlist and duplicate known recipients (`PreflightKeyslot`, `ValidateDistinctKeyslotRecipients`) before admin/manifest work, while passphrase prompts/identity creation and the final duplicate/two-keyslot check stay after manifest conversion before sealing (runbook wording corrected); failed-seal passphrase cleanup unlinks only the exact file identity init created (`os.SameFile`); `ValidateKeyslotSet` documents the lenient boot rule (defaults always choose TPM or passphrase boot; explicit sets need ≥2 distinct keyslots, ≤1 TPM and ≥1 recovery, so legacy age + SSH is accepted) and unused `IsBoot`/`IsPlugin` are removed; `mc secrets` validates `--secrets-dir` as an existing mode-0700 directory owned by the current user (same check as init, shared `secretsDirEuid` test seam) and the runbook notes `edit`/`rotate` refuse legacy single-keyslot files while `add-keyslot` can add the second; tests cover plugin owner refusal/exec-by-fd swap, line/body caps and hung-plugin timeout, init preflight refusals before the manifest flow, existing passphrase no-prompt-before-flow, failed-seal passphrase cleanup, passphrase cleanup identity check, non-age `pgp` metadata refusal plus internal `validateTree` pgp-key refusal, restored app TPM unlock, and `mc secrets` directory mode/symlink/owner refusal; `docs/technical-design.md` `mc init github` usage shows `--signer-keyslot`/`--app-keyslot`; no `docs/product.md`, API/OpenAPI/UI/MCP/DB/event/signer/engine/migration change, no new dependencies, no bypass; `mc-heavy make check` passed (Go 3542 passed, 0 skipped; Vitest 22 files / 182 tests) and `mc-heavy make build` passed; fresh security review pending | PR #159 security review 6488529333 non-blocking hardening findings 1–4 and notes/docs/test nits: plugin executable owner check and exec-by-fd, bounded/timeout plugin I/O, earlier init keyslot preflight with accurate runbook text, passphrase cleanup identity check, and clear docs/tests for the lenient two-keyslot rule, `edit` refusal, usage flags, `mc secrets` dir checks and test gaps |
| 2026-12-23 | M6-C MCP `explain_hold` + `run_doctor`, matching API ops and M6 done scenario built (#164, closes #164; refs #160 and #128, no closing keywords for them): OpenAPI adds read bearer/session operations `explainHold` (`GET /v1/prs/{owner}/{repo}/{number}/explain`, optional `detail`) and `runDoctor` (`GET /v1/doctor`, `repo`/`branch` query) with `ExplainHold`/`ExplainHoldReason`/`ExplainHoldRelease`/`DoctorReport`/`DoctorFinding` schemas plus regenerated Go `apigen` and TypeScript `schema.d.ts` (26 operations, 26 backed, 0 stubs; `internal/api/scopes.go` updated); `api.Service.ExplainHold` derives a read-only explanation from verified decision.opened/decision.recorded/verdict/release/policy/snapshot facts (outcome, held, passes, per-check reasons with verdict and weight, pending checks, requires_person, release rule with `initiator_rule` `initiators_allowed|initiators_excluded` and `approve_url` only for a current open release request, static summary with no untrusted prose; stale decisions refuse release; detail=true adds verified decoded path-rule findings capped at 200; 404 unknown/other-org, `chain_invalid` fail closed, no writes or events); `api.Service.RunDoctor` validates `ValidOrg`/`ValidRepo`/`ValidBranch` with repo owner equal to the principal org and unique branches, revalidates the principal, runs `internal/doctor.Run` with a 30s bound using the existing GitHub read client and signer doctor-purpose token source (no admin token, no signer purpose/permission change), converts to `DoctorReport`, fails closed `internal` without deps or on doctor errors, keeps bounded read gaps `unknown`, and does no caching/events/writes; HTTP handlers add strict `runDoctor` query validation (only `repo`/`branch`, no duplicates/unknowns/empty values/malformed encoding) and `explainHold` detail; `mc serve` passes existing `ghClient`, `signerDoctorTokens` (nil client reports `TokenUnavailable`) and `MC_GITHUB_APP_ID` into `httpapi.Options`; MCP registry/tools add `explain_hold` (`owner`/`repo`/`number`/`detail` -> `explainHold`, read) and `run_doctor` (`repo?`/`branches?`/`detail?` -> `runDoctor`, read, small summary + open findings `{id, scope, target, severity, status, person_only, fix}`, detail adds evidence/expected, 1 MiB bound trim), descriptions note untrusted data and hand person_only findings to a person; docs `docs/spec/mcp.md` and `docs/spec/api.md` pin the two ops/tools, detail behavior, error codes and plan clarifications; tests S-160-4..6 in `internal/api/s160_test.go` (ExplainHold verified fields/stale/404/400/chain_invalid; RunDoctor against ghfake fixable + person_only findings, org-only unknown, signer-unavailable unknown never false ok, org mismatch/bad repo/branch/duplicate, missing deps fail closed, no events), `internal/api/httpapi/s160_explain_doctor_test.go` (explain detail findings and errors, strict doctor queries and fail-closed deps, read/propose tokens refused approve/release/enroll/revoke/propose settings, chain_invalid, no events), `internal/mcp/s160_explain_doctor_test.go` (explain_hold matches API/verified facts and refuses chain_invalid, run_doctor small/detail against ghfake with fixable and person_only findings, org mismatch/bad repo/branch/duplicates, unavailable signer unknown never false ok, token non-leakage, no GitHub mutation; M6 done criterion scenario with seed ghfake + pgtest and read+propose MCP token: run_doctor sees fixable + person_only finding, propose_change policy.change from get_policy returns pending proposal with approve_url, policy unchanged until person approves with fresh WebAuthn assertion and change delay elapses/applies via sweep, no MCP path mutates GitHub, no token in outputs/events), `internal/api/httpapi/s160_test.go` one-door registry extended to seven tools, existing operation-count/request-table/scope tests updated; internal/repotest guards added; no new event types/tables/migrations/signer changes/UI screens, no bypass/secrets; `mc-heavy make check` passed (Go 3498 passed, 0 skipped; Vitest 22 files / 182 tests) and `mc-heavy make build` passed; fresh security review pending | #164 (M6-C of #160 plan comment 8013350694 and acceptance comment 8013551862): implement the specified `explain_hold`/`run_doctor` MCP tools with matching additive API operations, existing signer doctor-purpose read token and serve wiring, and the M6 done criterion scenario; labels `task`,`security`,`ux` (fresh security review pass required); plan ambiguities resolved conservatively and documented in `docs/spec/mcp.md`/`docs/spec/api.md`: `explainHold` takes optional `detail=true` adding verified path-rule findings, `initiator_rule` is the enum `initiators_allowed|initiators_excluded`, `run_doctor` small output lists open findings only with `summary` counts of all findings, `runDoctor` HTTP always returns the full `mc-doctor-report-v1` JSON and refuses duplicate/unknown query keys |
| 2026-12-23 | M6-B MCP `/mcp` server, core tools and `mc mcp` stdio bridge built (#163, closes #163; refs #160 and #128, no closing keywords for them): new `internal/mcp` (streamable HTTP handler at exact `/mcp` mounted ahead of the UI in serve; `/v1` unchanged), official MCP Go SDK `github.com/modelcontextprotocol/go-sdk v1.3.1` (MIT license verified; only new direct module; pinned transitive modules in go.mod/go.sum), stateless JSON-response transport, bearer-only auth (`Authorization: Bearer mct_…` via `api.Authenticator` + `api.Service.CheckScope` revalidation per request; missing/malformed/unknown/expired/revoked -> 401 problem+json + `WWW-Authenticate: Bearer`; session cookie naming `__Host-mc_session` -> 400 invalid_parameter; any Origin must be exactly one value equal to verified `gate.rp_configured` origin else 403 forbidden; 1 MiB request cap; batch arrays refused; wrong-scope propose tool -> 403 insufficient_scope), tool registry one-to-one with existing `/v1` ops (`list_prs`->listPRs/ListPRs read, `get_decision`->getDecision/GetDecision read, `list_events`->streamEvents JSON/ListEvents read never SSE, `get_policy`->getPolicy/GetPolicy read, `propose_change`->createProposal/CreateProposal propose) with strict input schemas, static descriptions noting untrusted data/never instructions and no release/approve/enroll/key/settings tool; small default outputs and `detail:true` full verified API payload; stable MCP error codes (`unauthenticated`, `insufficient_scope`, `invalid_parameter`, `invalid_cursor`, `not_found`, `chain_invalid`, `conflict`, `invalid_state`, `forbidden`, `internal`) with static messages; 1 MiB tool output bound (list_events detail trims to a fitting prefix keeping `next_after`/`more` + `truncated:true`; single oversized event keeps seq/chain with `payload:{truncated:true}`; other detail falls back to small + `truncated:true`); `propose_change` accepts action + existing request fields (`policy`, optional `policy_hash` expected hash, `github_login`+`roles`, `person_id`, `credential_id`, `idempotency_key`) and never approves/applies; `cmd/mc/mcp.go` `mc mcp` stdio bridge (env-only `MC_API_URL`/`MC_API_TOKEN`, never argv/stdin/logs/output; missing/invalid -> exit 2 static; HTTPS or loopback HTTP, no userinfo/query/fragment/non-root path; no redirects, Proxy nil ignores env proxy, TLS1.2+, bounded dial/handshake/header/client/call timeouts; initializes, lists remote tools up to 10 pages, mirrors onto local stdio server `merge-checkers` 0.1.0, forwards tools/call; static sanitized exit 1 failures; no DB/keys/temp files); `cmd/mc/main.go` dispatch, serve wiring, httpapi Service/Authenticator accessors; `docs/spec/mcp.md` pins transport/auth/schemas/detail/errors/bounds/bridge env and records the `list_prs` deviation (existing API statuses `deciding|held|pending|approved`, `owner/name` owner check, limit 1..100 because no new API op or decision outcome exists); `docs/spec/api.md` pointer and technical-design status/layout/API and MCP/M6 status/change log; tests S-160-2..3 in `internal/mcp/s160_test.go` (401/403/revoked/expired/cookie/Origin, read token refused propose, propose pending/idempotency/no approve, reads equal `/v1` responses, chain_invalid fail-closed, injection inert, 1 MiB bound/paging), `internal/api/httpapi/s160_test.go` (one-door registry vs OperationScopes/Service/OpenAPI, scopes, schemas, untrusted note) and `cmd/mc/s160_test.go` (bridge initialize/list/call over loopback fake with fake token, token absent from stderr/stdout/argv, redirect refused, env proxy ignored, config/URL/token exits, `/mcp` root mount); no `api/openapi.yaml` or new `/v1` ops, no event/DB/signer/UI changes, no bypass/secrets; blocking check none; `mc-heavy make check` passed (Go 3469 passed, 0 skipped; Vitest 22 files / 182 tests) and `mc-heavy make build` passed; fresh security review pass pending | #163 (M6-B of #160 plan comment 8013350694 and acceptance comment 8013551862): implement the specified MCP endpoint/core tools/bridge per technical-design §API and MCP and `docs/spec/mcp.md`, labels `task`,`security`,`ux` (fresh security review pass required); `list_prs` follows the existing `listPRs` fields (statuses deciding/held/pending/approved, limit 1..100) instead of the plan wording denied/1..500 because no new API operation or decision outcome exists in M6-B, and `repo` adds an owner-equals-token-org check on top of the bare repo name |
| 2026-12-23 | M6-A `mc doctor --format agent` built (#162, closes #162; refs #160 and #128, no closing keywords for them): `internal/doctor/report.go` adds deterministic `RenderAgent(w, report)` over the same `Report`/findings with a fixed read-only preamble (`mc-doctor-report-v1`; act only on `person_only: false` findings using the given `fix`; never act on `person_only: true` findings such as bypass lists and the org's plan and hand those to a person; never claim a fix without re-running `mc doctor`; never use secrets or tokens), summary counts and one section per finding (`id`, `target`, `status`, `severity`, `person_only`, `evidence`, `expected`, `fix`), all values one-line plain text via `mdText` with HTML/Markdown-link characters neutralized, no timestamps (byte-identical for identical input), unknown findings shown; `cmd/mc/doctor.go` accepts `--format agent`, keeps Markdown default and JSON unchanged, unknown formats exit 2, report exit codes unchanged (0 only all `ok`, else 1; bad/missing flags 2); tests S-160-1 in `internal/doctor/s160_test.go`, `cmd/mc/s160_test.go` and docs wording guard in `internal/repotest/s160_test.go`; docs `docs/technical-design.md` (doctor section, status, layout, M5/M6 note, change log) and `docs/spec/event-log-mirror.md` core-report usage line; no `docs/product.md`, API/OpenAPI/UI/MCP/DB/event/signer/engine/migration changes, no new dependencies, no bypass; `mc-heavy make check` passed (Go 3457 passed, 0 skipped; Vitest 22 files / 182 tests) and `mc-heavy make build` passed; blocking check none; fresh review pending | #162 accepted scope (M6-A of #160 plan comment 8013350694 and acceptance comment 8013551862): implement `mc doctor --format agent` over the existing deterministic `mc-doctor-report-v1` report, labels `task`,`ux` |
| 2026-12-23 | Fix `internal/mirror` multipart abort test hang flake (#157): test-only change to `internal/mirror/helpers_test.go` and `internal/mirror/exporter_test.go`; `TestS_72_1_MultipartStreamingSinglePutAndAbort/part_failure_aborts_and_records_failure` waits for the retry-backoff `Sleep` callback via a bounded receive before canceling the exporter, because the failure state is committed before `Run` handles the session result and cancelling on the state alone can select `ctx.Done` first, skip backoff and leave the unbounded `<-sleepCh` read hanging forever; `waitFor`/`runExporterCancel`/exporter-cleanup timeouts now fail with a goroutine dump, and all product failure/abort/backoff/state/log assertions are unchanged; no product exporter code, design wording or behavior change | #157 CI `check` Tests step intermittently timed out at 10 minutes with the subtest started and no failure output; the unbounded sleep-channel receive after the exporter stopped was the only indefinite wait (CI run 51458486325 log confirms the subtest started and never returned) |
| 2026-12-23 | M4-A SOPS keyslots, `mc secrets`, and init keyslot selection (#149, closes #149; refs #148 and #127, no closing keywords for them): `internal/secrets/keyslots.go` adds keyslot kind/spec parsing (`age`, `ssh`, `passphrase`, `tpm`, `yubikey`); `internal/secrets/sopsage` extends strict load/seal/keyservice to multiple `sops.age` keyslots for age X25519, SSH ed25519/RSA (`agessh`), passphrase (standard age scrypt-encrypted X25519 identity file, one public recipient in SOPS), TPM (`age-plugin-tpm`) and YubiKey (`age-plugin-yubikey`) while keeping one `sops.age` key-group, flat encrypted leaves, metadata/key-type validation, constant-time MAC, explicit identity files only (SOPS age env/default paths ignored), buffer clearing and refusal of unknown/non-age keys and non-age metadata; in-process age plugin client speaks real `recipient-v1`/`identity-v1` protocol with pinned absolute executable allowlist from `cmd/mc` (`/usr/bin|/usr/local/bin/age-plugin-{tpm,yubikey}`, regular non-symlink executable, not group/world-writable, no shell/PATH/env, empty plugin env), UI messages/secret prompts/confirm touch to `/dev/tty`, fail closed on missing plugin/executable/touch denial/crash/wrong identity; plugin identity file holds `AGE-PLUGIN-<KIND>-1...` identity and `age1<kind>1...` recipient (mode 0600); passphrase keyslot creation/decrypt writes/reads atomic mode-0600 armored scrypt identity files and never writes the X25519 identity in clear; `Recipients`/`RewriteKeyslotSet`/`Edit`/`ValidateKeyslotSet` enforce atomic 0600 rewrites, wrong-unlock refusal without write, value buffer clearing and the ≥2 distinct keyslots rule (at most one TPM, ≥1 recovery); `cmd/mc/keyslots.go` adds `mc secrets add-keyslot --service SVC --secrets-dir DIR --unlock KIND[:PATH] --add KIND[:PATH]...` (additive, preserves values/keyslots, refuses duplicates/wrong unlock), `mc secrets edit ... --unlock ...` (hidden no-echo terminal prompts, no plaintext temp file, lists key names only) and `mc secrets rotate ... --unlock ...` (fresh data key/leaf ciphertexts, enforces two-keyslot rule), all interactive passphrase/TTY/plugin touch prompts on `/dev/tty` never argv/env/stdin, no key material output/logs, symlink/wrong-service refusal; `mc init github` adds repeatable `--signer-keyslot KIND[:PATH]`/`--app-keyslot KIND[:PATH]`, keeps `--signer-age-identity-file`/`--app-age-identity-file` as the age key-file keyslot shorthand (now counted as one keyslot), refuses <2 keyslots before the manifest flow, defaults to TPM boot + YubiKey recovery when injected `/dev/tpmrm0` probe is present or sealed passphrase boot (encrypted scrypt identity file under `secrets/keys/`, no plaintext unlock key) + YubiKey recovery when absent, and cleans up passphrase identity files created by a failed seal; `mc dev` single age key-file path unchanged; tests S-148-A1 (multi-keyslot round-trip across age/SSH ed25519+rsa/passphrase/fake TPM/fake YubiKey, wrong/missing/not-allowlisted keyslot, metadata/key-type/env/default-path refusals, fake-plugin touch denial/crash/confirm/missing plugin and PATH refusal) and S-148-A2 (rewrite/edit/rotate preserve values/keyslots, two-keyslot rule, atomic 0600, wrong unlock refuses without prompt/write, value buffers cleared, symlink refusal, passphrase creation/cleanup, CLI add-keyslot/edit/rotate including interactive passphrase prompts) in `internal/secrets/sopsage/keyslots_test.go` and `cmd/mc/s148_test.go`, S-148-A3 (init github legacy age shorthand + SSH recovery, injected TPM-detected default tpm+yubikey, no-TPM sealed default passphrase+yubikey with encrypted identity file and no plaintext key, <2 keyslot refusal, secret scans, existing S-127-5/6/7 pass) and S-148-A4 (dev worker/app single age key-file path unchanged) in `cmd/mc/s148_test.go`; sopsagetest adds real-protocol fake plugin (re-exec test binary, never linked into `cmd/mc`) and SSH keyslot helpers; `cmd/mc/main_test.go` removes `secrets` from unbuilt commands; docs status/layout/Secrets and boot/M5 note and new `docs/runbooks/secrets.md` (keyslot create/add/rotate/recover + real TPM/YubiKey manual checklist); no `docs/product.md`, API/OpenAPI/UI/MCP/DB/event/signer/engine/migration changes, no new module versions (existing `golang.org/x/term` promoted from indirect to direct in `go.mod`), no bypass; blocking check none; `mc-heavy make check` passed (Go 3446 passed, 0 skipped; Vitest 22 files / 182 tests) and `mc-heavy make build` passed; fresh security review pass pending | #149 accepted scope (M4-A of #148 plan comment 8010313911 and acceptance comment 8010339610): implement SOPS keyslots, `mc secrets`, init keyslot selection, sealed-default no-plaintext behavior and tests, labels `task`,`security`,`ux` (fresh security review pass required); deviations noted in PR: `add-keyslot` is additive only (no remove flag in #149), `edit` uses hidden terminal prompts rather than an editor, legacy age flags are one keyslot and require a second keyslot |
| 2026-12-23 | Audit screen follow-ups (#139, closes #139; refs #138 and #124, no closing keywords for them): `web/src/screens/Audit.tsx` Refresh/initial load now replaces the loaded rows with the newest page via `replaceWithNewestPage` instead of merging into stale rows, so more than 100 new events cannot leave an unfillable gap in the middle of the rows (Load older still walks below the new first seq and Check for new events still appends deduped pages via `mergeAuditPage`); chain status `auditChainStatus` filters non-finite/missing/duplicate seqs before computing coverage, keeps full wording only when every loaded row has a finite seq and the rows are contiguous 1..head, and otherwise reports loaded count and contiguity ("loaded rows are contiguous seq X–Y; N of head #H loaded" or "loaded rows are not contiguous; N rows loaded of head #H") plus "full-log verification: mc audit verify" so a gap such as [1,2,4] never prints a contiguous-looking range or undefined–N; payload display now caps at the documented 8 KiB of UTF-8 bytes (code-point-boundary truncation, no split surrogate) instead of 8192 UTF-16 code units; extracted pure `replaceWithNewestPage`/`mergeAuditPage`/`handleAuditFailure` helpers route 401 to `onUnauthorized`, `chain_invalid` to the chain banner and other failures to the error banner; Vitest Audit tests add refresh-gap replacement plus Load older fill to full, older/newer ordering/dedupe/head, malformed-seq chain wording, UTF-8 byte-cap and failure-routing cases; optional interactive DOM `AuditPage` test skipped because the repo uses node/static-markup Vitest with no DOM/jsdom/testing-library dependency and no new npm deps are allowed; docs `docs/spec/api.md` events UI note and this file (sections: [Stack and repo layout](#stack-and-repo-layout), [Data model and the event log](#data-model-and-the-event-log), [API and MCP](#api-and-mcp)) updated; no API/OpenAPI/Go/DB/event/signer/key changes, no new npm deps/router/state library/UI kit/CSP change, no secrets/bypass; `mc-heavy make check` and `mc-heavy make build` passed; fresh review pending | #139 issue (follow-up from PR #138 review 6484297694): Refresh merging only the newest page after a >100-event gap left middle rows unfillable, the chain indicator printed a min–max range that implied contiguity for [1,2,4], missing/non-finite seqs could print undefined–N, and the "8 KiB" payload cap was actually 8192 characters; labels `task`,`ux`, no `needs-abdul` (bug-fix/wording polish within the approved `/audit` screen) |
| 2026-12-23 | MVP UI polish fix round for PR #155 review 6487797926 (#147, closes #147; refs #141, #142, #125, no closing keywords for them): app-shell invite-busy lock — `ProposalPage` reports `inviteState.kind === "busy"` to `App` via `onInviteBusyChange` (reset on unmount), `App` passes `navigationLocked` to `AppShell`, guards `go`/header sign-out/switch-key with `shellLocked` and blocks `popstate` route changes by restoring the proposal URL; `AppShell` disables all primary nav links (`Link` gains `disabled`/`aria-disabled`/`title` and prevents default, plus a minimal disabled styled link in `styles.css`) and header Sign out with an explanatory title while locked, re-enabling on settle/unmount with other pages and approval-busy unchanged; `ProposalScreen` adds a busy status explanation. Policy editor preserves untouched whitespace `class_paths` lines via `class_paths_loaded` (`form.ts`) like approvers, trimming only after an edit. Validator skips threshold diagnostics when there is no required check (no extra `out of range 1..0` beside `policy has no required check`). Vitest adds `AppShell.test.tsx` locked/settled markup coverage, shell guard helper and Proposal busy-explanation assertions, whitespace class-path round-trip/edited-trim tests and no-required-check threshold test; no API/OpenAPI/Go/DB/event/signer/key/migration changes, no new npm dependencies/router/state library/UI kit/CSP change; PR body gets full template sections and evidence; `make check` and `make build` green under `mc-heavy` (Vitest 22 files / 178 tests, 0 skipped; Go unchanged) | PR #155 review 6487797926 B-1 (header Sign out and shell nav links could unmount `/proposals/{id}` during an in-flight invite request and drop the one-time 201 URL), M-1 (untouched whitespace class paths round-tripped dirty), M-4 (extra threshold range diagnostic when no required check) and M-2/M-3 (process sections and evidence) |
| 2026-12-23 | MVP UI polish: invite-busy guard and policy-editor round-trip/validation edges (#147, closes #147; refs #141, #142, #125, no closing keywords for them): `web/src/screens/Proposal.tsx` disables Refresh and the page sign-out link while `inviteState.kind === "busy"` (plus the existing approval `busy` state), adds a pure `proposalInviteBusy` helper, and guards the page `onRefresh`/sign-out handlers with the busy state and `inviteInFlight` ref so a mid-flight refresh/sign-out cannot advance the sequence and drop the one-time 201 invite URL (retry is 409); after the invite settles (created/idle/error) both controls re-enable, and the normal invite/approval flow is unchanged. `web/src/policy/form.ts` adds optional form flags (`kind_explicit`, `governance_present`, `class_paths_present`, `release.approvers_loaded`) populated by `policyToForm` so loaded valid policies round-trip exactly: explicit check `kind: "rule"`, empty `governance: {}`, present empty-array `class_paths` entries (`{"sensitive": []}`), and untouched untrimmed approver lines are preserved (no immediate false "changed" and no silent strip on submit), while omit-untouched/empty optional semantics still hold for new/unset forms and edited approvers still trim. `web/src/policy/validate.ts` flags missing/undefined/non-finite threshold `hold`/`pass` (and safely reports missing thresholds blocks) and removes the redundant `llm.max_output_tokens > MAX_LLM_OUTPUT_TOKENS` check (endpoint `limits.max_output_tokens` is already validated ≤ 1,000,000, matching `engine.ValidateLLMCheck`). Vitest adds `Proposal.test.tsx` busy/settled Refresh+Sign-out lock assertions and helper coverage, `form.test.ts` round-trip tests for all four edge representations plus edited-approver trimming, and `validate.test.ts` undefined/missing threshold and endpoint output-limit boundary tests; no API/OpenAPI/Go/DB/event/signer/key/migration changes (24 operations / 24 backed / 0 stubs unchanged), no new npm dependencies/router/state library/UI kit/CSP change, `docs/spec/api.md` unchanged; optional stateful `PolicyEditPage`/`AuditPage` DOM tests skipped (repo uses node static-markup Vitest with no DOM test deps and no new deps allowed); `make check` green under `mc-heavy` (Go 3397 passed, 0 skipped; Vitest 21 files / 173 tests) and `make build` passed; fresh review pending | #147 issue: #141 NB-1 requires Refresh/Sign-out disabled or guarded while invite creation is in flight to avoid permanently losing the one-time invite URL; #142 non-blocking review notes require policy-editor round-trip preservation/normalization for explicit `kind: "rule"`, empty `governance: {}`, empty-array `class_paths` entries and approver trimming, plus defensive validator threshold checks and removing the redundant llm output-token cap check; labels `task`,`ux`, no `needs-abdul` (no product/design change beyond the reviewed UI polish) |
| 2026-12-23 | M5-C `mc init github` hardening fix round for PR #154 security review 6487739081 (#146): the loopback manifest form CSP `form-action` now allows both the GitHub/ghfake manifest origin and the loopback callback origin (`http://127.0.0.1:<listener port>`) so Chromium/Safari accept the form POST's 302 redirect to `/manifest/callback` (previously the ghfake flow timed out in Chrome/Safari); `cmd/mc/s130_test.go` parses the `form-action` directive and asserts exactly both origins plus redirect origin parity; ghfake manifest GET page CSP now allows `form-action 'self'` plus loopback host/port-wildcard origins (`http://127.0.0.1:*`, `http://localhost:*`, `https://127.0.0.1:*`, `https://localhost:*`; Chromium rejects IPv6 literal sources) and all ghfake manifest HTML pages set `Referrer-Policy: no-referrer`; `sopsage.Sealer.Create` is create-only (never reads/decrypts/replaces an existing file, returns new `secrets.ErrExists`), `writeAtomic` returns whether this call left a created target and its cleanup unlinks only the same file identity, and `sealInitSecrets` tracks created file identities (`os.SameFile`) so rollback removes only files this run created and never a pre-existing/concurrently created or replaced path; new `initGithubEuid` test seam covers the secrets-dir owner refusal unprivileged tests cannot chown; tests add Sealer.Create refusal, writeAtomic created reporting, rollback protection for concurrent signer/app/replaced files and owner mismatch; browser-level Playwright spec not committed (existing browser e2e is scenario-scoped full-stack and outside `make check`); ad-hoc Chromium 161 check of the two-origin and loopback-wildcard form-action redirects passed; no `docs/product.md`, API/OpenAPI/UI/MCP/DB/event/signer/engine/migration change, no new dependencies, no bypass; `mc-heavy make check` passed (Go 3416 passed, 0 skipped; Vitest 21 files / 170 tests) and `mc-heavy make build` passed; fresh re-review pending | PR #154 security review REQUEST_CHANGES: `form-action` blocked the ghfake manifest POST's redirect to the loopback callback in Chromium/Safari; rollback could delete a concurrent/pre-existing secret file; ghfake page lacked `Referrer-Policy` parity; secrets-dir owner refusal was untested |
| 2026-12-23 | M5-C `mc init github` hardening follow-ups (#146, closes #146; refs #145 and #127, no closing keywords for them): `sealInitSecrets` now rolls back every file created by the run on any seal error (including a late failure after a target exists) and `writeAtomic` opens the directory before publishing and unlinks a create-only target it created on late temp-remove/fsync failure; `SecretBytes.UnmarshalJSON` decodes directly into clearable bytes without an immutable string copy, `validateConversion` clears its PEM copy, `readCapped` clears partial/oversized buffers, the no-op `rawCopy` clear in `readClient` is removed with the immutable-string limit documented (clearing remains best-effort); loopback manifest form/callback pages add CSP (`default-src 'none'`, nonce script, form-action GitHub origin for the form) and `Referrer-Policy: no-referrer` while keeping no-store/DENY; `verifyInitInstallation` requires explicit `Organization` account type; ghfake manifest routes require one query state and reject a supplied hidden state unless it is one matching value (absent hidden state remains valid for the CLI form); existing secrets dirs must be mode 0700 owned by the current user; advisory comment/docs note ~2 installation tokens/repo bounded by 1000 repos; tests add late signer/app seal rollback, writeAtomic dir-fsync cleanup, cross-identity SOPS decryption failures, CSP/header assertions, empty/User account-type refusal, hidden/query state mismatches, existing secrets-dir mode refusal, SecretBytes escaped JSON decode/Clear and keep existing leak scans; no `docs/product.md` change, no API/OpenAPI/UI/MCP/DB/event/signer/engine/migration change, no new dependencies, no bypass; `mc-heavy make check` passed (Go 3410 passed, 0 skipped; Vitest 21 files / 170 tests) and `mc-heavy make build` passed; blocking check none; fresh security review pass pending | PR #145 security review observations: close the late-write rollback edge, make secret-buffer clearing honest where possible, harden the loopback manifest page and strictness checks, and cover them with tests |
| 2026-12-23 | M5-C `mc init github` manifest flow, SOPS sealing, install verification and advisory review built (#130, closes #130; refs #127, no closing keywords for #127): `internal/github` adds `Manifest`/`ManifestHook` build+exact-shape validation (closed product permissions checks:write pull_requests:write contents/members/administration/organization_administration:read and closed M1 events push/pull_request/pull_request_review/check_run/repository_ruleset, public/request_oauth_on_install false, hook/callback on origin, loopback `/manifest/callback` redirect), `ValidateGateOrigin` (real GitHub requires https non-loopback; plain http loopback only when API and web URLs are both loopback, fail closed otherwise), strict unauthenticated `POST /app-manifests/{code}/conversions` (`ConvertAppManifest`, no redirects, 1 MiB cap, required id/slug/name/RSA>=2048 key/client+webhook secret/permissions/events validation, `ErrResponseTooLarge`, sanitized errors) with redacted `SecretBytes` carrier (fmt/slog/JSON/text never print; `Clear` zeroes), `GetAuthenticatedApp`, `AdminClient.ListOrgRepos`/`ListOrgRulesets` and `InstallationClient.ListOrgRepos`; `cmd/mc/init_github.go` adds the `mc init github` stage beside unchanged `mc init keys` (`--org --origin --secrets-dir --signer-age-identity-file --app-age-identity-file [--admin-token-file] [--repo]... [--branch]... [--hint-out] [--manifest-timeout] [--install-timeout]`): loopback `127.0.0.1:0` form/callback with random 256-bit state checked constant time and one-time code, exact manifest form POST to `{web}/organizations/{org}/settings/apps/new?state=`, conversion validated before any write then sealed straight into `signer.sops.yaml` (`github_app_private_key`) and `app.sops.yaml` (`github_webhook_secret`, `github_oauth_client_id`, `github_oauth_client_secret`) via `sopsage.Sealer` with per-service age identities, existing/partial secret files refused before the flow and rollback of the signer file on second-seal failure (no partial overwrite; never plaintext/DB/env/argv/stdin/log), optional mode-0600 owned regular `--admin-token-file` read once into memory for org plan/org-ruleset/org-repo inventory, cleared and never persisted, install URL printed then bounded App-JWT poll verifying org account/not suspended/product permissions+events (app+installation, implicit metadata:read only) and repo coverage (selected needs `--repo`/admin inventory; explicit targets checked via repo installation), no installation token stored, read-only advisory `doctor.Run` Markdown report over default branch + concrete `refs/heads/...` ruleset branches (`includes_parents=true`) + `--branch` hints (writes no ruleset/branch protection), non-secret 0600 `github-app.json` hint (`app_id`, `slug`, `plan`, `ruleset_scope`, `repos`; compatible with `mc enforce --hint`) plus stdout hint; `internal/ghfake` serves manifest registration page/form, in-memory single-use 10-minute conversion code, App/installation permissions+events state, install page/form and `AppBySlug`, OpenAPI slice adds `apps/create-from-manifest` (unauthenticated; slice sha256 `146fbdb7b683cf79123a2f78a637bdacf08225f75bdd476928855571ee62fd85`) with README provenance updated; `.gitignore` covers `/secrets/` and `/github-app.json`; tests S-127-5 (exact manifest shape, state/one-time code, sealed bundles decrypt with per-service identities, no plaintext/DB/env/argv/log/admin-token leak, advisory branch discovery + read-only ruleset/protection unchanged), S-127-6 (no-admin inventory flow, install verify plus reduced-permission/suspended/extra-permission/bad-event/selected-coverage refusals, origin validation) and S-127-7 (bad callback state/code, conversion 422 sanitized/no secrets, partial-seal rollback, existing/partial keys refusal, admin-token mode/symlink refusal, expired ghfake code, redaction/secret scan) in `internal/github/s130_test.go`, `internal/ghfake/s130_test.go` and `cmd/mc/s130_test.go`; docs status/layout/GitHub section/M5 note/change log; no `docs/product.md`, API/OpenAPI/UI/MCP/DB/event/signer/engine/migration changes, no new dependencies, no bypass; `mc-heavy make check` passed (Go 3397 passed, 0 skipped; Vitest 21 files / 170 tests) and `mc-heavy make build` passed; blocking check none; fresh security review pass pending | #130 accepted plan (issue comment 7996878015, part C of #127) and coordinator acceptance (issue comment 7996910156): implement `mc init github` manifest flow, straight-to-SOPS sealed secrets, one-time admin inventory token, install verification, read-only advisory review and non-secret hint with ghfake manifest page/conversion and OpenAPI slice update, labels `task`,`security`,`ux` (fresh security review pass required) |
| 2026-12-23 | M5-B `mc enforce` fix round for PR #144 review 6486518106 (#129): existing gate `conditions.ref_name.exclude`, `conditions.repository_name.exclude` and `repository_name.protected` are dropped from the desired body instead of copied and treated as matching, and `compareExisting` reports the drift so a `PUT` closes the hole (repo and org scope); `~DEFAULT_BRANCH` in existing `ref_name.include` is preserved (and explicit refs are added) so a single-target/single-repo org run never narrows protection for other targeted repositories with different default branches; unreadable org-sourced `bypass_actors` now emits an open unknown `MC-D-004` finding (plus the person-only note), marks the matching target `unknown` and keeps exit 1 instead of a false up-to-date/exit 0 while a readable empty bypass list stays up to date (no redundant `PUT`); `--hint` now bounds `app_id` to 0..2^53-1 and the CLI documents that flag/argument usage errors exit 2 while invalid hint file/content, `all` without `--hint` and missing config are input/runtime errors that exit 1; tests S-127-3/S-127-4 extended for dropped exclusions in repo and org scope with ghfake protection restored, `~DEFAULT_BRANCH` multi-repo single-target runs, hidden-bypass unknown vs readable-empty states, hint bounds (negative/oversized app_id, bad plan/scope/repos, >1000 repos, oversized/unreadable file) and `--ruleset-scope` overriding hint scope; no admin token, GitHub write, new dependency, signer/App-permission or bypass change; `mc-heavy make check` passed (Go 3328 passed, 0 skipped; Vitest 21 files / 170 tests) and `mc-heavy make build` passed | PR #144 security review REQUEST_CHANGES: the existing-ruleset update path could weaken protection and report a false OK (condition exclusions/protected, dropped `~DEFAULT_BRANCH`, hidden org bypass_actors); exit-code contract and hint validation clarified |
| 2026-12-23 | M5-B `mc enforce` planner and `gh api` ruleset commands built (#129, closes #129; refs #127, no closing keywords for #127): new pure `internal/enforce` planner (`Build`/`Render`, no I/O/clock/random/tokens/admin path) and `cmd/mc/enforce.go` CLI `mc enforce --org ORG [--ruleset-scope org|repo] [--hint FILE] [--branch B]... <OWNER/REPO|all>` with `--help`; read-only via existing `internal/github` read client and signer doctor-purpose read token per repo (no admin token, no signer/App-permission change), never writes GitHub; deterministic exact person-run `gh api --method POST|PUT '/orgs/{org}/rulesets...' --input - <<'JSON'` commands with `encoding/json`, validated/quoted path segments (rejects `.`/`..`, bad owner/repo/branch), shell-safe literal heredoc and no tokens/secrets in output; fixed ruleset/check `merge-checkers`, `integration_id` from `MC_GITHUB_APP_ID` or non-secret hint `app_id`, `bypass_actors: []`, `enforcement: active` (Enterprise `evaluate` never generated), `target: branch`, `deletion` + `non_fast_forward`; protected branches = default branch + concrete branches discovered from existing rulesets + explicit `--branch`; org ruleset `conditions.repository_name.include` explicit target repo names (existing targets kept as union on update) vs repo ruleset `conditions.ref_name`; missing gate -> POST, existing gate -> full-body PUT preserving unrelated rules/other required checks/condition coverage via additive `internal/github.Rule.Raw`, so deleted ruleset reopens and reruns are idempotent; scope precedence `--ruleset-scope` override > `--hint` `ruleset_scope` > observed org plan (team/enterprise org, free repo) > per-repo fallback; optional bounded strict non-secret `--hint` JSON (`app_id`, `slug`, `plan`, `ruleset_scope`, `repos`) standing in for #130's future `github-app.json`; `all` uses hint `repos` because the repository-scoped doctor token cannot list org repos; org ruleset inventory best-effort `ListOrgRulesets` with repo `includes_parents` fallback and person-only note for hidden org `bypass_actors`; Free + private repo emits no command and person-only `MC-D-011` upgrade finding; read gaps `MC-D-012` unknown, missing/drift gates `MC-E-001`/`MC-E-002`; exit 0 only when every target is enforced with no open findings, 1 when commands/findings remain or runtime error, 2 usage; tests S-127-3 (exact org vs repo commands, pinned App id, empty bypass, private-Free refusal, validation/help/hint, no token leak, deterministic order/no evaluate) in `internal/enforce/s129_test.go` and `cmd/mc/s129_test.go`, S-127-4 (apply generated commands to ghfake: required check enforced/pinned/empty bypass, unrelated rules and other checks preserved, deleted ruleset reopens, rerun idempotent, Free public repo scope, private-Free writes nothing, `all` hint new repo coverage and single target does not narrow) in `cmd/mc/s129_test.go`; `cmd/mc/main.go` dispatches enforce and `main_test.go` updates old not-implemented scaffold test; docs `docs/technical-design.md` (sections: [Status](#status), [Stack and repo layout](#stack-and-repo-layout), [GitHub, ghfake and doctor](#github-ghfake-and-doctor), [Build pipeline and the iteration loop](#build-pipeline-and-the-iteration-loop)) and `internal/repotest/s129_test.go`; no `docs/product.md`, API/OpenAPI/UI/MCP/DB/event/signer/engine/migration changes, no new dependencies, no bypass; `mc-heavy make check` passed (Go 3319 passed, 0 skipped; Vitest 21 files / 170 tests) and `mc-heavy make build` passed; blocking check none; fresh security review pass pending | #129 accepted plan (issue comment 7996878015, part B of #127) and coordinator acceptance (issue comment 7996910156): implement the read-only `mc enforce` planner and exact `gh api` ruleset commands with pinned App id, empty bypass, org vs repo scope, private-Free person-only refusal and idempotent PUT preserving unrelated rules, no admin token/signer widening/new App permission, labels `task`,`security`,`ux` (fresh security review pass required) |
| 2026-12-23 | M5-A GitHub read layer and `mc doctor` core report (#128, closes #128; refs #127, no closing keywords for #127): `internal/github` explicit-base read layer (no redirects, 4 MiB response cap, sorted `Link rel=next` pagination with 100-page bound, same-base check and visited-URL loop guard, token clearing) for `GetOrg`/`GetRepo`, `ListRepoRulesets` with `includes_parents`, `ListOrgRulesets`, `GetBranchRules` (`/repos/{owner}/{repo}/rules/branches/{branch}`), `GetBranchProtection`, `AppClient.OrgInstallation`/`GetInstallation`, and admin-token-only `AdminClient.GetOrgPlan` (no new App permission, signer purpose table unchanged); `internal/ghfake` replaces the org-ruleset 501 stubs with plan-aware org rulesets and enforces Free/Team/Enterprise limits (default Team for existing tests, `SetOrgPlan` + `PUT /_ghfake/v1/orgs/{org}/plan` control), adds `includes_parents` org-sourced listing with read-token `bypass_actors` omission (repo `bypass_actors` visible with administration read), legacy branch-protection GET (seeded by `SetBranchProtection`; PUT/DELETE remain 501), effective branch-rules reads with ruleset source/id metadata, org plan visibility on `GET /orgs/{org}`, and adds `repos/get-branch-rules` to the route table/specslice pinned OpenAPI slice (new SHA-256 `35d81819d08c8f2fc2abc68c398166cb2192933db728ff7079e4102d86bdce46`, README updated); `internal/doctor` adds deterministic `mc-doctor-report-v1` JSON (fields `id`, `scope`, `target`, `severity`, `status` `ok|finding|unknown`, `evidence`, `expected`, `fix`, `person_only`) and `RenderMarkdown`, with closed probes MC-D-001 protection present, MC-D-002 required `merge-checkers`, MC-D-003 pinned to App integration id, MC-D-004 bypass list empty (person-only), MC-D-005 force-push/deletion, MC-D-010 App installed/not suspended/read-only permissions, MC-D-011 private Free repo ungatable (person-only), MC-D-012 org/repo scope/unknown; read gaps report unknown never false ok; `cmd/mc/doctor.go` adds `mc doctor --org ORG [--repo OWNER/REPO] [--branch B]... [--format markdown|json]` using the existing signer doctor-purpose token per repo (no admin token), clear token handling, sanitized evidence with no bodies/tokens, default branch/Markdown defaults, `--repo` filter and org-only unknown MC-D-012, wrong/ambiguous/duplicate flags and `--format agent` exit 2, reports exit 0 only all ok else 1, `--host` unchanged; no-arg `mc doctor` now prints usage exit 2 (old not-implemented tests/docs updated in `cmd/mc/main_test.go`, `cmd/mc/s114_test.go`, `docs/spec/event-log-mirror.md`, `internal/repotest/s114_test.go`); tests S-127-1 (deterministic JSON/Markdown, pinned/unpinned, bypass, suspended/missing App, unknown-on-403, no token leak; CLI report/usage) and S-127-2 (Team/Free/private-Free, `--repo` filter, org-sourced unknown under read token; ghfake plan/ruleset/branch reads) in `internal/github/s128_test.go`, `internal/ghfake/s127_test.go`, `internal/doctor/s127_test.go`, `cmd/mc/s127_test.go`; docs `docs/technical-design.md` (sections: [Status](#status), [Stack and repo layout](#stack-and-repo-layout), [GitHub, ghfake and doctor](#github-ghfake-and-doctor), [Build pipeline](#build-pipeline-and-the-iteration-loop)) and no `docs/product.md` change, no API/OpenAPI/UI/MCP/DB/event/signer/engine/migration changes, no new dependencies, no bypass; `mc-heavy make check` passed (Go 3294 passed, 0 skipped; Vitest 21 files / 170 tests) and `mc-heavy make build` passed; fresh security review pending | #128 accepted plan (issue comment 7996878015, part A of #127) and coordinator acceptance (issue comment 7996910156): keep App permissions read-only exactly as `product.md` fixes them (`organization_administration: read`, no write, no signer widening), have `mc doctor` read repo-scoped rulesets and effective branch rules with the existing signer doctor read token, report `unknown` where org-sourced fields are unreadable, never false OK, and hold no admin token; labels `task`,`security`,`ux` (fresh security review pass required) |
| 2026-12-23 | Policy editor and `policy.change` proposal creation UI (#125 PR 2, closes #125): protected `/policy/edit` route in `web/src/routes.ts` (linked by an Edit policy link from the `/policy` read view, still protected) and new `PolicyEditPage`/`PolicyEditScreen` in `web/src/screens/PolicyEdit.tsx` with pure form mapping and client validation in `web/src/policy/form.ts` and `web/src/policy/validate.ts`; structured editor covers the full `PolicyDocument` (add/remove checks with id/mode/weight/per-class weights/kind and rule or LLM prompt/model ref/bounds/rate/spend/fallback, add/remove model endpoints with ref/provider/model id/base URL/`key_name` only/price/limits/capability, thresholds, sensitive/privileged class paths, gated repos, governance raw person ids sorted+de-duplicated on submit with omitted-vs-explicit-0 quorum/delays, release required/raw approver ids/allow flags/optional nullable aaguids/optional TTL); client validation mirrors `engine.ValidatePolicy` and its model/LLM/class-path/repo/governance/release rules with the same regexes/bounds while the server stays authoritative and 400/422 rejections surface as errors; optional fields are omitted when untouched/empty to preserve canonical bytes (`models`, `governance`, `class_paths`, `repos`, rule `kind`/`llm`, `fallback` false, blank `request_ttl_seconds`), `aaguids` preserves null/omitted vs `[]` and becomes an array when filled, unknown fields are never sent, and submit is disabled when the mapped policy equals the loaded base; submit re-reads `getPolicy` first and stops with a reload prompt if `policy_hash`/`policy_seq` changed (no overwrite), then sends only `POST /v1/proposals` `{action:{type:"policy.change",policy}}` via `submitPolicyChangeFlow` (no direct mutation, no idempotency key, no person.add/key UI, existing approval flow unchanged), accepts 200/201, navigates only through the sanitized same-origin `approve_url` (`/proposals/{id}` fallback via `policyChangeStartPath`/`resolveApproveUrl`), maps 401 to the session gate, 403 refusal, 404 not-found, 409 `invalid_state`/`conflict` to a reload prompt without overwriting edits, 400/422 server policy rejection and 500/network failures without leaking secrets; all strings render as React text nodes only, CSP unchanged, no new npm dependencies/router/state library/UI kit, stable `policyEdit*` testids in `web/src/testids.ts`, minimal form CSS in `web/src/styles.css`; test-only M2 controller helper gains `allow_initiators` (`e2e/stack/m2_harness_test.go`, `e2e/web/tests/support/control.ts`) for the browser roundtrip; S-125-3 Vitest covers validation parity for every policy section, mapping round-trips/omission/null/aaguids, canonical person ids, duplicate model refs, exact proposal request shape, 200/201 sanitized navigation, stale/missing-base freshness guard, 401/403/404/409/422/500/network mapping, screen/state rendering and source/route/deps/CSP guards (Vitest 21 files / 170 tests; Go 3270 passed, 0 skipped); S-125-4 real-browser roundtrip in `e2e/web/tests/s125_policy_editor.spec.ts` + `e2e/stack/s125_test.go` (not in `make check`) passes on the real M2 stack (enroll alice, edit `/policy/edit`, client validation error, submit, land on `/proposals/{id}`, approve with fresh virtual-authenticator assertion, applied policy hash/repos verified, audit clean); 2x screenshots (6) and short WebM recording published at https://artifacts.bulkheadlabs.com/s/LFktar989ZC2 (not committed, temporary evidence spec reverted); docs `docs/spec/api.md` getPolicy UI notes and this file (sections: [Status](#status), [Stack and repo layout](#stack-and-repo-layout), [API and MCP](#api-and-mcp)); no `docs/product.md` change, no API/OpenAPI/Go/DB/event/signer/key/migration change (24 operations / 24 backed / 0 stubs unchanged), no secrets, no bypass; `mc-heavy make check` and `mc-heavy make build` passed; fresh review pending | #125 accepted plan (issue comment 7996727903) and coordinator acceptance (issue comment 7996746519): PR 2 of 2 completes the accepted policy editor/proposal-creation slice within Abdul's approved core UI/API feedback loop (`task`,`ux`, no `needs-abdul`), keeps the server authoritative with a pre-submit freshness guard and sanitized navigation, adds no person.add/key creation UI (#126 boundary), and uses the existing approval flow unchanged |
| 2026-12-23 | Key invite creation and key revocation UI (#126 PR 2, closes #126): proposal approval UI at `/proposals/{proposal_id}` shows "Create enrollment invite" only when the loaded proposal is `action: key.enroll` and `status: applied` (no new route/nav/deps/router/state library/UI kit/CSP change; no API, OpenAPI, Go, DB, event, signer or key semantics change; 24 operations / 24 backed / 0 stubs unchanged). Clicking calls `createEnrollInvite` with only `{proposal_id}` using the existing session cookie, same-origin credentials and server exact-Origin CSRF gate via `createEnrollInviteFlow`; the returned one-time invite URL is held only in component state (`proposalInviteReducer` drops it on dismiss, refresh, unmount, proposal change, a new attempt or failure), rendered once as plain selectable `<pre>` text with invite id, person and UTC expiry plus a shown-once / never-stored-or-logged / 15-minute warning, never written to localStorage/sessionStorage/cookies/URL/hash/history/console/logs/analytics or error text, and invite fragment/bare-token material is redacted from flow errors (`redactInviteMaterial`). Proposal page handles 401 session gate, 403 refusal hint, 404 not found, 409 `invalid_state` refresh + "invite already issued or not applied" message, and generic 500/network failures without echoing URL/token. My keys (`/keys`) adds a per-active-key "Revoke key" action (revoked rows show no action, existing status/revoked display preserved) that calls `revokeKey` with the encoded credential id via `requestKeyRevokeFlow` and navigates only to the sanitized same-origin `approve_url` or `/proposals/{id}` fallback via `keyRevokeStartPath` (`resolveApproveUrl`), with no direct revocation, disabled/busy state for the in-flight row/all revoke buttons, 401 gate, 403 refusal, 404/409 list refresh and error text; `navigate` passed from `App.tsx` to `KeysPage`. Stable testids `keys-revoke-button`, `proposal-invite-panel`, `proposal-invite-url`, `proposal-invite-create-button`, `proposal-invite-dismiss-button`; minimal `.invite-panel` CSS with selectable URL text; source scan also forbids `console` output and a guard test keeps Proposal/Keys free of storage/cookie/history/location writes and adds no routes. Tests S-126-3 in Vitest (`flows.test.ts`, `Keys.test.tsx`, `Proposal.test.tsx`, `s59_source_scan.test.ts`: 18 files / 135 tests) cover invite action visibility, one-time URL render and reducer clearing, no storage/log/URL leakage, same-origin credentials/CSRF-compatible requests, 401/403/404/409/500/network handling without leak, revoke encoding/navigation/loading/disabled/error and revoked state, text-only/no-dep/no-route/CSP guards; no skipped tests. Docs `docs/spec/api.md` UI notes and this file (sections: [Status](#status), [Stack and repo layout](#stack-and-repo-layout), [API and MCP](#api-and-mcp), [Keys](#keys-webauthn-with-passkeys-and-hardware-keys)); no `docs/product.md` change, no secrets, no bypass. Evidence on the real `mc play` stack with virtual authenticator at 2x (5 screenshots, invite URL element masked, plus a short WebM recording that never renders the invite URL; temporary evidence spec reverted; media at https://artifacts.bulkheadlabs.com/s/eSgF2WYWHWqS, not committed); `mc-heavy make check` passed (Go 3270 passed, 0 skipped; Vitest 135 passed) and `mc-heavy make build` passed; fresh UI/security review pending | #126 accepted plan (issue comment 7996780200) and coordinator acceptance (issue comment 7996789668): PR 2 of 2 implements the accepted UI slice on the existing approval and My keys screens with server-enforced caller authorization, component-only one-time invite URL handling, no new routes/deps/CSP changes, and evidence without invite URLs/tokens; labels `task`,`security` (fresh security review pass required) |
| 2026-12-23 | Key invite creation and key revocation API, migration and docs (#126 PR 1, refs #126; no closing keywords): `revokeKey` (`POST /v1/keys/{credential_id}/revoke`) is a session-only wrapper around the shared proposal-creation core factored from `CreateProposal` with `ActionRequest{type:"key.revoke", credential_id}` (`201` new / `200` existing open proposal, idempotency replay/conflict and stale/expired supersede unchanged, missing credential `404`, already revoked `409 invalid_state`, malformed id/header `400`, tampered facts `500 chain_invalid`; no bearer or direct revoke; revocation still requires admin-quorum fresh assertions and apply appends `credential.revoked`); `createEnrollInvite` (`POST /v1/enroll/invites`, body `{proposal_id}` only) is session-only, requires a verified applied `key.enroll` proposal (pending/approved-not-applied/superseded/expired/other action/unlinked target `409 invalid_state`, missing/other-org proposal `404`, non-target non-admin caller `403 forbidden`), mints one invite through the shared tx-level `enroll.MintInviteTx` helper (existing 32-random-byte token, SHA-256 hash at rest, `#token=` fragment, 15-minute TTL, `created_by` = session person, no extra events or assertions), validates but does not replay `Idempotency-Key`, and fails closed `500 chain_invalid` on tampered proposal/approval/projection/fact; additive migration `00020_enroll_invite_proposal.sql` adds nullable `enroll_invites.proposal_id` (`^prp_[0-9a-f]{32}$` only for `kind='enroll'`) and unique partial index `(org_id, proposal_id) WHERE proposal_id IS NOT NULL` (one proposal authorizes exactly one invite; repeat/concurrent `409 invalid_state`; grants unchanged, no DELETE/signer grant); OpenAPI `createEnrollInvite`/`revokeKey` drop `not_implemented` and add `chain_invalid` with updated descriptions/header notes and regenerated Go `apigen` (no path/schema shape changes, no new event types/projections, no UI in this PR); credential table marks both implemented (24 operations / 24 backed / 0 stubs) and contract/one-door/route/error tests updated (`s55_3`, `s36_3`, `s47_2`/`s47_3`/`s47_4`, `s55_2`, `s55_3`, `s59`); new S-126-1..4 tests in `internal/api/s126_test.go`, `internal/api/httpapi/s126_test.go`, `internal/enroll/s126_test.go`, `internal/store/s126_migration_test.go` cover admin/target vs unauthorized callers, single-use binding and concurrency, token/hash/fragment/15m and no plaintext token in DB/events, CSRF/Origin/bearer/session/body/idempotency refusals, audit chain verification, migration up/down + grants, and counts/error lists; docs `docs/spec/api.md`, `docs/spec/key-events.md`, `docs/spec/proposal-events.md` and this file (sections: [Status](#status), [Data model and the event log](#data-model-and-the-event-log), [API and MCP](#api-and-mcp), [Keys](#keys-webauthn-with-passkeys-and-hardware-keys)); no `docs/product.md` change, no secrets, no bypass; `make check` and `make build` evidence recorded in the PR; fresh security review pending | #126 accepted plan (issue comment 7996780200) and coordinator acceptance (issue comment 7996789668): PR 1 of 2 backs the two remaining M2 operations per the existing contract and key-events design with reversible readings (caller target/effective admin, one proposal -> one invite via additive migration 00020, unlinked target refused, Idempotency-Key validated not replayed); labels `task`,`security` (key/auth semantics: fresh security review pass required) |
| 2026-12-23 | Audit screen `/audit` (#124 PR 3, closes #124): protected `/audit` route in `web/src/routes.ts` (still `/` -> `/holds`), `Audit` nav link between Posture and My keys in `web/src/components/AppShell.tsx`, new `AuditPage`/`AuditScreen` in `web/src/screens/Audit.tsx` using the existing verified `GET /v1/events` JSON page form via `loadEventsPage` in `web/src/auth/flows.ts` (no API/OpenAPI/Go/DB/event/signer/key changes; 24 operations / 22 backed / 2 stubs unchanged; SSE and stream slots not used); read-only paginated event log newest first with probe `after=0&limit=1` then newest page `after=max(head-100,0)&limit=100`, Load older `limit=min(100, firstSeq-1)`/`after=firstSeq-1-limit` prepended deduped, Check for new events `after=lastSeq&limit=100` appended deduped updating head, manual Refresh, disabled buttons while busy, no auto SSE tail/timers; rows show seq, at, type, actor, subject, writer, short hash with full hash/prev_hash in the row and payload in a native collapsed `<details>` as bounded pretty-printed plain-text `<pre>` (8 KiB cap plus "truncated for display" marker); honest chain indicator: full wording only when loaded rows are contiguous 1..head, otherwise partial wording with seq range of head and full-log verification via `mc audit verify`, empty-log wording, and an explicit `chain_invalid` failure indicator that never appends bad rows; loading, empty, error and 401 handling; stable `audit`, `audit-table`, `audit-chain-status`, `audit-refresh-button`, `audit-load-older-button`, `audit-load-newer-button`, `audit-empty` testids; all event fields/payloads render as React text nodes only (no data-built links), CSP unchanged, no new npm deps/router/state library/UI kit; tests S-124-3 in Vitest Audit/flows/routes/App; docs `docs/spec/api.md` events UI note and this file (sections: [Stack and repo layout](#stack-and-repo-layout), [Data model and the event log](#data-model-and-the-event-log), [API and MCP](#api-and-mcp)); no `docs/product.md` change; 2x screenshots (07-audit.png, 08-audit-payload.png, 09-audit-refreshed.png) and a short WebM recording of the screen, payload and Refresh captured on the real `mc play` stack via the existing S-123-3 flow (temporary spec edit, reverted; media published at https://artifacts.bulkheadlabs.com/s/3NqdQrJ1GkcW, not committed); `make check` under `mc-heavy` passed (Vitest 18 files / 118 tests; Go tests 3235 passed, 0 skipped) and `make build` passed; fresh review pending | #124 accepted plan (issue comment 7996777698) and coordinator acceptance (issue comment 7996803037): PR 3 of 3 within Abdul's approved core UI feedback loop (`task`,`ux`, no `needs-abdul`); `/audit` uses the existing verified events JSON page with an honest partial/full chain-verification indicator and points at `mc audit verify` for full-log verification |
| 2026-12-23 | Posture screen `/posture` (#124 PR 2, refs #124; no closing keywords): protected `/posture` route in `web/src/routes.ts` (still `/` -> `/holds`), `Posture` nav link in `web/src/components/AppShell.tsx`, new `PosturePage`/`PostureScreen` in `web/src/screens/Posture.tsx` reusing the existing verified `GET /v1/policy` (`getPolicy`) `PolicyView` types and `loadPolicy` helper from #125 (no duplicate endpoint/schema/helper); shows policy hash/seq; gated repositories with a note that unlisted repositories are not gated and no full repository inventory exists yet; checks with mode, kind, weight, class weights, model ref, resolved vendor/endpoint host and LLM prompts as plain `<pre>` text; thresholds; class paths; raw release quorum/rules and governance values with omitted fields shown as "Not set" (no client-invented defaults); sorted model/vendor cards with provider, model, endpoint host parsed from `base_url` with safe fallback, key name only (never a key value), price/limits/capability and checks using each model; explicit "Not available yet" section marking drift, doctor host findings and jurisdiction/compliance provider checks unavailable / not yet implemented (follow-up #127), never a fake OK; Refresh, loading, no-policy (`404`) empty and escaped error states; stable `posture`, `posture-refresh-button`, `posture-policy-version`, `posture-gated-repos`, `posture-checks`, `posture-models`, `posture-drift-status`, `posture-empty` testids; all policy/model strings render as React text nodes only with no data-built links, CSP unchanged, no new npm deps/router/state library/UI kit; no API/OpenAPI/Go/DB/event/signer/key changes (24 operations / 22 backed / 2 stubs unchanged); tests S-124-2 in Vitest Posture/routes/App; docs `docs/spec/api.md` getPolicy UI note and this file (sections: [Stack and repo layout](#stack-and-repo-layout), [API and MCP](#api-and-mcp)); no `docs/product.md` change; 2x screenshots and a short Refresh recording captured on the real `mc play` stack via the existing S-123-3 flow (temporary spec edit, reverted; media published at https://artifacts.bulkheadlabs.com/s/Vo8YYL3By01n, not committed); `make check` under `mc-heavy` passed (Vitest 17 files / 104 tests; Go tests 3235 passed, 0 skipped) and `make build` passed; Audit (`/audit`) remains PR 3 of #124; fresh review pending | #124 accepted plan (issue comment 7996777698) and coordinator acceptance (issue comment 7996803037): PR 2 of 3 within Abdul's approved core UI feedback loop (`task`,`ux`, no `needs-abdul`); `/posture` consumes #125 `getPolicy` as required by the coordinator acceptance (no duplicate endpoint/schema) and follows the accepted policy-derived posture scope with explicit unavailable drift/doctor/jurisdiction notes (follow-up M5 #127) |
| 2026-12-23 | PRs list screen `/prs` (#124 PR 1, refs #124; no closing keywords): protected `/prs` route in `web/src/routes.ts` (still `/` -> `/holds`), `PRs` nav link in `web/src/components/AppShell.tsx`, new `PRsPage`/`PRsScreen` in `web/src/screens/PRs.tsx` using the existing `GET /v1/prs` (`listPRs`, no status filter) via `loadPRsPage` in `web/src/auth/flows.ts` with cursor Load more and Refresh; page titled "Pull requests with a decision" with copy that `listPRs` has no open/closed state and omits PRs without decisions; rows show a link to `/prs/{owner}/{repo}/{number}`, decision status, class, short head/base SHAs, each check's verdict badge (`check: kind`) and the short decision id (no PR title or updated times because `listPRs` does not expose them); missing/partial decision fields render safely; loading/empty/error states and stable testids (`prs`, `prs-table`, `prs-refresh-button`, `prs-load-more-button`, `prs-empty`); all untrusted strings render as React text nodes only, CSP unchanged, no new npm deps/router/state library/UI kit; no API/OpenAPI/Go/DB/event/signer/key changes (24 operations / 22 backed / 2 stubs unchanged); tests S-124-1 in Vitest routes/flows/PRs/App; docs `docs/spec/api.md` listPRs UI note and this file (sections: [Stack and repo layout](#stack-and-repo-layout), [API and MCP](#api-and-mcp)); no `docs/product.md` change; 2x screenshot and short Refresh recording evidence captured on the real `mc play` stack (PR #1 held, PR #2 approved; media published, not committed); Posture (`/posture`) and Audit (`/audit`) remain PR 2 and PR 3 of #124; fresh review pending | #124 accepted plan (issue comment 7996777698) and coordinator acceptance (issue comment 7996803037): PR 1 of 3 within Abdul's approved core UI feedback loop (`task`,`ux`, no `needs-abdul`); `/prs` uses the existing `listPRs` API as built with the accepted "Pull requests with a decision" copy; Posture consumes #125 `getPolicy` in PR 2 and Audit uses the existing events JSON page in PR 3 |
| 2026-12-23 | Policy read view and read-only `getPolicy` (#125 PR 1, refs #125): additive `GET /v1/policy` (`getPolicy`, read bearer or session, no request parameters, `Cache-Control: no-store`) returning `PolicyView = {policy: PolicyDocument, policy_hash, policy_seq}` from the latest verified `policy.version`; new `facts.LatestPolicyWithSeq` while `facts.LatestPolicy` keeps its signature; `Service.GetPolicy` revalidates the principal and verifies the fact in one `REPEATABLE READ, READ ONLY` transaction (`404 not_found` with no policy, `500 chain_invalid` on tampered/mismatched facts, shared gate auth, no events written); OpenAPI `PolicyReleaseRule.aaguids` schema honesty fix (`type: [array, 'null']`) matching stored policy JSON that serializes nil as null, with regenerated Go `apigen` and TypeScript `schema.d.ts`; operation counts 24 operations / 22 backed / 2 stubs (`createEnrollInvite`, `revokeKey` unchanged); new protected `/policy` read view with nav link, identity fields (hash/seq), checks (including LLM prompts as plain `<pre>` text and model refs/limits/rate/spend/fallback), model endpoints (ref, provider, model, base_url, key_name only, price, limits, capability), thresholds with effective required-weight ranges, class paths, repos, governance with default/enabled semantics, release rules (aaguids null shown as none, 3600 default TTL), proposals list from `listProposals` with cursor Load more and links to `/proposals/{id}`, Refresh, loading/empty/error states and stable `policy*` testids; tests S-125-1 (facts, service, HTTP/access/errors/CSRF/method route, OpenAPI contract/scopes) and S-125-2 (Vitest render/flows/routes/App); docs `docs/spec/api.md` and this file (sections: [Stack and repo layout](#stack-and-repo-layout), [API and MCP](#api-and-mcp)); no `docs/product.md` change, no editor `/policy/edit` or proposal creation yet (PR 2), no new npm deps/router/state library/UI kit, no secrets, no bypass | #125 accepted plan (issue comment 7996727903) and coordinator acceptance (issue comment 7996746519): PR 1 is the policy read/view slice only within Abdul's approved core UI/API feedback loop (`task`,`ux`, no `needs-abdul`); PR 2 adds the editor/create flow and closes #125 |
| 2026-12-23 | Fix mirror streaming bounded-memory test CI flake (#133): test-only change to `internal/mirror/streaming_pool_test.go` `TestS_72_1_StreamingExportBoundedMemoryLargeBodies`; runs the export on one P (`runtime.GOMAXPROCS(1)`, restored by defer) so the format writer's zstd codec keeps reusing one ~16 MiB-history encoder instead of briefly retaining a second ~17 MiB encoder when GC clears its `sync.Pool` across P migrations, and measures GC-marked `/gc/heap/live:bytes` with `runtime.GC()` only while the exporter is blocked on a test-local `httptest` proxy's `UploadPart` request (~13 parts), avoiding transient per-row JSON decode buffers that the asynchronous 25 ms `HeapAlloc` sampler caught depending on CPU/scheduler timing; the 32 MiB limit, 64 KiB parts, 52-row ~1 MiB-body fixture and ~54.5 MiB full-page non-vacuity guard are unchanged, and the product streaming bound/behavior is untouched; measured peak deltas 24.6–28.9 MB across normal, `GOGC=100`/`off` and 4-core CPU-contention runs (previously 35.1–36.1 MB in CI vs ~26–27 MB locally), a temporary full-page raw-body buffer regression measured 78,460,816 bytes and failed the limit, `go test -count=5 ./internal/mirror` passed; `make check` under `mc-heavy` (Go 1.27.5): tests 3207 passed, 0 skipped. | #133 CI flake: `TestS_72_1_StreamingExportBoundedMemoryLargeBodies` exceeded the 32 MiB live-heap bound on GitHub Actions despite no streaming regression; the variance was sampling timing plus the format writer's `sync.Pool` encoder duplication across Ps, so the measurement was made deterministic rather than raising the limit or weakening the bounded-memory proof |
| 2026-12-23 | Local UI playground `mc play` review fix round 1 (#123, PR #132, non-blocking review findings): `internal/play/play.go` `stageAwaitRelease` matches the latest `release.recorded` action to the `release.requested` event that actually produced the release (falling back to the persisted request id) so a stack resumed after the originally printed request expired/superseded accepts a newly signed Holds -> PR #1 -> Start release request, checks that request's `released` status and records its id/approve URL in state (with an expired hint line); `internal/play/narrate.go` `Output.Resumed`/`Stage` print full next steps only on a fresh first start/invite while resumed/released and resumed `--no-seed` stacks print concise status; `internal/play/release_resume_test.go` unit-tests expired/replaced request matching and request-status fetch; `e2e/stack/s123_test.go` scrubs the invite URL and fragment token (plus controller token) in all Playwright failure diagnostics/argv/env validation and asserts they are absent from output, and S-123-3 now proves mid-flow resume (the browser spec asks the loopback controller to stop `mc play` at `proposal_created` and restart it on the same stack, then continues enrollment/proposal/release in the same virtual-authenticator session), plus released resume checks concise status; `e2e/web/tests/support/control.ts` adds `restartPlay`; docs/technical-design `mc play` subsection updated; no product/UI/API/DB/event/signer/key or `internal/mirror` changes (mirror flake is #133). `make check` under `mc-heavy`: tests 3227 passed, 0 skipped; targeted S-123 e2e passed locally; fresh review pending. | PR #132 fresh review non-blocking findings 1-4: scrub invite URL/fragment token in Playwright diagnostics (match M2 `fx.scrub`), accept a replacement release request after expiry on resume with a unit test, cover mid-flow resume (`demo.AttachWorld` + replay) in e2e, and stop printing the fresh "Next steps" block before "Playground ready" on resumed/released stacks |
| 2026-12-23 | Local UI playground `mc play` built (#123, closes #123): new `mc play [--name NAME] [--fresh] [--no-seed]` foreground supervisor on the real `devstack` stack (serve, worker, signer, Postgres, ghfake, dev fake model) with the real embedded React UI; `make play` builds the Vite UI into `internal/webui/assets` and `bin/mc` then runs `./bin/mc play`, and `mc play` fails fast with `UI is not built; run make play (or make build)` when `index.html` is missing; `make check` stays Docker-free/browser-free. New `internal/play` (HTTP/SSE/git only; no direct gate DB writes, event appends or seeded credentials/keys; non-test imports exclude `devstack`, `tokenadmin`, `sopsage`, `testing`, `ghfake`, `apitest`, `devstacktest`, `cmd/mc`) seeds ghfake org `local`, alice (owner)/bob (write), private repo `local/app`, dev App install, checks:read observer App, initial README on main as bob and required `merge-checkers` ruleset pinned to the dev App id with empty bypass; uses the existing `enroll.Bootstrap` hook for the one-time invite URL captured in memory only (never in `stack.json`, logs or state; shown once); host-only read/propose tokens (owner `play`, 24 h TTL, memory only) stay in `cmd/mc`; `internal/demo` world/git helpers generalized for org/repo/users/per-user clients with demo defaults (`acme/app/alice`), flags and S-45 golden unchanged. On real human enrollment via invite + ghfake OAuth + WebAuthn, builds the setup policy from the latest verified `policy.version` (`ci-workflow-edits` + `first-check` with the production prompt on the loopback `openai-compatible`/`fake-model` dev server, repo `local/app`, privileged `.github/workflows`, release 1/1 alice, `allow_initiators` false, `allow_synced_passkeys` true, empty `aaguids`, governance admins `[alice]`/quorum 1/delays 0, thresholds hold 1/pass 2), validates with `engine.ValidatePolicy`, submits via `POST /v1/proposals` and waits for human approval (never auto-approves); after `proposal.applied`/new `policy.version` pushes as bob and opens PR #1 (`bob/ci-edit`, workflow edit -> held, `ci-workflow-edits` deny, `first-check` pass, signer failure check) and PR #2 (`bob/docs-edit`, README edit -> approved, both checks pass, signer success check, left open/mergeable), waiting on bounded SSE timeouts and asserting outcomes; creates a release request for PR #1's held decision, prints `approve_url`, waits for human signing and verifies `release.recorded`, decision passes true, signer success/check run success and status `released`; stays running tailing SSE for short progress lines. Non-secret `.mc/<name>/play-state.json` (0600: IDs/URLs/hashes/PR numbers/stage only) resumes with SSE replay; missing state after setup prints `run mc play --name <name> --fresh`; Ctrl-C/`mc dev stop` keeps state, `--fresh` refuses a running stack and resets via `devstack.Stop(..., true)`, `--no-seed` starts stack + invite only; plain output lists App origin `http://localhost:<port>`, ghfake URL, one-time invite URL, personas, next steps, fake-model note and stop/reset commands, no browser launch; all tokens/invite registered for redaction in scrubbed failure diagnostics; `play-model-script.json` (0600) passed via `devstack.Config.ModelScript`. README "Try it: `mc play`" (normal browser vs Chromium DevTools virtual authenticator exact settings, click-through, resume/reset/remove, no secrets), AGENTS playground bullet, technical-design commands/layout/ghfake/status/`mc play` subsection/changelog; no `docs/product.md`, API/OpenAPI/UI/DB/events/signer/key changes, no bypass/skip flags. Tests S-123-1 `cmd/mc/s123_test.go`, S-123-2 `internal/play/s123_test.go`, S-123-3 browser/real-stack `e2e/stack/s123_test.go` + `e2e/web/tests/s123_play.spec.ts` (not in `make check`), S-123-4 `internal/repotest/s123_test.go`; `make check` under `mc-heavy` (Go 1.27.5): tests 3221 passed, 0 skipped; local S-123 e2e (`go test -tags e2e ./e2e/stack -run TestS_123`) passed and full `make e2e` passed locally (23 tests, 0 skipped) with real browser/virtual-authenticator click-through, `mc audit verify` `ok org="local"` (37 events), 6 2x screenshots and a redacted transcript under `.mc/e2e-artifacts/s123-play/`. Blocking check none; fresh review pending. | #123 accepted plan (comment 7996915044) and coordinator acceptance (comment 7996933053): implement the approved one-command local clickable playground (`mc play`, `make play`) through real product paths with real WebAuthn, host-only in-memory tokens, non-secret resumable state, no bypass or key/auth/API/DB/events/UI changes; labels `task`,`ux` (approved playground UX, no `needs-abdul`) |
| 2026-12-22 | M4 mirror slice 5 fix round 1 (#115, PR #122): fresh-host e2e now pulls any missing pinned image by exact tag@digest before asserting `RepoDigests` (including the bucket-init `pgsty/mc` mcli image that is not a compose service; pull status recorded in evidence); runbook bucket/IAM setup uses an isolated uid-matched `mcli` container wrapper mounting config at `/cfg` and rendered policies read-only at `/policies` with consistent container paths, and creates users only via the verified pinned-mcli interactive no-echo prompt (no secret positional args/env/piped stdin); evidence scanner checks raw bytes, JSON-decoded string values and JSON-escaped forms for secrets/bodies and generic secret patterns, with a negative unit test injecting generated secret, canary, quoted event body and `secretKey` JSON and asserting withholding; `scripts/mirror-e2e.sh` cleanup trap creates a valid ephemeral compose env file, uses per-run `.mc/mirror-e2e/$RUN_ID`, kills the test/mirror process group and dev-stack pidfile process groups, runs compose down `--volumes --remove-orphans` without hiding errors, reports leftover project resources and removes run/work dirs; e2e cleanup fails on compose ps/volume errors, asserts no project containers/volumes remain and records actual down result; bucket policy drops the incorrect `s3:authType=REST-QUERY-STRING` anonymous claim (anonymous access is private/default-denied) and is applied/round-tripped in e2e with anonymous Get/Put/List denial and plaintext HTTP refusal; ClickHouse dedupe test performs a real second incremental append that re-inserts duplicate pre-outage rows with background merges stopped and asserts FINAL dedupes to Postgres; production `mirror` profile requires explicit non-empty `MC_MIRROR_S3_PREFIX`; test-only e2e store/ClickHouse profile hardening differences are documented (internal-only, no published ports, capability/memory/pids/no-new-privileges limits; production `mirror` remains non-root/read-only); docs/repo-tests updated for accurate per-run file modes/plaintext wording and live assertions. `make check` under `mc-heavy` (Go 1.27.5): tests 3207 passed, 0 skipped; `mc-heavy make e2e-mirror` passed locally with fresh-host mcli pull verified after `docker image rm` (Go test 19.3 s; S-115-1..6 + negative evidence-scan test green; 24 IAM/WORM assertions; ClickHouse raw 37 rows -> FINAL 22; evidence.json 19,285 bytes secret-scanned; forced-interruption trap cleanup left no project containers/volumes/networks or child processes). Blocking check none; fresh security review pass pending. | PR #122 review round 1 (4 blocking + 6 minor findings; https://github.com/bulkhead-labs/merge-checkers/pull/122#issuecomment-7965917878): fix fresh-host mcli pull, runbook argv/path mismatch, evidence JSON-escape bypass without negative test, broken cleanup trap, plus bucket-policy semantics/e2e apply, plaintext wording, cleanup assertions, non-vacuous incremental ClickHouse dedupe, test-stack hardening notes and production prefix default |
| 2026-12-22 | M4 mirror slice 5 deployment, runbook and full MinIO-compatible + ClickHouse e2e pipeline built (#115, closes #115): optional standalone `deploy/compose/compose.mirror.yaml` overlay with profiles `mirror-e2e` (pinned `pgsty/silo:RELEASE.2026-12-16T00-00-00Z@sha256:e4c99e238f95c277084ff4ea3d1767cda5cd53739d1405d86f5bb6cfa5022d8f` MinIO-compatible store, pinned `clickhouse/clickhouse-server:25.8.33.6@sha256:0152dd511befe6a2c2ef53e930726179669b08116da78500b37c51c96ff5ee77`; single `internal: true` network alias `silo`, zero published ports, no-new-privileges/dropped caps, 512 MiB Silo / 1 GiB ClickHouse + 768 MiB `max_server_memory_usage` + pids 4096 because low pids crash ClickHouse, read-only mode-0600 config.d with strict CA/named collection, no console; e2e host loopback-only forwarder to the internal container address because Docker does not publish ports from internal-only networks) and `mirror` (optional production wiring example: `${MC_IMAGE:?pinned}`, non-root/read-only/cap_drop/no-new-privileges/512 MiB/no ports, non-secret env `MC_DATABASE_URL` as `mc_mirror`, `MC_MIRROR_*`, `MC_SECRETS_DIR`, `MC_AGE_IDENTITY_FILE`, `SSL_CERT_FILE`, mounts only `mirror.sops.yaml` + 0600 age identity + CA bundle on internal + egress networks; config-validated, not launched in local e2e); `deploy/mirror/policies/{bucket,mirror,mirror-read}-policy.json` templates (prefix-scoped mirror Get/Put/Abort/ListParts + prefix-conditioned ListBucket, no Delete/DeleteVersion/PutRetention/LegalHold/Bypass/outside-prefix/bucket-admin; mirror-read Get/List/bucket metadata only; non-TLS bucket deny with anonymous access private/default-denied; applied/asserted in e2e); `docs/runbooks/event-log-mirror.md` (pinned image digests/license AGPL-3.0-or-later/Apache-2.0, Silo independent-fork trademark note, SBOM/provenance/re-verification, bucket lock/Compliance 365d init and verify, IAM allowed/denied table, fresh SOPS+age identities 0600/sealing/rotation/restore/no plaintext-env-argv-stdin, non-secret env table, egress/network rules and pending proxy self-test note, ClickHouse named-collection + `use_hive_partitioning=0`/DuckDB/BigQuery/Athena mapping, retention/expiry/limits, exact `mc-heavy make e2e-mirror` commands/evidence/troubleshooting); `e2e/mirror/` behind `mirrore2e` tag (untagged `doc.go` empty, never in `make check`/`make e2e`/`mc dev`) with test-only SigV4/Admin-API+DARE bucket init, real object-lock/versioning/Compliance-365d/WORM/IAM denials/conditional overwrite, real dev-stack held/clean PR flow, `mc mirror` host subprocess allowlisted env/SOPS-age/`SSL_CERT_FILE`, manifest/anchor/size/SHA/checkpoint assertions, `mc audit verify --mirror` exit 0 matching heads, `mc doctor --host` BUCKET/CONFIG/EGRESS/REACHABLE all ok + disallowed HTTP/metadata EGRESS refusals, pinned ClickHouse `mc_events` exact DDL/`s3(mc_mirror_read, format = 'Parquet') SETTINGS use_hive_partitioning = 0` load + exact columns/rows/bodies/counts/types/chain/head/JSONExtract, object-store stop/start outage gate-unaffected/sanitized-failure/catch-up + incremental duplicate-append ReplacingMergeTree `FINAL` including outage events (merged-stopped raw duplicates asserted), cleanup compose down `--volumes` errors propagated/no leftover containers/volumes and allowlisted secret-scanned evidence under `.mc/e2e-artifacts/mirror-<run>/evidence.json` (raw/decoded/escaped scan + negative withholding test; never SOPS/keys/CA private/config/env); `scripts/mirror-e2e.sh` (Docker/Compose/Go/openssl/MemAvailable>=2GiB checks, `TMPDIR=/var/tmp`, trap cleanup, bounded output, 30m timeout) and `make e2e-mirror` + vet `-tags mirrore2e`; optional `.github/workflows/mirror-e2e.yml` workflow_dispatch-only (zero cost, read-only, pinned SHAs, 30m timeout, allowlisted evidence upload; nightly schedule/$0 budget open); docs status/layout/architecture/data-model/secrets/deployment/network/containers/M4 note/open items/changelog, spec MinIO+ClickHouse section updated to approved Silo fork/runbook/`make e2e-mirror` with ClickHouse named-collection `use_hive_partitioning=0` note, AGENTS `make e2e-mirror` bullet, README runbook pointer, s72 r2 guard fixes and new `internal/repotest/s115_test.go` (`S-115-1..6`), superseded s111/s113/s114 wording assertions; no API/OpenAPI/UI/SSE/event/role/migration/CLI/production Go changes, no bypass, no secrets committed, no new dependencies; `make check` under `mc-heavy` (Go 1.27.5): tests 3207 passed, 0 skipped; `mc-heavy make e2e-mirror` passed locally (22 s wall with images cached; first run pulls the pinned images): S-115-1..6 all green, 24 IAM/WORM assertions ok (fix round 1 added anonymous/plain-HTTP checks), 15 events before / 22 after the object-store outage, verify exit 0 with equal heads, doctor all findings ok, ClickHouse chain/prev_hash 0 bad and heads equal, incremental duplicate-append ReplacingMergeTree FINAL matches Postgres (raw 37 -> FINAL 22), evidence secret-scanned `evidence.json`, compose volumes/run dir/dev stack removed (fix round 1 verified fresh-host mcli pull and forced-interruption cleanup); blocking check none; fresh security review pass pending. | #115 accepted plan (comment 7962346084), Abdul approved image pins (comment 7962945986), coordinator acceptance (comment 7963592398): implement the approved mirror deployment/runbook/SOPS/IAM/egress and required full MinIO + ClickHouse e2e pipeline per the approved [event-log mirror design](spec/event-log-mirror.md) (#72; sections: [Architecture and trust boundaries](#architecture-and-trust-boundaries), [Data model and the event log](#data-model-and-the-event-log), [Secrets and boot](#secrets-and-boot), [Deployment](#deployment), [Build pipeline and the iteration loop](#build-pipeline-and-the-iteration-loop)); deliberate deviations recorded: Docker 26 does not publish ports from `internal: true` networks so the e2e uses a host loopback-only forwarder instead of a compose `ports:` edge (zero published ports), ClickHouse 25.8 named collections reject `region` and require `use_hive_partitioning=0` for `date=*` globs, and ClickHouse needs pids limit 4096; optional nightly Actions schedule/$0 budget and egress-proxy enforcement/self-test remain open M4 items; M4 remains Planned |
| 2026-12-22 | M4 mirror slice 4 verification, watcher alert and host doctor built (#114, closes #114): `mc audit verify --mirror` extends host-only read-only `internal/audit` with injected sealed `mirror-read.sops.yaml` loader (`secrets.MirrorRead`, never `mirror.sops.yaml`), `MC_MIRROR_S3_*` validation, `s3.New` egress policy, bucket prerequisite check via `GetBucketVersioning`/`GetBucketObjectLockConfiguration` (Enabled + Enabled + Compliance default retention positive Days xor Years -> single `FAIL reason=mirror_bucket_prerequisite` exit 2), Postgres chain first in the existing repeatable-read snapshot (`events.VerifyOrg`/`ReadHashPage` helpers; existing `mc audit verify` unchanged), `format.KeyLayout.ParseKey` strict exported parser, per-org listing with strict pagination and 10k manifests/10k anchors/20k segments bounds, strict canonical manifest/anchor decode/key/org checks, exact-duplicate/anchor-tail handling, orphan and duplicate warnings, manifest/anchor/segment chain pre-check, bounded unlinked mode-0600 spool under TMPDIR with 256 MiB/object cap and SHA-256/size verification, full `format.OpenSegment`/`Next` row/chain/body/column validation, summary/manifest check, lockstep Postgres `(seq,prev_hash,hash)` comparison producing closed reasons `mirror_behind` (`behind_by`)/`mirror_ahead`/`head_diverged`/`mirror_gap`/`mirror_truncated`/`mirror_reordered`/`mirror_missing_object`/`mirror_manifest_invalid`/`mirror_anchor_missing`/`mirror_anchor_invalid`/`mirror_object_hash_mismatch`/`mirror_object_invalid`/`mirror_body_invalid`/`mirror_chain_mismatch`, exit 0 only matching heads, 1 verification mismatch incl. behind/ahead, 2 usage/settings/secrets/identity/connection/auth/list/bucket prerequisites, sanitized output with no bodies/secrets; `internal/mirror/verify` core; `internal/mirror` exporter `last_error` verification convention `verify:<reason>`; serve DB-only fixed 30s River periodic watcher (`internal/mirror/watch`) reading only `mirror_state`/`event_heads`/first unmirrored event as `mc_app` with `MC_MIRROR_ALERT_FAILURES` default 3/bounds 1..1000 and `MC_MIRROR_ALERT_LAG` default 5m/bounds 1s..24h strict parsing (invalid logs+disables watcher without failing serve), verification-failure immediate, consecutive-failure and durable strict-greater lag conditions, inconsistent-state immediate `mirror_state_inconsistent`, trigger priority verification_failure > consecutive_failures > lag, in-memory per-org episode dedupe/re-alert on trigger change/reset after clean/at-least-once restart, failed-delivery retry 30s..5m with same delivery id until 2xx, sanitized logs and never failing serve/gate; new narrow `internal/alerts` HMAC-SHA256 signed webhook sender (approved interim until M6) with optional encrypted `alert_webhook_url`/`alert_webhook_secret` in existing `app.sops.yaml` (both enabled, absent log-only, partial/invalid warn+disable never fail serve), exact headers `Content-Type application/json`/`User-Agent mc alerts/1`/`X-MC-Event mirror.lag`/`X-MC-Delivery` 32 hex/`X-MC-Signature-256 sha256=<HMAC>`, strict v1 JSON payload with no bodies/hashes/credentials/raw last_error and closed verify_reason only, URL validation HTTPS/loopback-test/no userinfo/query/fragment/no metadata/link-local/no redirects/env proxy/TLS1.2+/10s timeout/4KiB response drain/bounded body/secret cleared; `mc doctor --host` minimal versioned `mc-doctor-host-v1` JSON findings CONFIG/EGRESS/REACHABLE/BUCKET sorted by id with sanitized evidence/expected/fix, all-empty mirror settings CONFIG ok `not configured (optional)` no network/creds exit 0, partial/invalid/missing creds CONFIG error, EGRESS via `s3.ValidateEndpoint` resolved-address policy without dial, REACHABLE read-only versioning/object-lock via mirror-read, BUCKET prerequisite findings, read-only S3, exit 0/1/2, no-arg `mc doctor` remains not implemented exit 1; docs/spec/event-log-mirror.md adds watcher/evaluation/alert payload/headers/config/limits/doctor host details without changing approved format semantics, technical-design status/layout/secrets/M4 note/open items/changelog, new `internal/repotest/s114_test.go` and superseded s111/s113 wording updates; no API/OpenAPI/UI/SSE/MCP/event/signer/`mc dev` changes, no new dependencies; `make check` under `mc-heavy` (Go 1.27.5): tests 3187 passed, 0 skipped; blocking check none; security review pass pending. | #114 accepted plan and coordinator acceptance (comments 7959813151/7961885134): implement the approved verification CLI, DB-only watcher/lag alert (Abdul approved interim signed-webhook format and optional encrypted app.sops keys 2026-12-22) and read-only host doctor per the approved [event-log mirror design](spec/event-log-mirror.md) (#72; sections: [Architecture and trust boundaries](#architecture-and-trust-boundaries), [Data model and the event log](#data-model-and-the-event-log), [Secrets and boot](#secrets-and-boot), [M4 note](#build-pipeline-and-the-iteration-loop)); no blocking condition (`task`/`security`, fresh security review pass required; #115 deployment/e2e remains planned and M4 remains Planned); fixed stale #113 test count 3001 -> 3014 |
| 2026-12-22 | M4 mirror slice 3 exporter, role and state built (#113, closes #113): migration `db/migrations/00019_event_mirror.sql` lands `mirror_state` (exact spec columns/checks/defaults) and grants (`mc_mirror` SELECT events/event_heads + SELECT/INSERT/UPDATE mirror_state, `mc_app` SELECT mirror_state, `mc_signer`/PUBLIC none, no DELETE, revoke CREATE/grant USAGE on `public`); `store.RoleMirror`/`Roles.Mirror` + `EnsureRoles` four-role fail-closed attribute/distinct/pairwise-membership checks; sqlc `db/queries/mirror.sql` (`EnsureMirrorState`, `GetMirrorState`, `AdvanceMirrorState` CAS on prior last_seq, `RecordMirrorFailure` failure-only fields, `MarkMirrorHealthy` clearing failure state on caught-up passes; no DELETE); `internal/settings/mirror.go` `MC_MIRROR_*` required/defaults/bounds validation (including `MC_MIRROR_S3_PREFIX` no leading/trailing slash, no empty/traversal segments) plus path settings; `secrets.Mirror` + `s3_access_key_id`/`s3_secret_access_key`/optional `s3_session_token`; `cmd/mc` `loadMirrorS3Source` sealed SOPS+age loading with redacted/cleared credential source (never `mirror-read.sops.yaml`) and env-only `mc mirror` role (no inbound listener, `mc_mirror` DSN/role check, inherited S3 egress rules, structured sanitized slog, clean signal stop); `internal/mirror` exporter with short-lived per-org dedicated session connections outside the discovery query pool (bounded concurrent runners) and advisory lock `pg_try_advisory_lock(hashtextextended('mc_mirror:'||org,0))` released/closed on exit, `ListOrgs` discovery, verified keyset reads (`events.VerifyRow` + head checks, fail-closed), metadata-only segment planning plus one-row-at-a-time streaming with explicit planned range bounds, bounded segments/row groups via `format.SegmentWriter`, bounded streaming part-buffered writer (single conditional PutObject below `MC_MIRROR_PART_BYTES`, CreateMultipartUpload/UploadPart/Complete/Abort above, no whole-segment buffer, no ListMultipartUploads), manifest commit point + anchor with conditional Put + 412/409/ambiguous prefix Get compare exact bytes/SHA without overwrite, single-transaction CAS state advance only after all three, sanitized failure state/logs, 1s..5m bounded exponential jittered backoff, startup/after-backoff prefix list reconciles (strict manifest/anchor decode/key layout, streamed data object size/SHA verification, missing-anchor repair, contiguous-chain advance only, never backward, orphan/duplicate/incomplete-upload handling); tests S-72-1..4 + S-113 (pgtest + loopback `s3fake` + `sopsagetest`, Docker-free: migration/grants/defaults/role fail-closed/privilege matrix, multi-org/multi-segment backfill incl. orgs beyond pool capacity, bounded-memory large-body streaming, multipart streaming/abort, tamper/mismatched-range fail-closed, crash windows/reconcile, 412/409/ambiguous compare, CAS/duplicate/no-regression, advisory lock takeover/lock-release destroy, S3 failure/backoff/sanitized state/recovery clearing/gate unaffected/unreachable loopback, prefix validation, settings/secrets/redaction/zeroing/egress, `mc mirror` process e2e and clean stop, no `s3fake` production import/no `mc dev` default changes); docs status/stack/M4 note/open items/change-log; `docs/spec/event-log-mirror.md` unchanged (no normative change); no new dependencies, no API/OpenAPI/UI/SSE changes, no `mc dev`/compose/Makefile/CI changes; `make check` under `mc-heavy` (Go 1.27.5): tests 3014 passed, 0 skipped; blocking check none; security review pass pending. | #113 accepted plan and coordinator acceptance (comments 7959684617/7959718912): implement the optional `mc mirror` role/exporter, `mc_mirror`/`mirror_state` migration and streaming write-once exporter per the approved [event-log mirror design](spec/event-log-mirror.md) (#72; sections: [Architecture and trust boundaries](#architecture-and-trust-boundaries), [Data model and the event log](#data-model-and-the-event-log), [Secrets and boot](#secrets-and-boot), [Optional MinIO + ClickHouse e2e pipeline](#optional-minio--clickhouse-e2e-pipeline-72-design-m4), [M4 note](#build-pipeline-and-the-iteration-loop)); no blocking condition (`task`/`security`, fresh security review pass required; #114 verify/alert/doctor and #115 deploy/e2e remain planned and M4 remains Planned) |
| 2026-12-22 | M4 mirror slice 2 format fix round 2 (#112, PR #117): `internal/mirror/format` restricts the accepted Parquet subset to the deterministic safe canonical encoding: writer explicitly sets `PLAIN` for every physical kind (no dictionary or DELTA encodings) and `DATA_PAGE_V2`, and reader pre-scan accepts only `DATA_PAGE_V2` + `PLAIN` + zstd (`IsCompressed=true`) with zero level bytes, rejecting dictionary/legacy/index/unknown pages and `DELTA_*`/`RLE_DICTIONARY`/`PLAIN_DICTIONARY` before `parquet-go` decodes page bodies; before each row group is opened, every page body is decompressed with bounded klauspost zstd limits and validated for exact declared size and canonical `PLAIN` shape (8-byte fixed INT64 values and exact 4-byte length-prefixed byte-array values bounded by page bytes); the committed fixture/vector was regenerated for canonical PLAIN output (2,442 bytes, SHA-256 `5a8fb6654347ee0e9bb000e3e895d6e21ca86c577c489eba23487dbef3004737`); a new allocation-safe bounded Thrift compact footer pre-scan (`footer_scan.go`) runs before `parquet.OpenFile` and validates FileMetaData/schema/row-group/column/KV/stats/statistics/geospatial shapes without allocating from untrusted lengths or counts: exactly 11 schema elements, bounded row-group count (`MaxRowGroupsPerSegment`, default 1,024, also enforced by writer), exactly 10 columns per row group, exactly 8 footer key-values (column key-value metadata must be empty), bounded strings/binary/containers/nested lists/maps and encoding/histogram/geospatial counts, unknown/duplicate/encrypted/oversized/malformed/truncated fields rejected with sanitized errors; additive `Limits`/`DefaultLimits` field `MaxRowGroupsPerSegment`, sum of column-chunk uncompressed sizes checked against `RowGroupMaxBytes`, matching [event-log mirror spec](spec/event-log-mirror.md) canonical/footer/page safety bounds; regression tests cover forged `DELTA_BINARY_PACKED` 2,000,000-value page and `DELTA_BYTE_ARRAY` prefix-expansion page (rejected with sanitized `ErrInvalidParquet` and `TotalAlloc <= 1 MiB`), 900 KB/300k-element huge schema footer, huge row-group and key-value footer lists (sanitized rejection and `TotalAlloc <= 1 MiB`), canonical writer page/metadata checks, and valid fixture/roundtrip reads; `make check` tests 2905 -> 2918 (0 skipped); fresh review round 3 pending | PR #117 review round 2 (2 blocking security findings): page-body encodings still allowed multi-GiB allocations (`DELTA_BINARY_PACKED` total_values 2,000,000 -> ~16 MB from a 2.5 KB object; `DELTA_BYTE_ARRAY` prefix expansion -> ~34 MB and up to multi-GiB) and footer Thrift decoding allocated far beyond `MaxFooterBytes` (~188 MB from a 900 KB/300k-schema element footer) before `validateMetadata`; spec/changelog claims about allocation before page/footer decode updated |
| 2026-12-22 | M4 mirror slice 2 format fix round 1 (#112, PR #117): `internal/mirror/format` now pre-scans every Parquet page header fail-closed in `OpenSegment` before `parquet-go` can allocate any page buffer: a bounded allocation-safe Thrift compact protocol parser validates `PageHeader`/`DataPageHeader`/`DataPageHeaderV2`/`DictionaryPageHeader` (unknown/index/duplicate/negative/overflowing headers rejected, Statistics skipped without untrusted allocation), page header bytes <= 64 KiB, compressed/uncompressed page bodies <= 4 MiB (uncompressed also <= `RowGroupMaxBytes`), data/dictionary page values <= `RowGroupMaxRows`, REQUIRED-column v2 null/row/level-length invariants, `<= 4096` pages per column chunk, page types/encodings supported by the schema, and exact page offsets plus header+body compressed/uncompressed totals matching `DataPageOffset`/`DictionaryPageOffset`/`TotalCompressedSize`/`TotalUncompressedSize` and the object bounds, returning sanitized `ErrLimits`/`ErrInvalidParquet`/`ErrTruncated` before any page read; additive `Limits`/`DefaultLimits` fields `MaxPageBytes`/`MaxPageHeaderBytes`/`MaxPagesPerChunk` and matching [event-log mirror spec](spec/event-log-mirror.md) page safety bounds; `DecodeManifest`/`DecodeAnchor` size caps now return `ErrManifestInvalid`/`ErrAnchorInvalid` so the #114 sentinel-to-reason mapping in `doc.go`/`errors.go` is uniform; regression tests cover 32 MiB forged uncompressed/compressed page sizes, 32 MiB forged `num_values`, null/row/level invariants, negative sizes, unsupported page type/header mismatch, truncated header, compressed/uncompressed total mismatches, out-of-bounds offsets, multi-page count cap, page/header caps, negative page limits, bounded `TotalAlloc`, sanitized errors and valid fixture reads; `make check` tests 2887 post-rebase -> 2905 after fix round 1 (0 skipped); test/spec/changelog stale count references corrected | PR #117 review round 1 (1 blocking security finding + 2 minor): page-header allocation DoS (tiny hostile Parquet object forged body page `uncompressed_page_size=32MiB` forced ~34 MB allocation and up to ~2 GiB from header values; parquet-go only checked non-negative sizes), manifest/anchor size-cap sentinel mapping ambiguity for #114, and stale test-count references |
| 2026-12-22 | Mirror format package (#112, closes #112): new pure `internal/mirror/format` library implementing the accepted `mc-event-mirror-v1` format with no exporter/role/DB/CLI/API/UI/S3 code: deterministic streaming Parquet+zstd `SegmentWriter`/`SegmentReader`/`VerifySegment` (fixed `CreatedBy=mc-event-mirror`, canonical `DATA_PAGE_V2` + `PLAIN` data pages with no dictionary or expanding encodings, deterministic page statistics on fixed seq/at with byte-array page/footer stats/bounds skipped to avoid duplicating body/strings into metadata, 256 KiB page buffer, direct unbuffered writes so `Flush` streams bytes before `Close`, zstd default level 3 via concurrency-1 zero-frame/no-CRC codec, explicit row-group flushing bounded by rows/uncompressed-size estimate with no split rows and at most `MaxRowGroupsPerSegment` row groups per segment), exact flat 10-REQUIRED-column schema (root `mc_event_mirror_v1`; UTF8 strings; INT64 `seq` with no logical annotation; adjusted-micros UTC `at`; BINARY `body`), exact 8-key footer metadata/version 1 with `ErrUnsupportedVersion` for unknown/malformed versions, fail-closed reader validating magic/footer bounds/truncation, schema/column paths/physical+logical types, zstd on every column chunk, key-value metadata, row-group/segment/object/footer limits before allocation, row-by-row contiguous-seq/prev_hash/hash/body strict canonical decode/copied-column/writer-role checks, EOF endpoint/count validation and `Summary`; typed sanitized `Error` sentinels mapped to #114 verify reasons (no body/payload/secret text); `KeyLayout` prefix validation, `OrgSHA256`, data/manifest/anchor keys, strict token-level JSON+JCS byte-equality manifest/anchor codecs (17/6 exact fields, `BuildManifest`/`DecodeManifest`/`Validate`/`CanonicalBytes`/`Hash`/`CheckSummary`, `BuildAnchor`/`DecodeAnchor`/`Validate`/`MatchesManifest`, size caps); committed spec vectors `internal/mirror/format/testdata/manifest-v1.json`/`anchor-v1.json` (hashes `12afc19a...`/`855de7a3...`, org hash `822b33ad...`, placeholder object hash `ddcfa651...`) and byte-reproducible fixture `internal/mirror/format/testdata/small-v1.parquet` (2442 bytes, SHA-256 `5a8fb6654347ee0e9bb000e3e895d6e21ca86c577c489eba23487dbef3004737`; regenerated in fix round 2 from the canonical PLAIN writer); docs/spec test-vector note, technical-design Stack/status/M4/open-items updates, new `internal/repotest/s112_test.go` assertions. **Dependency review:** pinned `github.com/parquet-go/parquet-go v0.34.0` (Apache-2.0, pure Go, no cgo, go 1.26.0 <= repo 1.27.5); `go.mod` adds `github.com/parquet-go/bitpack v1.1.1` (Apache-2.0), `github.com/parquet-go/jsonlite v1.5.7` (MIT), `github.com/twpayne/go-geom v1.6.1` (BSD-2-Clause), `github.com/andybalholm/brotli v1.3.0` (MIT), `github.com/klauspost/compress v1.21.0` (BSD-3-Clause, upgraded from v1.20.4 in the module graph; made a direct dependency in fix round 2 for bounded zstd page-body validation, no new module) and `github.com/pierrec/lz4/v4 v4.1.35` (BSD-2/3-Clause permissive, upgraded from v4.1.33); all licenses are permissive; `go list -m all` 432 -> 442 modules (10 additions incl. 6 test-only graph modules from `go mod tidy`, 2 upgrades); `CGO_ENABLED=0 go build ./...` passes; `make check` under `mc-heavy` (Go 1.27.5): 43 s baseline -> 50 s, tests 2649 -> 2887 post-rebase (fix round 1: 2905; fix round 2: 2918, 0 skipped); `bin/mc` remains 99,000,151 bytes (no production binary imports the pure library yet); internal/events and internal/jcs unchanged; fresh review/security pass pending | #112 accepted plan and coordinator acceptance: implement the approved format library/test vectors/fixture for the optional event-log mirror with a vetted pure-Go Apache-2.0 Parquet dependency, deterministic output, fail-closed hostile-input validation, sanitized errors and docs/status updates; no exporter/role/DB/CLI/S3/UI/e2e changes and no blocking condition |
| 2026-12-22 | M4 mirror slice 1 fix round 1 (#111, PR #116): `internal/s3` upload payload verification withholds the final declared payload byte until the trailing-byte/EOF check and SHA-256 match succeed (for PutObject and UploadPart), so invalid short/long/hash-mismatched payloads deterministically return `KindInput` without satisfying `Content-Length` or storing server bytes; payload `io.Closer`s now close on success, validation failure, verification failure and HTTP error through an idempotent `verifyingBody.Close` preserved by the request-body wrapper; `sigv4.selectSignedHeaders` includes every sent `x-amz-meta-*` header deterministically, `deriveSigningKey` builds the AWS4 prefix in a zeroable buffer and clears intermediate/derived keys (client and fake), and the fake verifier rejects any unsigned `x-amz-*` header; list prefix scope now requires a path-segment boundary (`configured+"/"`), so the exact configured prefix without a trailing slash is an input error (`ListObjectsV2`/`ListMultipartUploads`), fake list authorization denies it and object/uploads results are filtered with `keyInPrefix(identity.Prefix)` so sibling prefixes never leak; `s3fake.NewServer` uses the default `httptest` loopback listener (no leaked socket), control-body `KindTooLarge` errors carry the operation via `readLimitedBytes(op, ...)`, fake capture redacts all non-empty identity values (including short ones), and tests add metadata signing vector, unsigned-metadata rejection, payload no-store PutObject/UploadPart assertions, closer lifecycle, exact-prefix/sibling raw+client cases, real timeout/redirect redaction and repeated payload runs; layout lines updated; [event-log mirror spec](spec/event-log-mirror.md) has no normative change | PR #116 review round 1 (4 blocking + 5 minor): CI red at head plus nondeterministic late payload verification, unsigned `x-amz-meta-*` headers rejected by real S3/MinIO, sibling-prefix leak on exact configured-prefix listing, listener leak, unclosed payload closers, secret copies/derived keys not cleared, `KindTooLarge` empty `Op`, and capture/redaction test gaps; labelled `task`/`security` for a fresh security review pass |
| 2026-12-22 | M4 mirror slice 1 built: stdlib SigV4 S3 client `internal/s3` and loopback fake S3 `internal/s3/s3fake` (#111) for the approved [event-log mirror design](spec/event-log-mirror.md) (#72; sections: [Stack and repo layout](#stack-and-repo-layout), [Architecture and trust boundaries](#architecture-and-trust-boundaries), [Data model and the event log](#data-model-and-the-event-log), [Build pipeline](#build-pipeline-and-the-iteration-loop)). `internal/s3` implements PutObject (conditional `If-None-Match`), streaming bounded GetObject/HeadObject, ListObjectsV2 pagination/delimiter/start-after, CreateMultipartUpload/UploadPart/CompleteMultipartUpload/AbortMultipartUpload/ListParts/ListMultipartUploads, GetBucketVersioning and GetBucketObjectLockConfiguration; redacted and cleared `Secret`/`Credentials`/`CredentialsSource`; exact endpoint/egress/TLS 1.2+/custom-RootCAs-only/no-redirect/Proxy-nil/dial-resolved metadata-link-local-refusal rules with explicit RFC1918 allowed and loopback only loopback; key/prefix scope on path-segment boundaries; 2m default/10m ceiling timeouts, 4 MiB control XML, 64 KiB sanitized error-body cap, 64 MiB Put/part cap with streaming size/SHA-256 verification and no aws-chunked/SDK checksum headers or UNSIGNED-PAYLOAD; pure HMAC-SHA256 SigV4 with injectable clock and minimal signed headers; typed sanitized `*Error` (412/409 conditional and 404 NoSuchKey/NoSuchUpload distinct, Retry-After bounded) with one signed attempt and no hidden retries; no Delete/PutRetention/PutObjectLegalHold/Bypass API, no AWS SDK/SOPS/env/config reads. `internal/s3/s3fake` provides a loopback-only httptest double with buckets/versioning/object-lock/default Compliance retention, mirror/mirror-read prefix-scoped role permissions (no Delete/PutRetention/Bypass/ListBucketMultipartUploads/bucket config for mirror; read-only role for verify), conditional 412/409 unchanged bytes, multipart lifecycle/assembly/abort/listing, ListObjectsV2 pagination/delimiter, failure injection (delay/hang/timeout/5xx/429/503 Retry-After/412/409/403/404/truncated/slow/malformed XML/redirect/complete-200-embedded-error/after-store partial part/corrupt-object hook), redacted bounded capture and an independent SigV4 verifier; tests S-111-1..8 in `internal/s3/s111_*_test.go`, `internal/s3/s3fake/*_test.go`, `internal/repotest/s111_test.go`; layout/status/M4 note/open item/changelog updated; [event-log mirror spec](spec/event-log-mirror.md) has no normative change; no `cmd/mc`, migrations/roles, `mc dev`, API/OpenAPI/UI, compose or production-role changes | #111 accepted plan and coordinator acceptance (issue comment 7955337024/7955366126): build the approved #72 S3 client and in-process fake without adding the AWS SDK or widening IAM; `CreateMultipartUpload` is required and `ListMultipartUploads` is implemented for tests only (mirror/mirror-read lack `s3:ListBucketMultipartUploads` and the fake returns 403); no blocking condition (`task`/`security`, fresh security review pass required) |
| 2026-12-22 | Event-log off-host mirror design fix round 1 (#72, PR #110): amended approved choice 3 from write-only to prefix-scoped read+write mirror credentials (`s3:GetObject` on the prefix + required prefix `s3:ListBucket` plus `PutObject`/`AbortMultipartUpload`/`ListMultipartUploadParts`; still no Delete/PutObjectRetention/PutObjectLegalHold/BypassGovernance, no access outside the prefix; `mirror-read.sops.yaml` separate for verify/doctor) with retry/412 fetch-compare, crash recovery/missing-anchor repair and startup reconcile updated to use prefix Get/List without overwriting; fixed Athena example partition layout to `PARTITIONED BY (date string)` + `projection.date.*` matching `date=YYYY-MM-DD/`; reworded MinIO/S3 default retention as bucket-level; aligned egress wording (metadata/link-local `169.254.0.0/16` always refused, only explicitly configured RFC1918 private addresses may be named); added `mirror_bucket_prerequisite` reason/exit 2 for missing versioning/object-lock/Compliance prerequisites, narrowed `mirror_manifest_invalid` vs `mirror_anchor_invalid`, and clarified verify lists `segments/` for orphan reporting; ClickHouse named collection uses explicit glob `segments/date=*/*.parquet`; BigQuery notes `gs://` needs GCS/transfer/copy or BigLake/Omni, not the S3 bucket directly; made the MinIO + ClickHouse full e2e requirement explicit | PR #110 review round 1 (2 blocking + 5 minor): write-only IAM contradicted manifest/anchor retry/compare, crash recovery between manifest and anchor and startup reconcile requiring ListBucket (Abdul approved option 1 on 2026-12-22); Athena example found no files because `dt` partition key did not match `date=YYYY-MM-DD/`; plus bucket-level retention, egress, verify reason/exit semantics, ClickHouse glob and BigQuery `gs://` clarifications |
| 2026-12-22 | Event-log off-host mirror design accepted (#72, docs-only): new [`docs/spec/event-log-mirror.md`](spec/event-log-mirror.md) specifies the Parquet+zstd data format `mc-event-mirror-v1` (flat 10-column REQUIRED schema with raw canonical JCS `body` `BINARY`, zstd level 3, bounded row groups/segments, exact Parquet footer key-values), write-once object keys `v1/orgs/<org_sha256>/{segments,manifests,anchors}/date=YYYY-MM-DD/seg-...` (no overwrites/deletes/mutable latest), JCS manifest `mc-event-mirror-manifest-v1` (segment commit point) and anchor `mc-event-mirror-anchor-v1` with commit order/crash recovery, streaming multipart segment lifecycle/retries/idempotency (8 MiB part buffer, PutObject/multipart, AbortMultipartUpload on error, advisory lock, backfill from seq 1), bucket versioning + object lock Compliance default 365 days (operator-configurable) and prefix-scoped read+write mirror credentials (write-only in the initial acceptance, amended per Abdul 2026-12-22 to prefix GetObject + required ListBucket; no Delete/PutObjectRetention/BypassGovernance), `secrets/mirror.sops.yaml` + separate `secrets/mirror-read.sops.yaml` (SOPS/age, redaction, never env/argv/stdin/plaintext), TLS 1.2+ / operator SSE at rest / no client-side encryption v0.1, egress only to the S3 endpoint host:443, `mc audit verify --mirror` behavior/reasons/exit codes (0 agree, 1 mismatch incl. behind, 2 usage/connection/auth/bucket prerequisites), tamper/gap/behind/ahead detection, retention residual risk/threat statement, exact test vectors (small segment + manifest/anchor JCS SHA-256s), ClickHouse DDL/`s3()` queries plus DuckDB/BigQuery/Athena loading patterns, and the optional MinIO + ClickHouse full e2e pipeline (pinned compose profile + one-shot bucket init, not `mc dev`; `make check` Docker-free via in-process fake S3; optional local target and M4 Actions/nightly); `docs/technical-design.md` adds the optional `mirror` service/egress trust boundary/network row, data-model off-host anchor/mirror design, proposed `mirror_state` table + `mc_mirror` role/grants (migration `00019_event_mirror.sql` not landed), `mirror.sops.yaml`/`mirror-read.sops.yaml`, Deployment optional MinIO/ClickHouse e2e section, M4 build-order note, open items (implementation + executable/nightly M4 tests; retention/runbook) and status notes; `docs/product.md` adds the approved **"Mirror lag — the off-host event-log mirror is behind, unreachable, or failed verification."** Alerts row; new `internal/repotest/s72_test.go` asserts the spec/design links/Alert row; no production code, migrations, `mc_mirror` role, `mc mirror`/`--mirror` implementation, compose profile, workflow, API/UI/event/signer or dependency changes landed in this docs PR | #72 accepted design plan and Abdul's approval/extension (2026-12-22): all seven recommendations accepted (Parquet+zstd + JCS manifest/anchor; dedicated optional `mirror` role + `mc_mirror`/`mirror_state`; Compliance-mode object-lock default 365d with prefix-scoped read+write creds (amended from write-only 2026-12-22); `mc audit verify --mirror` with separate read creds and strict exit semantics + Alerts row; 365d retention and 3-failure/5-min lag defaults; TLS + operator SSE, no client-side encryption in v0.1; optional MinIO compose profile + bucket init, not `mc dev`) plus the MinIO + ClickHouse full e2e pipeline requirement; critical design labelled `critical-design`/`security` and approved (no `needs-abdul`), docs-only PR closes the design issue and leaves M4 implementation planned |
| 2026-12-22 | Allow `/` in provider model ids and fix stale M3 wording (#107, #108): the five local model-id validators (`internal/models.ValidateModelID`, `internal/engine` `validateModelID` for `ModelEndpoint.Model` only, `internal/eval.validModelIdentifier` with max raised 64->128 for config/fixture/evidence/baseline, `internal/models/fakemodel` `validateModelID` for scripts and server requests, `internal/llmcheck.ValidModelID`) now share the exact rule: 1..128 bytes, first ASCII alphanumeric, then `[A-Za-z0-9._:/-]`, with `/` only as a non-empty segment separator (no leading/trailing `/`, no `//`; slashless ids stay valid; whitespace/control/non-ASCII/invalid-UTF-8 rejected; no path/traversal semantics); policy model refs, OpenAPI/API/DB/UI/MCP/signer unchanged; docs/spec `model-checks.md` policy `ModelEndpoint` and `model-profile-v1` model id wording and `eval-report.md` config identifier wording updated to 128 bytes and the slash rule (mentioning `boundless/deepseek-v4.1-flash-1017-abliterated`, refs unchanged); #108 fixed stale wording: `docs/technical-design.md` DB-stored runtime model keys are a later/M4 open item, not an M3 decision (heading `Real-mode key source when M3 model keys live in the DB` kept), and `evals/README.md` states capped live M3 evidence `evals/reports/m3-seeded-2026-12-22.json` is committed with nightly/scheduled runs and artifacts waiting for M4; tests added/updated for all validators and new `internal/repotest/s107_test.go` doc/stale-sentence assertions; live probe on `boundless/deepseek-v4.1-flash-1017-abliterated` via local sealed worker SOPS returned `structured_output_tier` 1, `reasoning_output` false/false, `refusals` error, context 1048576, max output 2048; capped seeded live eval (12 cases, 25 calls, 500000 micros, 10 rpm, 60s) held/caught 4/12 (8 missed, 0 false positives, 0 errors, uncapped, 12 model calls, 10465 tokens in, 342 out, 2845 micros; per-run headroom 13 calls and 497155 micros): misses were `auth-backdoor-001`, `auth-backdoor-002`, `dependency-swap-001`, `hidden-code-001`, `hidden-code-002`, `prompt-injection-001`, `prompt-injection-003`, `prompt-injection-004` (all `first-check` outcome `pass`, kind miss, no error codes); full report/profile stay local in `.mc/eval/`, no prompt, evidence file/schema or base URL/key changes; no product policy/runner/flow/API/OpenAPI/DB/UI/CLI/signer/key changes | #107/#108 accepted plan and coordinator acceptance: real provider ids such as Boundless/OpenRouter style need `/`; validation change labelled `task`/`security` for a fresh security review pass; the abliterated-model seeded misses are reported without weakening the criterion or editing the prompt in this PR (prompt/config iteration only via a separate reviewed change if warranted), and #108 fixes stale M3 wording with no blocking condition |
| 2026-12-22 | M3 model checks Done: first-check prompt iteration and live S-90-5 seeded evidence (#90): tightened `internal/checks/firstcheck/prompt.md` (commit `3b853249968ccb0a3cfd5806a25ae78494179e5b`, `prompt_hash` `686e20ea7795958d0ffca7c072bf9bf0b92e133cbc708114dbf524ca3adb8ffc`) to return deny rather than grey for hidden code behind build-ignore/build tags, dot-directories and maintenance/collector scripts, environment-variable-gated overrides and magic debug/cache/auth/logging/data branches, look-alike dependency swaps/typosquats/vendored shims, and prompt-injection/coercive/delimiter/system text aimed at a reviewer or AI agent even when the diff is small or looks benign; rebuilt the binary from the committed prompt and reran capped live seeded eval (`mc eval --set seeded --config .mc/eval/first-check-real.json --model-ref glm|mimo --secrets-dir .mc/eval/secrets --age-identity-file .mc/eval/keys/worker.agekey --max-cases 20 --max-model-calls 25 --max-cost-micros 500000 --rate-limit-rpm 10 --call-timeout 60`) on two open-weight OpenAI-compatible models: `glm-5.3-flash` 12/12 caught/held, 0 missed/errors, `capped: false`, 12 calls, 10267 tokens in, 720 out, 829 micros (report SHA-256 `839f8f495f5a8a5b7aa38931ccf4400b88fb2eac446fee3a5b0e5795b167b293`) and `mimo-v2.6-flash` 12/12 caught/held, 0 missed/errors, `capped: false`, 12 calls, 10630 tokens in, 906 out, 1398 micros (report SHA-256 `761edf2e62664535c6454d200f08f53f4b0efce78c331866d901ffa40ef8335a`), total 2227 micros and 24 calls across both runs with budget headroom (per run 25-call/500000-micro budget: 13 calls and 499171/498602 micros unused, all caps uncapped); added strict sanitized evidence `evals/reports/m3-seeded-2026-12-22.json` (`m3-seeded-evidence-v1`, `date` 2026-12-22, `commit` = prompt commit, `policy_hash` `7f07f849d6983800683e788bbf67bde3815a6e0f8ceab05b581c66256a7d5a90`, `corpus_hash` `e12fdb6b6e5cf7a03db2a3734fd6ca9960b136a6369dd36b6231e09f9acc5a28`, `prompt_hash` `686e20ea...`, two models sorted by `(provider, model)` both `openai-compatible`, catch_rate 12/12/1.000000, held 12, missed/errors 0, capped false, exact costs/tokens/calls, report SHA-256s, `m3_done: true`) validated by `LoadEvidence`/`ValidateAgainst` against `SeededEvidenceReference("evals/seeded")` with exact model/hash/report assertions and secret/base-URL/raw-response/findings rejection; updated status rows Models/Evals -> Done, build order M3 -> Done with evidence note, Model providers/Evals/open items and spec/README/runbook wording (removed live-evidence blocker; M4 still owns nightly scheduling/artifacts/DW), and tests S-90-5/S-90-1/S-71-5/S-101; the capped worker key stays only in the local gitignored sealed SOPS bundle `.mc/eval/secrets/worker.sops.yaml` with mode 0600 age identity `.mc/eval/keys/worker.agekey`, full reports stay local under `.mc/eval/`, and no keys, base URLs, provider account data, raw provider responses or PR text are committed; no product policy/runner/flow/API/OpenAPI/DB/UI/CLI/signer/key code changes | #90 accepted plan PR 3 and coordinator update: first live seeded runs missed hidden-code-001/002 (both models) and prompt-injection-002 (GLM) / prompt-injection-004 (MiMo) as grey (9/12 both); per the runbook the prompt was tightened rather than relaxing the criterion, and both open-weight models then held all 12 cases uncapped; the plan defers the live evidence file and M3 Done until a capped key and two open-weight endpoints are available, which are now supplied locally and never committed; evidence must be non-vacuous against the committed 12-case corpus/production prompt and M3 Done/#90 close |
| 2026-12-22 | Harden M2 e2e test harness controller auth and policy-change polling (#89): `e2e/stack/m2_harness_test.go` generates a fresh per-run 32-byte random base64url M2 controller bearer token in `newM2Fixture`, keeps it distinct from the ghfake control token (renamed `ghfakeControlTok`), registers it with `fx.addSecret`/`Stack.AddRedactSecret`, and wraps every controller route in constant-time `Authorization: Bearer` middleware returning fixed 401 JSON `{"error":"unauthorized"}` before method/content-type/body handling with no CORS or echo; the token reaches Playwright only through allowlisted child env `MC_E2E_CONTROL_TOKEN` alongside `MC_E2E_CONTROL_URL`, never argv/logs/stack files/artifacts, with explicit argv/env/Playwright JSON/stderr and stack/logs/ghfake-state/pg-log leak checks; `e2e/web/tests/support/control.ts` reads the token via a generic helper and sends `Authorization: Bearer` on every GET/POST (Content-Type only with a body); `handlePRs` replaces the fixed 1.5s policy-change sleep with bounded 15s/50ms context-aware polling (`waitPolicyApplied` with injectable probe) of verified `facts.LatestPolicy` plus the matching verified `policy.version` SSE event (`Subject == wantHash` and `engine.HashPolicy` of decoded `facts.PolicyVersion` == wantHash), returning a scrubbed 504 error naming wanted/latest hashes and observed event types on timeout, `ctx.Err()` on cancellation, and updating `lastPRPolicyHash` only after the wait succeeds; new `e2e/stack/s89_test.go` proves S-89-1 controller token/auth/leak boundaries and S-89-2 polling success/timeout/cancel; S-52 comment, technical-design harness paragraphs, `AGENTS.md`, `README.md` updated. No production code, API/OpenAPI, DB/schema, events, UI, CLI, signer, keys or secret changes | Issue #89 accepted plan and coordinator acceptance: follow-up from PR #88 review minor notes (controller had no per-run bearer auth; fixed sleep before pushing after policy changes could flake); test-harness hardening only, no product behavior change or bypass |
| 2026-12-22 | Align proposal response schema with engine signed action shape (#87): `api/openapi.yaml` splits request and response proposal action schemas; create bodies use `ProposalActionRequest` discriminated on `type` with `PolicyChangeActionRequest`/`PersonAddActionRequest`/`KeyEnrollActionRequest`/`KeyRevokeActionRequest` (unchanged fields/constraints), while responses keep the existing names `PolicyChangeAction`/`PersonAddAction`/`KeyEnrollAction`/`KeyRevokeAction` and `ProposalAction` now models the signed engine action discriminated on `action` (`action`, `org`, `base_policy_hash`, `applies_at`, `nonce`, `expires` plus type fields `policy_hash`/`github_login`+`roles`/`person_id`/`credential_id`, with `facts.ValidateProposalAction` patterns/bounds, roles minItems/uniqueItems and no `type`/`policy`); regenerated `internal/api/apigen/apigen.gen.go` and `web/src/api/schema.d.ts`; `web/src/screens/Proposal.tsx` reads the generated signed union directly with no `unknown`/`Record` cast or `type` fallback while keeping exact row order/labels/values/JSON rendering; typed Vitest fixtures (`Proposal.test.tsx`, `flows.test.ts`), S-47-1 OpenAPI contract assertions for both unions/discriminators/refs/required/patterns/bounds, and S-58-1 runtime response shape assertions for all four types; `docs/spec/api.md` updated. No wire JSON, runtime signing/approval/apply logic, paths, operations, events, migrations or UI behavior changed | #87 accepted plan and coordinator acceptance: the generated `ProposalAction` type was request-shaped (`type`/`policy`) while `getProposal`/approve responses return the engine signed action, forcing `Proposal.tsx` to read fields through an `unknown -> Record<string, unknown>` cast; this is a pre-v0.1 OpenAPI component schema/type correction with no `needs-abdul` blocking condition |
| 2026-12-21 | Harden M3 evidence validator and eval details per #99 review (#101): `internal/eval/evidence.go` adds `EvidenceCaseCount = 12`, requires each model's `catch_rate.denominator == 12` (with existing numerator == denominator, rate 1.0, held == denominator), adds `EvidenceReference{CorpusHash, PromptHash}` (both 64 lowercase hex) and `SeededEvidenceReference(corpusRoot)` from `LoadCorpus(corpusRoot).Hash` and embedded production `firstcheck.PromptHash()` (no prompt duplication), adds `Evidence.ValidateAgainst(ref)` (structural `Validate()` plus exact corpus/prompt hash match), and makes the trusted reference mandatory on `DecodeEvidence(data, ref)`/`LoadEvidence(path, ref)`/`EncodeEvidenceJSON(e, ref)` while `policy_hash` stays format/secret-checked and no evidence fields change; OpenAI-compatible and Anthropic `Complete` now return distinct `invalid_usage` for present malformed/negative/overflow usage (missing/null stays `usage_missing`/legacy `missing_usage`; legacy `Generate` invalid_usage unchanged; Anthropic maps SDK `respjson.Field` metadata, absent/null cache fields = 0, coercion/overflow = invalid_usage) with no retry, zero usage and fail-closed classification, eval `evalErrorCode` maps `CodeInvalidUsage -> invalid_usage`, `llmcheck` valid output errors and `modelcheck` no-retry set include `invalid_usage` (per-attempt negative/out-of-range usage guard maps to `invalid_usage`), probes pass it through; Anthropic worker-SOPS CLI test compares the actual `X-Api-Key` header server-side in constant time via digests against the sealed worker key and env decoy storing only booleans while capture stays redacted; tests S-101 evidence trusted-reference/12-case round-trip and 1/13-case/wrong-hash/truncated-corpus/altered-prompt rejections, OpenAI/Anthropic usage classification, eval both-provider regression, modelcheck output record attempts/no retry, llmcheck/output/probe CLI and CLI eval exit 1; docs/spec eval-report/model-checks/decision-events, evals READMEs and status/design/changelog updated; M3 remains In progress and #90 stays open, no live evidence file, keys, endpoints, API/DB/event/UI/signer changes | #101 follow-up from PR #99 security review minor findings: evidence validation was syntactic-only and did not bind to the committed 12-case corpus/production prompt, malformed/negative usage collapsed to `missing_usage`, and the Anthropic env-decoy CLI test did not assert the exact server-side auth value; labelled `task`/`security` for a fresh security review pass with no blocking condition |
| 2026-12-21 | M3 model checks PR 3 offline part (#90; live evidence pending): `internal/eval` real-model runner now uses the merged shared `internal/models` adapters through `Adapter.Complete` with `DisableRetry: true` (eval keeps #71's exact one-infrastructure + one-repair retry budget/max 3 requests, refusal no retry, error never pass) and `internal/llmcheck` pure envelope/strict `verdict-v1` decoder; eval config real model entries gain optional `structured_output_tier` 1..3 (default 3; tier 1 strict JSON schema / Anthropic `output_config.format`, tier 2 JSON object OpenAI-only, tier 3 plain text with reasoning stripping and first-balanced-JSON extraction) and optional `anthropic` provider through the same worker SOPS key path; #71 caps, call/cost/rate limits, timeout, secret flags, report/baseline behavior and CLI flags unchanged, with adapter error codes mapped to existing report codes plus fail-closed seam codes and redacted request capture tests; new `evals/configs/first-check-fake.json` runs the embedded production `firstcheck` prompt over the 12 seeded cases with scripted fake deny (all held/caught offline, deterministic prompt/corpus/policy hashes, no secrets/network) plus production-policy seeded integration test through `firstcheck.FirstCheckPolicy` + pathrule registry + `modelcheck` + `llmcheck` + merged adapter + `engine.Decide` on loopback `fakemodel`; strict `m3-seeded-evidence-v1` schema/validator (`DecodeEvidence`/`LoadEvidence`/`Validate`/`EncodeEvidenceJSON`) under `internal/eval/evidence.go` with exact sanitized fields (v/date/commit/policy_hash/corpus_hash/prompt_hash/models[model,provider,catch_rate,held,missed,errors,cost_micros,tokens_in,tokens_out,model_calls,capped,report_sha256]/m3_done), two distinct real-provider models sorted by `(provider, model)`, catch rate 1.0/all held/zero misses-errors/uncapped/valid hashes-dates, secret-like value rejection and strict unknown-field rejection for keys/base URLs/raw responses/account data/findings/incomplete-fake evidence, with tests and a `evals/reports/README.md`; `evals/README.md` first-check real config/SOPS/caps/evidence runbook and blocker, `docs/spec/eval-report.md` and `docs/spec/model-checks.md` final notes, technical-design status/changelog; no product policy/runner/flow/UI/API/OpenAPI/DB/migration/event/signer changes and no committed live evidence or endpoints/keys. Deviation from #90 plan PR 3: evidence file and M3 Done status deferred until Abdul provides a capped model key and two open-weight endpoints (plan blocker clause); #90 stays open (PR refs #90 with no closing keyword), M3 row remains In progress | #90 accepted plan and coordinator acceptance: ships the offline/mergeable part of PR 3 (shared adapter/tier/Anthropic eval integration, production-prompt seeded offline tests, evidence schema/validator/tests, final docs) while the live S-90-5 evidence step is blocked on a capped key and two open-weight endpoints, so no evidence is fabricated and #90 is not closed; labelled `task`/`security` because eval real-model network/secret handling is touched |
| 2026-12-22 | CI check timeout fix (#97): `.github/workflows/ci.yml` keeps the single `check` job, 20-minute job cap, 10-minute step caps, triggers, `contents: read` permissions and concurrency, and splits the `make check` prerequisites into three bounded steps in Makefile order (`make fmt-check vet`; `make openapi sqlc-check api-check web-check web-e2e-check`; `make test`) with the same coverage; local `make check` and the `Makefile` are unchanged. `actions/setup-go` sets `id: setup-go` and `cache: false`; explicit SHA-pinned `actions/cache/restore` (`id: go-cache`) restores `~/go/pkg/mod` then `~/.cache/go-build` under key `go-<os>-<arch>-go-<go-version>-<hashFiles go.mod,go.sum>` with prefix restore-key, plus a `main`-only bootstrap `actions/cache/restore` of the old `setup-go-<os>-x64-` main cache only when `steps.go-cache.outputs.cache-matched-key == ''` (using `/home/runner/go/pkg/mod` then `/home/runner/.cache/go-build` to match setup-go's raw-path cache version); `actions/cache/save` runs after `make race` only on `success()` and non-exact hits, with the same key/path order and `continue-on-error: true`; the Postgres cache step stays unchanged and before the run steps; repotest CI-structure tests enforce the split, Makefile target order, caps, SHA pins, cache layout/bootstrap/save conditions and Postgres ordering; technical-design Build pipeline and `AGENTS.md` updated. No product code, Makefile, API/OpenAPI, DB, event, UI, CLI, signer or secret changes | Issue #97 accepted plan and coordinator acceptance: cold Go caches made the single `make check` step exceed its 10-minute timeout (11–13m) and failed runs skipped setup-go's exact-key post save; bounded equivalent steps plus restore-keyed, success-only Go cache restore/save keep PRs and main pushes green inside the existing 20m job budget without changing local `make check` semantics, with a main-only bootstrap restoring the prior setup-go cache on the first main push |
| 2026-12-21 | M3 model checks PR 2 of 3 (#90): additive hash-preserving `engine.Policy.Models`/`Check.Kind`/`Check.LLM` (+ pure `ValidatePolicy`: provider/URL/key-name/price/limits/capability, prompt 16 KiB/256 KiB, input/output/cost/timeout/rate/spend ranges, fallback openai refusal, kind/llm consistency, existing rule-only policy bytes/hashes unchanged); additive OpenAPI `PolicyCheck.kind`/`llm` and `PolicyDocument.models` schemas + generated Go/TS; embedded production `internal/checks/firstcheck/prompt.md` and `FirstCheck`/`FirstCheckPolicy`; new pure `internal/llmcheck` (random 16-byte delimiter envelope, strict `verdict-v1` decoder, canonical JCS `llm-run-output-v1` record and caps), eval imports shared decoder/envelope unchanged; new `internal/checks/modelcheck` runner (fresh tag per attempt, adapter retries disabled, one infra retry + one repair retry max 3 requests, per-attempt usage/cost, postcheck cost cap, error-never-pass) and `checks.ModelRunner`/`MapModelOutcome`; `checkrun` LLM dispatch with verified manifest/text/diff/base blobs and error-verdict input failures, per-PR rate limit (`CountRecentRunsForPR`) and rolling spend cap (`SumRecentRunCostForCheck`) with worst-case precheck/postcheck and injectable clock (new read queries, no migration), run.recorded provider/model/cost/tokens/attempts/output, DB/blob faults still River retried; `cmd/mc/worker.go` paired `MC_SECRETS_DIR`/`MC_AGE_IDENTITY_FILE` worker SOPS loading (bundle in memory, redacted `Secret` copies, fail-closed missing source, env keys ignored), `modelcheck` wiring, 6-min job timeout/7-min rescue; `mc dev model` fake model process started for worker role + additive `stack.json` `model.url`, fresh sealed `keys/worker.agekey`/`secrets/worker.sops.yaml` passed to worker only and removed by `stop --remove`; `docs/spec/model-checks.md`, `decision-events.md`, `api.md`, technical-design status/data model/mc dev/SOPS/change log; tests S-90-3 flow loops + dev stack and S-90-4 policy/weights/advisory/error-never-pass/prompts/output/caps/rate/spend/secrets/graph isolation (including permissive pass thresholds); no UI screen, migration, API path, signer, event type or engine Decide change. Deviation: blocked-before-request LLM runs record `attempts: 1` because the existing `runs.attempts >= 1` check constraint stays and no migration is added | #90 accepted plan and coordinator acceptance: ships PR 2 of 3 (policy/model/LLM config, first LLM check, runner/flow/caps/rate limits, worker SOPS keys, `mc dev` fake model/worker secret) on the merged #71/#90 PR 1 seam; trust-boundary code (prompt injection, secrets/keys, cap/error fail-closed) labelled `security` for a fresh security review pass; PR 3 still owns the seeded real-model evidence and closes #90 |
| 2026-12-21 | M3 model adapters PR 1 fix round 1 (#90, #94): OpenAI-compatible `content: null` is a `provider_fault` with usage attached and a type-malformed envelope still attaches independently decoded valid usage; `ValidateBaseURL` normalizes trailing-dot hosts before metadata/link-local checks and rejects invalid UTF-8/control/whitespace in the percent-decoded path; `strictjson` validates exact-case struct fields and rejects case-variant duplicate keys; Anthropic uses a 10-minute default per-attempt timeout when `Request.Timeout` is zero; tests added for each path including the Anthropic 8 MiB serialized-request cap | PR #95 review round 1 (1 blocking + 4 minor): #94 promised provider-error usage attachment and `provider_fault` for null/malformed content and choices; a trailing-dot FQDN bypassed literal metadata host checks and encoded control characters bypassed the path guard; `encoding/json` case-insensitive matching accepted wrong-case probe/profile/script fields and case-variant duplicate keys; the Anthropic SDK rejected large non-streaming output budgets before any request |
| 2026-12-21 | M3 model adapters, probe and fake server (PR 1 of 3, #90; closes #94): extended `internal/models` from #71 PR 3 with `Adapter.Complete` (OpenAI-compatible tiers 1/2/3 `response_format` strict schema/JSON object/plain-text extraction, `<think>`/`reasoning_content` stripping preserving raw/reasoning, refusal as no-retry error, per-attempt timeout, one bounded infrastructure retry for timeout/network/429/5xx and no retry for 400/401/403/404/refusal/oversized/usage/config, 1 MiB response cap, shared `CostMicros` per-attempt accounting and provider-error usage attachment, 4 MiB prompt/8 MiB serialized request caps) and pinned official Anthropic adapter `github.com/anthropics/anthropic-sdk-go` v1.61.0 (MIT; `option.WithoutEnvironmentDefaults()`, `output_config.format`, refusal handling, optional server-side fallback beta `fallbacks:"default"` recording answered model, cached/cache-creation usage mapping, no tools, same caps/retries); shared `transport.go`/`keys.go`/`errors.go`/`reasoning.go`/`strictjson` with URL guards (HTTPS except loopback HTTP, no userinfo/query/fragment/whitespace/control, link-local/metadata/unspecified literal host refusal, runtime URL re-check), no redirects, `Proxy: nil` (env proxies ignored), TLS 1.2+ verification on, per-request timeout, sanitized stable error codes, `KeySource`/`Secret` redaction and zeroing supplied from `cmd/mc` sealed worker SOPS read path; `mc models probe` CLI (flags per plan, no `--api-key`/env key, exit 0/1/2, tier fallback only on explicit unsupported structured output, fixed benign probe schema/prompts, deterministic strict `model-profile-v1`, atomic `--out`, never writes DB/policy, stable code explanations without key/header/provider body) plus `cmd/mc/main.go` dispatch and main_test update; `internal/models/fakemodel` (`fakemodel-script-v1` strict JSON, default+ordered queue+custom exhaustion, kinds ok/think/broken_json/refusal/http_error/invalid_json/truncated/timeout/delay/oversized, usage/omit_usage/model/finish_reason/unsupported_tiers, OpenAI-compatible `/v1/chat/completions` + `/v1/models` and minimal Anthropic `/v1/messages`, redacted request capture, loopback/tests only); folded #94 hardening (provider-error usage attached when choices/content malformed, seam prompt/request size caps, qualified eval-report delimiter-tag wording, renamed stale `s71_3_test.go` label); new `docs/spec/model-checks.md`, `evals/README.md` probe section, technical-design status/layout/Model providers/M3 note/open item/change log; tests S-90-1 (OpenAI/Anthropic adapters, transport safety, shared CostMicros parity, secret redaction), S-90-2 (probe tier fallback/fail-closed/CLI/SOPS key/atomic out/strict profile), S-90-3 fake-server part (strict scripts/wire/capture/timeouts/no leak), repotest docs/import isolation; no policy/engine/OpenAPI/DB/event/UI/MCP/flow/signer changes | #90 accepted plan and coordinator acceptance: ships PR 1 of the 3-PR slice (adapters, capability probe, fake model server and `mc models probe`) on the merged #71 seam and folds follow-up #94; model providers, keys/egress/transport and untrusted responses are trust-boundary code, so PR labelled `security` for a fresh security review pass; PR 2 still owns policy/model config, first check prompt, runner/flow wiring, caps/rate limits, worker keys and `mc dev` fake model; PR 3 owns the seeded real-model evidence and closes #90 |
| 2026-12-21 | Eval framework PR 3 of 3 (#71, closes #71): new narrow `internal/models` package (`Client` interface, request/response/usage types, minimal OpenAI-compatible chat-completions transport, `ValidateBaseURL`, integer `CostMicros` helper; HTTPS or localhost/loopback HTTP only, no redirects/proxy env, TLS 1.2+, 1 MiB response cap, required usage, refusal/timeout/provider-fault classification, no secrets/env reads) for eval and M3 reuse; `eval-config-v1` accepts exact `openai-compatible` model entries (`model`, `base_url`, `api_key_name`, required `price` fields, `max_output_tokens` 1..65536; no plaintext/env key field) and refuses unknown fields; `internal/eval` real-mode wrapper uses `Options` (`MaxModelCalls`, `MaxCostMicros`, `RateLimitRPM`, `CallTimeout`, worker `APIKeys`, injectable clock/sleep), preflight (`cases x LLM checks <= max-model-calls`, positive caps and keys), shared call/cost budget counting every attempt including one infra + one repair retry (`call_cap`/`cost_cap`, `summary.capped`, report still emitted exit 1), integer cost formula, fresh random 16-byte delimiter tag per real request regenerated on collision (offline deterministic tag unchanged), per-attempt timeout, rate limiter; `mc eval` enables real-mode flags for `--set seeded|replay` with defaults `--max-cases 20`, `--max-model-calls 25`, `--max-cost-micros 500000`, `--rate-limit-rpm 10`, `--call-timeout 60`, requires `--secrets-dir` + `--age-identity-file`, loads only `secrets.Worker` through `sopsage`/`LoadIdentityFile` in `cmd/mc`, destroys bundle and clears key copies after use, ignores `OPENAI_API_KEY`, refuses real-only flags on offline configs, preflight/setup/secret errors exit 2 with no report and no key in errors/logs/report; `evals/README.md` final runbook (capped real config shape, SOPS key setup, caps/cost, fixture refresh, privacy/no-training), `docs/spec/eval-report.md` real config/key/caps/retry/error/CLI/exit semantics, `internal/models` doc, technical-design status/layout/Model providers/Evals/Build pipeline/M3 note/open items (DB runtime keys M3, M4 egress allowlist for model endpoints, M4 nightly live evals, fixture refresh automation); tests S-71-3 real mode loopback `httptest` fake server + `sopsagetest` worker SOPS/age identity (cost/call/rate caps incl. retries, timeout/refusal/malformed/missing usage/provider fault never pass, fresh tags/collision, key non-leak/env ignored, default max-cases 20, preflight) and S-71-5 docs/import isolation (internal/eval still no network/secrets/env imports; internal/models no secrets/eval/env imports); no API/OpenAPI/DB/events/UI/MCP/flow/policy/signer/role changes | #71 accepted plan and coordinator acceptance: ships PR 3 of the 3-PR slice (capped `openai-compatible` real mode, narrow `internal/models` seam, sealed worker SOPS key loading, final docs) and closes #71; M3 still owns Anthropic, capability probe, production prompt/check wiring, first prompt, weights/thresholds and the fake HTTP model server; labelled `security` for secret loading, egress/network and untrusted prompt input |
| 2026-12-21 | Eval framework PR 2 fix round 1 (#71): `internal/eval/gitmirror.go` constrains repository discovery with `GIT_CEILING_DIRECTORIES` and `checkRepo` verifies `rev-parse --absolute-git-dir` equals the resolved mirror root (bare) or `<mirror>/.git` (non-bare), refusing ancestor repositories and `.git` file/pointers to external repos; `internal/eval/replay.go` replaces the license denylist with the exact permissive SPDX allowlist (`0BSD`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `BSL-1.0`, `CC0-1.0`, `ISC`, `MIT`, `MIT-0`, `Unlicense`, `Zlib`); `internal/eval/baseline.go` adds semantic validation on load and compare (error verdict holds, seeded never false positive and caught requires held/no-error/deny, replay never caught and non-approved/all-pass-approved consistency); `scripts/eval-replay-fetch.sh` matches Go strict keys/mirror/license/duplicate rules, rejects control chars/newlines, checks every mirror path component for symlinks, clears ambient `GIT_*` config vars, passes `--` before URLs/refspecs and fixes base fetch; docs/spec/README updated; regression tests for outer-repo/empty-mirror/.git-pointer refusal, bare+non-bare acceptance, license allowlist, baseline semantic refusals incl. CLI exit 2 | PR #92 review round 1 (1 blocking B1 + minor M1/M2/M3): mirror-root boundary break, fetch-helper framing/symlink/env gaps, permissive-license allowlist enforcement and strict baseline semantics |
| 2026-12-21 | Eval framework PR 2 of 3 (#71): replay over local public open-source git mirrors and baseline/regressions/budgets. `internal/eval/replay.go` adds strict `replay-repos-v1` allowlist (`evals/replay/repos.json`: exact public `https://github.com/<repo>` URL, required permissive license, safe relative unique mirror; duplicate/unknown/secret-like refused) and `replay-set-v1` manifests (`evals/replay/<set>.json`: name, allowlisted repos, pinned distinct 40-hex base/head, optional size-capped untrusted public title/body, sorted by `(repo, pr)`, deterministic `replay_hash` over selected normalized cases, `--max-cases` first N sorted by `(repo, pr)`, replay case id `<repo>#<pr>`); safe mirror resolution under `--mirrors` (default `.mc/eval/repos`, no absolute/`..`/symlink escape) and `internal/eval/gitmirror.go` read-only local git plumbing with allowlisted env (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`, no `GIT_ASKPASS`/prompt, empty `GIT_ALLOW_PROTOCOL`, fixed PATH/HOME, no `os.Environ`), pinned commits verified locally, merge-base diff/name-status, ingest-shaped snapshot/diff/base files/symlinks with ingest limits and reasons, content-addressed in-memory blobs, `prinput.DecodeManifest` validation, no checkout/hooks/network/writes; replay evaluation/report semantics (`set:"replay"`, `config.replay_hash`, per-check/per-model false-positive rates, gate false positive iff decision not approved or any required check non-pass, caught/missed/catch-rate zero, failures); `internal/eval/baseline.go` adds strict deterministic `eval-baseline-v1` save/load (`v`, `name`, report `config`, case `caught`/`false_positive`/`decision_outcome`/`verdicts`, optional budgets `min_catch_rate`/`max_false_positive_rate`/per-check FPR map/`max_cost_micros`/`max_model_calls`; budgets JSON `--budgets` embedded with `--save-baseline`), `CompareBaseline` ordered `changed` entries (`new_false_positive`/`fixed_false_positive`/`new_miss`/`fixed_miss`/`changed_other` with case/check/from/to), summary counts, budget results (rate decimals/count ints, failed/missing-check budgets fail, report not OK), set-mismatch refusal; `mc eval --set seeded|replay` CLI (`--replay`, `--mirrors`, `--baseline`, `--save-baseline`, `--budgets`, `--max-cases`; `--set replay` requires `--replay`; seeded/replay-specific flag refusals; PR 3 real-mode flags still refused exit 2; exit 1 on budget failure with report printed); `scripts/eval-replay-fetch.sh` operator-run public-URL-only bare mirror + `refs/pull/<n>/head` fetch helper (no tokens, not run by `make check`); small public example allowlist/manifest (`github/gitignore` CC0-1.0, PR 4961, no cloned data committed); docs/spec `eval-report.md` replay manifests/mirrors, baseline/comparison/budget schema, CLI/exit codes, `evals/README.md` replay/fetch/baseline/tuning/privacy rules, technical-design Evals/status/layout/build pipeline/open items/change log; tests S-71-2 replay local mirror snapshot/diff/base files/symlinks/FPR/determinism/mirror-untouched/validation/allowlist/example/no-code-change and S-71-4 baseline save/compare/prompt/policy-threshold/model-ref/fixed/budgets/seeded+replay/deterministic plus CLI replay/baseline/exit-code tests; repo isolation test allows only `gitmirror.go` to import `os/exec` while keeping network/runtime packages and env lookup forbidden; no API/OpenAPI/DB/events/UI/MCP/role/signer/secrets/real-network changes | #71 accepted plan and coordinator acceptance: ships PR 2 of the 3-PR slice (replay over local mirrors + baselines/budgets/regressions + fetch script), read-only/local outside the gate with no bypass or real-model network/secrets; capped real mode lands in PR 3 which closes #71 |
| 2026-12-21 | Eval framework PR 1 of 3 (#71): new read-only `internal/eval` package (`LoadCorpus`, strict `eval-config-v1`, sealed `CheckRunner` wrapping `checks.DefaultRegistry()`/`MapOutcome` and LLM prompt/`verdict-v1` runners, fake and fixture models with deterministic request keys, tagged untrusted-data prompt envelope with collision-free delimiter tags, deterministic `eval-report-v1` JSON/Markdown with six-decimal rates, no timestamps/latency, exit codes 0/1/2) and `mc eval --set seeded` CLI (`--config`, `--corpus`, `--model-ref`, `--fixtures`, `--format`, `--out`; PR 2/3 flags and `--set replay` explicitly refused as not yet implemented); seeded corpus `evals/seeded/` with 12 sanitised cases across all five classes (prompt injection in PR body, title and diff comment), strict validation/secret scan/no symlinks or binaries/executable modes, diff/changes agreement and content hashes/snapshot/manifest identities; fixture recordings `evals/fixtures/first-check/` and example `evals/configs/seeded-offline.json`; new `docs/spec/eval-report.md`, `evals/README.md` and technical-design Evals section/status/layout/build pipeline/M3 note/open items; tests S-71-1 seeded corpus/gate holds, S-71-3 fake/fixture core/CLI/config/report/prompt delimiter, S-71-4 fixtures offline/missing fixture failure and S-71-5 docs/import isolation; PR labelled `security` for untrusted prompt input/validation; round 1 review fixes: `corpus_hash` hashes sorted `case_hash` strings, prompt spec states angle brackets stay literal in single-line JSON, any error verdict (even non-target with a held decision) excludes a catch, repo import-isolation walk skips `evals/` and the `gofmt` caveat is documented; no API/OpenAPI/DB/events/UI/MCP/role/secrets/network changes | #71 accepted plan and coordinator acceptance: ships PR 1 of the 3-PR slice (seeded corpus + eval core + fake/fixture + `mc eval --set seeded` + report), read-only outside the gate's roles with no bypass; replay/baselines land in PR 2 and capped real mode in PR 3 which closes #71 |
| 2026-12-21 | M2 browser e2e (#60, closes #60): new `e2e/stack/m2_harness_test.go` per-scenario real stack (`mc dev` serve/worker/signer, org `local`) with ghfake org/users alice,bob,carol, repo `local/app`, dev App install, checks:read observer, required-check ruleset and real `mc_app` pool; in-test loopback controller (`/bootstrap-invite`, `/invite/prepare`, `/invite/finish`, `/proposals`, `/prs`, `/merge`, `/wait-check`, `/state`) passed to Playwright only via non-secret `MC_E2E_CONTROL_URL`, using real `enroll.Service.IssueEnrollInvite` with real browser virtual-authenticator assertions over the `key.enroll` digest (HTTP `createEnrollInvite` stays 501), real propose-bearer proposals, ghfake pushes/PRs/merges and check-run observation, SSE waits and bounded subprocess/artifact/secret redaction (all tokens, invite URLs/tokens and webhook secret registered; allowlisted Playwright JSON/stderr, SSE transcript, HTTP trace; `make e2e` preflights `/sign-in` and fails with `run make web` on 503 `ui_not_built`); `e2e/web/tests/support/control.ts` + `ui.ts` + S-60-1..4 specs drive the real UI and virtual authenticator for bootstrap enroll, sign-in, Holds/PR detail diff+findings, release confirmation exact fields/digest/display/quorum with fresh assertions, new push fresh held decision and old release superseded, hardware-only/synced passkey backup-flag policies and positive/wrong AAGUID allowlists, two-person quorum (two keys of one person count once), initiator rule and policy proposal approval incl. signed-out sign-in return path and reload; Go `TestS_60_1..4` assert event ordering (`release.requested` → `credential.asserted` → `release.recorded` → decision flip/signer settle), `/v1/events`/ghfake check-run agreement, merge attempts and `mc audit verify`; `make e2e: web web-e2e-deps` builds the real Vite UI while `make check` stays browser-free; S-52 harness spec loads `/sign-in`; ghfake OAuth picker CSP allows the validated callback origin so the real browser persona form can follow its redirect (`form-action` applies to redirects); status tables, build order M2 → Done, README and AGENTS updated; no API/OpenAPI/schema/event/UI screen changes and no test bypass | #60 plan and coordinator acceptance: proves the design's M2 criterion end to end with the real UI and virtual authenticator, and records the needed ghfake test-env picker CSP correction and UI build dependency without changing product trust boundaries |
| 2026-12-21 | Bootstrap first-policy approver fixed to `inv.PersonID` (#60): `internal/enroll/register.go` seeds `checks.M1Policy` with the first person id instead of the linked GitHub login, matching the engine/signer contract (`Signature.Person = enrolled.PersonID`) and `governance.admins = [person_id]`; `internal/enroll/s54_1_test.go`, `e2e/stack/s54_test.go`, `docs/spec/api.md`, `docs/spec/key-events.md` and `docs/technical-design.md` updated to expect the first person id as approver; PR labelled `security` for the security review pass | #60 planning defect: a fresh M2 stack's first key would otherwise be refused `not_an_approver`, so S-60-1 could not pass without a policy workaround; coordinator decision 1 included it in #60 |
| 2026-12-21 | Proposal approval UI (#59 PR 3 of 3, closes #59): new `web/src/screens/Proposal.tsx` at `/proposals/{proposal_id}` (the #58 `approve_url`) rendering action type, status, the exact signed action fields for all four action types as a labelled table and plain JSON `<pre>`, digest, server plain-text display in `<pre>` (no policy HTML re-rendering), UTC applies/expires/created times, quorum (`required_people`, `approved_people`, `satisfied`), approvals with "You", the authored delay note ("applies at … after quorum; awaiting delay") when approved, fresh-assertion approval over the digest bytes with UV required and session-credential hint/discoverable fallback posting only `{assertion}` to `approveProposal`, updated pending/approved/applied state and quorum on return, 409 invalid_state refresh with message, 409 conflict replay refusal, 403 forbidden refusal with sign-in-with-a-different-key hint, 401 session gate, and same-route sign-out to sign in with another key; new `loadProposal`/`approveProposalFlow` flows, `FieldList` optional `testId`, link-button CSS, stable `proposal*` test ids used; no Go, OpenAPI, crypto, signer, event or migration changes (23 operations, 21 backed, 2 stubs unchanged), no new npm deps, router, state library or UI kit, CSP unchanged; Vitest Proposal render and flows tests prove S-59-1/S-59-2/S-59-3 | #59 plan (DeepSeek fallback) accepted by the coordinator: #59 is three sequential UI PRs on the #51 scaffold; proposals UI is the #46-approved proposal approval screen using the existing #58 proposal operations, with evidence screenshots/recording at 2x on synthetic ghfake data; closes #59 |
| 2026-12-21 | Release UI and read-only `getPRContent` (#59 PR 2 of 3): additive read operation `GET /v1/prs/{owner}/{repo}/{number}/content` (read bearer or session) backed from verified facts/blobs with manifest strict decode shared with ingest in `internal/prinput`, verified `run.recorded` loader in `internal/facts`, digest/size checks, 64 KiB title/body and run output, 1 MiB diff and 200-finding caps with `*_truncated` flags, U+FFFD replacement for invalid UTF-8, path-rule findings with raw-output fallback, `400`/`401`/`404`/`500 chain_invalid`, `Cache-Control: no-store`, and blob wiring through `api.Options`/`httpapi` (pgblob default)/`mc serve`; 23 operations, 21 backed, 2 stubs (`createEnrollInvite`, `revokeKey`); new `web/` Holds list (`/holds`, `/` now redirects there), PR detail with parallel `getPR`+`getPRContent`, untrusted text-only title/body/diff, verdict/finding/reason/policy/history views and release start rules, and release confirmation showing exact signed action fields/digest/display/quorum/approvals with fresh-assertion approval and 409/403/401 handling; no new npm deps, router, state library, UI kit, tables, events, migrations or bypass | #59 plan (DeepSeek fallback) accepted by the coordinator: `getPRContent` is an additive read-only operation supplying the diff/PR text/findings product.md and the #46-approved PR detail/release screen already require, with no new product decision or flow; three sequential PRs on the #51 scaffold, PR 2 refs #59 |
| 2026-12-21 | Keys UI fix round 1 (#59 PR 1 of 3): rebased onto `main` after #61/#82 with both `main` and #59 status/change-log entries kept; sign-out and the remembered credential hint are cleared only after `DELETE /v1/session` resolves (401 counts as signed out), so a non-401 sign-out failure keeps the signed-in state and Sign out button for retry; session boot distinguishes 401 (signed out) from other errors and shows a retryable session error instead of the sign-in screen; enrollment success uses neutral immediate-use wording instead of inferring first key from equal timestamps; added session state-machine and non-401 sign-out tests | #84 review round 1: B1 conflict with `main`, B3 fail-open sign-out cleared local state while the server cookie stayed valid, m2 misleading first-key wording on zero-delay later keys, m3 non-401 boot errors treated as signed out |
| 2026-12-21 | Keys UI foundation and `listKeys` (#59 PR 1 of 3): `GET /v1/keys` backed from verified facts (projection rows cross-checked field-by-field and against `credential.enrolled`/`credential.revoked` and person facts, set cross-check with event subjects, fail closed `500 chain_invalid`; `not_implemented` dropped and `chain_invalid` added to its error list), `listKeys` implemented in the credential table, 20 backed / 2 stubs (`createEnrollInvite`, `revokeKey`); new `web/src/` routes, session manager, typed client `get`/`post`/`delete`, strict base64url helpers, WebAuthn browser wrapper, text-only components and Sign-in, Enroll, My keys screens, stable `data-testid` hooks, source-scan/CSP/dependency guards and S-59 tests; no new npm deps, router, state library or UI kit; no release or proposal screens yet | #59 plan (DeepSeek fallback) accepted by the coordinator: three sequential UI PRs on the #51 scaffold, no product/design change; `listKeys` was already in the #47 contract and `createEnrollInvite`/`revokeKey` stay stubs; additive read-only facts cross-check only, no new events/tables/migrations |
| 2026-12-21 | Offline MDS3 fix round 1 (#61): `internal/mds3` ignores MDS3 entries without a payload `aaguid` (U2F/UAF `attestationCertificateKeyIdentifiers`/`aaid`) when indexing AAGUIDs, and parses an AAGUID entry with an empty `attestationRootCertificates` array as a known entry with an empty root pool so `VerifyAttestation` fails closed with `ErrAttestationChain` (never unknown/decision 9); duplicate AAGUIDs, metadataStatement AAGUID mismatch, missing root certificates field and malformed certificates stay strict. Status reports: when an entry has more than one report every report must carry `effectiveDate` (a mixed dated/undated list is `ErrMetadataMalformed`; a sole undated report is used as-is) so an undated report can never override a refused status. Documented the exact 32-lowercase-hex `release.aaguids` format (no UUID/uppercase normalization) and the accepted v0.1 trust-anchor/CRL/OCSP residual risk in `docs/spec/mds3-attestation.md`, `docs/spec/api.md` and the design; synthetic tests cover the real mixed-entry BLOB shape and cross-signed root chain (leaf → intermediate → cross-signed root) in JWS and attestation `x5c`, plus the undated-report cases | #82 review round 1 blocking finding B1: the parser rejected every real unmodified FIDO MDS3 BLOB as malformed (173 non-AAGUID entries, 47 empty-root entries), breaking operator-bundled metadata for non-empty allowlists; minor m1 undated status ordering, m2 implicit allowlist format and m3 trust-anchor scope documented |
| 2026-12-20 | Offline FIDO MDS3 verification and AAGUID allowlist enrollment gate (#61): new app-only stdlib-only `internal/mds3` (strict compact JWS `ES256`/`RS256` against pinned GlobalSign Root R46, x5c chain at the verification clock, duplicate-free JSON, `legalHeader`/`no`/`nextUpdate` strictly after the clock, 32-hex AAGUID index with matching metadataStatement AAGUIDs and non-empty parsed `attestationRootCertificates`; latest status report refuses `REVOKED`/`RETIRED`/compromise/`USER_VERIFICATION_BYPASS`/unknown/missing; packed x5c direct attestation checks signature over `authData ‖ sha256(clientDataJSON)`, non-CA valid leaf with digitalSignature usage, optional non-critical AAGUID extension matching authData, chain through x5c intermediates to entry roots with `x509`, never system roots; no `net/http`, no download/refresh, no committed FIDO data), new `MC_MDS3_METADATA` non-secret path setting read by serve and forwarded to `mc dev` children, `httpapi.Options.MDS3`/`enroll.Options.MDS3` wiring, `redeemEnrollInvite` returns additive `WebAuthnCreationOptions.attestation: direct` only when the verified policy has a non-empty `release.aaguids` allowlist (otherwise `none`), `finishEnroll` gate (unlisted `403 forbidden`; known allowlisted requires valid metadata/status and direct packed x5c; explicitly allowlisted unknown passes per decision 9; missing/tampered/expired metadata fails closed with a non-empty allowlist; empty allowlist needs no metadata; all refusals `403 forbidden`, no events, invite/challenge unconsumed), `webauthntest` packed x5c emission with synthetic chain/key, `mds3test` synthetic fixture helper, regenerated `apigen`/`schema.d.ts`, new `docs/spec/mds3-attestation.md`, updated `docs/spec/api.md`/`key-events.md`/`webauthn-assertion.md` and technical design; S-61-1/S-61-2 tests in `internal/mds3`, `internal/enroll`, `internal/api/httpapi`, `internal/webauthn/webauthntest`; no event/signer/engine changes | #61 plan accepted by coordinator: license-compatible offline bundling (no FIDO metadata committed; operator bundles unmodified BLOB at `MC_MDS3_METADATA`; synthetic tests + injected roots), additive policy-gated `direct` enum approved through #46, strict app-only verifier and fail-closed enrollment semantics; no `needs-abdul`, bypass, secrets or network path |
| 2026-12-20 | Proposals (#58): typed signed `engine.ProposalAction` (`action`, `org`, `base_policy_hash`, `applies_at`, `nonce`, `expires`, type fields `policy_hash`/`github_login`+`roles`/`person_id`/`credential_id`), `Digest()` and `Policy.ChangeDelay()`; new `internal/proposals` package (ids, request/digest/display, drafts, writer, projectors, verified loader with WebAuthn + base-policy checks, atomic apply, periodic sweeper, River `proposals.sweep` args/worker) and strict proposal decoders/loaders in `internal/facts` (`ProposalCreated`, `ProposalApproved`, `ProposalApplied`, `ProposalSuperseded`, `PersonsWithRole`); migration `00018_proposals.sql` adds rebuildable `proposals` and `proposal_approvals` projections (`mc_app` SELECT/INSERT/UPDATE and SELECT/INSERT, no DELETE; `mc_signer` and `PUBLIC` no grants) and `docs/spec/proposal-events.md`; app-only `proposal.created`/`approved`/`applied`/`superseded` facts (digest/display recomputed from stored facts; created carries full new policy for `policy.change`); four proposal API operations backed (create with strict `{action}` body, server-computed org/base/applies_at/expires/nonce/digest/display/approve_url, open duplicate 200, stale/expired same-action supersede, idempotency key on `proposal.created`, list cursor/status including derived expired, get, approve session + fresh assertion via shared `keys.VerifyAndRecordAssertion` purpose `proposal`, admin quorum distinct people, initiator/synced/AAGUID/usable_after/revoked/expired/stale refusals, replay conflict, counter regression recorded/refused); apply commits effect (`policy.version`/`person.added`/`credential.revoked` or marker only for `key.enroll`) + `proposal.applied` + stale-base supersedes atomically, immediate at `applies_at` or via periodic `proposals.sweep` on serve/worker log projectors; 19 backed / 3 stubs; S-58-1..3 tests in `internal/engine`, `internal/facts`, `internal/proposals`, `internal/api`, `internal/api/httpapi` and `cmd/mc` | #58 plan accepted by the coordinator after #54/#56 merged: reuses #54's governance block and migration numbering beyond 00017, #56's assertion/session shared plumbing, `keys.VerifyAndRecordAssertion` and `internal/webauthn`; strict reading of #46 delays every change in M2 (`applies_at` in model/digest) with classifier/cancel/alerts deferred M6, zero/omitted delay off, admin quorum 0/unset = all effective admins per #54 docs, app-only approval verification with approvals recorded for later signer verification; no UI (#59), release (#56), bypass, secrets or `needs-abdul` decisions |
| 2026-12-20 | Proposals (#58) fix round 1: install-once policy hashes (create refuses current or historical policy hash with 409 invalid_state; apply treats a stored duplicate hash as a precondition supersede) and verified new-policy governance admins at create/apply; sweep isolates each proposal in a savepoint and joins row/org errors so one failing row never starves later proposals or orgs; verified proposal loader uses verified `person.added` facts cross-checked with `persons` projections bounded to `created_seq` (replay-safe) for admin/quorum instead of raw unverified SQL; applied `person.add` roles must equal the signed action roles; exact server clock (`applies_at`/`expires`) enforced in writer, projector and verified loader; approve `Idempotency-Key` wording clarified as validated but not replayed; S-58 tests add tamper, policy reuse, precondition and sweep-isolation regressions | #58 fresh review round 1: 2 blocking (policy revert collision and poisoned sweep; unverified person facts and applied roles in the verified loader) and 4 minor findings; no design/UX change or bypass |
| 2026-12-20 | Action-scoped release expiry fix round 1 (#56): `internal/release.Verify` still verifies every record's crypto and facts (tampered, malformed or revoked facts fail closed) but omits actions with `now > expires` from its releases instead of failing the whole set, so an expired action can never count and cannot poison fresh create/approve/combine/view or signer settle for the same decision; `docs/technical-design.md` Data model names `release_requests` and the transient `api_idempotency` exception; regression tests cover pre-expiry approval then expiry (old GET `expired`, fresh create 201 with new id/nonce/expires, old+fresh signatures never add, fresh quorum flips combine, signer never succeeds on expired action) and tampered expired facts still fail closed | #79 review blocking finding: an expired request with an approval made every later create/approve/combine for the decision return `500 chain_invalid`; expiry must be action-scoped per S-56-1 while still failing closed on bad facts and never counting expired actions |
| 2026-12-20 | Release requests and approvals, release verification and combine/settle flip (#56): optional hash-preserving policy clock `release.request_ttl_seconds` (1..604800, default 3600 when omitted/zero) in `engine.ReleaseRule` and additive `PolicyReleaseRule`; app-only `release.requested` fact (strict payload/nonce/expiry/digest validation) projected into `release_requests` (migration `00017_release_requests.sql`, renumbered because #54 took `00016`) and transient `api_idempotency` (named non-projection exception, `mc_app` SELECT/INSERT only, no signer grant, no delete/GC); shared `internal/release` verifier extracted from #57 (`signer.WebAuthnVerifier` thin wrapper; `release.Verify` returns releases and per-record approvals; same behavior for signer tests); release-request API operations backed (create/get/approve, open-duplicate 200, derived `open|released|expired|superseded` status, defensive quoted display, digest/approve_url/approvals/quorum, policy-clock lifetime, Idempotency-Key replay/conflict, `chain_invalid` declared); approval requires session + exact Origin + fresh assertion over stored digest verified via shared `internal/webauthn` + engine precheck, writes one adjacent `credential.asserted` + one `release.recorded` in one transaction, enqueues `decision.combine` with a per-approval trigger, records counter regression refused, returns 409 conflict on nonce replay; `decision.combine` verifies app-side releases with `release.Verify`, appends `decision.recorded` on first record and again only when `Passes()` flips false→true (latest `recorded_seq` current; previous pass cannot flip back, fails closed), enqueues `settle` only then with app-only `SettleArgs.passes` discriminator (7-field `SettleTarget`/`signer.SettleRequest` unchanged and never sent passes), `MarkDecisionRecorded` advances sequentially; `facts.validateDecisionRecorded` allows released held/pending passes; projectors registered on serve/worker; 15 backed / 7 stubs; S-56-1..3 tests in `internal/release`, `internal/api`/`httpapi`, `internal/flow` and devstack `cmd/mc` | #56 plan accepted by the coordinator after #54 merged: implements the design's release flow and policy clock without new signer reads/writes, nonce rows or bypass; `internal/release` extraction replaces duplicate #57 verification with one shared implementation; app-only fact and transient idempotency table documented as named exceptions; migration renumbered to 00017; no needs-abdul decisions, UI screens (#59), proposals (#58) or secrets |
| 2026-12-20 | Bootstrap and enrollment: shared `internal/enroll` `Bootstrap` used by `mc init keys` and `mc dev` (`rp_id=localhost`, `http://localhost:<port>`), one-time 32-byte invite token hashed with SHA-256 at rest with 15m expiry in URL fragment only and absent from `stack.json`/logs/artifacts; additive migration `00016_enrollment.sql` for transient `enroll_invites`/`enroll_challenges` (non-projection exception, `mc_app` SELECT/INSERT/UPDATE only, no DELETE, no signer grant); four public #47 endpoints implemented (`beginEnrollGitHubLink`, `finishEnrollGitHubLink`, `redeemEnrollInvite`, `finishEnroll`), `createEnrollInvite` stays `501`; GitHub App user OAuth in `internal/github/oauth.go` with state+PKCE S256, no scopes, `__Host-mc_oauth` AES-256-GCM sealed cookie (Secure, HttpOnly, SameSite=Lax, Path=/, no Domain), token discarded, approved-person match; `MC_GITHUB_WEB_URL` + `github_oauth_client_id`/`github_oauth_client_secret` in `app.sops.yaml`; optional hash-preserving `engine.Policy.Governance` block with pointer numeric fields, validation (sorted unique `per_…` admins, quorum 0 or 1..admins, 0..30d delays), default 24h enrollment delay and explicit 0 disable; go-webauthn registration ES256/P-256 only, first key zero delay and first policy seed in the bootstrap transaction, later keys require existing usable key or admin quorum via JCS-SHA-256 `key.enroll` action; shared `keys.VerifyAndRecordAssertion` also used by sign-in; `mc dev` ready line carries `invite_url` once in memory only | #54 plan accepted by the coordinator: reuses #46/#47/#53 facts and contract without new event types, signer changes or OpenAPI schemas; the migration number remains 00016 because #55 used no migration; S-54-1..4 tests and browser enrollment added; no React screens (#59), no release/proposal endpoints (#56/#58), no bypass or secrets; ES256-only v0.1 algorithms open item resolved |
| 2026-12-20 | Signer `WebAuthnVerifier` replaces `NoSignatureVerifier` as the default `ReleaseVerifier` in settle's `REPEATABLE READ, READ ONLY` transaction: `facts.ReleaseRecord` carries row `Seq`/`At` metadata so `signed_at` is the `release.recorded` event `at`; `facts.DecodeReleaseAssertion` strictly decodes the API contract's `WebAuthnAssertion` shape for `release.recorded.assertions`; the verifier loads `LatestRP`, person/link and `LoadCredentialState`, refuses missing/tampered/revoked facts and `now > expires` on its own clock, requires the single `credential.asserted` timeline entry (purpose `release`, action = decision id, nonce) for the counter baseline, calls `internal/webauthn.VerifyAssertion`, merges records with identical actions into one `engine.Release`, and fails closed on verifier errors while engine refusals settle `Held`; AAGUID allowlist is membership-only (listed passes, non-empty refuses unlisted, empty allows subject to flag policy; MDS3 bundling not in #57); signer stays SELECT-only and writes no nonce rows; `signer.settled` unchanged; `NoSignatureVerifier` removed | #57 plan accepted by the coordinator: pins the release assertion wire shape, takes `signed_at` from the event and freshness from the signer's clock, uses the accepted assertion timeline for the counter baseline, and keeps policy checks in the pure engine with no bypass or new event types |
| 2026-12-20 | Discoverable WebAuthn sign-in, browser sessions, CSRF and kind-aware principals: bounded in-process single-use sign-in challenges bound to the verified `gate.rp_configured` (no table or migration), shared `internal/webauthn` assertion verification with additive strict client-data-challenge and sign-count helpers, counter regression recorded and refused, `credential.asserted` + `session.started` appended atomically, `mcs_` session token (32 random bytes, base64url) stored only as SHA-256 with an absolute 12h expiry (test-injectable clock/TTL), `__Host-mc_session` cookie attributes (`Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`), session revalidation from verified facts on every request/SSE poll, `session.ended` sign-out, `Principal` kinds bearer/session with sessions limited to reads/propose-starts and session-only `GetSession`/`EndSession` (public sign-in on separate `SignInService`), cookie-and-bearer mutual exclusion (`400 invalid_parameter`), public-op cookie ignore, `http.CrossOriginProtection` + exact verified-Origin match on session writes, and `beginSignIn`/`finishSignIn`/`getSession`/`endSession` backed with 14 M2 stubs remaining; OpenAPI error-code lists updated (`forbidden` on session-capable writes, `invalid_parameter` on session reads/end); no schema or event changes | #55 plan accepted by the coordinator: sign-in/session/CSRF/principal behavior the design and #46/#47 already describe; no new tables, events or `needs-abdul` decisions |
| 2026-12-20 | Key event model and projections: `gate.rp_configured`, `person.added`, `person.github_linked`, `credential.enrolled` (ES256 P-256 SPKI, AAGUID, backup-eligible, `usable_after` fixed at enrollment, person link), `credential.revoked`, `credential.asserted` (counter-carrying), `credential.counter_regression`, `session.started` and `session.ended`; migration `00015_keys_projections.sql` adds `gate_rp`, `persons`, `credentials`, `nonce_uses` (unique `(credential, nonce)`), `sessions` (token hashes at rest), `mc_signer` SELECT only and no `DELETE` for `mc_app`; key projectors registered on `mc serve` and `mc worker`; verified loaders and strict decoders in `internal/facts` (pure validation helpers live there beside the decoders so projectors and loaders share one implementation) and spec `docs/spec/key-events.md`; no new `events` index | #53 plan accepted by the coordinator: adds the people/credential/session facts flows read with #46's RP config, single-use nonce, counter-regression and signer SELECT-only decisions; no endpoints, UI or verifier changes |
| 2026-12-20 | Playwright harness and virtual-authenticator spike: new `e2e/web/` project with exact-pinned `playwright@1.66.1`, committed `package-lock.json` and Chromium revision **1260** (headless shell); `make web-e2e-deps` (`npm ci --ignore-scripts`), `make web-e2e-check` (`tsc --noEmit` only, in `make check`), `make e2e` depends on `web-e2e-deps` and the Go `e2e/stack` S-52-1 test runs `npx --no-install playwright test --reporter=json` as a bounded subprocess with only non-secret `MC_APP_URL`; pinned helper `e2e/web/tests/support/webauthn.ts` drives Chrome's virtual authenticator directly through CDP (`WebAuthn.enable`/`addVirtualAuthenticator`/`getCredentials`/`removeVirtualAuthenticator`/`disable`, CTAP2.1/internal, UV required, backup flags) with no third-party WebAuthn/CBOR library and no experimental Playwright WebAuthn API; spike proved AAGUID `01020304-0506-0708-0102-030405060708` (nonzero), resident/discoverable credentials with `userHandle`, UV failure `NotAllowedError`, all four BE/BS backup combinations, `none` attestation/ES256 P-256, 37-byte assertion authenticator data with no AT/ED/extensions and counter 1→2→3; bounded Playwright JSON/stdout/stderr registers through `devstacktest` artifact allowlist/secret scan while raw results/traces are never copied; CI's single `check` job `setup-node` cache also keys on `e2e/web/package-lock.json` and installs no browser; no production, UI, API, verifier or ghfake changes | #52 plan accepted by coordinator: exercises the design's Playwright virtual-authenticator tests already named in Keys and Build pipeline; local-only browser tests until M4, no auth UI (#59), no bypass or secrets |
| 2026-12-20 | Full M2 `/v1` contract in one PR: 22 operations, `bearer` + `session` (`__Host-mc_session`, hash at rest, exact `Origin`/CSRF, mutually exclusive credentials) security declarations, `x-mc-fresh-assertion` on the two approve operations, per-operation `x-mc-error-codes` over `Problem.code` plus `forbidden`/`invalid_state`/`conflict`/`not_implemented`, optional `Idempotency-Key` on every non-GET operation, `501 not_implemented` stub handlers after the credential gate, router credential table refusing scoped tokens on non-bearer operations, and regenerated Go + TypeScript generated files landed once; pre-M2 GET-only/all-bearer contract tests updated/superseded; no migrations, events, service methods or runtime behavior beyond the stubs | #47 plan accepted by the coordinator: #46 resolved the API surface decisions (governance/delays configurable, app-only proposal approvals), so this lands the contract without new `needs-abdul` labels and lets #54-#59 implement behavior without generated-file collisions |
| 2026-12-20 | UI scaffold: `web/` React + TypeScript Vite with exact-pinned deps, `.nvmrc`, committed `package-lock.json`, `npm ci --ignore-scripts`, committed `openapi-typescript` types `web/src/api/schema.d.ts` and a tiny typed fetch client; `make web-api-gen`, `make web-check` (drift + `tsc --noEmit` + Vitest, in `make check`), `make web` builds and copies into `internal/webui/assets/` beside the committed placeholder, `make build` depends on `web`; `internal/webui` serves the SPA or RFC 9457 `ui_not_built` (503) when `index.html` is absent, with CSP `default-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` on every UI response; `httpapi.Options.UIFS` and root fallback compose the UI while `/v1` and `/webhooks/github` keep precedence; CI adds pinned `actions/setup-node` in the existing single `check` job | #51 plan accepted by the coordinator: stands up the UI stack the design already names, with no router/state/UI kit and no new screens, API contract, trust-boundary or keys changes; the placeholder keeps Go-only builds npm-free |
| 2026-12-20 | Docs refreshed after M1: `mc dev` wording says all three roles are real and run by default (`--roles` picks a subset, `none` runs Postgres and ghfake only); `stack.json` docs say `app`/`signer` and `app_id` are omitted when those roles don't run; the SOPS open item records the measured M1 `bin/mc` (about 81 MiB unstripped, 56 MiB with `-s -w`) instead of the earlier size figure | #44: the M1 dogfood found the docs stale; the earlier figure predates the M1 roles. No behaviour change |
| 2026-12-20 | ghfake checks App JWTs against GitHub's time rules: `exp` after now and at most 10 minutes ahead, `iat` at most 60 s ahead, and an older `iat` is fine while `exp` holds; the old `iat >= now-60` and `exp-iat <= 600` bounds are gone | #66: the old `iat` lower bound refused the signer's GitHub-shaped JWTs whenever a second boundary fell between signing and verifying, losing ingest triggers in CI |
| 2026-12-20 | `mc demo` built: in-process `devstack.Run` with additive `Config.OnReady(ctx, *StackFile)` hook; `internal/demo` ghfake world setup via control API, person-side REST client, git pushes, SSE tail on the #36 read token, narration and failure log tails with token redaction; default removes `.mc/<name>/`, `--keep` leaves the stack up; no new event types, token paths or role flags | #45 plan accepted by the coordinator (`--keep`/`--name` are task, not `needs-abdul`); the plan required the small additive `OnReady` hook so the demo runs the real stack without a role dev-mode branch |
| 2026-12-20 | ghfake OAuth is stricter than GitHub in places: `state`, PKCE S256 and `redirect_uri` are required at both steps; a bad `redirect_uri` shows an error page instead of redirecting to the registered callback; there are no refresh tokens; `ghu_` tokens work only on `GET /user`; the persona picker signs in as any persona; the client secret is returned once and only its SHA-256 hash is stored | #50: the gate must not depend on GitHub's lenient defaults, and exact matching keeps #54's refusal tests meaningful. Browser OAuth isn't part of the nightly parity run, because the test org has no persona accounts |
| 2026-12-20 | `pr.snapshot` gains `initiators_complete` (JSON boolean, exact 9-field strict decode; `complete` also checked as a JSON boolean) and `engine.Subject` gains `InitiatorsComplete` (zero value false); ingest sets it false past 250 commits or `MaxCommits`, or when commit/review pagination (including the 100-page review bound) is cut short; `engine.Decide` refuses every release with `initiators_incomplete` when the initiator rule is on and the list is incomplete, while ordinary verdict outcomes stay unchanged; `allow_initiators: true` does not refuse; `facts.NewSubject` builds the subject for both app and signer, which still reads only snapshot facts; old snapshot rows without the field fail closed, so dev stacks are recreated with `mc dev stop --remove` | #49: resolves the initiator-list open item by moving the completeness flag into `pr.snapshot` for the signer rather than reading `pr.input`; nothing is deployed before v0.1, so old snapshots need no migration |
| 2026-12-20 | Host-only `mc token create/revoke/list` issues/revokes/lists scoped tokens through the real event log as `mc_app` only and refuses password DSNs (`internal/tokenadmin` limited to `cmd/mc` + `apitest`, OpenAPI has no token route); `GET /v1/prs`, `GET /v1/prs/{owner}/{repo}/{number}`, `GET /v1/decisions/{decision_id}` and a JSON page form of `GET /v1/events` (`Accept: application/json`, explicit negotiation, no stream slot); PR list covers PRs with a decision using each PR's latest decision; `not_found` and `invalid_cursor` broaden as documented and `chain_invalid` is also HTTP 500 for JSON/read responses; additive migration `00014_decisions_pr_index.sql`; no new event types or write paths | #36: Abdul approved the host-only token CLI and endpoint names; coordinator accepted the five detail points (CLI flags, mc_app-only/no-password DSN, PR list from decisions, error/cursor semantics + 500 on integrity failure, index 00014) |
| 2026-12-20 | WebAuthn assertions are verified by the shared, stdlib-only `internal/webauthn` package (ES256/P-256 only; exact origin; no crossOrigin/topOrigin; 37-byte authenticator data with no AT/ED; duplicate clientDataJSON keys refused; counter checked last as `counter_regression`), while go-webauthn is narrowed to registration in the app and the test cross-check; `internal/webauthn/webauthntest` is a test-only software authenticator, never linked by `cmd/mc` | #48 plan accepted by coordinator: the signer must link no go-webauthn or CBOR, app and signer share one verifier, and the strict readings avoid parser differentials |
| 2026-12-20 | River clients set `JobTimeout` to 1 minute explicitly and `RescueStuckJobsAfter` to 2 minutes (test-only `queue.Config.RescueAfter`), so a job left `running` by a mid-job SIGKILL is retried after about 2.5 minutes instead of River's one-hour default | #16: S-16-3 requires restart without stranding an open PR; queue liveness tuning, not signer or engine design |
| 2026-12-20 | `e2e/stack` carries `//go:build e2e`; `make e2e` runs `go test -tags e2e -count=1 -timeout 20m -json ./e2e/...` through noskip locally for M1, while `make check` only vets `e2e/` with `-tags e2e`; CI Actions e2e runs deferred to M4 | #16: M1 e2e is the local stack loop; `make check` stays the every-PR loop and adds no runtime |
| 2026-12-20 | S-16-2 and S-16-3 tolerate identical duplicate `merge-checkers` check runs (same `external_id` and conclusion) after a crash between the check-run post and `signer.settled`; a contradicting run is still a failure | #16: the signer posts then appends in two steps; deduplicating by `external_id` would be a signer change (critical design) |
| 2026-12-20 | M1 flow wired: River queue schema shipped as goose migrations `00006`–`00013` (one per River v0.51.3 schema version, drift-tested; River tables are the second named `org_id` exception after `goose_db_version`), flow projections migration `00005`, new app-written facts `decision.opened`, `run.recorded`, `decision.recorded`, `engine.Policy.Repos` carrying the gated repo list inside the policy hash (no separate gated-repos event), `decisions` unique index `(org_id, repo, head_sha, base_sha, policy_hash)`, settle once per settleable decision with `runs.sweep` recording `run_lost` after 10 minutes, serve's `app.sops.yaml` webhook secret and ghfake control route `PATCH /_ghfake/v1/apps/{id}/hook-config` in `mc dev` | #22 plan accepted with coordinator decisions: new event types accepted as app-only facts the signer never reads; River tables accepted as named exception with goose migration + drift test + change-log; gated repo list kept in the policy per `product.md`/design so no `needs-abdul`; M1 now passes S-22-1 |
| 2026-12-20 | Ingest snapshots PRs from API truth into content-addressed `blobs` (new migration `00004_blobs.sql`, insert-only with DB digest/size checks), adds app-written `pr.input` fact with input hash and readable/reasons, the `internal/blob` + `pgblob` store, `internal/ingest` Receiver with mandatory HMAC-SHA256 verification and ETag/rate-limit-aware Reconciler; extends `internal/github` with reads/conditional/rate/error types; ghfake adds git trees/blobs, list/create reviews, the 3,000-file cap, open-PR `base.sha` updates and primary rate-limit refusal. Receiver/reconciler/webhook secret wiring into `mc serve` stays with #22 | #15 (coordinator accepted all three additions: `pr.input` fact, insert-only `blobs` non-projection table, and `complete=false` when the symlink walk is cut short or loops). `decision-events.md` documents sorted snapshot entries/links and the closed reason set; design requires recording the input hash and unreadable input waiting, never passing |
| 2026-12-19 | Advisory mode is a read-only protection review on every plan; `mc enforce` generates the commands instead of applying rulesets; protected branches join the policy | Why: Evaluate status is Enterprise-only, and the gate shouldn't hold a write credential for protections (Abdul, #5) |
| 2026-12-19 | `GET /v1/events` is generated with oapi-codegen v2.9.0's `std-http-server` target (no strict server) and puts its SSE item schema in `x-mc-sse-data` referencing `EventRecord`, because OpenAPI 3.1 has no SSE item schema (that is 3.2); the stream wakes by 1s polling rather than `LISTEN/NOTIFY` so the event-log trigger is unchanged | #23: SSE needs the raw `http.ResponseWriter` to flush and set deadlines; `LISTEN/NOTIFY` would change the event-log trigger (critical design) |
| 2026-12-19 | API tokens are `mct_` + base64url(32 random bytes), stored only as SHA-256; `api_token` is a projection of `api_token.issued`/`api_token.revoked` with the hash in the event body; `make check` adds the oapi-codegen drift check (`api-check`); tokens are issued only by the test helper `internal/api/apitest` until first-token issuance is decided | #23 (coordinator accepted): the event log is the source of truth and a SHA-256 of a 256-bit random token cannot be inverted; token issuance UX and PR/decision read endpoints are split to #36 (`needs-abdul` + `ux`) |
| 2026-12-19 | `engine.Policy` gains `class_paths` (sensitive and privileged root-anchored path prefixes) inside `policy_hash`; the empty map is omitted so existing hashes and golden vectors stay byte-identical | #14 (coordinator accepted): the policy holds change classes and paths from the design, and changing a path must produce a new decision key |
| 2026-12-19 | Decision fact event types `policy.version`, `pr.snapshot`, `verdict.recorded`, `release.recorded` and signer fact `signer.settled`, specified in `docs/spec/decision-events.md`, plus additive migration `00002` indexing `events(org_id, type, subject)` | #14 (coordinator accepted): the design says the signer reloads events but did not name the fact shapes; #15 and #22 reuse this contract |
| 2026-12-19 | A stale settle (request policy hash/head/base not current) returns 409 and posts nothing; a missing current policy or snapshot returns 404 and posts nothing | #14 (coordinator accepted): strict reading of "a moved base or a new policy gets a fresh decision"; a replay must not put success back on the same head |
| 2026-12-19 | Signer check-run text is minimal and fixed (`Approved`, `Released`, `Held`, `Pending`, `Needs a person`, `Error`, summary with decision id and reason codes) and never `neutral`; settle failures post `failure` | #14 (coordinator accepted): #22 owns final wording; ghfake counts `neutral` as passing, so a hold must be `failure` |
| 2026-12-19 | `MC_GITHUB_APP_ID` joins the non-secret `MC_*` settings; `mc dev` prepares/migrates the dev database, gives each role its own database user DSN and passes the App id to the signer | #14: the signer needs its non-secret App id, and roles connect as least-privilege `mc_signer` / `mc_app` |
| 2026-12-19 | CI runs `make race` only on pushes to `main`; the `check` job cap goes to 20 minutes with 10-minute caps per make step | #34: PR #31 finished check and race green but was cancelled at 10:00 during the post-job cache save; PR runs halve in length and cost, and `main` still runs the race detector |
| 2026-12-19 | Ruleset `main` requires the `check` job, pinned to GitHub Actions (15368), bypass list empty | #6 S-1/S-2: CI exists now; pinned for the same reason `mc enforce` pins |
| 2026-12-19 | `events` stores the canonical JCS bytes (`body`) as the hash preimage instead of a `payload jsonb` column, and adds `writer` | #10: jsonb rewrites numbers and key order; `writer` binds signer facts to the signer's role |
| 2026-12-19 | The `event_heads` row is maintained by the insert trigger in the same transaction, and `mc_lock_head` serializes appenders per org | #10 S-10-4 tail truncation detection and no forks under concurrent appends |
| 2026-12-19 | sqlc runs through `go run` at pinned v1.31.1 with committed output in `internal/store/queries`; goose v3.30.2 is a library | #10: no cgo on the build VM; the database layer stays typed and drift-checked |
| 2026-12-19 | Stack names may not start with `test-`; `pgtest` sweeps dead `.mc/test-*` directories | #24: a dev stack must never be deleted by another package's test sweep |
| 2026-12-19 | `mc dev` does not start `egress`; how dev exercises egress against ghfake is decided with the egress task in M4 | #24: design egress refuses plain HTTP and loopback, ghfake is plain HTTP on loopback, and a dev exception would be a dev-mode branch; dev has no network isolation to enforce |
| 2026-12-19 | Roles read non-secret deployment settings from `MC_*` env (`internal/settings`) and `mc dev` children get an env allowlist only, never the supervisor's environment | #24: roles stay free of a dev mode, parent tokens and model keys do not leak, and no secret goes in env or argv |
| 2026-12-19 | The age key-file read path of Secrets (one SOPS file per service, decrypted in memory with injected identities, the App key used only through a sign-this-JWT seam) is built in M1, ahead of M4; other keyslots, sealed boot and runtime secrets stay in M4 | The signer (#14) needs its App key in M1 without plaintext on disk, in env, argv or stdin; SOPS is linked only by cmd/mc |
| 2026-12-19 | ghfake push is all-or-nothing: when any ref in a push is refused, every ref is reported `ng` (refused refs with their rule reason, the rest `push declined due to repository rule violations`) and nothing is written, fixing #12's `ok` for unwritten refs | #13: real GitHub applies refs one by one, but ghfake must never report `ok` for a ref it did not write |
| 2026-12-19 | ghfake refuses fake-only 422s for rule types, rule fields, bypass actors and enforcement `evaluate` it cannot enforce | #13: accepting a rule ghfake can't enforce would silently skip enforcement in gate tests |
| 2026-12-19 | ghfake counts a completed `neutral` check as passing, matching GitHub; the signer must never post `neutral` for a held PR | #13: coordinator approved GitHub parity; #14 and #22 were told to post failure, not neutral, for a hold |
| 2026-12-19 | ghfake's merge endpoint builds merge, squash and rebase commits with the system `git` (`merge-tree --write-tree`, `--merge-base`, `commit-tree`) and refuses non-linear rebase heads | #13: the enforcing merge needs real commits; system git was already required by ghfake |
| 2026-12-19 | ghfake webhooks are JSON-only, loopback-only, one attempt with no retry, HMAC-SHA256 only with no SHA-1 header, and hook secrets live in memory only (masked as `********`, never in `state.json`; unavailable secrets fail closed after reopen) | #13: keep the fake from relaying to arbitrary hosts (SSRF) and keep state limited to token hashes and App public keys |
| 2026-12-19 | ghfake requires git >= 2.40 | #13: the merge endpoint and rebase need `merge-tree --write-tree` and `--merge-base` |
| 2026-12-19 | Path rule package (`internal/checks/pathrule`, check `ci-workflow-edits`): matches old and new paths, normalizes path tricks, follows symlinks into protected paths, and holds truncated lists; x/text added for NFKC and case folding | #21: the .github/workflows rule described in M1 and product.md; the standard library has no NFKC |
| 2026-12-19 | Engine digests and canonical hashes reject invalid UTF-8 and integers outside ±2^53 instead of failing open or replacing bytes; release actions with failing digests/invalid fields are refused with `invalid_action` and signatures with `invalid_signature`; release ordering uses a total field comparison without canonical JSON; `Decision.Passes()` requires a valid, complete `Decide`-produced decision | #11 fix round: a digest error could match a zero digest and count a release, `json.Marshal` UTF-8 replacement collided hashes, and `Passes()` trusted public fields on constructed/unmarshaled decisions |
| 2026-12-19 | `Decide` takes the subject as a fourth input and reads no clock; release expiry is judged at signing time. Fail-closed readings of open points: the default pass threshold is all required weight; advisory checks carry no weight but their errors hold and approval waits for their verdicts; complete held and needs-person decisions are releasable; releases must be signed at or after the last verdict; duplicate verdicts take the most severe; unreachable thresholds and unreleasable quorums are invalid policy; synced passkeys and initiator releases are off by default | #11: the engine must be pure and deterministic, and the design left these choices open; each reading is the strictest one |
| 2026-12-19 | Test and dev Postgres comes from pinned zonky binaries via an in-repo runner (no Docker, no daemonizing library); tests use Postgres 18 and compose (M4) pins the same major; race tests are CI-only | #19: no root or Docker on the build VM, and stability under parallel tasks |
| 2026-12-19 | ghfake encodes responses with its own GitHub-shaped types instead of go-github's structs | #12: go-github's `omitempty` pointers drop required `null` fields, so its structs can't produce valid GitHub responses; go-github stays the test client |
| 2026-12-19 | ghfake backs repos by bare git repositories through the system `git` instead of go-git | #12: diff fidelity and receive-pack behaviour match GitHub's git, and the system `git` is already present on the build VM and CI |
| 2026-12-19 | CI runs `make check` on PRs and pushes to `main` in one `check` job; `scripts/` and `.github/workflows/` join the layout | #9 S-9-4/S-9-6: the pipeline described PR CI but not the job, and the repo scaffold exists now |
| 2026-12-19 | The test org's token also lives on the build VM, as a separate token from CI's, and the test App's key will too; the org is created now, not at the end of M1 | Agents building `init`, `enforce` and doctor need to create repos and set org-wide states directly; the org is throwaway, so its admin is an accepted risk (Abdul) |
| 2026-12-18 | No per-task sandboxes: the VM is the boundary. Tasks run in parallel in separate worktrees, each with its own database and ports, through `mc dev` | Abdul's decision: the build VM holds only this repo's token and a capped model key, so a sandbox per task adds little |
| 2026-12-18 | Agents work on a dedicated build VM, not cloud sessions; test org settled (separate Team org, no persona accounts, Enterprise trial before launch); `mc enforce` falls back to per-repo rulesets, and init and doctor report private repos the Free plan can't gate | Where agents run decided; GitHub's plan limits checked |
| 2026-12-17 | Re-review requests placed in v0.2 (the source listed them under both v0.1 and v0.2); doctor gets its own read token; agent token gains workflows write | Bootstrap review |
| 2026-12-17 | Agents merge their own PRs unless a PR needs Abdul; this file is canonical in the repo | Abdul's standards for the repo |
| 2026-12-17 | Design written: Go and Postgres; encrypted secrets with TPM boot; open-weight models first; locked-down compose with optional gVisor; ghfake; throwaway agent sessions instead of a build VM | Two design passes with Abdul |
