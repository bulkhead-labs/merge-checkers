# Onboarding: advisory mode, `mc init` and `mc enforce`

## Goal

A team starts in read-only advisory mode, sees what is unprotected, and turns the gate on with commands a person runs. The gate should never need an admin token to work.

## How it works today

### Advisory mode

- **Advisory mode, then enforce.** Advisory mode is read-only: `mc init github`
  runs doctor's protection probes on each repository and reports each hole with
  its fix, writing no ruleset and no branch protection. It covers the default
  branch, every concrete branch named in an existing ruleset, and any
  `--branch` value. It doesn't ask anyone to confirm that list, and it doesn't
  find branches that only have classic branch protection; name those with
  `--branch`. The App's existing read
  permissions are enough, and it doesn't use GitHub's Enterprise-only
  "Evaluate" status. Advisory or enforced is not a stored setting. A repo
  is enforced when its required ruleset is in place on GitHub (check
  required, pinned to the App, empty bypass list), and back to advisory if that
  ruleset is deleted. The gate doesn't track this itself or show it in the UI;
  `mc doctor` and `mc enforce` report it when someone runs them. `mc enforce`
  generates the exact `gh api` commands and holds no admin token.
- **Ruleset scope follows the plan.** `mc enforce` writes the commands for
  org rulesets where the plan has them (Team, Enterprise) and for per-repo
  rulesets otherwise. A private repo in an org on the Free plan has no
  rulesets, so it can't be gated; `mc init github` reports each one as
  `MC-D-011` in its advisory review. Plan
  limits are in [`product.md`](../product.md#github-setup). `mc doctor` reads
  repo-scoped rulesets with `includes_parents=true` and effective branch rules
  using the doctor-purpose read token, reports `unknown` for org-sourced
  fields a read token cannot see (notably `bypass_actors` on org rulesets) and
  never reports a false `ok`; it holds no admin token. The org/repo core
  report is `mc-doctor-report-v1` ([`doctor.md`](doctor.md)).

### `mc enforce`

- **How it runs:** the pure planner lives in
  `internal/enforce` and the read-only CLI in `cmd/mc/enforce.go`:
  `mc enforce --org ORG [--ruleset-scope org|repo] [--hint FILE] [--branch
  B]... <OWNER/REPO|all>`. It mints the existing signer doctor-purpose read
  token per repository (never an admin token, no signer or App permission
  change) and prints deterministic person-run `gh api --method POST|PUT
  '/orgs/{org}/rulesets...' --input - <<'JSON'` commands whose JSON comes
  from `encoding/json` with validated and quoted path segments (`.`/`..` and
  bad owner/repo/branch rejected, plus a shell-safe quoted heredoc and no
  tokens in output). Ruleset names in labels are `%q`-quoted, so a line break
  in a ruleset name cannot inject a fake `gh api` command into the printed text.
  Known gap: other gate check names from an existing ruleset are printed
  unquoted in the drift text, so read the commands before running them. Each
  protected branch gets one ruleset whose name and
  required check are both `checkname.ContextFor(branch)`, with
  `conditions.ref_name.include` exactly `["refs/heads/<branch>"]` and
  `exclude: []` (no wildcard, no `~DEFAULT_BRANCH`; renaming the default
  branch shows up as a doctor finding for the new branch);
  `integration_id` is the App id from `MC_GITHUB_APP_ID` (or the non-secret
  init hint `app_id`), `bypass_actors` is `[]`, `enforcement` is `active`
  (Enterprise `evaluate` is never generated), `target` is `branch`, and every
  body adds `deletion` and `non_fast_forward`. Protected branches are the
  repository default branch, concrete `refs/heads/...` branches discovered
  from existing rulesets and explicit `--branch` values. In repo scope a
  shared org ruleset can name a branch the repository doesn't have, and
  `mc enforce` still asks for a ruleset on it. In org scope,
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
  writes `do_not_enforce_on_create: false`: an existing `true` or omitted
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
  `app_id` up to 2^53-1 and at most 1000 valid org repos) is the
  non-secret `github-app.json` that `mc init github` writes, or a file in the
  same form; because the doctor
  token is repository-scoped and cannot list organization repositories, `all`
  uses the hint's `repos` list and fails closed without it. Add a new repository
  to that file by hand: `mc init github` won't run again over existing secrets
  files. Org ruleset inventory is read with `GET
  /orgs/{org}/rulesets` when the read token can see it and otherwise only
  through repositories the ruleset already targets; the org list/detail routes
  require `organization_rulesets: read` (or `organization_administration:
  write`), which the product App and doctor read table grant, while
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
  prints usage and exits 0.

### `mc init github`

- **How it runs:** `mc init github --org ORG --origin URL
  --secrets-dir DIR [--signer-age-identity-file FILE | --signer-keyslot
  KIND[:PATH]]... [--app-age-identity-file FILE | --app-keyslot
  KIND[:PATH]]... [--admin-token-file FILE] [--repo OWNER/REPO]...
  [--branch B]... [--hint-out FILE] [--manifest-timeout SECONDS]
  [--install-timeout SECONDS]`
  is a second stage beside `mc init keys`. It takes repeatable `--signer-keyslot`/`--app-keyslot` specs, keeps the existing age identity
  flags as the age key-file keyslot shorthand, enforces at least two distinct
  keyslots, at most one TPM and at least one recovery keyslot (boot defaults
  are TPM or passphrase; explicit sets may pair any supported kinds), and
  pre-validates non-interactive keyslot files/plugin availability/known
  duplicate recipients before the manifest flow (passphrase prompts and the
  final duplicate check stay after conversion). Without keyslot flags it picks TPM + YubiKey
  or passphrase + YubiKey from the `/dev/tpmrm0` probe, but the services can't
  open files sealed only to those yet; see [secrets](secrets.md). It starts a `127.0.0.1:0` loopback server
  whose form page POSTs the exact product manifest to
  `{web}/organizations/{org}/settings/apps/new?state=...`: name
  `Merge Checkers`, `url=<origin>` (GitHub's required homepage field),
  `hook_attributes.url=<origin>/webhooks/github`
  (`active:true`), `redirect_url=http://127.0.0.1:<port>/manifest/callback`,
  `callback_urls=[<origin>/enroll/github/callback]`, `public:false`,
  `request_oauth_on_install:false`, the closed permission set (checks write,
  pull_requests write, contents/members/administration/organization_administration/
  organization_rulesets read; nothing else) and the closed event set (push, pull_request,
  pull_request_review, check_run, repository_ruleset).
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
  installation token is stored. The advisory review reuses the doctor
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
  `apps/create-from-manifest` (unauthenticated).

### Packages

- `internal/enforce/`: pure `mc enforce` planner: facts in, deterministic `gh api` POST/PUT ruleset commands, findings and person-only findings out; no I/O, no tokens, no admin path, no evaluation enforcement

## Not built yet

- Proposing every branch that has classic branch protection, and asking the person to confirm the protected branches.
- Quoting every GitHub-supplied name `mc enforce` prints, and skipping branches that don't exist (#283).
- Treating an omitted `do_not_enforce_on_create` as false. If GitHub leaves it out of its answers, `mc enforce` asks for the same change on every run (#214).

- One `mc init` wizard that covers keyslots, the App and the first key. Today `mc init keys` and `mc init github` are separate commands (#150).
- `mc init` from the published image with `docker compose run` (#152).
- A run on a live test organization (#131).
