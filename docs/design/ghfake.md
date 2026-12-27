# ghfake, the local GitHub

## Goal

Agents and tests can run the whole gate against a fake GitHub that enforces the same rules as the real one, with no network and no account.

## How it works today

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
  `apps/delete-token`); the manifest flow (requires `url`, stores
  it as the App's `external_url`, makes webhook, events and callbacks
  optional, and returns a null `webhook_secret` with no hook config when there
  is no webhook); orgs with owners and members, repos and org App installation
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
  remain 501); effective branch rules with ruleset source/id metadata; HMAC-signed webhooks whose `sender` is a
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
  diff/commits based on it, `GET /pulls` supports GitHub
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
- **Answers 501:** team and member listing, Actions settings, organization
  hooks, check suites, writing file contents, webhook deliveries, single reviews
  and changing branch protection.
- **OAuth strictness:** authorize requires `state` (echoed byte for byte),
  PKCE `S256` and an exact registered `redirect_uri`; a mismatch is an error
  page, never a redirect. The token step rechecks the client secret, redirect
  URI and verifier, sends GitHub-shaped HTTP 200 errors, issues no refresh
  tokens and no scopes. `ghu_` user-to-server tokens work on `GET /user` and
   on check-run routes under GitHub's rule: the App's own
  permission, the person's repo access and an active App installation covering
  the repo must all allow it, and a check run created this way belongs to that
  App (so a writer signed in through the gate's own App can post a passing `merge-checkers` check, as on GitHub). Classic user tokens still cannot use check-run routes,
  and every other route stays refused for App user logins — the fake is
  stricter than GitHub there because no product flow needs a user login for
  them. The persona picker signs in as any fake user, remembers the browser's
  signed-in user in an HttpOnly session cookie and skips the picker unless
  `prompt=select_account` is sent (a later wrong-account retry must ask for
  the picker). Device flow is off by default (`POST /login/device/code`
  returns `device_flow_disabled`); a fake-only control switches it on per App
  (`PUT /_ghfake/v1/apps/{id}/device-flow`) for tests, and enabled calls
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
- **Responses are validated against a pinned OpenAPI slice.**
  ghfake's own request and response types are written against a pinned,
  committed slice of GitHub's published OpenAPI description, and responses are
  validated against it in `make check`; go-github is the client in every test,
  so the client the gate uses reads every response. Multi-person scenarios run on ghfake only, since the test org has no persona accounts.

- **Ships to users:** `mc demo` runs the whole gate against ghfake, so anyone
  with a Linux checkout, Go and git can try it in two minutes with no GitHub App (see
  [`mc demo`](playground.md#mc-demo)). `mc play` (see
  [`mc play`](playground.md#mc-play)) seeds a local `acme/storefront` ghfake world
  through the control API and real git pushes so the embedded React UI can be
  clicked through end to end in a browser with a real passkey or the Chromium
  virtual authenticator.
- Merges use the system `git` rather than a Go library, so diffs and pushes match real git. It needs git 2.40 or later for `merge-tree --write-tree --merge-base`.
- Rebase merges refuse a head that is not linear.
- ghfake refuses a ruleset rule it can't enforce instead of ignoring it.
- Responses use ghfake's own types, because go-github's `omitempty` fields drop `null` values the real API returns.
- Webhook secrets are masked in responses.
- Its form pages allow only named loopback hosts, because Chromium rejects IPv6 addresses in a content security policy.
- The pinned OpenAPI slice adds the `organization_rulesets` permission by hand, because GitHub's published file lacks it.

### Packages

- `internal/ghfake/`: the local GitHub fake (repository, PR, check and ruleset routes, rulesets/org rulesets with plan limits, branch protection/rules reads, OAuth, App manifest registration page + unauthenticated conversion endpoint and App/installation permissions+events state, pinned OpenAPI slice; merges keep the PR's earlier base SHA, merged PRs keep their diff, and pull listing supports sort/direction; check-run user logins follow GitHub's App+person+installation rule, manifest `url` required with optional webhook/events/callbacks, browser account-picker memory, device-code route/control and org App installation listing)

## Not built yet

- Each night, the same scenarios on the real test organization, replayed against ghfake and compared. Parity is the share of scenario steps that match, and every mismatch is a bug in the fake (#131, #153).
