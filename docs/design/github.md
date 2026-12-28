# GitHub

## Goal

Each team should have its own GitHub App and one required check per protected branch, so only that team's signer can satisfy it.

## How it works today

Each team gets its own GitHub App and one required check per protected branch
(`merge-checkers/<branch>`); daily development runs against `ghfake`, a local fake of GitHub.

- **`mc init github` runs the manifest flow.** The App's private key goes straight
  into the signer's encrypted secrets file and never touches the database. The
  admin token used at install isn't kept.
- **Permissions:** checks write, pull requests write, contents read, members
  read, administration read, organization administration read and organization
  rulesets read. Nothing else. GitHub's UI calls the
  `organization_rulesets` permission **Rulesets** under **Organization
  permissions**. Existing Apps created before organization rulesets read was
  added must add that read-only permission and approve the updated
  installation grant; until they do, GitHub refuses the whole doctor-purpose
  token (422), so `mc doctor` reports `MC-D-010` with its other probes unknown
  and `mc enforce` prints no plan commands in either scope, while checks,
  ingest and settling use other tokens and the gate keeps working; see
  [`docs/runbooks/github-app-permissions.md`](../runbooks/github-app-permissions.md).
- **Client (`internal/github`):** wraps go-github behind an explicit API base
  URL (`MC_GITHUB_API_URL`) with no fallback to api.github.com, validates and
  normalizes the URL, refuses redirects, sets timeouts and caps response
  sizes. Its App client signs a fresh JWT through `appkey.JWTSigner` and
  refuses an empty or nil permission map (GitHub would inherit every grant).
  The signer mints read tokens from the fixed purpose table (`ingest`:
  contents, pull requests and members read; `doctor` adds administration,
  organization administration and organization rulesets read; both one
  repository, metadata read only besides) and its own settle token with only `checks:write`; a returned
  permission outside the request fails closed. The package also has `GetPull`, `ListPullFiles`/`ListPullCommits`/`ListReviews` (pages of 100),
  `CompareMeta` (merge base) and `CompareDiff`, `GetCommit`, `GetTree`,
  `GetBlob`, and conditional `ListOpenPulls` (`If-None-Match`, 304 is not an
  error). `ListMergedPulls` is ready for backtests but nothing calls it yet: closed PRs read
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
  `internal/github/oauth.go` is the only OAuth client: authorize URL from `MC_GITHUB_WEB_URL` + `/login/oauth/{authorize,access_token}` with no scopes, `prompt=select_account` so GitHub always shows its account picker, PKCE S256, explicit redirect URI, no redirects, response caps, client secret in the token form body only, `GET /user` with the `ghu_` token, and the token cleared/discarded after use; `NewOAuth` validates the web URL (http allowed only for localhost/loopback) and `DeriveKey` derives the OAuth-cookie key.
  It also has the read methods doctor and onboarding use, all on the explicit API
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
  JSON and redirected responses fail closed. The product App and the doctor read table include `organization_rulesets: read` for organization ruleset reads (doctor gets only
  read permissions; see the GitHub App permissions runbook).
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
  sensitivity, length, `%` and `/` handling) have not been verified against live GitHub.
- The gate holds no permission to change branch protection, so a stolen gate can't lower it. A person runs the commands `mc enforce` prints.
- App and installation permissions are read as raw maps, because go-github v93 drops `organization_rulesets`.

### Packages

- `internal/checkname/`: ContextFor(baseRef): the one per-base GitHub check-name encoder shared by signer, enforce, doctor and tests (percent-encodes bytes outside [a-z0-9._/-], max 100-byte context, empty/over-long refused)
- `internal/github/`: explicit-base GitHub read layer: org/repo/installation, repo/org rulesets incl. `includes_parents`, effective branch rules, branch protection and admin-token-path plan read; no redirects, response caps, sorted bounded pagination with Link loop guard, token clearing; ingest/tree/blob/compare/review reads; App manifest types/build/validate and origin validation, strict unauthenticated `POST /app-manifests/{code}/conversions` with redacted secret carrier, `GetAuthenticatedApp`, org repo listing and admin org ruleset inventory; bounded `ListMergedPulls` (merged PRs into the default branch, newest merge first, 10-page cap with `Partial`, limit up to 500) and merged metadata on `Pull`

## Not built yet

- A run against live GitHub, including the real check-name rules: case, length, `%` and `/` (#127, #131).
- Merge queue: a `merge_group` event should get a decision on the merged result, where the plan has it. That may need the merge queues read permission; GitHub's docs still have to confirm it.
- Backtests, which will use `ListMergedPulls` (#200).
- PRs from forks (#196).
