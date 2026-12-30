# doctor

## Goal

`mc doctor` should show, with evidence and an exact fix, every way the gate could be skipped, and say "unknown" when it can't look. Today it covers the probes listed below.

## How it works today

- **A catalogue of probes.** Each has an id (`MC-D-014`), a scope (`org` or
  `repo`), a severity, the evidence, what was expected, and the fix as one
  short instruction, usually "run `mc enforce`" or a GitHub settings path.
- **Output:** versioned JSON, with Markdown rendered from it. `--format agent`
  adds a preamble telling an agent what it may fix and what must go to a
  person, such as bypass lists and the org's plan. The preamble is an
  instruction to the agent; nothing enforces it.
- **Advisory review:** `mc init github`'s advisory review is these protection
  probes, run once at install.
- **Never a false OK:** a probe without the permission to look reports
  unknown.
- **Report (`mc-doctor-report-v1`):** `internal/doctor` owns the core
  org/repo report and `cmd/mc/doctor.go` the CLI. JSON is
  `{"schema":"mc-doctor-report-v1","findings":[...]}`, sorted by id, scope,
  target and evidence, with no timestamps so identical input gives identical
  JSON and Markdown; each finding carries `id`, `scope`, `target`, `severity`
  (`high`/`medium`/`low`), `status` (`ok`/`finding`/`unknown`), `evidence`,
  `expected`, `fix` and `person_only`. `RenderMarkdown` renders a summary and
  one section per finding from the same report. Closed probe set:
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
  without the new permission is a finding naming it; a GitHub transport
  error, timeout, 5xx or 429 is classified `github_unavailable` by the signer
  and becomes `TokenUnavailable`, so `MC-D-010` is unknown with evidence "the
  signer or GitHub didn't answer" instead of blaming the App; signer
  unreachable is unknown; existing installations must approve the grant before
  any doctor token can be minted, leaving `MC-D-010` a finding and the other
  probes unknown while the gate keeps working on its other tokens),
  `MC-D-011` private repo on the Free plan ungatable (person-only: org
  Settings → Billing and licensing → Upgrade to Team; making the repo public
  instead is the person's own choice and can't be undone; public Free is
  gatable), `MC-D-012` org/repo scope/read gaps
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
- **Agent format (`--format agent`):** `RenderAgent` renders the same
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
  shown. `mc doctor --format markdown|json|agent` keeps Markdown as the default; other `--format` values exit 2; the report exits 0 only when every finding is `ok`, 1 otherwise.
- **Status screen:** `/posture` runs the org/repo report for each connected
  repo (default branch only) and shows one card per repo: the `MC-D-001` to
  `005` and `010` to `014` probes including the org-scope `MC-D-012`, a
  headline, problem and couldn't-check rows with evidence and fix, passing
  settings in a closed list, and Check again. A missing or unknown probe is
  never shown as OK, repeated findings for a probe count by the worst status
  (finding, then unknown, then ok), and branches other than the default are
  listed under "What this page doesn't check".
- `mc doctor --host` checks the mirror's configuration, that its endpoint is HTTPS and doesn't resolve to a forbidden address (the `EGRESS` finding), that it can be reached, and its bucket. It does not check any network egress rule.

### Packages

- `internal/doctor/`: `mc doctor --host` mc-doctor-host-v1 findings (CONFIG/EGRESS/REACHABLE/BUCKET, sorted by id, read-only S3); `mc doctor` org/repo core report `mc-doctor-report-v1` (closed probes MC-D-001..005, MC-D-010..014 including per-branch checks, old plain name and multi-branch/mismatched ruleset findings, JSON + Markdown, signer doctor-purpose token per repo, unknown on read gaps, no admin token); `--format agent` (`RenderAgent`, deterministic read-only `mc-doctor-report-v1` preamble, one-line plain-text sections)

## Not built yet

- Probes for approval of the most recent push and stale approvals, two-factor sign-in, admins and org owners, outside collaborators, deploy keys and other Apps with write access, Actions token defaults, "Actions may create and approve PRs", workflow-run approval for forks and protected environments.
- Fixes as exact `gh api` calls, and a team scope.
- `mc doctor --host` checks for the network self-test, gVisor and secrets in environment variables (#151, #152).
- Recorded responses from a live test organization, refreshed nightly (#131, #153).
- Doctor on a timer (#165).
