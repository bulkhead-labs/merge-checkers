# GitHub App permissions runbook

Merge Checkers uses one GitHub App per team. `mc init github` creates it from
the product manifest with exactly this closed permission set and nothing else:

| Permission | Level | Used for |
| --- | --- | --- |
| Checks | read and write | post the per-base `merge-checkers/<branch>` check |
| Pull requests | read and write | ingest PRs and update PR state |
| Contents | read | read commits, diffs, trees and blobs |
| Members | read | org membership and team reads |
| Administration | read | repository rulesets, branch rules and branch protection reads |
| Organization administration | read | organization metadata and org App installation reads |
| Organization rulesets | read | list and read organization rulesets for org-scope `mc enforce` |
| Merge queues | read | only when merge-queue events are enabled |

The App never gets write access to rulesets, branch protection or bypass
lists. A person applies the `gh api` commands `mc enforce` prints.

## Why `organization_rulesets: read` was added

GitHub requires `organization_rulesets: read` or `organization_administration:
write` for `GET /orgs/{org}/rulesets` and `GET /orgs/{org}/rulesets/{id}`.
The App's read-only `organization_administration: read` grant is not enough
on live GitHub. `mc enforce` in org scope (the default on Team and
Enterprise) needs those org routes to confirm existing org rulesets and plan
their safe updates.

`mc doctor` and `mc init github` read organization-sourced ruleset details
through the repository route instead
(`GET /repos/{owner}/{repo}/rulesets/{id}?includes_parents=true`, accepted
with metadata/administration read). That route works with the old grant for
inspection, but GitHub omits `repository_name` from its response, so it
cannot be used by `mc enforce` to rewrite an org ruleset.

## Upgrading an existing App installation

Installs created before this permission was added do not get it
automatically. The App private key, client id/secret, webhook secret and
existing rulesets do not change; only the App permission grant needs an
update and approval:

1. Open the team's GitHub App settings (`Settings → Developer settings →
   GitHub Apps → Merge Checkers → Permissions & events`), or the App settings
   page linked from the organization's installed Apps.
2. Under **Organization permissions**, set **Organization rulesets** to
   **Read-only** and save the App settings.
3. GitHub marks the new permission as pending for existing installations. An
   organization owner reviews the updated permissions on the installation
   (`Organization settings → GitHub Apps → Merge Checkers → Configure`) and
   approves/accepts the update if prompted. In some cases GitHub prompts to
   reinstall or re-approve the installation; keeping the same App id and
   secrets is required for the signer to keep minting tokens.
4. Re-mint tokens by re-running the command; installation tokens issued
   before the grant lack the permission.

Re-running `mc init github` is not required for an existing App and its
manifest flow refuses existing secret files.

## What happens before the permission is granted

- `mc doctor` reports `MC-D-010` as a finding: the doctor read token is
  missing the required read permission, naming `organization_rulesets`
  (`the App installation is missing required read permissions:
  organization_rulesets`). If the signer cannot mint the token at all because
  GitHub refuses the permission request, `MC-D-010` reports the signer refusal
  instead; both name the App installation as the fix.
- `mc enforce` in repo scope and `mc doctor`/`mc init github` inspection keep
  working through the repository route; any ruleset detail they cannot read
  is an open `MC-D-012` / fail-closed finding, never a silent pass.
- `mc enforce` in org scope prints a note that the organization ruleset list
  is unreadable and opens `MC-D-012`; it cannot confirm existing org rulesets
  or print their legacy upgrade until the permission is granted.

## Verifying the grant

1. Run `mc doctor --org ORG --repo OWNER/REPO --format json`. `MC-D-010`
   should be `ok` and its evidence should include
   `organization_rulesets=read`.
2. Run `mc enforce --org ORG --ruleset-scope org OWNER/REPO`. The plan's
   notes should no longer say the organization ruleset list is unreadable, and
   existing org rulesets are read through `GET /orgs/{org}/rulesets/...`.
   Hidden org-sourced `bypass_actors` still require a person to check them in
   GitHub, so the plan keeps the open `MC-D-004` unknown finding as before.
