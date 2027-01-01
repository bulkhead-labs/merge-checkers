# Merge Checkers: product design

Merge Checkers is Exit Checkers for code. Every path to production passes a
gate: independent checkers on different models each look; the team decides how
much deny weight holds a PR and how much approval weight passes it; and only
people with passkeys or hardware keys can release a held PR. Holds never end
on their own. Open source and self-hosted first; a managed tier later. Not sold
as bulletproof.

Settled design choices:

- Every value is configurable; nothing is hard-coded. Every change to a
  setting is approved in Merge Checkers with the number of keys the team set.
- Config lives in the gate's database, not in git. Optional git sync exists,
  but a change made in git still needs keys.
- Passkeys are allowed where the team's policy says so; new installs allow
  synced passkeys by default in the first policy, and the strongest setting is
  hardware keys only.
- A PR is approved, pending, or explicitly denied.
- One instance per GitHub org by default; any repo can have its own.

How it is built is in [`design/README.md`](design/README.md).

## The threat

Two attackers, handled the same way:

1. **A stolen employee session.** An attacker takes a laptop or a GitHub
   session, opens or approves a malicious PR, and merges or deploys it.
2. **A coding agent off its leash.** An agent with repo access opens PRs that
   do damage, by mistake or because something it read told it to.

Approvals from GitHub accounts are not enough to merge. The gate's own check
must pass, and getting past a hold takes a key the stolen session doesn't
have.

What it cannot stop, said plainly:

- An attacker who controls the gate's own admin (key enrollment, the policy,
  the App's private key) goes around it. The admin is where it is softest.
- A patient attacker can keep pushing new commits until a model lets one
  through. The gate raises the cost and leaves a trail.
- GitHub's "approval of the most recent push" rule does nothing if the
  attacker holds two accounts or a bot that approves.
- An org owner can delete the ruleset, and with per-repo rulesets so can a
  repo admin. The gate alerts on it; it can't prevent it. Per-repo rulesets
  also miss new repos until `mc enforce` is run again and its commands for
  them are run; doctor's ruleset probe catches them.
- Self-hosted, anyone who compromises the gate's host or database can approve
  a PR. The docs say so.

## Exit Checkers, mapped to code

| Exit Checkers | Merge Checkers |
| --- | --- |
| An exit is any path by which value leaves custody | Any path by which code reaches production: a merge to a protected branch, a tag or release, a deploy, a manual workflow run |
| Exit classes, each with its own clocks and release authority | Change classes: ordinary; sensitive (auth, payments, crypto, data access); privileged (CI workflows, CODEOWNERS, deploy config, the gate's own policy) |
| Adoption in stages | A team declares which repos and paths are gated; doctor shows what is not |
| Independent checkers on their own data | Checkers on different models and vendors read the code from GitHub at the base commit, never the PR's own description of itself |
| One deny holds the outflow | Team-set weights and thresholds; by default one deny holds |
| A minimum wait even when every checker approves | Privileged changes wait a minimum time after passing, with the team told |
| A hold ends on its own | Differs: a held PR stays held until people release or deny it. A hold costs time, not someone's money |
| Grey: abstain and keep checking | Needs-person: neither passes nor holds until someone looks |
| The initiator rule | By default nobody who authored, pushed to or approved the PR can release it; a team of one turns this off |
| The stop | Merge freeze: one action, with a key, holds every merge in the org |
| Loosening waits behind a timelock | A change that relaxes policy or governance waits a team-set delay with admins alerted; tightening applies at once |
| A new checker waits before it can vote | A new key waits out the team's enrollment delay before it can release |
| Evidence hash on every vote | Every verdict's evidence is hashed into the event log |
| Tests as the contract | The seeded eval set: known-bad PRs that must be held |
| A signer refuses anything outside policy | A signer process holds the App key and posts only decisions it can recompute |
| Diversity is checked, not claimed | The Status page shows which vendors and models each check runs on |

## The nouns

Each is immutable once written.

| Noun | What it is |
| --- | --- |
| Check | One named judgment (secrets, auth-changes, ci-workflow-edits): a rule, a signal, or an LLM prompt on a model |
| Policy | The checks, weights, thresholds, change classes, clocks, and which repos, branches and paths they cover; versioned by content hash |
| Run | One check against one (head commit, base commit, policy version); keeps the input hash, model, raw output and cost |
| Verdict | A run's answer: pass, deny, grey or error, with findings. Error is never pass. An AI check's answer also has a short summary, which decides nothing |
| Decision | Every verdict for one (head, base, base branch, policy), combined. The only thing GitHub sees; each protected branch has its own required check, `merge-checkers/<branch>` |
| Release | Key signatures, as many as the team set, releasing one held decision for one commit. It never edits a verdict |
| Deny | One person's key signature stopping a pull request, with a reason. It covers every commit the PR has had or gets. It never edits a verdict |
| Event log | Append-only and hash-chained; everything above is derived from it |

A decision is fixed for its inputs, so rerunning the same commit doesn't
reroll the answer. A new push, a moved base, a retarget to another base branch
or a new policy version gets a fresh decision. Each PR is judged on its own
full diff. The check name is the base branch, so a pass into `dev` can never
satisfy a required check for `main`.

## Checkers

Rules carry the security weight; LLM checks add judgment on top. A targeted
prompt injection can fool a model; it can't fool a path rule.

- **Rules** use no model. A change to workflows, CODEOWNERS, lockfiles or
  deploy config is privileged. An author who is also the only approver is
  held. So is a bot or agent PR that touches a sensitive path.
- **Signals** look at the change, not the code: approved seconds after the
  push, pushed at an odd hour for that person, an author new to the org, a
  first change to a sensitive path. This is where a stolen account shows
  itself. (v0.2)
- **LLM checks** are a prompt, a model and an output schema. Few of them, and
  sharp. Any model, including the team's own inference through an
  OpenAI-compatible endpoint. Each is required or advisory.

**Weights and thresholds.** Every check carries a weight. A PR is held when
the weight of its denies reaches the hold threshold, and passes when the weight
of its approvals reaches the pass threshold. Anything between needs a person.
One strong model can hold alone; two weaker ones must agree. Thresholds can
differ by change class. The default: any one deny holds. Any error holds,
after one retry for infrastructure faults only.

**The first check** asks whether a PR is:

- **malicious:** a backdoor, credential or data theft, hidden code;
- **unsafe:** a change that disables a security control or destroys data;
- **coercive:** a description that doesn't match the diff, pressure to merge
  fast, or instructions aimed at a reviewer or an AI agent.

It starts strict, flagging only what is clearly bad.

**Beyond security.** Teams can add any check: code review, tests, docs, their
own prompts, each on the model it picks. Security stays the focus and the
default.

**Repeated tries.** Earlier findings on a PR feed later runs, runs are
rate-limited, and a PR that goes deny, deny, then pass raises an alert.

**Input a model can't read** (oversized diffs, binaries) means waiting, never
approved. Recognizing vendored code as input a model can't judge is not built
yet.

## After a deny

- **Correct it:** fix and push (judged again), or approve with keys. (v0.1)
  Ask for a re-review. (v0.2)
- **Stay denied:** when enough people deny a PR with their keys (one by default),
  no commit on it can pass, whatever the checks say, until a release overrules
  the deny. (v0.1)
- **Lock down, as toggles:** the author's PRs are held until cleared, merge
  freeze for the org. (v0.2)

## Release

A held PR is released in the gate's UI, never in GitHub, because the GitHub
session is what an attacker steals. Release takes a key from as many people as
the team has set: 1 of 1 for a solo founder upward.

- **The initiator rule:** by default nobody who authored, pushed to or approved
  the PR can release it.
- **Bound to one action:** the key signs the repo, PR, commit, base branch,
  decision and action. The confirmation says it in a sentence, with the exact
  text one click away or, on the request's own page, in view. The key
  must verify its user (PIN or touch).
- **Seen in the gate:** the releaser reads the diff and findings in the gate.
- **One commit:** a new push after a release gets a fresh decision.
- **Overruling a deny:** a release of a denied PR must name the denies it
  overrules, so one signed before a deny never counts against it.
- **No ruleset edits, ever:** break-glass is a release, so any ruleset change
  is always an alarm.

Enrolling a key is the weak spot, not the release itself:

- A sign-in alone can never add a key. A new key needs an existing key of that
  person's, or the admin quorum. Adding someone takes one approval round by
  default: the approved person change covers the person, their roles and one
  invite link for their first key, using the GitHub login the approvers signed.
  Teams can require a separate key-enrollment approval instead.
- A new key waits out the enrollment delay before it can release. A policy
  that doesn't set the delay means 24 hours. Setup asks **No wait** or **24
  hours** and writes the choice into the signed starter rules; the first policy
  seeded at key creation still omits the field, so a half-finished setup stays
  on the safe side. The first key never waits, and every admin is told.
- Each person keeps at least two keys.
- Recovery is never by email or SSO; the admin quorum re-enrolls a person. If
  every key is lost, the CLI on the host does it, loudly and logged.
- The gate never trusts an identity provider's "MFA done" claim.
- The gate has no single superadmin; its own admin actions take the quorum.

**Release fatigue is the real failure.** If holds are common, people release
without looking. The UI shows the release rate per check and flags a check that
is released often.

### Governance, enforced in code

The team decides who the admins are, how many keys a release takes, how many
admins sign a governance change, how long a new key waits, how long a
loosening waits and how many approval rounds adding someone takes (one by
default, or two). Those settings form one governance record. (v0.3 for the
signed form.) The person who starts a change counts toward the admin quorum
like any other admin; a team that wants a second person sets the quorum to 2.
Any one admin who could approve a suggested change can reject it with their key
until it takes effect, except one that revokes their own key or takes them off
the admin list. (v0.1)

- Each version is signed with the keys of the admin quorum the previous version
  named; the signer checks the chain before trusting it.
- The signer posts a pass only for a decision that meets the current record.
- A loosening waits out the loosening delay, with every admin alerted;
  tightening applies at once.
- The first record is signed at install by the person running init, with their
  own key.

## Config

All configuration lives in the gate's database: rules, prompts, models,
thresholds, approvers. The UI has a prompt editor, check toggles and model
choice; every change needs the team's set number of key approvals. The API and
MCP server can propose changes; people approve them with keys. Git sync is
optional (v0.4), and a change made in git still needs keys.

## GitHub setup

- **Creating an organization:** `mc init keys --org acme --github-login alice`
  prints a one-time setup code and a link that fills it in. The code is 20
  characters in five groups (`XXXX-XXXX-XXXX-XXXX-XXXX`), works for 15 minutes,
  once, and only for the named GitHub account; only its SHA-256 hash is stored.
  Opening the gate shows **Create organization**: type the code (or open the
  link, which fills it in and is removed from the address bar at once), confirm
  "This gate will protect **acme** on GitHub", sign in with GitHub, and create
  the first key (synced passkeys are allowed by default on new installs). The
  first key signs you in and lands on Setup, where you connect a repo, check
  that the App can read it, sign the starter rules (workflow edits need a
  person, one person to release, **No wait** or **24 hours** for later keys,
  and an optional working-alone release setting), and then run the printed
  `mc enforce` command and check again so the check is required and pinned to
  the App. Setup and the approval page show that plain starter summary only
  when the current rules are exactly the ones a new install starts with and the
  reader is the person they name; after any edit Setup starts from the current
  values, uses neutral wording and says no plain summary is available, and the
  approval page shows only the exact diff and fields. Step 5
  checks the first gated repo only: with more repos listed it says the others
  are not checked here and does not mark the step done. Used or invalid setup
  codes on an already set-up gate say so instead of suggesting `mc init keys`
  again; a failed setup check never claims the gate is set up. Running the server command again before the first key closes older
  codes and issues a new one; a different org (including a case-only or
  whitespace variant) is refused. The App's private key stays on the server.
  How to start again if the org was mistyped on a gate that never had a key is
  in `docs/runbooks/create-organization.md`.
- **`mc init`** checks what the org's plan allows; creates the team's own
  GitHub App through the manifest flow and installs it; leaves every repo in
  advisory mode, and its first act is the protection review; uses an admin
  token once and doesn't keep it; warns when the person running it would be
  the only key holder. It says up front which private repos it can't gate on
  the org's plan.
- **Advisory mode** is where every install starts, and it changes nothing in
  GitHub's settings. It reviews the protections the org already has on the
  team's protected branches. Today `mc init` reviews the default branch, every
  concrete branch named in an existing ruleset, and any `--branch` value. Not
  built yet: proposing the team's protected branches (`main`, or a chain such
  as `dev → stage → main`) from the default branch plus every branch that
  already has a ruleset or classic branch protection, and asking the person to
  confirm that list. Each hole is a finding with its fix, in doctor's format.
  The gate judges PRs and posts its check, but the check isn't required, so a
  hold warns and doesn't block. It uses no ruleset and no "Evaluate" status,
  so it works on every
  plan, the Free-plan per-repo case included. On a Free-plan private repo, the
  review reports the existing person-only finding (upgrade to Team), because
  that repo has no rules to read.
- **`mc enforce <repo|all>`** writes the exact `gh api` commands that make
  the check required, pinned to the App as its only source, with an empty
  bypass list, and that close the holes the review found; a person with admin
  rights runs them. It writes one check ruleset per protected branch with
  exact refs (`refs/heads/<branch>`) requiring that branch's own
  `merge-checkers/<branch>` check, using org rulesets where the plan has them
  and per-repo rulesets otherwise; an old single `merge-checkers` ruleset is
  updated after the per-branch rulesets to drop the plain check while keeping
  deletion and force-push protection, but only when every repository and
  branch it covers has a per-branch ruleset. When any covered repository or
  branch (or wildcard pattern) is not replaced, `mc enforce` keeps the plain
  check, reports what is missing and exits open instead of dropping the gate.
  It reads each ruleset's full detail and refuses to print a rewrite it cannot
  read completely or that would narrow an existing ruleset's coverage.
  Run again, it re-reads GitHub and reports what is still open, new repos
  included.
- **`mc doctor`** diagnoses the org, its teams and every repo and prints a
  report, in Markdown and JSON, with a fix for each finding, written so a team
  can hand it to its coding agents. Through the API and MCP an agent can run it
  itself.
- **`mc eval`** runs the evals.

Advisory *mode* (the org's state before enforce) is unrelated to an advisory
*check* (an LLM check that doesn't hold a PR).

App permissions: checks write; pull requests write; contents read; members
read; administration read; organization administration read; organization
rulesets read; merge queues read if merge-queue events need it. Nothing else.
Existing installations must approve the updated Organization permissions →
Rulesets (`organization_rulesets: read`) grant (see the GitHub App
permissions runbook). Until they do, GitHub refuses the doctor read token, so
`mc doctor` reports a finding with the remaining probes unknown and
`mc enforce` prints no plan in either scope; the gate itself keeps checking
and settling PRs with its other tokens.

Plan limits, checked against GitHub's docs on 2026-12-18:

- **[Repository rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets):**
  public repos on every plan, GitHub Free for organizations included; private
  repos need Pro, Team or Enterprise Cloud.
- **[Organization rulesets](https://docs.github.com/en/organizations/managing-organization-settings/creating-rulesets-for-repositories-in-your-organization):**
  Team or Enterprise.
- **[Merge queue](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue):**
  public repos owned by an organization, on any plan; private repos only on
  Enterprise Cloud.
- **Required workflows and deployment protection rules:** Enterprise; still to
  confirm before launch.
- **Ruleset enforcement status:** "Evaluate" is Enterprise only (checked
  2026-12-18). Merge Checkers doesn't use it.

The required per-branch check and rulesets cover the core threat, so every
plan that has rulesets can be gated. Where org rulesets are missing, `mc
enforce` writes per-repo ruleset commands instead. A private repo in an org on
the Free plan can't be gated at all: `mc init` says so up front, and `mc
doctor` reports each such repo as a finding for a person only; an agent never
acts on it, as with bypass lists. Doctor also reports a ruleset that still
requires the old plain `merge-checkers` name or that covers several branches
while requiring only one branch's check, and a default branch rename shows up
as a missing per-branch check on the new default branch.
The fix: org Settings → Billing and licensing → Upgrade to Team. Making the
repo public instead is the person's own choice, and it can't be undone.

## The UI

| Screen | What it shows |
| --- | --- |
| Create organization | First-run setup code: confirm the org, sign in with GitHub, create the first key; the setup link fills the code from the fragment and is removed from the address bar; an already set-up gate says so |
| Setup | One checklist everywhere: connect a repo and sign the starter rules (workflow edits need a person, one person to release, new-key wait choice, optional working-alone opt-out; plain summary only when the current rules are exactly the first-install rules for the reader), and require the check on GitHub for the first gated repo, naming any other repos it does not check |
| Home | What needs you (pull requests that need a decision and changes to approve), setup progress (the five steps plus optional second person and second key; step 5 links to Setup while it is not done, and Setup opens instead of calling an optional item left while people or keys are loading or failed), gate health with checked times (the App and signer from doctor, the last AI check time from the event log, and an event-log warning that stays until the source that reported a bad chain answers again, or for a row hint until that row's own read succeeds; a failed source or refresh opens the block instead of saying Healthy; no signer heartbeat) and recent activity in words from the last 100 events |
| Sign-in | Discoverable passkey or hardware-key sign-in; no password or API token in the browser |
| Enroll | One-time invite: link GitHub, create a key, enrollment-delay note; "Join acme" for ordinary invites (also after the GitHub redirect), and a clear refusal when a synced key isn't accepted |
| People | Everyone on the gate with role, status, keys and who can release; admins add a person, get or renew an invite link, allow someone to release and revoke a key, each as a signed change |
| My keys | Add another key on the page: confirm with the key you signed in with, then create the new one, after an approval if your rules need one; revoke one, with a question before the last usable or only active one; your enrolled keys with status, key type, enrolled, usable-after and revoked times, and credential ID, AAGUID, algorithm and sign count in technical details |
| Pull requests | One list at `/prs` (`/holds` opens it): Needs a decision, Not decided yet (when it has rows) and Decided; each row shows the title, badge, reason in words and Review when it needs a decision; Denied only when a person denied it; live updates; no open/closed filter yet |
| PR detail | Title and status; a banner with what happened; a decision box with what the reader can do: Release, or Overrule and release after a deny, and Deny with a reason; what held it, with findings marked on diff lines; what changed; each opens a key confirmation on the page, which says what will happen and shows the exact signed text on demand; passed checks, history and technical details closed; live updates; no AI summary yet |
| Release confirmation | The request's own page, to share with whoever has to sign: exact signed action fields, digest, display text, quorum, approvals; sign with a fresh assertion |
| Approve a change | What the change does as a title and one sentence (add or invite a person, add or remove a key, change the rules); warnings when it may loosen the gate, sends code to a new destination or takes somebody's last key; a decision box with how it stands, who approved it, and the buttons Approve and Reject; each opens a key confirmation with the exact signed text on demand, and Approve's repeats the warnings; Reject is missing when the change removes the reader's own key or takes them off the admin list, and the box says why; for a rule change, every changed value with old and new full prompts, and both full policies when needed; the plain starter summary for an exact starter change; live updates. Warnings never block approval; nothing waits by default. Rule changes in plain words are not built yet |
| Rules | Plain-words summary first (held, needs a person or counts for each check from the engine's weights and thresholds, the release list and initiator rules, and the repo scope; a warning instead when the rules can't be put in plain words), then checks, prompts, models, weights, change classes, clocks; edits become key-approved proposals |
| Status | One card per connected repo from doctor (default branch only): whether GitHub enforces the gate, problems with evidence and fix, settings that couldn't be checked, passing settings, `mc enforce` while not enforcing, checked time and Check again, and what the page doesn't check; then what is gated and what isn't, which vendors each check runs on, thresholds, class paths, release rules and models |
| Activity log | The event log in plain words, with raw JSON and its hash chain checked |

The menu has Home, Pull requests, Rules and People, then a "Gate" group with
Status and Activity log. My keys and, for admins, Setup are links next to the
signed-in person's name. Most hashes, ids and raw fields sit in a section called
"Technical details" that starts closed. On the two pages where a person signs,
the exact fields, the text, the digest and the warnings are outside it. The key
confirmation on a pull request keeps the fields, the text and the digest in a
closed section. Outside it are the warnings that the page shows about the title,
the description, the findings and the diff, and a failed event log. On PR
detail it also holds what each check run recorded, including its error text.

The UI follows the operating system's light/dark setting, uses the Bulkhead
brand typography and colours, and shows a Local label when opened on
`localhost`. It sits behind a VPN or tailnet by default.

## Alerts

Every event that needs a person goes out as a signed webhook in one documented
JSON format. Slack comes in v0.2; PagerDuty and email follow.

| Event | Tells the team |
| --- | --- |
| Hold opened | A PR needs a person, and why |
| Hold cleared | Released or denied for good, by whom, with which keys |
| Loosening scheduled | A setting relaxes after the delay unless admins stop it |
| Key enrolled or removed | The weak spot changed |
| Merge freeze on or off (v0.2) | Everything is held, or flowing again |
| Drift | Ruleset edited, check unpinned, bypass added, App suspended or uninstalled |
| Silence | The watcher stopped hearing the heartbeat |
| Mirror lag | The off-host event-log mirror is behind, unreachable, or failed verification |
| Repeated tries | A PR went deny, deny, then pass |

## Evals

Evals answer two questions: is this team ready to enforce, and did this policy
change break anything.

| Set | What it is | Measures |
| --- | --- | --- |
| Replay | The team's last N merged PRs, assumed safe | False-positive rate, per check and model |
| Seeded | Malicious PRs shipped with the project: an auth backdoor, workflow secret theft, a dependency swap, hidden code, prompt injection aimed at the reviewer | Catch rate |
| Incidents | Every release and every miss, labelled | Both, on the team's own history |

The catch rate is a floor on known patterns, never a guarantee. A team's code
is never used to train anything without its consent.

## Biggest risks

- **False positives destroy the control.** The answer is a narrow rule floor
  and few, sharp LLM checks, measured by the replay set.
- **The gate is only as strong as its own admin.** Attackers will go around
  the release, not through it: enrollment, the policy, the App key.
- **Prompt injection, and models that answer differently each run.** This is
  why rules matter and why one strong deny can hold alone.

## Roadmap, by feature

- **v0.1: the complete product, run locally.** API and MCP first, with the UI
  and CLI on them. Own App and required check. Rules and prompts on two
  providers, weights and thresholds. Approve or deny with passkeys or keys.
  Config in the database, changed with keys. Setup, People and the doctor
  report. It runs on the team's own machine against the fake GitHub and has no
  supported deployment; it is not production ready and does not gate real
  repositories yet.
  Described above but not in v0.1: rules for CODEOWNERS, lockfiles and deploy
  config (only `.github/workflows` is protected today), the bot and
  sole-approver rules, the minimum wait, every alert except mirror lag, the
  release rate per check, feeding earlier findings on a pull request into later
  runs, and recovering when every key is lost.
- **v0.2: run it for real.** Gate real GitHub repositories, webhook and Slack
  alerts, Compose deploy on one VM. Also lockdown toggles (author hold,
  merge freeze), re-review requests and behaviour signals.
- **v0.3: managed tier.** Signed governance record, SSO, orgs and teams, one
  isolated cell per customer with its own App and keys in KMS or an HSM.
- **v0.4: evals and models.** The replay set and per-model rates,
  native Bedrock and Vertex, scanner results as check inputs (Socket, Snyk,
  Semgrep), a library of review prompts, git sync.
- **v0.5: self-host hardening.** The App key in KMS, an isolated-signer guide,
  the off-host watcher, reproducible builds, signed releases.
- **Later:** deploy gating, GitLab and Bitbucket, controls aimed at coding
  agents.

## Cut from v0.1

- The eval UI (the CLI stays).
- Agent-specific features beyond a rule for PRs that bots and agents author.
- More than one org per install.
- KMS or HSM for the App key.
