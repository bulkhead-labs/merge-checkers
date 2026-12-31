# Settings proposals and the policy diff

## Goal

Policy, people and keys should change only through a proposal that admins read in plain language and sign.

## How it works today

### Facts and rules

- **Proposal facts and projections (migration `00018_proposals.sql`, spec
  [`docs/spec/proposal-events.md`](../spec/proposal-events.md)):**
  `proposal.created`, `proposal.approved`, `proposal.applied`,
  `proposal.superseded` and `proposal.rejected` are app-written facts (`mc_app`) the signer does not read in v0.1; approvals are recorded so the signer can verify them later. `proposals` stores the canonical signed action bytes, hex
  action hash, base64url digest, base/new policy hash, applies_at,
  expires_at, created_seq/at, status (`pending|approved|applied|superseded|rejected`;
  `expired` is derived from the policy clock), quorum_required,
  proposer_person_id, optional idempotency_key (unique partial index), and
  applied/superseded/rejected columns; `proposal_approvals` stores each verified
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
  omitted when false so old digests stay valid) has a base policy whose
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
- **Proposals:** typed `engine.ProposalAction` signs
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
  stored facts. Approvals are app-verified (the signer does not verify them in v0.1), recorded as one `credential.asserted` + one
  `proposal.approved`, require a session whose credential equals the
  assertion credential, and count distinct effective admins of the base
  policy (`governance.admins` when set, else people with the `admin` role;
  `admin_quorum` 0/unset = all effective admins). The person who starts a
  proposal counts like any other effective admin towards `admin_quorum`;
  teams wanting a second person set it to 2; `release.allow_initiators`
  affects releases only.
  Approval eligibility is shared in the pure `proposals.CheckApprover` and
  uses only facts fixed at proposal creation plus the approval's credential
  and time, so replay stays deterministic. Stale base approval is
  refused before recording; apply requires current policy hash == signed
  base and allows reinstalling a historical hash (A→B→A) as a new
  `policy.version` event with the same hash and a new seq. Delays come from base policy `governance.change_delay_seconds`
  (0/omitted = none) and the injected policy clock; `applies_at` is in the
  model and digest; every change type waits. Applying is atomic with its
  effect and supersedes other open
  proposals when a new `policy.version` lands; `proposals.sweep` is the
  periodic delay applier. `createEnrollInvite` mints one invite from
  a verified applied `key.enroll` proposal (target/effective-admin caller,
  linked login or approved person.add login for an unlinked target) or an
  applied `person.add` proposal with `first_key: true` (effective-admin
  caller, current policy one round, person never enrolled a key including
  revoked ones, signed or linked login; failed conditions and a person.add
  without first_key are `409 invalid_state`), using the shared
  `enroll.MintInviteTx`, single-use `enroll_invites.proposal_id` binding,
  validated-not-replayed `Idempotency-Key` and no extra events. An applied
  `key.enroll` allows one link or one key added by the signed-in person
  themself, whichever comes first (see
  [enrollment](enrollment.md#add-another-key)). `beginAddKey` opens that request
  through the same creation code, and `confirmAddKey` records the last missing
  approval through the same approval code as `approveProposal`; it keeps nothing
  unless the request applies. `revokeKey`
  is a session-only wrapper around proposal creation for
  `{type: "key.revoke", credential_id}` (`201` new / `200` open duplicate,
  idempotency/stale rules as `createProposal`, no direct or bearer revoke);
  revocation applies only through the proposal approval/apply path.

### Rejecting a change

- **Two calls, no button yet:** `beginRejectProposal` checks the person, their
  keys and the change, and returns the text and digest to sign. It writes nothing.
  `finishRejectProposal` takes only the signature, checks everything again under
  the org head lock, and writes `credential.asserted` and `proposal.rejected` in
  one transaction, or nothing. A key counter that went backwards is the one
  refusal that is recorded. Both need a browser session; no token or MCP tool can
  reject.
- The begun reject lives in the app's memory for 5 minutes, one per session, so a
  restart loses it and the person starts again. The first attempt uses it up. A
  person keeps at most 16 over all their sessions; one more drops their own
  oldest. It is the same store as for denies (`pendingStore`), with separate
  entries.
- **At the same time as something else:** approvals, the sweep and rejects all
  take the org head lock first, so the first one wins and the other sees what it
  did. A final approval that applies the change beats a later reject. One that
  leaves it waiting doesn't.
- A change whose base policy is out of date can't be rejected (`409
  invalid_state`), because it can't apply any more. The two calls check that; the
  event itself doesn't.
- One admin's signature closes a pending change, or an approved one that still
  waits for its time. It never applies, the rules stay the same, and the same
  change can be suggested again as a new proposal.
- A reject is its own signed action (`engine.RejectAction`), key purpose
  (`reject`) and event (`proposal.rejected`), so a reject and an approval can
  never stand in for each other. It covers the exact change by its digest and must
  be signed within 5 minutes.
- **Who may:** the same people and keys that may approve the change
  (`CheckApprover`). The pure `CheckRejecter` then refuses someone who would block
  the revocation of their own key or their own removal from the admin list,
  because a stolen key could otherwise protect itself. It compares people, so
  their other keys don't help. The last admin can't reject the revocation of their
  own key for the same reason.
- `LoadVerified` allows at most one of applied, superseded and rejected, and
  checks the stored reject again on every read. One it can't verify makes the
  change unreadable, never open. The sweep and `Apply` refuse a rejected change.
- Anyone reading a change sees who rejected it, with which key and when
  (`rejection`).

### Governance

- **Governance block:** `engine.Policy` has an optional `governance` object
  (`admins`, `admin_quorum`, `enrollment_delay_seconds`, `change_delay_seconds`,
  `person_add_rounds`) matching `PolicyDocument`. It is omitted unless set, so older policy bytes and hashes stay valid; numeric fields are pointers
  to distinguish omitted from explicit 0. Validation requires sorted unique
  `per_…` admins, quorum 0 or 1..admins, delays 0..30 days and
  `person_add_rounds` exactly 1 or 2 when present. `Policy.EnrollmentDelay()`
  returns 24h when omitted and the explicit value otherwise.
  `Policy.ChangeDelay()` returns 0 when `change_delay_seconds` is omitted and
  the explicit value otherwise; proposals apply immediately at 0 and delay
  every action type otherwise. `admin_quorum` is the number of distinct people
  needed for proposal approval, and the person who starts a change counts
  towards it by default; teams that want a second person set it
  to 2. `release.allow_initiators` applies to releases only (PR authors,
  pushers and approvers releasing their own PR). `Policy.AddRounds()`
  returns 1 when `person_add_rounds` is omitted (one approval round covers
  person, roles and one first-key invite) and the explicit 2 for two rounds;
  policydiff reports 1→2 as tightening, 2→1 as loosening and omitted→1
  neutral. Edit rules round-trips the field so an unrelated edit cannot
  silently drop two-round teams to one.

### API

- **Proposal operations (spec in [`docs/spec/api.md`](../spec/api.md) and
  [`docs/spec/proposal-events.md`](../spec/proposal-events.md)):** `createProposal`, `listProposals`, `getProposal` and `approveProposal`.
  Request actions are `{type: policy.change|person.add|key.enroll|key.revoke,
  ...}` only; the server computes `org`, base policy hash, `applies_at`
  (created_at + base policy `governance.change_delay_seconds`), `expires_at`
  (created_at + 24h), nonce, digest (`sha256(JCS(action))` as 43-char
  base64url), defensive plain-text display and `/proposals/{proposal_id}`
  approve_url. Responses return the exact signed action (including `action`
  and server fields, `policy_hash` for `policy.change`, never the full
  policy). Open duplicates return `200`; same-action rows with an old base policy,
  or that expired without their approvals, are superseded, while an approved one
  waits as long as its delay and is returned; optional `Idempotency-Key` is stored on `proposal.created`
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
  later rows and orgs still apply while the joined errors are returned. Every change waits for `change_delay_seconds` (0/omitted = no delay).

### Policy diff

- **Policy diff (spec in
  [`docs/spec/api.md`](../spec/api.md)):** the proposal read surface computes
  the plain-language policy diff via `internal/policydiff` (`Classify` for
  `effect` on every action type; `Compare` for `policy_diff` only on
  `policy.change`) and adds the read-only `getProposalPolicy`
  (`GET /v1/proposals/{proposal_id}/policy`, read bearer or session) returning
  the verified full `{base_policy_hash, policy_hash, base, proposed}`
  `PolicyDocument`s tied to the signed proposal, never the latest policy.
  `Proposal` has a required `effect = {kind, egress, waits, delay_seconds}`
  and optional `policy_diff = {base_policy_hash, policy_hash, changes[],
  total_changes, omitted{loosening,tightening,neutral}}`; `ProposalSummary`
  has `effect` too. `effect.waits` and `delay_seconds` come from signed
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
  behind a new check. The diff never changes `display`, the digest or the signed action, and the signer does not read it. MCP `propose_change` returns
  the same fields and its small fallback keeps `effect` and omits
  `policy_diff`.
- A field the diff doesn't know counts as loosening. Rounding also goes towards loosening, so the diff is built to warn too often rather than too rarely. Known gaps: the diff has no record for the price, limits and capability of an added or removed model endpoint, and a few invisible characters get no warning. The approval page compares both documents itself and lists every value that has no record under "Also in this change".
- Raising `release.denies_required` counts as loosening, because stopping a PR takes more people, and lowering it as tightening. Omitted means 1, so switching between omitted and 1 is neutral.
- If stored `class_paths` are invalid, every PR counts as privileged.
- Checks are compared by id, and the diff looks at which rules still cover each path.

### Packages

- `internal/proposals/`: proposal actions, facts, approval rules, applying and the periodic sweep
- `internal/policydiff/`: pure policy diff and loosening classifier (used by the proposal API and UI): deterministic bounded change records (path/area/summary/before/after/before_bytes/after_bytes/truncated/effect/egress), conservative verdict-set comparison for checks/weights/thresholds/modes, models and destination egress, release, governance (admins/quorum/delays), repos, class_paths (symmetrical pathrule prefix matching, privileged always wins over sensitive, one segment-keyed trie of both policies' class_paths deriving node and generic-descendant transitions closed under component-wise max for multi-file PRs, invalid stored class_paths treated as privileged for every PR, literal `**/name` prefixes compared conservatively) and rule coverage (engine.Check.Rule read directly; per-check protected-path coverage from the rule classes' class_paths compared with loss as loosening, legacy ci-workflow-edits fallback to `.github/workflows`), unknown-field fail-closed keyed by check id with a reflection rule test, Version 1, used by the proposal API and UI; imports only engine, pathrule and stdlib, no I/O/clock/randomness

## Not built yet

- The button that rejects a change (#379). Today a reject takes the two API calls.
- An optional waiting period for changes that loosen the gate, and cancelling a proposal (#240).
- Telling every admin about a proposal (#168).
- Price, limits and capability of added or removed model endpoints in the diff, and warnings for the remaining invisible characters (#254).
- The signer checking proposal approvals (v0.3).
