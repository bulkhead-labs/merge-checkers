# Proposal events and projections

Proposals are settings and key changes approved with WebAuthn keys. All five
proposal facts are written by `mc_app` (`writer = "mc_app"`), appended through
`events.Log` with validation, and projected in the same transaction. The
signer does not read them in v0.1 (per #46 decision 4); they are recorded so a
signer check can be added later. The envelope and hash chain are in
[`event-log.md`](event-log.md).

## Signed action and digest

Every approval signs one canonical action:

```json
{
  "action": "policy.change|person.add|key.enroll|key.revoke",
  "org": "acme",
  "base_policy_hash": "<64 lowercase hex>",
  "applies_at": 1766232000,
  "nonce": "<32 random bytes as canonical unpadded base64url, 43 chars>",
  "expires": 1766318400,
  "...type fields": "policy_hash | github_login + roles | person_id | credential_id"
}
```

Type fields are omitted unless they belong to the action type:

- `policy.change` adds `policy_hash` (the hash of the full new policy stored in
  the event payload; the signed action never carries the policy bytes).
- `person.add` adds `github_login` and sorted unique `roles`
  (`admin` and/or `member`), plus `first_key: true` when the server created it
  under a one-round base policy (`governance.person_add_rounds` omitted or 1).
  `first_key` is server-set, never a request field; strict decode accepts only
  JSON true and only on `person.add` (explicit false is refused), and the
  writer, projector and verified loader reject `first_key: true` when the
  base policy uses two rounds (`chain_invalid`). Absent stays absent in the
  canonical action bytes and digest, so older proposals keep their exact
  digest and never gain invite rights.
- `key.enroll` adds `person_id`.
- `key.revoke` adds `credential_id`.

The digest is `sha256(JCS(action))`, returned as unpadded base64url of its 32
bytes (43 characters). It is always recomputed by the server from the stored
`proposal.created` event, never accepted from a client, body or existing row;
any mismatch fails closed. `proposal_id` is `prp_` plus 32 lowercase hex from
16 random bytes. `applies_at = created_at + governance.change_delay_seconds`
from the base policy (omitted or 0 = no delay); `expires = created_at +
DefaultProposalLifetime` (24 hours). Times are UTC and use the injectable
policy/API clock, never a client value or environment variable.

## Row checks

Every loader verifies the row hash, copied columns, writer `mc_app`, strict
payload fields (exact fields, no unknown/duplicate fields, no wrong types or
trailing data), subject/payload binding, org, and policy hash bindings. A
`proposal.created` load also requires the base `policy.version` to exist (and
the full new policy to validate and match `policy_hash` for `policy.change`),
and requires the signed clock to equal the server rule: `expires = created_at +
DefaultProposalLifetime` (24 hours) and `applies_at = created_at +
base governance.change_delay_seconds`, and checks `first_key: true` against
the base policy's `governance.person_add_rounds` (only 1 is allowed). Every person fact considered by the
loader through `facts.LoadRoster` (at or before the proposal's `created_seq`,
and all facts for an applied `person.add` effect) is verified for its hash,
copied columns, `mc_app` writer, strict payload, subject/person_id binding and
sequence rules, and cross-checked against the `persons` and `person_access`
projection rows in the same seq range (so this also works during
`events.Replay`). A projected policy's `governance.admins` must resolve to
verified admin people. Any mismatch is `facts.ErrInvalid` and the caller fails
closed as `500 chain_invalid`.

## `proposal.created`

- Subject: the proposal id.
- Payload: `{"proposal_id", "action", "policy" (only for policy.change),
  "proposer_person_id", "idempotency_key" (optional)}`. `proposer_person_id`
  is the creating session's person id, or `""` when a `propose` bearer started
  the proposal. A non-empty `proposer_person_id` is the proposal's starter and
  counts like any other effective admin towards `governance.admin_quorum`; a
  bearer-created proposal records no starter. `idempotency_key` is optional
  1..128 bytes with no control characters.
- `expires` must equal `created_at + DefaultProposalLifetime` (24 hours) and
  `applies_at` must equal `created_at + governance.change_delay_seconds` from
  the base policy; the writer, projector and verified loader all enforce this
  exact server clock rule. A configured change delay may exceed the 24-hour
  approval lifetime: approvals must be recorded before `expires`, and an
  approved proposal still waits until `applies_at`. The server refuses only a
  `policy.change` whose `policy_hash` equals the current policy
  (`409 invalid_state`). A historical policy hash may be proposed and applied
  again for operational rollback (A -> B -> A): apply appends a new
  `policy.version` event with the same hash and a new seq, and the
  rebuildable `policy_versions` projection is keyed by
  `(org_id, policy_hash, seq)` (migration `00021_policy_versions_seq.sql`), so
  the same hash recurs without a projection collision.
- Projected into `proposals` with `action_body` (canonical JCS action bytes),
  `action_hash` (hex SHA-256), `digest` (base64url), `action_type`,
  `base_policy_hash`, `policy_hash` (new policy hash or empty),
  `applies_at`, `expires_at`, `created_seq`, `created_at`, initial status
  `pending`, `quorum_required` (effective admin quorum from the base policy),
  `proposer_person_id` and optional `idempotency_key` (unique partial index
  `(org_id, idempotency_key)`).

## `proposal.approved`

- Subject: the proposal id.
- Payload: `{"proposal_id", "person_id", "credential_id", "digest",
  "assertion"}`. `assertion` is the API `WebAuthnAssertion` wire shape
  validated by `facts.DecodeReleaseAssertion`; its `credential_id` must equal
  the payload `credential_id`. `digest` must equal the proposal digest.
- One event is written per accepted approval with one adjacent
  `credential.asserted` (`purpose: "proposal"`, `action: proposal_id`,
  `nonce: proposal action nonce`, accepted `sign_count`) in the same
  transaction. The `nonce_uses` primary key enforces single-use nonces per
  credential; counter regressions are recorded as
  `credential.counter_regression` and refused without changing the counter,
  inserting a nonce or appending `proposal.approved`.
- The projector inserts into `proposal_approvals` and moves the proposal from
  `pending` to `approved` once the number of distinct approving people reaches
  `quorum_required`. Two keys of one person record two approvals but count
  once. Approvals must be at or before `expires_at`; approvals for an applied,
  superseded or rejected proposal fail the append.

## `proposal.applied`

- Subject: the proposal id.
- Payload: `{"proposal_id", "digest", "policy_hash", "person_id"}`.
- `policy_hash` is the new policy hash for `policy.change` (empty otherwise);
  `person_id` is the newly created `per_…` id for `person.add` (empty
  otherwise). The digest must equal the proposal digest and the event time
  must be at or after `applies_at`.
- The event is appended in the same transaction as its effect: `policy.version`
  for `policy.change` (whose new policy bytes are validated in
  `proposal.created`), `person.added` via `keys.Writer.AddPerson` for
  `person.add`, `credential.revoked` via `keys.Writer.RevokeCredential` for
  `key.revoke`, or no further event for `key.enroll` and `person.add` beyond
  `person.added` (an applied `key.enroll` marker or an applied `person.add`
  with `first_key: true` authorizes exactly one enrollment invite through
  `createEnrollInvite`; its transient `enroll_invites.proposal_id` binding and
  unique partial index from migration `00020_enroll_invite_proposal.sql`
  prevent one proposal from minting a second invite, and no new events are
  appended). `revokeKey` only
  creates the `key.revoke` proposal; the effect still applies here. Appending a new `policy.version` also appends
  `proposal.superseded` (`reason: "stale_base"`) for every other open proposal
  whose base policy hash differs, in one transaction under the org head lock.
  An apply failure rolls back all events and projections. A `policy.change`
  whose new policy `governance.admins` do not resolve to verified admin
  people is superseded with `reason: "precondition"` instead of failing the
  transaction; reinstalling a historical policy hash is applied normally.
- `person.add`'s signed `github_login` is a signed approval binding and the
  approved login for enrollment as well as the create/apply duplicate check:
  `proposals.LoginTaken` returns true for a linked person with that login or a
  person still waiting to link whose applied `person.add` approved it,
  ignoring case; create returns `409 conflict` and apply fails with the
  `precondition` supersede reason. `LoginTaken` loads verified linked-person
  facts once and checks applied `person.add` proposals only for people who are
  still unlinked, loading and verifying the full proposal only when its signed
  action login matches (so unrelated old proposals are not re-verified while
  holding the org lock); `ApprovedLogin` finds the one applied `person.add` for
  a person from verified `proposal.applied` facts (payload person id or the
  immediately preceding `person.added` subject), re-verifies only that
  proposal with `LoadVerified`, requires its applied person id to match, and
  returns the signed login (none is `ErrNotFound`, mismatch is
  `chain_invalid`); `createEnrollInvite` uses it for an unlinked `key.enroll`
  target and `finishEnrollGitHubLink` re-derives and compares the login for
  unlinked proposal-bound invites. `Apply` creates
  an unlinked `person.added` (`person_id`, `roles`) because
  `person.github_linked` requires a GitHub OAuth `github_id`. The applied
  `person.added` roles must equal the signed action roles; the verified loader
  rejects any mismatch. Linking the approved login to an OAuth identity remains
  a separate `person.github_linked` step (for example enrollment sign-in).
- The projector marks the proposal `applied`, records `applied_seq` and
  `applied_at`, and requires the payload's effect fields to match the action
  type.

## `proposal.superseded`

- Subject: the proposal id.
- Payload: `{"proposal_id", "reason"}` with closed reasons `stale_base`
  (base policy no longer current) and `precondition` (an apply precondition or
  expiry replaced the proposal).
- The projector marks an open proposal `superseded` with `superseded_seq`,
  `superseded_at` and `superseded_reason`. A proposal can close only once.

## `proposal.rejected`

An admin said no with a key: the change never applies. `finishRejectProposal`
appends it ([`api.md`](api.md#rejecting-a-proposal)).

- Subject: the proposal id.
- Payload: exactly `{"action", "person_id", "assertion"}`. `action` is the whole
  signed action, so anyone can recompute its digest from the log:

  ```json
  {
    "action": "proposal.reject",
    "org": "acme",
    "proposal_id": "prp_…",
    "proposal_digest": "<digest of the rejected change, 43 chars>",
    "nonce": "<32 random bytes as canonical unpadded base64url, 43 chars>",
    "expires": 1766232300
  }
  ```

  The WebAuthn challenge is `sha256(JCS(action))`. The action name and the fields
  differ from every other signed action, so a reject can never stand in for an
  approval, or the reverse. `assertion` is the same wire shape as in
  `proposal.approved`.
- It is written in the same transaction as one `credential.asserted`
  (`purpose: "reject"`, `action: proposal_id`, `nonce`: the reject action's own
  nonce). No other event is written, so the rules stay the same.
- The event time must be at or before `expires` and at most 5 minutes before it.
- **Which proposals:** a pending one that has not expired, or an approved one that
  still waits for `applies_at`, also after `expires_at`. The API also refuses one
  whose base policy is out of date; the projector and the loader don't check that.
- **Who:** anyone who may approve the change (`proposals.CheckApprover`), one
  person whatever `governance.admin_quorum` says, including who suggested or
  approved it. `proposals.CheckRejecter` then refuses a person who would block
  their own removal, whichever of their keys they sign with:

  | Change | Refused when |
  | --- | --- |
  | `key.revoke` | the key belongs to the rejecter, or was never enrolled |
  | `policy.change` | the rejecter is an effective admin under the base policy and not under the new one, both worked out at `created_seq` |
  | `person.add`, `key.enroll` | never |
  | any other action | always |

  Otherwise a stolen key could keep blocking its own revocation. A rules change
  that only makes someone's key model unusable, or lowers the quorum, does not
  count as removing them.
- The projector needs an open row with the same digest and marks it `rejected`,
  with `rejected_seq`, `rejected_at` and `rejected_by`.
- `proposals.LoadVerified` checks all of the above again on every read, and that
  no approval follows the reject. A reject that does not verify makes the whole
  proposal unreadable (`chain_invalid`); it is never read as "not rejected".
  `Writer.AppendProposalRejected` runs that check in the same transaction, so the
  app never commits such an event.
- The signer does not read this event. It does read the key's
  `credential.asserted` history, so it must know the `reject` purpose
  ([`key-events.md`](key-events.md#credentialasserted)).

## Quorum, approvals and clocks

- Approval requires a browser session and a fresh WebAuthn assertion whose
  `credential_id` equals the session's credential. The assertion is verified
  with `internal/webauthn` over the server-computed digest against the
  credential's verified facts and recorded with
  `keys.VerifyAndRecordAssertion` (single-use nonce, accepted counter,
  regression recorded and refused).
- A person must be an effective admin of the base policy: `governance.admins`
  when non-empty (each must hold the `admin` role), otherwise every person
  whose verified roster roles include `admin`. Effective admins are computed
  from `facts.LoadRoster` (replaying verified `person.added`,
  `person.roles_set` and `person.removed` facts and cross-checking the
  `persons` and `person_access` projection rows) up to the proposal's
  `created_seq`, so tampered facts fail closed instead of granting admin
  authority and replay is deterministic; old logs without roster events give
  the same admins as before. `governance.admin_quorum` greater than 0 sets the
  required distinct people; nil/0 means all effective admins. The person who
  started the proposal counts towards this number like any other effective
  admin; teams that want a second person set `admin_quorum` to 2. Eligibility
  uses only facts fixed at proposal creation (effective admins, admin quorum
  and base policy) plus the approval's credential facts and time, so replay
  stays deterministic. `release.allow_initiators` affects releases only and
  does not change proposal approval. A new `policy.change` must have
  `governance.admins` that resolve to existing verified admin people at
  create and apply; otherwise create is `409 invalid_state` and an already
  stored proposal is superseded with `reason: "precondition"`.
- Refusals roll back without events: non-admin, failed assertion/wrong
  challenge, synced passkey (`backup_eligible` unless
  `release.allow_synced_passkeys`), AAGUID not in a non-empty
  `release.aaguids`, credential not yet usable (`usable_after > signed_at`)
  and revoked credential (session revalidation is `401`).
- A stale base on approval is `409 invalid_state` with no events. Approval on
  an applied, superseded, rejected, expired or already-approved proposal is
  `409 invalid_state`; replaying a used `(credential_id, nonce)` is
  `409 conflict` before verification; an unknown or other-org proposal is
  `404 not_found`.
- When quorum is reached in an approval transaction and `now >= applies_at`,
  the effect and `proposal.applied` (plus supersedes for a new policy) commit
  in that same transaction; otherwise `status` stays `approved`, also past
  `expires_at`, until the
  periodic River job `proposals.sweep` (serve, every minute, unique by args
  among pending jobs) applies due approved proposals and supersedes stale-base
  open proposals. Each swept proposal runs in its own savepoint, so one row
  failure rolls back only that row and later rows and orgs still apply; the
  sweep returns the joined row/org errors. A second sweep appends nothing. In
  M2 every action type waits out `change_delay_seconds`; the loosening
  classifier, cancel and admin alerts are deferred to M6 per #46.
- Suggesting the same change again returns the open proposal. Only one still
  missing approvals can expire and be replaced (`precondition`). An approved one
  is returned as it is, however long it waits: otherwise anyone who can suggest
  changes, or a stolen key, could keep cancelling an approved revocation.

## Projections and grants

Migration `00018_proposals.sql` adds:

- `proposals(org_id, proposal_id, action_type, action_body, action_hash,
  digest, base_policy_hash, policy_hash, applies_at, expires_at, created_seq,
  created_at, status, quorum_required, proposer_person_id, idempotency_key,
  applied_seq, applied_at, superseded_seq, superseded_at, superseded_reason,
  rejected_seq, rejected_at, rejected_by)`
  with status `pending|approved|applied|superseded|rejected` (`expired` is derived from
  the clock in API views) and indexes `(org_id, created_seq DESC)`,
  `(org_id, status, applies_at)`, unique
  `(org_id, idempotency_key) WHERE idempotency_key IS NOT NULL`. Migration
  `00023_roster_repo_ids.sql` (#236 PR 1) widens the `action_type` CHECK to
  admit `person.set_roles` and `person.remove` and the `superseded_reason`
  CHECK to admit `authority_changed` and `stale_access` ahead of A3 PR 3;
  PR 1's proposal action decoder/loader still accepts only the four existing
  actions and the two existing reasons, and its Down refuses to downgrade
  once any new roster/repo event (or v2 `person.added`) exists. Migration
  `00026_proposal_rejected.sql` adds the `rejected` status and its three columns,
  which are set exactly when the status is `rejected`, and the `reject` nonce
  purpose. Its Down refuses once a reject exists, because older code would let the
  change be approved.
- `proposal_approvals(org_id, proposal_id, person_id, credential_id, digest,
  signed_at, seq)` with primary key `(org_id, proposal_id, seq)`, unique
  `(org_id, proposal_id, credential_id)` and a foreign key to `proposals`.

`mc_app` has `SELECT, INSERT, UPDATE` on `proposals` and `SELECT, INSERT` on
`proposal_approvals`; no role gets `DELETE`, and `mc_signer` and `PUBLIC` get
nothing. Proposal projectors are registered on the live log in `mc serve` and
`mc worker`; `events.Replay` rebuilds both tables byte for byte.
