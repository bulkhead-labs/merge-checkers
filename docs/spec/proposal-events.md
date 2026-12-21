# Proposal events and projections

Proposals are settings and key changes approved with WebAuthn keys. All four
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
  (`admin` and/or `member`).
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
the full new policy to validate and match `policy_hash` for `policy.change`).
Any mismatch is `facts.ErrInvalid` and the caller fails closed as
`500 chain_invalid`.

## `proposal.created`

- Subject: the proposal id.
- Payload: `{"proposal_id", "action", "policy" (only for policy.change),
  "proposer_person_id", "idempotency_key" (optional)}`. `proposer_person_id`
  is the creating session's person id, or `""` when a `propose` bearer started
  the proposal. `idempotency_key` is optional 1..128 bytes with no control
  characters.
- `expires` must be strictly after the event time and `applies_at` must not
  precede it. A configured change delay may exceed the 24-hour approval
  lifetime: approvals must be recorded before `expires`, and an approved
  proposal still waits until `applies_at`.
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
  once. Approvals must be at or before `expires_at`; approvals for an applied
  or superseded proposal fail the append.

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
  `key.revoke`, or no further event for `key.enroll` (the applied marker
  authorizes #54's invite). Appending a new `policy.version` also appends
  `proposal.superseded` (`reason: "stale_base"`) for every other open proposal
  whose base policy hash differs, in one transaction under the org head lock.
  A failure rolls back all events and projections.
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

## Quorum, approvals and clocks

- Approval requires a browser session and a fresh WebAuthn assertion whose
  `credential_id` equals the session's credential. The assertion is verified
  with `internal/webauthn` over the server-computed digest against the
  credential's verified facts and recorded with
  `keys.VerifyAndRecordAssertion` (single-use nonce, accepted counter,
  regression recorded and refused).
- A person must be an effective admin of the base policy: `governance.admins`
  when non-empty (each must hold the `admin` role), otherwise every person
  whose verified `person.added` roles include `admin`. `governance.admin_quorum`
  greater than 0 sets the required distinct people; nil/0 means all effective
  admins.
- Refusals roll back without events: non-admin, failed assertion/wrong
  challenge, synced passkey (`backup_eligible` unless
  `release.allow_synced_passkeys`), AAGUID not in a non-empty
  `release.aaguids`, credential not yet usable (`usable_after > signed_at`),
  revoked credential (session revalidation is `401`), and the proposer
  approving their own proposal unless `release.allow_initiators` is true.
- A stale base on approval is `409 invalid_state` with no events. Approval on
  an applied, superseded, expired or already-approved proposal is
  `409 invalid_state`; replaying a used `(credential_id, nonce)` is
  `409 conflict` before verification; an unknown or other-org proposal is
  `404 not_found`.
- When quorum is reached in an approval transaction and `now >= applies_at`,
  the effect and `proposal.applied` (plus supersedes for a new policy) commit
  in that same transaction; otherwise `status` stays `approved` until the
  periodic River job `proposals.sweep` (serve, every minute, unique by args
  among pending jobs) applies due approved proposals and supersedes stale-base
  open proposals. A second sweep appends nothing. In M2 every action type
  waits out `change_delay_seconds`; the loosening classifier, cancel and
  admin alerts are deferred to M6 per #46.

## Projections and grants

Migration `00018_proposals.sql` adds:

- `proposals(org_id, proposal_id, action_type, action_body, action_hash,
  digest, base_policy_hash, policy_hash, applies_at, expires_at, created_seq,
  created_at, status, quorum_required, proposer_person_id, idempotency_key,
  applied_seq, applied_at, superseded_seq, superseded_at, superseded_reason)`
  with status `pending|approved|applied|superseded` (`expired` is derived from
  the clock in API views) and indexes `(org_id, created_seq DESC)`,
  `(org_id, status, applies_at)`, unique
  `(org_id, idempotency_key) WHERE idempotency_key IS NOT NULL`.
- `proposal_approvals(org_id, proposal_id, person_id, credential_id, digest,
  signed_at, seq)` with primary key `(org_id, proposal_id, seq)`, unique
  `(org_id, proposal_id, credential_id)` and a foreign key to `proposals`.

`mc_app` has `SELECT, INSERT, UPDATE` on `proposals` and `SELECT, INSERT` on
`proposal_approvals`; no role gets `DELETE`, and `mc_signer` and `PUBLIC` get
nothing. Proposal projectors are registered on the live log in `mc serve` and
`mc worker`; `events.Replay` rebuilds both tables byte for byte.
