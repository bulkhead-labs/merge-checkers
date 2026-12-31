# Decision fact events

The signer does not trust a settle request's outcome, verdicts, classes or
signatures. It reloads these facts from the event log, checks every row it
reads and recomputes the decision with `internal/engine`. This spec is the
contract #15 (ingest), #22 (decision) and M2 (release verification) write and
read; the envelope and hash chain are in [`event-log.md`](event-log.md).

The signer-read app-written fact types below are written by `mc_app`
(and `verdict.recorded` may also be written by `mc_worker`) and read through
an additive index on `events(org_id, type, subject)`
(`00002_events_subject_index.sql`). The signer reads only the rows it needs for
one settle, in one `REPEATABLE READ, READ ONLY` transaction:

- the latest `policy.version` event for the org (highest `seq`);
- the latest `pr.snapshot` event for the subject `"<repo>#<pr>"`;
- every `verdict.recorded` event for the decision id;
- every `release.recorded` event for the decision id;
- every `deny.recorded` event for the org, and for each denied PR of the
  repository every `pr.snapshot` event that contains the commit's SHA or whose
  hash is wrong;
- every `policy.version` event since the policy in force at the earliest deny on
  the commit;
- the seq of the org's first `deny.recorded` event and, after it, the latest
  `signer.settled` or `signer.posting` event for the commit and base branch;
- when the request is stale, the `decision.opened` and `decision.recorded` events
  of the decision whose success the check may still show, and the newest
  `pr.snapshot` for that decision's commit and base.

## Row checks

For every row it loads, the signer checks all of the following and fails closed
on any mismatch (never skips a row):

1. `prev_hash` and `hash` are 32 bytes and `hash == sha256(prev_hash || body)`;
2. `body` decodes with `events.Decode` (strict canonical envelope, no unknown
   fields or duplicate keys, integer bounds);
3. the copied columns (`org_id`, `seq`, `at`, `type`, `actor`, `subject`,
   `writer`) equal the decoded body;
4. `writer` is `mc_app` (`policy.version`, `pr.snapshot`, `verdict.recorded`,
   `release.recorded`, `deny.recorded`, `decision.opened`,
   `decision.recorded`), `mc_worker` (`verdict.recorded` only), or `mc_signer`
   (`signer.settled`, `signer.posting`);
5. the payload has exactly the fields below, decoded with
   `DisallowUnknownFields` and no trailing data.

One read is looser: to find the last thing written about a check, the signer
takes only the type and decision id of a `signer.posting` row
(`facts.LastPostOnCommit`). Such a row only makes the signer judge that decision
again, so a damaged one can't lead to a success.

A settle does not walk the whole chain; `mc audit verify` walks and checks the
chain and head. In v0.1 the signer is a key and process boundary, not yet a
boundary against a database writer.

## App-written facts

### `policy.version`

- Subject: the policy hash, `engine.HashPolicy(policy)`.
- Payload: `{"policy": <engine.Policy>}`.
- `engine.HashPolicy(policy)` must equal the subject. The current policy for
  the org is the latest `policy.version` event (highest `seq`). A historical
  policy hash may be reinstalled (A -> B -> A): the same subject may appear
  again at a new `seq`, and the policy is unchanged because its bytes are
  named by the hash. Decisions and releases remain keyed by the policy hash,
  so when an older hash becomes current again its existing decision is the
  current one again (latest-decision reads rank by the later of
  `opened_seq` and the newest `policy.version` seq for the decision's policy
  hash); `policy_versions` keeps one row per `(org_id, policy_hash, seq)`.
  The policy document includes
  checks, thresholds, release rules, optional `class_paths` (sensitive and
  privileged root-anchored path prefixes), optional `repos` (the gated
  repositories as `owner/name`), the optional `governance` block (#54/#58) and
  each rule check's optional `rule` (`{type, classes}`; omitted for the legacy
  `ci-workflow-edits` check and when absent so existing bytes and hashes stay
  unchanged, #206); all of it is covered by the policy hash, so any change is
  a new decision key. `engine.ValidatePolicy` validates the rule field for
  stored policies, while strict new-policy traps (`checks.ValidateNewPolicy`:
  path-matcher-invalid class paths, unregistered rule check ids, more than 256
  class paths) are enforced only when a policy is proposed or first seeded,
  so old stored policies still load with identical hash, class and verdicts.

### `pr.snapshot`

- Subject: `"<repo>#<pr>"`.
- Payload:

```json
{
  "repo": "app",
  "pr": 1,
  "head": "<40-64 lowercase hex>",
  "base": "<40-64 lowercase hex>",
  "base_ref": "main",
  "entries": [{"status": "modified", "path": "docs/readme.md", "previous_path": ""}],
  "links": [{"side": "head", "path": ".github/workflows/x.yml", "target": "../../scripts/x.yml"}],
  "complete": true,
  "initiators": [101],
  "initiators_complete": true
}
```

- `repo` and `pr` must match the subject. Paths and link targets are stored
  byte-for-byte as ingest saw them; `entries` are sorted by raw path bytes and
  `links` by `(side, path, target)`, and `initiators` are sorted and
  deduplicated. When a path cannot be represented as UTF-8, the changed-file
  list was cut short (including the 3,000-file cap), or the protected-path
  symlink walk was cut short or looped, ingest sets `complete=false` (the
  change class is then privileged). `entries` and `links` list every changed
  path (both old and new sides for renames/copies) and every base/head symlink
  under a protected path. `initiators` are the GitHub ids of authors, pushers
  and anyone who ever submitted an `APPROVED` review; a later `COMMENTED` or
  `CHANGES_REQUESTED` review does not erase an approval, and a `DISMISSED`
  review counts because GitHub no longer reports its prior state. The signer
  never takes them from the request. The latest snapshot for `(repo, pr)` is
  current.
- `base_ref` is the PR's base branch ref as returned by GitHub's PR API (the
  base branch name, such as `main` or `release/1`), never from the webhook
  payload. New snapshots require it and ingest refuses a missing or invalid
  value. It is part of the decision key/id, the signed release action and the
  per-base check name, and the reconciler compares it so a retarget between
  branches at the same base SHA is noticed. It is optional only for legacy
  pre-#187 snapshot rows: when present it must be a valid non-empty UTF-8
  branch name (no control characters, at most 1024 bytes); when absent it
  decodes as empty and is omitted from the canonical snapshot digest so old
  digests still verify. The reconciler re-ingests open PRs whose latest
  snapshot has empty `base_ref`, and `engine.Decide` rejects an empty
  `base_ref` so old decisions never pass. A valid branch name that is too long
  or encodes past the 100-byte check-name limit makes `engine.Decide` return a
  held, invalid decision with reason `base_ref_unencodable`; flow records
  `decision.recorded` without enqueueing settle, the recovery sweep skips it,
  no check run is posted, and the PR stays blocked with that reason visible in
  the decision/API/UI.
- `initiators_complete` is a JSON boolean: `true` only when every commit page
  and every review page was read in full; `false` when the PR has more than
  250 commits or `MaxCommits`, a commit page was left over, or commit or review
  pagination stopped at the 100-page bound with more pages pending. The signer
  reads it from the snapshot (never from `pr.input`) and copies it into
  `engine.Subject` through `facts.NewSubject`. The payload has exactly ten
  fields (nine on legacy pre-#187 snapshots without `base_ref`); `complete`
  and `initiators_complete` must be JSON booleans, so a missing, `null` or
  non-boolean value is rejected. Old snapshot rows without
  `initiators_complete` fail closed, so pre-v0.1 dev stacks are recreated with
  `mc dev stop --remove`.

### `verdict.recorded`

- Subject: the decision id, `engine.DecisionID(key)`.
- Writer: `mc_worker` for normal check runs, or `mc_app` for legacy rows and
  the serve recovery sweep's `run_lost` verdicts; the loaders accept both.
- Payload: an `engine.Verdict`:
  `{"check": "...", "decision": "<decision id>", "kind": "pass|deny|grey|error", "at": 100, "run": "..."}`.
- `at` is the log clock in Unix seconds, the same unit as
  `ReleaseSignature.SignedAt`, never a request value.
- A verdict whose payload `decision` does not match the decision being settled
  makes the engine return an invalid, held decision.

### `release.recorded`

- Subject: the decision id.
- Payload: `{"action": <engine.ReleaseAction>, "assertions": [<WebAuthnAssertion>]}`.
- Each element of `assertions` is a strict JSON object in the same wire shape
  as the API contract's `WebAuthnAssertion` (`docs/spec/api.md`): required
  string fields `credential_id`, `authenticator_data`, `client_data_json` and
  `signature`, optional `user_handle`. All are canonical unpadded base64url
  with the verifier's caps: `credential_id` 1..1023 bytes,
  `authenticator_data` 1..4096, `client_data_json` 1..8192, `signature`
  1..1024, and optional `user_handle` empty or 1..1024. Unknown, missing,
  duplicate or non-string fields and trailing data are refused by
  `facts.DecodeReleaseAssertion`. Protocol checks (37-byte authenticator data,
  ES256, signature, flags and counter) stay in `internal/webauthn`.
- The event row's `at` is the signing time (`signed_at`, in Unix seconds) for
  every assertion in that record. The signer uses its own clock for expiry,
  never the event time or the request: actions with `now > expires` are still
  fully verified (tampered, malformed or revoked facts fail closed) but are
  omitted from the counted releases, so an expired action can never count and
  never poisons another action for the same decision. The signer never
  reads an `engine.Signature` from an event or a request.
- The signer's `WebAuthnVerifier` loads verified key facts through
  `internal/facts` (`gate.rp_configured`, person and GitHub link, credential
  state with its enrollment, revocation and assertion/regression timeline)
  and refuses missing, tampered, revoked or malformed facts. Each assertion is
  verified over the action digest with the shared `internal/webauthn`
  verifier. The app writes the accepted assertion as `credential.asserted`
  with purpose `release`, action equal to the decision id and the action's
  nonce in the same transaction as `release.recorded`; the signer finds
  exactly one matching timeline entry per assertion, uses the counter accepted
  before it as the verifier baseline, and requires the verified result's
  counter to equal the entry's `sign_count`. The signer stays SELECT-only,
  reads no `nonce_uses` rows and writes no nonce rows; the app owns nonce
  uniqueness in the store transaction. Multiple `release.recorded` events with
  exactly equal `action` merge into one `engine.Release` with all verified
  signatures; a record with no assertions yields an empty-signature release,
  which the engine refuses. Any verifier error fails closed.
- Approving a release request (#56) appends exactly one `credential.asserted`
  (purpose `release`, action = decision id, nonce = action nonce) and one
  `release.recorded` with exactly one assertion in the same transaction, then
  enqueues `decision.combine`. The app verifies the fresh assertion against
  the stored action digest and checks the engine policy precheck before
  committing; an engine or policy refusal rolls the transaction back, while a
  counter regression is recorded as `credential.counter_regression` and
  refused without changing the counter, inserting a nonce or recording a
  release. A replay on a used `(credential_id, nonce)` is `409 conflict`.
  The signer still verifies every assertion itself and writes no nonce rows.
- The engine still checks the action/key/decision binding, policy rules
  (synced passkeys, AAGUID allowlist, enrollment delay, user verification,
  approver membership, initiator rule, incomplete initiators and distinct
  people) and the quorum. Credential and assertion facts are in
  [`key-events.md`](key-events.md).
- `action.overrules` is optional: the ids of the denies this release overrules,
  64 lowercase hex characters each, sorted, unique and joined by `,`. It is part
  of the signed digest and omitted when empty, so an ordinary release keeps its
  exact bytes.

### `deny.recorded`

- Subject: `"<repo>#<pr>"`. Writer: `mc_app`.
- Payload: `{"action": <engine.DenyAction>, "assertions": [<WebAuthnAssertion>]}`
  with exactly one assertion.
- `action` has exactly `action` (`"deny"`), `org`, `repo`, `pr`, `head`, `base`,
  `base_ref`, `decision`, `policy_hash`, `reason`, `nonce` and `expires`.
  `decision` must be `engine.DecisionID` of the key fields, `nonce` is 32 random
  bytes in canonical unpadded base64url, and `reason` is 1 to 500 characters of
  valid UTF-8 that are not all spaces, with no control, bidirectional or
  invisible characters. The reason is untrusted text.
- The signed challenge is `sha256(JCS(action))`. Its lowercase hex is the deny id.
  A second event with the same id is invalid.
- The signature must be made within 5 minutes: the event's `at` is not after
  `expires`, and `expires` is at most 5 minutes after `at`.
- The app writes the assertion as `credential.asserted` with purpose `deny`,
  action equal to the deny id and the action's nonce, earlier in the same
  transaction. A reader requires exactly that one entry, before the deny, and
  uses the counter accepted before it as the baseline.
- A deny is judged as of its own event: `policy_hash` is the policy in force, the
  person is on its release list and not removed, and the key passes the policy's
  key rules (user verification, synced passkeys, AAGUID, enrollment delay) and
  was not revoked. Later changes don't undo it. The initiator rule does not apply.
- It covers every head that the PR's `pr.snapshot` events name, and `action.head`,
  for every base branch. Repository names match without case.
- There is no table for denies. The projector verifies the payload on append and
  on replay, and every reader loads and verifies the events. Any row that can't
  be verified is an error, never "no deny". A `pr.snapshot` of a denied PR with a
  wrong hash is an error for every commit of the repository, because it may have
  named any of them.

### `pr.input` (ingest fact, not read by the signer)

- Subject: `"<repo>#<pr>"`; actor: `ingest`; writer: `mc_app`.
- Payload:

```json
{
  "repo": "app",
  "pr": 1,
  "head": "<40-64 lowercase hex>",
  "base": "<40-64 lowercase hex>",
  "base_ref": "main",
  "input_hash": "<64 lowercase hex>",
  "complete": true,
  "readable": false,
  "reasons": ["binary"]
}
```

- `base_ref` is the same base branch ref as the snapshot (`facts.LoadInput`
  and `flow.open` require the latest snapshot and input to agree on head,
  base and `base_ref`); it is optional only on legacy pre-#187 rows, must be a
  valid branch name when present, and is omitted from the payload/digest when
  empty so old rows verify.
- `input_hash` is the SHA-256 digest of a canonical JCS manifest blob stored
  in `blobs`; the manifest carries the snapshot digest, diff/text/base-file
  blob refs, the walked policy hash and prefixes, every cap in effect, and the
  same `complete`, `readable` and `reasons` values. Same content gives the same
  manifest bytes and hash.
- `reasons` is sorted, unique and drawn from this closed set: `binary`,
  `budget`, `diff_too_large`, `diff_unavailable`, `files_truncated`,
  `initiators_truncated`, `invalid_path`, `link_loop`, `links_truncated`,
  `merge_base_unavailable`, `too_large`.
- `readable=false` whenever the diff was too large, unavailable or binary, the
  merge base was unavailable, a base file is `too_large`, `budget` or
  `binary`, or `complete=false`. Model checks wait on `readable=false` and
  never pass unseen input. `initiators_truncated` mirrors
  `pr.snapshot.initiators_complete=false` (more than 250 commits or
  `MaxCommits`, or commit/review pagination cut short) without making the
  changed file list incomplete.
- This fact is separate from the signer-read facts above: the signer never
  reads `pr.input`.

## App-written facts the signer does not read

Proposal facts (`proposal.created`, `proposal.approved`, `proposal.applied`
and `proposal.superseded`, #58) are app-written facts the signer does not
read in v0.1; their payloads, verification and projections are specified in
[`proposal-events.md`](proposal-events.md). Proposal approval counts the
starter like any other effective admin towards `governance.admin_quorum`;
`release.allow_initiators` applies to releases only.
Roster facts (`person.roles_set`, `person.removed`, the v2 `person.added`
form) and the repo identity fact `repo.identified` added by #236 PR 1 are also
app-written facts the signer does not read yet; their payloads, projections
and `LoadRoster`/`LoadRepoIndex` loaders are specified in
[`key-events.md`](key-events.md).

The flow appends these facts through `mc_app`, except that the worker writes
`run.recorded` as `mc_worker`; the signer never loads the facts in this
section. (`verdict.recorded`, specified above, is signer-read and may be
written by either role.) They carry the projections (runs, decisions and
verdicts) and the transactional outbox arguments. Every row follows the same
row checks and strict envelope rules as the facts above.

### `decision.opened`

- Subject: the decision id, `engine.DecisionID(key)`.
- Payload:

```json
{
  "decision_id": "<decision id>",
  "key": {"org": "acme", "repo": "app", "head": "...", "base": "...", "base_ref": "main", "policy_hash": "..."},
  "pr": 1,
  "class": "ordinary|sensitive|privileged",
  "snapshot_seq": 12,
  "input_hash": "<64 lowercase hex>",
  "checks": ["ci-workflow-edits"]
}
```

- `decision_id` must equal `DecisionID(key)` and the subject; `key.org` equals
  the event org. `checks` is the sorted list of policy check ids for this
  decision. One decision exists per `(org_id, repo, head_sha, base_sha,
  base_ref, policy_hash)`, enforced by a unique database index
  (`00024_base_ref.sql`). `DecisionID(key)` is
  `sha256(JCS({org, repo, head, base, base_ref, policy_hash}))` with `base_ref`
  omitted when empty so pre-#187 ids still verify; new decisions always carry
  a non-empty `base_ref`, and `engine.Decide` rejects an empty one, so a
  legacy decision never passes.
- `decision.open` appends this event only when the latest `pr.input` was built
  for the current policy (the manifest blob's `policy_hash` matches the latest
  `policy.version` subject). A stale-policy input records nothing and is left
  to the reconciler to re-ingest for open PRs; the recovery sweep also selects
  a latest `pr.input` whose manifest matches the current policy hash even when
  its event predates the latest `policy.version` (a fast A -> B -> A rollback).

### `run.recorded`

- Subject: the decision id.
- Writer: `mc_worker` for normal check runs, or `mc_app` for legacy rows and
  the serve recovery sweep's `run_lost` records; the loaders accept both.
- Payload:

```json
{
  "run": "<64 lowercase hex>",
  "decision": "<decision id>",
  "check": "ci-workflow-edits",
  "input_hash": "<64 lowercase hex>",
  "attempts": 1,
  "outcome": "pass|deny|grey|error",
  "error": "",
  "provider": "",
  "model": "",
  "output": "<64 lowercase hex blob digest>",
  "cost_micros": 0,
  "tokens_in": 0,
  "tokens_out": 0,
  "latency_ms": 0
}
```

- `run` is deterministic:
  `hex(sha256(JCS({decision_id, check, input_hash})))`, so there is one run
  per `(decision, check)`. `output` is the SHA-256 digest of the raw output
  blob in `blobs` (canonical JCS of the check result). `error` is empty or a
  stable code such as `rule_error`, `invalid_outcome`, `no_implementation`,
  `check_panic`, `infra_fault` or `run_lost`. Rules leave `provider` and
  `model` empty and cost/tokens zero.
- **LLM checks (M3 PR 2):** for a check with `kind: "llm"`, `provider` is the
  configured `openai-compatible` or `anthropic` provider, `model` is the
  configured model id or the model that actually answered (Anthropic
  server-side fallback), `cost_micros`/`tokens_in`/`tokens_out` sum every
  adapter attempt that carried usage (failed, refused and repaired attempts
  included) with the shared integer `CostMicros` formula, and `output` is the
  digest of the canonical JCS `llm-run-output-v1` record (streamed raw and
  reasoning text, verdict with its optional summary or null, error code, provider/model/capability tier
  and attempts; see [`docs/spec/model-checks.md`](model-checks.md)). LLM
  `error` codes are the closed set `model_key_unavailable`,
  `model_host_not_allowed`, `model_config_invalid`, `input_unreadable`, `input_invalid`,
  `input_too_large`, `rate_limited`, `spend_cap_exceeded`, `model_timeout`,
  `provider_fault`, `auth_failed`, `refusal`, `invalid_output`,
  `usage_missing`, `invalid_usage`, `response_too_large`,
  `model_runner_unavailable`, `canceled` (and `check_panic`/`infra_fault` for
  the existing panic/River fault path). `usage_missing` is missing/null
  required usage; `invalid_usage` is present malformed, negative or overflow
  usage (both fail closed, no retry, zero usage/cost). Every LLM error
  outcome is an `error` verdict and never passes.
- **`attempts` for LLM checks:** `attempts` is the total number of model
  request attempts made by the check run (initial + infrastructure retry +
  repair retry; adapter-internal retries are disabled so the maximum is 3).
  Because the `runs` projection constrains `attempts >= 1` and PR 2 adds no
  migration, a model check that fails before sending any request (missing key,
  pre-call rate/spend cap, unreadable/oversized/invalid input, missing model
  runner) records `attempts: 1` in both `run.recorded` and the
  `llm-run-output-v1` record; rule checks keep the existing River attempt
  meaning. DB/blob infrastructure faults still return to River for its one
  retry and record `infra_fault` on attempt 2, while provider/input/cap faults
  are error verdicts recorded directly.

### `decision.recorded`

- Subject: the decision id.
- Payload:

```json
{
  "decision_id": "<decision id>",
  "class": "ordinary|sensitive|privileged",
  "outcome": "held|pending|approved",
  "valid": true,
  "complete": true,
  "passes": false,
  "reasons": [{"code": "deny_threshold"}]
}
```

- This is the app's combined view at the moment the decision was recorded.
  It is appended on the first record and again when a release flips
  `passes` from false to true, when `deny` changes, or, while `deny` is set, when
  `outcome` or `complete` changes. `outcome` never changes on a release or a deny.
  Only a deny flips `passes` from true to false; any other recomputation that
  loses a recorded pass fails closed.
- `deny` is optional: `"stops"` when denies stop the commit, `"overruled"` when a
  release overrules them, and omitted otherwise. The `person_denied` reason is
  present in both cases. A stopped decision may be recorded before it is complete.
- Readers use the latest `decision.recorded` at the decisions
  row's `recorded_seq`; older records stay in the log. A decision is recorded
  when it is complete, already held or stopped by denies; held is monotone, so a hold settles
  early and a later verdict cannot change it. The record's `complete` stays false then:
  it says whether every check had a verdict when it was written, and the API's
  `complete` whether each has one now. `passes` is true only for a
  valid, complete approved decision that no deny stops, or a valid, complete
  held, pending or denied decision released by keys. The signer recomputes from the signer-read facts
  and never trusts these fields.

### `release.requested`

- Subject: the release request id (`rrq_` + 32 lowercase hex characters from
  16 random bytes). Actor: `app` for API/session creates; writer: `mc_app`.
  This fact is app-only: the signer never reads it.
- Payload: `{"release_request_id": "rrq_…", "action": <engine.ReleaseAction>}`.
- Strict validation: `release_request_id` must equal the subject and match the
  id pattern; `action.action` is `release`; `action.org` equals the event org;
  `action.repo`, `pr`, `head`, `base`, `base_ref`, `decision`, `policy_hash`,
  `nonce` and `expires` form a valid decision key with `action.decision ==
  engine.DecisionID(key(action))`; `base_ref` is part of the signed action
  (`sha256(JCS(action, org, repo, pr, head, base, base_ref, decision,
  policy_hash, nonce, expires))`, omitted only when empty so pre-#187 action
  digests still verify; new requests always set it); the action digest can be
  canonicalized
  (`invalid_action` fails closed); `nonce` is 32 random bytes in canonical
  unpadded base64url (43 characters); `expires` is Unix seconds within
  `1..2^53` and strictly after the event time. The action expires at
  `event.at Unix seconds + policy.Release.RequestTTL()`, where
  `release.request_ttl_seconds` defaults to 3600 and is omitted from the
  policy JSON when zero.
- The `release.requested` projector inserts the `release_requests` projection
  row (`org_id`, `release_request_id`, `decision_id`, `repo`, `pr`, `head_sha`,
  `base_sha`, `base_ref`, `policy_hash`, `nonce`, `expires`, `created_seq`,
  `created_at`)
  in the same transaction, re-validating the payload and event time, so
  `events.Replay` rebuilds the table byte for byte. `mc_app` has SELECT/INSERT
  and `mc_signer` has SELECT only; there is no UPDATE or DELETE. The API view
  re-validates the projection row against the verified event at
  `created_seq` and fails closed (`500 chain_invalid`) on any mismatch.

### `api_token.issued` and `api_token.revoked`

These two app-written facts (`writer` is `mc_app`) are not read by the signer;
they are projected into `api_tokens` by `internal/api.TokenProjector` inside
the append transaction, and are documented here because every fact follows the
same row checks and strict payload contract. The API token format, hashing
and issuance state are in [`api.md`](api.md).

#### `api_token.issued`

- Subject: the non-secret token id (`tok_` + 32 hex characters).
- Payload:
  `{"token_id": "...", "scope": "read|propose", "owner": "...", "expires_at": 1766200000, "hash": "<64 lowercase hex>"}`.
- `token_id` must equal the subject; `scope` is exactly `read` or `propose`;
  `owner` is non-empty; `expires_at` is Unix seconds (positive integer);
  `hash` is the lowercase hex SHA-256 of the plaintext token. The plaintext
  never appears in the event, the projection or server logs.
- The projector inserts the row with `created_at` from the event `at` time and
  `expires_at` from the payload; `revoked_at` starts NULL.
- Actor values: `host-cli` for `mc token create/revoke`, `apitest` for the
  test helper (`internal/tokenadmin`). The API, MCP and UI never write token
  facts and never import `internal/tokenadmin`.

#### `api_token.revoked`

- Subject: the token id.
- Payload: `{"token_id": "..."}`.
- `token_id` must equal the subject. The projector sets `revoked_at` to the
  event `at` time only if the row exists and is not already revoked; otherwise
  it fails the append.

## Read-only API use of facts

The PR and decision read endpoints (`docs/spec/api.md`) read two existing
facts through verified `internal/facts` loaders, never as a new write path:

- `decision.recorded` at the decisions row's `recorded_seq` via
  `facts.LoadDecisionRecorded(org, decisionID, seq)` supplies `passes` and
  `reasons` for `GET /v1/decisions/{id}` and the decision in the PR detail.
- The latest `signer.settled` for the decision via
  `facts.LatestSettled(org, decisionID)` supplies `settlement`
  (`conclusion`, `check_run_id`, and the event `seq`).

Both use the same row checks as the signer (hash, strict decode, copied
columns, expected writer, strict payload) and fail closed: any mismatch is
`500 chain_invalid`, never a partial or unverified body. The latest
`policy.version`, `pr.snapshot` and `pr.input` are likewise read only through
the strict loaders. No API read writes events or projections.

## Signer-written facts

### `signer.settled`

- Writer: `mc_signer`; subject: the decision id; actor: `signer`.
- Appended after the signer posts the check run, in its own transaction. It is
  visible through the `signer_facts` view; the signer writes no other table.
- Payload:

```json
{
  "decision_id": "<decision id>",
  "key": {"org": "acme", "repo": "app", "head": "...", "base": "...", "base_ref": "main", "policy_hash": "..."},
  "class": "ordinary|sensitive|privileged",
  "outcome": "held|pending|approved",
  "passes": false,
  "conclusion": "success|failure",
  "check_run_id": 123,
  "reasons": [{"code": "pass_threshold"}]
}
```

On a load or recomputation failure the signer still posts a failure check run
with title `Error` on a current key, and records `recompute_error` as the
reason; with no recomputed decision, `class` is the empty string and `outcome`
is `held`.

### `signer.posting`

- Writer: `mc_signer`; subject: the decision id; actor: `signer`.
- Appended before the signer posts a success, in its own transaction, when the org
  has a `deny.recorded` event. It says that the check may show a success from here
  on, whatever happens to the post. No failure has one, and neither does a post in
  an org without denies. A retry of the same post doesn't append it again.
- Payload: `{"decision_id": "<decision id>", "key": <as in signer.settled>}`.
- It is not a result: `signer.settled` still says what GitHub accepted.

After the org's first deny, a check is known to be failing only when the latest of
these two events for its org, repository (without case), head SHA and `base_ref`
is a verified `signer.settled` with `passes: false` and `conclusion: failure`.

### Repeated settles

A repeated settle for facts whose latest `signer.settled` already matches the
recomputed key (including `base_ref`), class, outcome, passes, conclusion and
reasons, is at or after the latest `decision.recorded`, and has no later
`signer.settled` on the same org, repository, head SHA and `base_ref` under
another decision with a different policy hash (and, for a failure in an org with a
deny, is what makes the check known to be failing) returns that existing settlement
(including `check_run_id`) without posting another check run or appending
another `signer.settled` event. This makes retries and the periodic recovery
sweep idempotent; after a crash between the check-run post and this append,
no matching `signer.settled` exists and the retry posts again, and a later
settlement for another decision on the same head and `base_ref` under a
different policy hash (a reinstated historical policy after rollback) still
allows this decision to re-post its fail-closed conclusion. A later settlement
for another `base_ref` posts a different per-base check name, so it neither
blocks nor gets overwritten by this decision (#187 PR2 closed the shared-head
bypass). If a post gets no answer, or the append fails after a
post succeeds (including the fail-closed failure post), the signer remembers
that org, repository, head and `base_ref` for the life of the process and
skips this guard for that key until a post is recorded, so the next settle
re-posts rather than leaving GitHub on the unrecorded post while the log shows
an older settlement; a crash or another signer replica still fails closed to
the guard. An expired or superseded release approval is omitted from the
recomputed releases, so a repeated settle for that decision returns the
existing held settlement without posting or appending again.

## Staleness

The signer refuses a settle with HTTP 409 `stale` when the
request's `policy_hash` is not the latest `policy.version` subject, or its
`head`/`base`/`base_ref` differ from the latest `pr.snapshot` for
`(repo, pr)`. This stops a replay for a moved base, a retarget to another base
branch at the same SHA, or an old policy from putting `success` back on the
same head SHA. A missing current policy or snapshot is `404 not_found`.
Neither posts anything, with one exception: when denies stop the commit or can't
be verified, its check isn't known to be failing, and the last success written
down since the org's first deny no longer passes or there is none, the signer posts `failure` and appends `signer.settled` with it, then
gives the same answer. It never posts a success for a stale request. A missing, malformed or over-long `base_ref` is
`400 invalid_request` before any fact is read or check posted. The app's
settle client treats `400 invalid_request` as terminal like `404`/`409`, so a
deterministic refusal does not exhaust River retries or loop through the
recovery sweep.

## Settle request and check run

The settle request carries identifiers only:
`{"org":"acme","repo":"app","pr":1,"head":"...","base":"...","base_ref":"main","policy_hash":"...","decision_id":"..."}`.
`base_ref` is required (dropping it is a breaking wire change so a mixed
app/signer pair fails closed). Unknown fields are rejected. Before loading any
fact, the signer validates `base_ref` as a non-empty UTF-8 branch name (no
control characters, at most 1024 bytes) and checks that
`checkname.ContextFor(base_ref)` is non-empty (at most 100 bytes); otherwise it
refuses with `400 invalid_request` and posts nothing. It then requires a
well-formed key (including `base_ref`) whose `engine.DecisionID(key)` equals
`decision_id`.

The signer derives the check name itself and never accepts one from the
caller: `checkname.ContextFor(base_ref)` is `merge-checkers/` followed by the
branch name with every byte outside `[a-z0-9._/-]` percent-encoded in
lowercase hex (`Main` becomes `merge-checkers/%4dain`), so names stay distinct
regardless of case folding and branch names cannot collide. The plain
`merge-checkers` name is never posted; an empty or over-long result is refused
and nothing is posted, so the merge stays blocked. The signer mints a fresh
single-repository installation token with only `checks:write` (never returned)
and posts that per-base check run with `status: completed` and `external_id`
equal to the decision id. Conclusion is `success` only when the recomputed
decision satisfies `Decision.Passes()` and its id equals the request's
`decision_id`; every other outcome or failure on a current key posts
`failure`, never `neutral`. Fixed titles are `Approved`, `Released`,
`Released, overrules a deny`, `Denied`, `Held`, `Pending`, `Needs a person` and `Error`, followed by
` (base <7-char base SHA>)` so the gated commit is visible under the check
name; the summary has lines `base_ref: <code span>`, `base_sha: ...` (full),
`decision_id: ...` and `reason_codes: ...` (sorted, deduplicated or `none`).
The `base_ref` value is wrapped in a Markdown code span whose backtick fence is
longer than any backtick run in the branch name (with padding when it starts or
ends with a backtick or space), so backticks, `<`, `@` and other punctuation in
a branch name render literally and cannot inject links, mentions or HTML.
#22 owns any richer wording.
