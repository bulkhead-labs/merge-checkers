# Key fact events

The people, credential, session and relying-party facts the keys flows read
are app-written events (`writer = mc_app`) in the event log. The envelope,
canonical JSON and hash chain are unchanged and specified in
[`event-log.md`](event-log.md); this spec is the contract for the event types,
verified loaders, projectors and projections added by #53. #54 (enrollment),
#55 (sign-in and browser sessions), #56 (release/proposal flows) and #57
(signer verifier) build on these facts.

All key and roster event types are written by `mc_app`. `actor` is
informational (`init` for the keys stage, `app` for browser/API actions,
`ingest` for `repo.identified`); every row check enforces `writer = mc_app`,
not a particular actor. The roster and repo identity events added by #236 PR 1
(`person.roles_set`, `person.removed`, `repo.identified` and the v2
`person.added` form) are specified under "Roster and repo identity events"
below; the original nine key event types keep their exact payloads.

## Row checks

Every verified loader in `internal/facts` checks all of the following and fails
closed on any mismatch (never skips a row):

1. `prev_hash` and `hash` are 32 bytes and `hash == sha256(prev_hash || body)`;
2. `body` decodes with `events.Decode` (strict canonical envelope, no unknown
   fields or duplicate keys, integer bounds, valid UTF-8);
3. the copied columns (`org_id`, `seq`, `at`, `type`, `actor`, `subject`,
   `writer`) equal the decoded body;
4. `writer` is `mc_app`;
5. the payload has exactly the fields below, decoded with
   `DisallowUnknownFields`, no trailing data and the raw JSON type checked for
   every field: strings are JSON strings (not `null`), integers are JSON
   integers within `±2^53` (and the per-field bounds below), booleans are JSON
   booleans, and arrays are arrays of strings.

Payload bytes encoded as base64url must be canonical unpadded base64url (the
base64url alphabet, no padding, canonical trailing bits, re-encoding equals the
string); hex must be lowercase; control characters and invalid UTF-8 are
refused. The strict decoders are exported from `internal/facts`
(`DecodeGateRPConfigured`, `DecodePersonAdded`, `DecodePersonGitHubLinked`,
`DecodeCredentialEnrolled`, `DecodeCredentialRevoked`,
`DecodeCredentialAsserted`, `DecodeCredentialCounterRegression`,
`DecodeSessionStarted`, `DecodeSessionEnded`, `DecodePersonRolesSet`,
`DecodePersonRemoved`, `DecodeRepoIdentified`) alongside the loaders.

## Event model

| Event | Subject | Exact payload |
| --- | --- | --- |
| `gate.rp_configured` | `rp_id` | `{"rp_id":"gate.example.com","origin":"https://gate.example.com"}` |
| `person.added` | `person_id` (`per_` + 32 lower hex) | old form `{"person_id":"per_…","roles":["admin"]}`; v2 form `{"person_id":"per_…","access_version":2}` with no `roles`, followed by `person.roles_set` in the same transaction |
| `person.github_linked` | `person_id` | `{"person_id":"per_…","github_login":"alice","github_id":12345}` |
| `credential.enrolled` | `credential_id` (canonical unpadded base64url of 1..1023 bytes) | `{"credential_id":"…","person_id":"per_…","alg":-7,"public_key":"<canonical unpadded base64url SPKI DER>","aaguid":"<32 lower hex>","backup_eligible":false,"usable_after":1766200000}` |
| `credential.revoked` | `credential_id` | `{"credential_id":"…"}` |
| `credential.asserted` | `credential_id` | `{"credential_id":"…","person_id":"per_…","nonce":"…","sign_count":5,"purpose":"sign_in|enroll|release|proposal|revoke|deny|reject","action":"<subject id or empty>"}` |
| `credential.counter_regression` | `credential_id` | `{"credential_id":"…","person_id":"per_…","nonce":"…","presented_sign_count":4,"stored_sign_count":5,"purpose":"…","action":"…"}` |
| `session.started` | `session_id` (`ses_` + 32 lower hex) | `{"session_id":"ses_…","person_id":"per_…","credential_id":"…","token_hash":"<64 lower hex sha256(token)>","expires_at":1766203600}` |
| `session.ended` | `session_id` | `{"session_id":"ses_…"}` |

### `gate.rp_configured`

- One per org, immutable. `rp_id` is a lowercase DNS hostname: 1..253 bytes,
  labels 1..63 bytes of `a-z`, `0-9` and `-`, no leading or trailing hyphen in
  a label, no trailing dot and no IP literal.
- `origin` is canonical `scheme://host[:port]` with no userinfo, path, query,
  fragment or trailing slash. The host equals `rp_id`. `https` is the only
  scheme except `http` is allowed only when `rp_id` is `localhost` (the
  `mc dev` origin). A port, when present, is canonical decimal `1..65535` with
  no leading zero.
- Subject equals `rp_id`.
- The projector refuses a second row for the org and refuses the event if any
  person or credential already exists for the org; the writer helper checks the
  same under the head lock.

### Persons

- `person.added` creates a person with a non-empty, sorted, unique `roles`
  array drawn from the closed v0.1 set `admin`, `member`.
- `person.github_linked` sets the verified GitHub identity once: the person
  must exist and not already be linked; `github_login` is a valid GitHub login
  (1..39 characters of ASCII letters, digits and single hyphens, not starting
  or ending with a hyphen); `github_id` is a positive integer within `±2^53`.
  `github_id` and `lower(github_login)` are unique within the org. Identity is
  linked by its own event so OAuth proof (#54) is recorded separately.

### `credential.enrolled`

- Requires the person and `gate.rp_configured` for the org to exist.
- `credential_id` is canonical unpadded base64url of 1..1023 bytes.
- `alg` is exactly `-7` (ES256); only ES256 is accepted in v0.1.
- `public_key` is canonical unpadded base64url of a valid ECDSA P-256
  SubjectPublicKeyInfo DER, checked with `crypto/x509` in the standard library
  (the signer and `internal/keys` link no CBOR or go-webauthn).
- `aaguid` is 32 lowercase hex characters. `backup_eligible` is a JSON
  boolean. `usable_after` is Unix seconds in `0..2^53` and is stored exactly
  as enrolled; it is never recomputed on later reads or policy changes (the
  first key is enrolled with the enrollment time, later keys with enrollment
  plus policy delay, set by #54).
- The sign counter starts at 0. Duplicate `credential_id` fails.

### `credential.revoked`

- Requires an existing, not-yet-revoked credential with matching subject.
- The projector sets `revoked_at` from the event `at` and `revoked_seq` from
  the event `seq`; a second revoke fails the append and rolls back.
- Any `credential.asserted` or `session.started` for a credential after its
  revoke event is refused.

### `credential.asserted`

- Written once per accepted assertion (sign-in, enrollment approval, release
  approval, proposal approval, key revoke, deny, reject).
- Sign-in uses the canonical unpadded base64url challenge string from
  `beginSignIn` as `nonce`, with `purpose: "sign_in"` and `action: ""`; the
  assertion's accepted `sign_count` is recorded and becomes the credential's
  new counter.
- Requires an existing, non-revoked credential whose `person_id` matches the
  payload.
- `nonce` is 1..256 bytes of valid UTF-8 with no control characters, compared
  byte for byte with no normalization. `purpose` is in the closed set
  `sign_in`, `enroll`, `release`, `proposal`, `revoke`, `deny`, `reject`. `action` is 1..256
  bytes of valid UTF-8 with no control characters, or empty when `purpose` is
  `sign_in`; any other purpose requires a non-empty action. For purpose
  `release`, `action` is the decision id (`engine.DecisionID(key)`) of the
  held decision being released, and `nonce` is the release action's nonce; the
  signer's `WebAuthnVerifier` matches the single timeline entry with that
  purpose, action and nonce to take the counter baseline before that assertion.
  For purpose `proposal` (#58), `action` is the proposal id and `nonce` is
  the proposal action's nonce; proposal approval verification matches the
  single timeline entry with purpose `proposal`, that action and nonce for
  its counter baseline. For purpose `enroll`, `action` is the id of the
  applied `key.enroll` proposal when someone confirms a new key for their own
  account (`key.add`, below), and the target person id for an
  assertion-authorized invite (#54); for `revoke` the target credential id; for `deny` the deny id
  (the hex digest of the signed deny action), with the action's nonce; for
  `reject` the id of the rejected proposal (`prp_` and 32 hex characters), with the
  reject action's own nonce
  ([`proposal-events.md`](proposal-events.md#proposalrejected)).
- `sign_count` is an integer `0..2^32-1` that satisfies the verifier's counter
  rule against the stored counter: stored `0` accepts `0` as "no counter";
  otherwise the new value must be strictly greater.
- The projector inserts the `nonce_uses` row first and then updates
  `credentials.sign_count`. A duplicate `(org, credential, nonce)` or losing
  the unique constraint fails the whole append and transaction.

### `credential.counter_regression`

- Written when the #48 verifier returns `counter_regression` for an otherwise
  valid assertion; the action is refused.
- Payload fields follow the assertion rules (`nonce`, `purpose`, `action`),
  with `presented_sign_count` and `stored_sign_count` in `0..2^32-1`, and the
  presented counter must actually be a regression from the stored counter
  (equal non-zero, lower, or non-zero stored followed by `0`).
- Requires an existing credential, a matching `person_id`, and
  `stored_sign_count` equal to the current projected `credentials.sign_count`.
- It never changes `credentials.sign_count`, never inserts a `nonce_uses` row
  and never auto-revokes.

### Sessions

- `session.started` requires the person and credential to exist, the
  credential to belong to the person and not be revoked, `session_id` as
  `ses_` + 32 lowercase hex, `token_hash` as 64 lowercase hex characters
  (SHA-256 of the random `mcs_` token), and `expires_at` Unix seconds strictly
  after the event time. The plaintext token never appears in the event,
  projection, logs or error text.
- `session.ended` requires an active (not yet ended) session and sets
  `ended_at`/`ended_seq` from the event; a second end fails.
- Session authentication (#55) verifies the session facts on every request
  and SSE poll: the session must be started and active (no `session.ended`),
  unexpired (`expires_at > now`), its person must exist and its credential
  must not be revoked. An ended, expired or revoked-credential session is
  unauthenticated; any unverified key fact fails closed.

## Roster and repo identity events

#236 PR 1 adds these event types and their strict validators/decoders. Ingest
and the reconciler write `repo.identified` before the PR snapshot; no proposal
action, API operation or writer helper creates `person.roles_set`,
`person.removed` or a v2 `person.added` yet, and existing people keep their old
`persons.roles` values untouched. Migration `00023_roster_repo_ids.sql` adds
the append-only projections.

```text
access    = { grants: [{ role, all_repos | repos:[{id,name}], ends_at? }],
              switches: [{ permission, on, all_repos | repos }] }
authority = { permission, seq }   // seq = the actor's latest access event
```

- The closed role set is `viewer`, `member`, `signer`, `repo_manager`,
  `backtest_runner` (repo scope), `host_manager`, `auditor`, `admin` (org
  scope). Org-scoped grants must be `all_repos`; repo-scoped grants are either
  `all_repos` or a picked `repos` list of 1..100 sorted unique `{id,name}`
  entries. `ends_at`, when present, is positive Unix seconds within `+/-2^53`;
  grants stop at that exact second (`at >= ends_at` is expired).
- Grants are sorted by role and unique per role. Switches use one of
  #233's ten permissions plus `org.read`; the four role-only permissions
  (`release.sign`, `people.approve`, `settings.approve`, `policy.approve`)
  cannot be switched. Switching on `policy.propose` requires `org.read`
  (granted by an org-scoped role or an `org.read` switch that is on).
  Switches are sorted by `(permission, scope)` and must not duplicate the same
  permission and scope; `off` beats `on` when both match during evaluation.
- `authority.permission` is one of the A3 permissions and `authority.seq` is
  positive.

| Event | Subject | Exact payload |
| --- | --- | --- |
| `person.roles_set` | `person_id` | `{"person_id":"per_…","previous_seq":N,"access":<access>,"proposal_id":"prp_…","authority":<authority>}` |
| `person.removed` | `person_id` | `{"person_id":"per_…","previous_seq":N,"revoked_credential_ids":["…"],"proposal_id":"prp_…","authority":<authority>}` |
| `repo.identified` | repo name | `{"id":123,"name":"app"}` |

### `person.roles_set`

- Replaces the person's full access set. `previous_seq` is the seq of the
  person's latest access event (`person.added` for the old form, or the latest
  `person.roles_set`), or `0` for the first `person.roles_set` after a v2
  `person.added`. Any other `previous_seq`, an unknown person, a removed
  person or a duplicate/unsorted grant/switch/ref fails closed.
- Projected into `person_access(org_id, person_id, seq, previous_seq,
  proposal_id, authority_permission, authority_seq, access bytea, at)` with
  the canonical JCS `access` bytes. The table is append-only: `mc_app` gets
  `SELECT, INSERT`; `mc_signer` gets `SELECT`; `mc_worker` and `PUBLIC` get
  nothing; no role gets `UPDATE` or `DELETE`.
- `person.removed` marks `persons.removed_seq` / `removed_at` (both null or
  both set); `revoked_credential_ids` is a sorted, unique array (possibly
  empty) of canonical credential ids. Its `previous_seq` must match the
  latest access event seq and be positive. PR 1 validates the shape and
  ordering only; the same-transaction `credential.revoked` pairing and key
  revocation land with A3 PR 4.
- The old `person.added` two-field form stays valid and keeps `persons.roles`.
  The v2 form has `access_version: 2` and no `roles`; its projector inserts an
  empty `roles` array, and the event log's batch finalizer refuses the
  transaction unless a `person.roles_set` row for that person exists in the
  same append/replay (the new form must be followed by `person.roles_set` in
  the same transaction). `persons.roles` is never edited afterwards; existing
  rows keep their original legacy roles, so all old loaders and E24 fixtures
  verify unchanged.
- `persons` gains `removed_seq` and `removed_at`; the unique indexes on GitHub
  id and lower(login) ignore removed people so someone can be added again
  under a new person id.

### `repo.identified`

- Written by ingest before the `pr.snapshot` unless the latest verified
  `repo.identified` for the lowercased name names the observed GitHub repo ID
  and the latest verified `repo.identified` for that ID names the lowercased
  name (`facts.RepoIdentityCurrent`, using `LatestRepoIdentity` and
  `LatestRepoIdentityByID`). The reconciler checks the same both-ways
  condition so old snapshots without repo ids get one on the next tick and
  rename round trips (`app` -> `web` -> `app`) write a fresh `app` event
  instead of keeping the stale `web` name; a same-name collision with a new
  repo ID also writes a new event. `Pull.BaseRepo.ID` carries GitHub's numeric
  repo ID (ghfake exposes it and supports rename keeping the ID).
- Projected into append-only `repo_identities(org_id, repo_id, name, seq, at)`
  with the same grants as `person_access` (`mc_app` SELECT/INSERT,
  `mc_signer` SELECT, `mc_worker`/`PUBLIC` nothing). The serve ingest
  receiver and reconciler use `flow.LiveLog`, which registers
  `keys.Projectors()` beside `flow.Projectors()` and the `pr.input` enqueuer;
  `ingest.New` refuses a log with no projector for `repo.identified` rather
  than writing an event with no projection row.
- Upgrade/backfill: `repo.identified` is introduced by #236 PR 1, so no
  released version wrote it and no pre-upgrade log needs backfill; an
  upgraded installation writes the first identity for each repo on its next
  ingest or reconcile tick. Any log written without the projector fails
  `LoadRepoIndex` closed until its projection is rebuilt (for example by
  recreating a development stack).
- Name → current ID → grant lookup semantics: names compare
  case-insensitively. A repo's current identity is its latest
  `repo.identified`; `LookupID(name)` returns the latest ID observed for that
  name only while that ID's latest name still equals it. A rename keeps the
  ID (the old name stops resolving) and a new repo reusing an old name gets a
  new ID, so picked-list grants (keyed by ID) do not carry over. An unknown
  name or ID matches only an "all repos" grant. A future proposal may name
  only already identified repos; no GitHub call is made to check them.
- `facts.LoadRoster(ctx, tx, org, maxSeq)` replays `person.added`,
  `person.roles_set` and `person.removed` up to `maxSeq` and cross-checks the
  `persons` and `person_access` rows; `facts.LoadRepoIndex(ctx, tx, org)`
  replays and cross-checks `repo_identities`. Any tampered row fails closed
  with `facts.ErrInvalid`. `facts.LoadRoster` replaces the old
  `person.added`-only loader for effective admins and proposal verification.

## Projections and grants

Migration `00015_keys_projections.sql` adds five ordinary, rebuildable
projection tables. Every table carries `org_id` and CHECK constraints for its
formats and ranges:

- `gate_rp(org_id PK, rp_id, origin, seq, at)` — write-once.
- `persons(org_id, person_id, roles text[], github_login, github_id,
  added_seq, added_at, linked_seq, linked_at, PK(org_id, person_id))` — partial
  unique indexes on `(org_id, github_id)` and `(org_id, lower(github_login))`
  where not null; CHECKs tie `github_login`, `github_id`, `linked_seq` and
  `linked_at` together.
- `credentials(org_id, credential_id, person_id, alg, public_key bytea,
  aaguid, backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at,
  revoked_seq, revoked_at, PK(org_id, credential_id))` — `alg = -7`,
  `sign_count` in `0..4294967295`, `(revoked_at IS NULL) = (revoked_seq IS NULL)`.
- `nonce_uses(org_id, credential_id, nonce, seq, purpose, action, at,
  PK(org_id, credential_id, nonce))` — the database-level unique
  `(credential, nonce)` enforcement; insert-only.
- `sessions(org_id, session_id, person_id, credential_id, token_hash bytea
  UNIQUE CHECK octet_length(token_hash) = 32, created_at, expires_at,
  started_seq, ended_at, ended_seq, PK(org_id, session_id))` — `token_hash` is
  the 32-byte SHA-256 hash at rest; CHECKs tie the ended columns together and
  require `expires_at > created_at`.

Grants: `PUBLIC` gets nothing. `mc_app` gets `SELECT, INSERT` on `gate_rp`;
`SELECT, INSERT, UPDATE` on `persons`, `credentials` and `sessions`;
`SELECT, INSERT` on `nonce_uses`; no `DELETE` anywhere and no `UPDATE` on
`nonce_uses`. `mc_signer` gets `SELECT` only on all five tables.

Projectors (`internal/keys.Projectors()`) enforce the state rules during every
append and during `events.Replay`, so invariants hold on both paths. They are
registered on the live log in `mc serve` and `mc worker` beside
`flow.Projectors()`, and the serve ingest receiver/reconciler log
(`flow.LiveLog`) registers them beside `flow.Projectors()` and the `pr.input`
enqueuer; `mc signer` is unchanged.

## Verified loaders and signer reads

The signer (and the app) read key facts only through the verified loaders in
`internal/facts`, never from projection rows:

- `LatestRP(org)`, `LatestPersonAdded(org, personID)`,
  `LatestPersonLink(org, personID)`, `LatestCredentialEnrolled(org,
  credentialID)`, `LatestCredentialRevoked(org, credentialID)`,
  `CredentialAssertions(org, credentialID)`,
  `CredentialCounterRegressions(org, credentialID)`, `CredentialTimeline(org,
  credentialID)`, `LoadCredentialState(org, credentialID)`,
  `LatestSessionStarted(org, sessionID)` and `LatestSessionEnded(org,
  sessionID)`.

`LoadCredentialState` also checks the timeline: enrollment exists, at most one
revocation after enrollment, no assertion after revocation, each asserted
counter follows the counter rule, and each regression matches the current
counter without changing it. The signer reads key facts only through these
verified loaders, including the assertion timeline. The signer role stays
SELECT-only and writes no credential, nonce or other projection rows; the app
owns nonce uniqueness and writes `nonce_uses` in the same transaction as the
accepted `credential.asserted` and `release.recorded` facts.

No new `events` index is needed: the loaders use the existing
`events(org_id, type, subject)` index from migration `00002`, and nonce
uniqueness is the `nonce_uses` primary key.

## Replay

`events.Replay(ctx, tx, org, keys.Projectors()...)` streams the verified log
into empty projection tables and applies the same projectors as a live append.
The five tables rebuild from events byte for byte; a tampered log fails replay
and leaves the tables empty after rollback.


## Enrollment notes (#54)

#54 adds no event types or payload fields; it uses the facts above:

- `credential.enrolled.usable_after` is fixed at enrollment: the first
  credential in an org (no credential rows yet) uses the enrollment event's
  `at` Unix second (zero delay); every later credential uses the enrollment
  time plus the current verified policy's `governance.enrollment_delay_seconds`
  (omitted = 24h default, explicit 0 = no delay). Changing the policy later
  never alters an existing credential's stored `usable_after`. The bootstrap
  invite's first
  credential transaction also seeds the first `policy.version` (M1 policy with
  the first person id as approver, `governance.admins=[person_id]`,
  `admin_quorum=1`, default 24h delay).
- Enrollment approvals for later keys sign the JCS-SHA-256 action
  `{action:"key.enroll", org, person_id, nonce, expires}` as the WebAuthn
  challenge. Each accepted approval assertion is written as
  `credential.asserted` with `purpose: "enroll"`, `action` = the target
  `person_id`, `nonce` = the action nonce, and the accepted sign counter, in
  the same transaction as the invite creation. One valid assertion from an
  active, usable credential of the person, or distinct admin people meeting
  the admin quorum, satisfies the approval; two keys of one admin count once.
- Adding another key to your own account (#359, [`api.md`](api.md#keys)) adds
  no event type or payload field. With an applied `key.enroll` proposal the
  person signs `sha256(JCS(action))` of
  `{action:"key.add", org, person_id, proposal_id, session_id, nonce, expires}`
  with the key of their session. `nonce` is 32 random bytes in base64url and
  `expires` is 5 minutes ahead in Unix seconds. The accepted signature is
  written as `credential.asserted` with `purpose: "enroll"`, `action` = the
  proposal id and `nonce` = the action nonce. When the person's approval is the
  last one missing they sign the proposal instead, and the events are those of
  `approveProposal`: `credential.asserted` (purpose `proposal`),
  `proposal.approved` and `proposal.applied`. The new key is a normal
  `credential.enrolled` and never gets the first-key rule. A regressed counter
  writes `credential.counter_regression` with the same purpose and action, and
  opens nothing.
- A valid signature with a regressed counter on an enrollment approval writes
  `credential.counter_regression` (purpose `enroll`, action = person id) and
  refuses the invite without changing the counter, inserting a nonce or
  auto-revoking; it does not create an invite.
- Sign-in and enrollment both use `keys.VerifyAndRecordAssertion` so nonce
  uniqueness, counter checks and `credential.asserted` /
  `credential.counter_regression` recording follow one path.
- The first-admin setup code from `mc init keys`, `mc dev` or `mc play` is
  stored in the same `enroll_invites` table (`kind = 'bootstrap'`) as only
  `SHA-256(normalized code)`: 20 characters in five groups of four from the
  look-alike-free alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (100 random
  bits), typed case/space/dash-insensitively, 15-minute expiry, single use and
  bound to the approved GitHub login (and linked GitHub id once linked).
  Bootstrap takes a gate-wide transaction advisory lock, checks configured
  gate orgs before taking the per-org event-head lock, and on a first run
  (no configured org) refuses an org with surrounding spaces before any write:
  before any write it also refuses a different org (including a case- or
  whitespace-only variant, compared normalized, naming both orgs) and any gate
  that already has another configured `gate.rp_configured` org, so a second org
  can never break sign-in.
  Before any credential exists, rerunning bootstrap closes earlier open
  bootstrap rows (setting `consumed_at` under the org lock, no event) and
  issues a new code; it allows changing the approved login until the person
  links, requires a matching linked login afterwards, refuses a different
  org/RP/origin and refuses once any credential has ever existed including
  revoked ones. The
  link is `<origin>/create-organization#code=XXXX-XXXX-XXXX-XXXX-XXXX`; the
  code stays in the fragment and is never logged or written to events/state.
  No new event type is added for setup codes.
- First-policy seeding writes `release.allow_synced_passkeys: true` on new
  installs (#198 D5) while `checks.M1Policy` and stored policies keep their
  exact bytes and hashes and still refuse synced passkeys. If the current
  verified policy does not allow synced passkeys, `finishEnroll` refuses a
  backup-eligible credential early (`403 forbidden`, no events, invite and
  challenge left unconsumed).
- Migration `00016_enrollment.sql` adds transient `enroll_invites` and
  `enroll_challenges` tables for one-time invite hashes and registration
  challenges. They are a named non-projection exception (not rebuildable from
  events): `mc_app` has SELECT/INSERT/UPDATE only, no DELETE, and `mc_signer`
  has no privileges. The plaintext invite token never appears in an event,
  projection or log.
- Proposal-authorized invites (#126 PR 1, widened #201 PR 1): `createEnrollInvite`
  mints one invite for a verified, applied `key.enroll` proposal (using that
  proposal's recorded admin-quorum approvals; an unlinked target uses the
  login approved by their applied `person.add`) or an applied `person.add`
  proposal with signed `first_key: true` (current effective admin caller who is
  also a base-policy effective admin, current policy still one round, person
  never enrolled a key including revoked ones, signed login or linked login;
  failed admin checks `403 forbidden`, other failures `409 invalid_state`),
  adds no
  `credential.asserted` (purpose `enroll`) and no other event, and reuses the
  same token/hash/fragment/15m rules (the shared `MintInviteTx` helper).
  Additive migration `00020_enroll_invite_proposal.sql` adds nullable
  `enroll_invites.proposal_id` (`^prp_[0-9a-f]{32}$` only for `kind =
  'enroll'`) with a unique partial index `(org_id, proposal_id) WHERE
  proposal_id IS NOT NULL`, so one proposal authorizes exactly one invite
  (an expired link needs a new `key.enroll` approval), or one key added by
  `finishAddKey`, which inserts an already consumed row; bootstrap and
  assertion-authorized invites keep `proposal_id` NULL and the existing grants
  stay unchanged. Every proposal-bound invite re-verifies the applied proposal
  with `LoadVerified` when used; `finishEnrollGitHubLink` re-derives the
  expected login for unlinked people (changed row is `chain_invalid`, links
  nothing) and `finishEnroll` re-checks under the org lock that a `person.add`
  first-key invite's person never enrolled a key (`409 conflict`, including
  revoked keys). A successful `finishEnrollGitHubLink` sets the sealed
  `__Host-mc_enroll` proof cookie bound to the invite token hash, org, person
  and linked GitHub id with expiry capped by the invite (AES-256-GCM key
  derived from the OAuth client secret with its own label; `Secure; HttpOnly;
  SameSite=Lax; Path=/`; no `Domain`); `Redeem` and `FinishEnroll` require it
  (verified again under the org lock), so the link alone or another browser
  cannot register the linked person's key; proof refusals and successful
  registration clear it and each successful finish rotates it. Error text is
  fixed: wrong account `403` without naming the expected login, identical
  `401` for expired/used/unknown links, separate `401` for cancelled/timed-
  out/failed GitHub sign-in or missing/invalid proof (`Enroll.tsx` mirrors
  them). `revokeKey` only creates a `key.revoke` proposal (session-only); apply
  through #58 appends `credential.revoked` as before. No new event types or
  payload fields are added.
- Offline FIDO MDS3 attestation verification (#61,
  [`mds3-attestation.md`](mds3-attestation.md)) is an enrollment-time gate
  before `credential.enrolled`: when the verified policy has a non-empty
  `release.aaguids` allowlist, an unlisted AAGUID or a failed/missing metadata
  or direct packed x5c attestation check returns `403 forbidden`, writes no
  events and leaves the invite and challenge unconsumed. No event types or
  payload fields change; `credential.enrolled` still carries the AAGUID and
  backup-eligible flag, and the signer still checks the allowlist by log
  membership only.

## Release approval notes (#56)

#56 adds no key event types; release approval uses the existing facts above:

- Approving a release request appends exactly one `credential.asserted` with
  `purpose: "release"`, `action` equal to the held decision id and `nonce`
  equal to the release action's nonce, plus one `release.recorded` carrying
  exactly one assertion, in one transaction. The projector inserts the
  `nonce_uses` row and updates the credential sign counter; the app owns
  `(credential, nonce)` uniqueness and the signer still writes no nonce rows.
- The fresh approval assertion is verified with `keys.VerifyAndRecordAssertion`
  over the stored action digest and the credential's projected sign counter.
  A valid assertion with a regressed counter records
  `credential.counter_regression` (purpose `release`, action = decision id,
  nonce = action nonce, presented/stored counts), commits the regression and
  refuses the approval without changing the counter, inserting a nonce or
  recording a release. A replay on a nonce already in `nonce_uses` is refused
  `409 conflict` before verification, so it never records a regression.
- Migration `00017_release_requests.sql` adds the rebuildable
  `release_requests` projection of the app-only `release.requested` fact
  (documented in [`decision-events.md`](decision-events.md)) and the transient
  `api_idempotency` table, a named non-projection operational exception with
  `mc_app` SELECT/INSERT only and no signer grant (no DELETE or GC yet).
