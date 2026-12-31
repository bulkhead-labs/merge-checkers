# People, permissions and sign-in

## Goal

Every action should be tied to a known person or token with one named permission, and anything unknown refused.

## How it works today

### People

- **People list (spec in [`docs/spec/api.md`](../spec/api.md)):**
  `GET /v1/people` (`listPeople`, read bearer or session, `gate.read`,
  `Cache-Control: no-store`) returns `PersonList = {items: [PersonEntry]}`
  ordered by `person_id`: `PersonEntry = {person_id, roles, added_at,
  github_login, github_id|null, link_status: linked|awaiting_link,
  linked_at|null, added_by_proposal_id|null, open_invite_expires_at|null}`.
  `roles` is a list of role IDs (today `admin` and `member`; future roles add
  without breaking it). `github_login` is the linked login or the approved
  login from the applied `person.add` while awaiting link (`""` when unknown,
  for example the first admin before linking); `github_id` and `linked_at`
  are null until linked; `added_by_proposal_id` is set only while awaiting
  link (the applied `person.add`, re-verified through
  `proposals.ApprovedPersonAddLogins` batch verification against a shared
  `facts.LoadRosterHistory` roster cache and the corrected event-derived
  applied-proposal lookup) and null once linked or when added without a
  proposal; `open_invite_expires_at` is the latest expiry of the person's
  unconsumed, unexpired enrollment invite (never the token,
  URL or hash; the invite projection has no events behind it, documented as
  trusted in `docs/spec/api.md`). `roles` lists access grants without
  `ends_at`/repo-scope filtering. Key counts stay
  out (`listKeys` owns key health) and no MCP tool is added.
  `Service.ListPeople` cross-checks every `persons`/`person_access` row
  against verified roster, link and proposal facts in one `REPEATABLE READ,
  READ ONLY` transaction, loading applied proposals once per request; any
  missing, mismatched or tampered fact or proposal row (status, action type,
  applied/superseded columns) is `500 chain_invalid` with no partial list,
  and no events are appended. `internal/authz` registers `listPeople` as
  `gate.read`. For the first admin, `open_invite_expires_at` is the
  expiry of the current setup code only; the code, its link, hash, invite id
  and the login it is bound to are never returned.
- **Roster and repo identity events (migration `00023_roster_repo_ids.sql`, spec [`docs/spec/key-events.md`](../spec/key-events.md)):** `person.roles_set`, `person.removed`, `repo.identified` and the v2 `person.added` form (`access_version: 2`, no roles, must be followed by `person.roles_set` in the same transaction) are app-written facts with strict validators/decoders in `internal/facts`. Append-only `person_access(org_id, person_id, seq, previous_seq, proposal_id, authority_permission, authority_seq, access bytea, at)` and `repo_identities(org_id, repo_id, name, seq, at)` are rebuildable projections written by `internal/keys` projectors in the same transaction and on `events.Replay`; `mc_app` has SELECT/INSERT only, `mc_signer` SELECT only and `mc_worker`/`PUBLIC` nothing. `persons` keeps old `roles` untouched, stores empty roles for a v2 person, and has `removed_seq`/`removed_at` with GitHub id/login unique indexes ignoring removed people; `proposals` checks admit the reserved `person.set_roles`/`person.remove` actions and `authority_changed`/`stale_access` reasons, which loaders still refuse. `facts.LoadRoster(ctx, tx, org, maxSeq)` replays person events up to a position and cross-checks `persons`/`person_access`; `facts.LoadRepoIndex` replays/cross-checks `repo_identities`; `facts.LatestRepoIdentity` and `LatestRepoIdentityByID` read the latest verified name and ID facts. A tampered projection row fails closed. `repo.identified` is written by ingest/reconciler before the PR snapshot unless the latest verified event for the lowercased name names the ID and the latest verified event for the ID names the lowercased name (`facts.RepoIdentityCurrent`/`LatestRepoIdentityByID`; `Pull.BaseRepo.ID`), so `app`->`web`->`app` writes a fresh `app` event and a new repo reusing the old name gets a new ID; the serve ingest log (`flow.LiveLog`) registers `keys.Projectors()` and `ingest.New` refuses a log with no `repo.identified` projector. A name resolves case-insensitively to the current ID only while that ID's latest name still matches (rename keeps the ID and releases the old name), and an unknown ID matches only "all repos". Proposals may name only already identified repos without a GitHub call. No writer or proposal/API surface creates role events yet; migration Down restores the old shape and refuses if any new roster/repo event or v2 `person.added` exists. A recorded fixture (`internal/facts/testdata/e24/pre_a3_log.json`) proves old logs replay with identical hashes, action digests, decisions and releases.

### Permissions

- **Permission registry (spec in [`docs/spec/api.md`](../spec/api.md) and
  [`docs/spec/mcp.md`](../spec/mcp.md)):** `internal/authz` defines the fixed ten
  permissions (`gate.read`, `code.read`, `audit.read`, `release.request`,
  `policy.propose`, `settings.propose`, `people.propose`, `people.invite`,
  `backtest.read`, `backtest.run`), the seven built-in roles (`admin`,
  `maintainer`, `member`, `host_manager`, `people_manager`,
  `backtest_runner`, `viewer`) and the registry mapping every `/v1`
  operation, MCP tool and proposal action to a permission (unknown/empty
  fail closed; tests fail if an operation lacks a permission or a permission
  guards nothing; the role table is a golden test). The registry does not yet tell the seven roles apart at the door: `admin` and `member` sessions have the same rights for reads, proposals and release requests, and tokens carry `read`/`propose`; `backtest.read` is any signed-in person and `backtest.run` /
  `settings.propose` require an effective admin. `Operation` has a `Permission`; sessions carry verified `Roles`; `authorize` and
  `revalidate` take a permission instead of a scope; `createProposal` picks
  the permission from the action type; and one shared
  `api.Service.RequirePermission` (transaction-scoped `requirePermission`)
  checks both tokens and sessions for the API and MCP. Backtests have permissions
  reserved here, but no operation or handler yet. The full operation × role × credential HTTP/MCP access matrix is
  pinned by `internal/api/httpapi/s231_test.go`.

### Sign-in and sessions

- **Sign-in and sessions (spec in [`docs/spec/api.md`](../spec/api.md)):** discoverable
  WebAuthn sign-in and browser sessions. `beginSignIn` loads the install's
  single verified `gate.rp_configured` (no/multiple orgs fail closed `500
  internal`), issues a canonical 32-byte challenge in a bounded in-process
  single-use store (5m default TTL, max 1024, expired pruned; no table or
  migration) and returns request options with no `allow_credential_ids`.
  `finishSignIn` decodes the assertion body strictly (canonical unpadded
  base64url fields; malformed body/fields `400 invalid_parameter`), parses the
  challenge from `client_data_json` with the shared strict parser, burns the
  challenge on the first attempt, verifies with `webauthn.VerifyAssertion`
  against the credential's verified state and refuses unknown/ambiguous
  credentials, revoked credentials and verifier failures `401`. Sign-in does
  not apply `usable_after` or release backup/AAGUID policy; a counter
  regression is recorded as `credential.counter_regression` and refused
  without changing the counter, nonce uses or sessions. Success appends
  `credential.asserted` and `session.started` atomically under the org head
  lock and sets the `__Host-mc_session` cookie (`mcs_` + base64url of 32
  random bytes, only `sha256(token)` at rest, `Secure; HttpOnly;
  SameSite=Strict; Path=/`, no `Domain`, `Max-Age` from an absolute 12h expiry,
  test-injectable clock/TTL in server options). `getSession`/`endSession`
  revalidate from verified session facts and `endSession` appends
  `session.ended` and clears the cookie (`Max-Age=0`, `204`). Every request
  and SSE poll revalidates the session (active, unexpired, person exists,
  credential unrevoked; unverified facts fail closed); ended/expired/revoked
  sessions are `401`. `Principal` is kind-aware (`bearer` vs `session`, zero/
  incomplete/mixed refused); `api.Service` keeps taking a `Principal` with
  session accepted for reads/propose-starts and `GetSession`/`EndSession`
  session-only; `finishSignIn`/`beginSignIn` live on `api.SignInService`.
  The three steps for adding your own next key are session-only too:
  `beginAddKey` needs `people.propose`, as creating the `key.enroll` request
  does, and `confirmAddKey`/`finishAddKey` need no permission because they only
  act on the session's own person after a signature from its own key. They check
  the session again after taking the org lock. No permission or role changed.
  Denying a PR is session-only too: `beginDeny` needs `gate.read`, and
  `finishDeny` needs no permission because the signature decides. Both ask for a
  person on the release list with a key the release rules accept. No role lets
  anyone deny, and a token can't.
  Rejecting a suggested change works the same way: `beginRejectProposal` needs
  `gate.read`, `finishRejectProposal` needs no permission, and both ask for an
  admin of the change's base policy with a key it accepts
  ([proposals](proposals.md#rejecting-a-change)).
  Auth rejects both cookie and bearer `400 invalid_parameter` (also malformed
  or duplicate cookies), ignores session cookies on public operations, and
  enforces `http.CrossOriginProtection` plus an exact Origin equal to the
  verified `gate.rp_configured` origin on session-authenticated writes
  (`403 forbidden`, no state change); bearer and public writes need no Origin.
  Credential table helpers and one-door tests cover every operation and every exported
  `Service`/`SignInService` method.
- **Identity in v0.1** is GitHub sign-in through the same App (to link a
  person to their login, for the initiator rule) plus a key; enrollment links
  the identity through App user OAuth with state, PKCE S256, no scopes, a
  sealed `__Host-mc_oauth` cookie and `GET /user`, discarding the token, and
  requires the GitHub identity to match the approved person. GitHub's own MFA
  is never trusted.

### Packages

- `internal/authz/`: pure fixed permission list, built-in role table (seven roles, golden-tested) and operation/action/MCP-tool permission registry; no I/O, clock or randomness

## Not built yet

- Different rights for the seven roles, changing or removing a person's roles, and roles limited in time or to some repositories (#231, #236).
- Tokens tied to people, and a separate App for sign-in (#231).
- Removing people (#236), and adding your own later key without an admin (#240).
- Backtest operations behind the reserved permissions (#200).
- Signing a person's numeric GitHub id. Today approvals name the login, so a renamed account's old login could be linked by whoever takes it (#263).
- A faster duplicate check when adding a person (#273).
- OIDC SSO (v0.3).
