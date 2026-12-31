# Enrollment and attestation

## Goal

A key should be tied to the right person before it can sign anything, starting with the first admin's one-time setup code.

## How it works today

### First admin and invites

- **Enrollment bootstrap and key enrollment:** `internal/enroll` is the one host bootstrap and enrollment core. `mc init keys --org ORG --github-login LOGIN --rp-id HOST --origin URL` connects as `mc_app` only (same no-password/role checks as `mc token`), records `gate.rp_configured` once, adds the first admin person (`person.added`) and prints one `<origin>/create-organization#code=XXXX-XXXX-XXXX-XXXX-XXXX` setup link on stdout (the code and instructions go to stderr). Setup codes are 20 characters in five groups from the look-alike-free alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (100 random bits); case, spaces and dashes are ignored when typing, only the SHA-256 of the normalized code is stored, they expire after 15 minutes, work once and only for the named GitHub login, and live only in the fragment (never path, query, error, log, event, `stack.json` or child log). Bootstrap takes a gate-wide transaction advisory lock (`pg_advisory_xact_lock(hashtextextended('mc_gate_bootstrap', 0))`), checks configured gate orgs before taking the per-org `mc_lock_head` lock, refuses before any write with `ErrBootstrapConflict` naming both orgs if any `gate_rp` org differs from `--org` (including a case- or whitespace-only variant, compared normalized, so one gate can never get a second configured org and break sign-in), and on a first run (no configured org, before any write) refuses an org with surrounding spaces (the shared `validOrg` proof check is unchanged so existing proofs still open); before any key exists, rerunning the command closes earlier open setup codes and issues a new one for the same first admin (no new event); `--github-login` can change until the person links, must match the linked login after, `--rp-id`/`--origin` must match the first run, and once any key has ever been enrolled (even revoked) it refuses as before. `getSetupStatus` is true before the first run and until the first key exists and false afterwards; `inspectEnrollInvite` returns only kind (`create_organization` or `join`), org and expiry with identical 401s for bad/used/expired values and never returns the login or consumes the invite. Other people's invites keep the 32-random-byte (43 base64url) token and `<origin>/enroll#token=` fragment. `mc dev` calls the same `Bootstrap` with org `local`, `rp_id=localhost` and origin `http://localhost:<app port>`; before the first key a restart issues a new code and closes the old one, fully initialized stacks are a no-op for dev, and partial state fails closed. Transient `enroll_invites` and `enroll_challenges` tables (migration `00016_enrollment.sql`) are a named non-projection exception; `mc_app` has SELECT/INSERT/UPDATE, no role gets DELETE and `mc_signer` gets nothing. GitHub link uses the App's OAuth client (web URL `MC_GITHUB_WEB_URL`, client id/secret in `app.sops.yaml`) with random state, PKCE S256, no scopes, exact `<origin>/enroll/github/callback`, a sealed `__Host-mc_oauth` cookie (AES-256-GCM key derived from the client secret; Secure, HttpOnly, SameSite=Lax, Path=/, no Domain; carries state, verifier, invite hash and expiry), `GET /user` through `internal/github`, and the OAuth token is never stored and is discarded after use. An unlinked person must match the invite's approved GitHub login case-insensitively; for a proposal-bound invite the expected login is re-derived from the verified signed proposal and must equal the invite row (a changed row is `500 chain_invalid` and links nothing); an already-linked person must match its stored GitHub id exactly. A successful finish also sets the sealed `__Host-mc_enroll` browser sign-in proof cookie (AES-256-GCM with a separate label-derived key; Secure, HttpOnly, SameSite=Lax, Path=/, no Domain; carries the invite token hash, org, person id, linked GitHub id and an expiry capped by the invite), which `Redeem` and `FinishEnroll` require and re-check (including again under the org lock) against the current link; proof refusals clear it, each successful finish rotates it and successful registration clears it, so the invite link alone or another browser cannot register the linked person's key. Known gap: approvals bind the GitHub login, not the GitHub id, so a renamed account's old login could be linked by whoever takes it; tracked under "Not built yet". Wrong GitHub account is `403 forbidden` with a fixed message that never names the expected login; expired, used and unknown links share one `401 unauthenticated` message and cancelled/timed-out/failed GitHub sign-in or missing/invalid proof another. Registration uses go-webauthn in the app (ES256/P-256 only, discoverable credential, UV required, exclusions = the person's active credential ids; creation options request `attestation: direct` only when the verified policy has a non-empty AAGUID allowlist and `none` otherwise), consumes the invite and challenge atomically, writes `credential.enrolled`, and for the bootstrap invite seeds the first policy (`checks.M1Policy` with the first person id as approver, `governance.admins=[person]`, `admin_quorum=1`, default 24h delay, and `release.allow_synced_passkeys: true` for new installs; legacy `checks.M1Policy` and stored policies keep their exact bytes/hashes and still refuse synced keys) in the same transaction. A synced passkey registration is refused early with `403 forbidden` and a fixed clear message when the current verified policy does not allow synced passkeys, writing no events and leaving the invite and challenge unconsumed for another key. When the verified policy has a non-empty `release.aaguids` allowlist, enrollment also runs the offline MDS3 gate before writing: unlisted AAGUIDs are refused; allowlisted AAGUIDs known in the MDS3 bundle require an acceptable status and a verified direct packed x5c attestation against the entry's `attestationRootCertificates`; explicitly allowlisted AAGUIDs absent from a valid bundle pass; missing/tampered/expired metadata fails closed; all refusals are `403 forbidden`, write no events and leave the invite and challenge unconsumed ([`docs/spec/mds3-attestation.md`](../spec/mds3-attestation.md)). The first credential in an org has `usable_after =` enrollment time; every later credential gets `usable_after =` enrollment time plus the current verified policy's `governance.enrollment_delay_seconds` (omitted = 24h default, explicit 0 disables). Every later key, whether it comes from an invite or is added on your own account (below), needs a proposal that the admin quorum approved and that has applied (`governance.admins` when set, otherwise people with the `admin` role; quorum 0/unset = all effective admins). `internal/enroll` also has `IssueEnrollInvite`, which would let a person's own usable key authorize their next one (action `{action:"key.enroll", org, person_id, nonce, expires}` hashed with JCS SHA-256), but only tests call it, so a person can't add their own second key without the quorum. `internal/keys.VerifyAndRecordAssertion` is the shared verification/counter recorder (single-use nonce, accepted `credential.asserted`, recorded `credential.counter_regression` without auto-revoke). `createEnrollInvite` is session-only for a verified, applied `key.enroll` proposal (caller target person or a current effective admin who is also an effective admin of the base policy; login is the linked login, or for an unlinked target the login approved by their applied `person.add`) or an applied `person.add` proposal with signed `first_key: true` (caller current effective admin who is also a base-policy effective admin, current policy still `governance.person_add_rounds` 1, person never enrolled a key including revoked ones, login is the signed login or linked login if already linked; failed admin checks are `403 forbidden`, a `person.add` without `first_key` and other failed conditions are `409 invalid_state`), one proposal mints exactly one invite (nullable `enroll_invites.proposal_id` and unique partial index from migration `00020_enroll_invite_proposal.sql`; repeat/concurrent `409 invalid_state`), optional `Idempotency-Key` validated but not replayed, no assertions or extra events, and the shared `enroll.MintInviteTx` helper keeps the 32-byte token, SHA-256 hash, `#token=` fragment and 15-minute TTL. Every proposal-bound invite is re-verified with `proposals.LoadVerified` when the link is used; `finishEnroll` for a `person.add` invite re-checks under the org lock that the person never enrolled a key (`409 conflict`, including revoked keys). `revokeKey` is session-only around the shared proposal-creation core (`key.revoke`, `201` new / `200` existing open, no bearer or direct revoke); revocation still applies only through the admin-quorum fresh-assertion approval and atomic apply appending `credential.revoked`. First-policy seeding and `policy.change` proposals validate newly written policies with `checks.ValidateNewPolicy` (rule and path-matcher traps), while stored policies keep loading through `engine.ValidatePolicy` alone; the seeded `M1Policy` stays a legacy `ci-workflow-edits` check without `rule`, so bootstrap bytes, hashes and verdicts stay valid.
- **Enrollment:** the first key is enrolled through a one-time local
  setup code from `mc init keys` (`<origin>/create-organization#code=...`) or
  `mc dev`'s shared localhost bootstrap; the browser's Create organization
  screen accepts the code from the fragment or a typed entry, strips every
  `#code=`/`#token=` fragment from the address bar, confirms the org through
  `inspectEnrollInvite`, and `/create-organization`, `/enroll` and other
  invites share one enrollment path (`invite_token` accepts either form).
  `/enroll` also strips every `#code=`/`#token=` fragment on later `hashchange`
  events and route changes, starting a valid new invite (also after the GitHub
  redirect) or showing the invalid-link state, and
  keeps "Join ORG" through the GitHub callback route. If the browser no longer
  has the setup code or invite when GitHub returns, `/enroll` says that and to
  open the same link again, not that the link expired: nothing is sent to the
  server, so the code or invite stays usable until it is used or expires. If a
  new link is opened while a request for an earlier one is still waiting, that
  answer changes nothing for the new one. A page opened at
  another origin than the gate's, or a browser that won't store the invite, is
  told so before it leaves for GitHub. On an already claimed
  gate (setup status false; a failed check is unknown, never claimed) a used,
  invalid or malformed setup code shows "This gate is already set up." instead
  of the rerun command, also on the GitHub callback route. The browser drops a
  stored invite only when the server refuses that one or it is used, and a
  stored setup code also when the gate is known to be claimed; a malformed link
  never removes either. Setup codes are 20 characters in five groups (100 random bits),
  hashed with SHA-256 of the normalized code at rest, expire after 15 minutes,
  are single-use, bound to the named GitHub login, and never appear outside
  the URL fragment/request body or in logs/events/errors/state; challenge rows
  expire after 10 minutes and are consumed in the same transaction as the
  invite and `credential.enrolled`. Rerunning `mc init keys` before the first
  key closes older codes; a different org (including a case-only variant) and
  any other configured org are refused under a gate-wide bootstrap lock before
  any write, and after any key (even revoked) it refuses. Other
  invites keep 32 random bytes (43 base64url). `getSetupStatus` and
  `inspectEnrollInvite` are public and leak no org name, login or code state;
  there is no rate limiter in v0.1, so a public deployment needs proxy rate
  limits. Every key after the first admin's needs the
  admin quorum (distinct admins from `governance.admins` or people with the
  `admin` role; two keys of one admin count once), waits out the enrollment
  delay, and records `credential.asserted` for each accepted approval; a
  counter regression is recorded as `credential.counter_regression` and
  refused without auto-revoke or an invite. The first credential in an org has
  zero delay (`usable_after` = enrollment time) and, for the bootstrap invite,
  seeds the first policy (first person id as approver, first person as
  governance admin, quorum 1, default 24h delay, `release.allow_synced_passkeys:
  true` so synced passkeys work on new installs while legacy `checks.M1Policy`
  and stored policies keep their hashes and stay strict) in the same
  transaction; every later credential gets `usable_after` = enrollment time
  plus the current verified policy's `governance.enrollment_delay_seconds`
  (omitted = 24h, explicit 0 disables; changing the setting never alters an
  existing key). A synced key is refused early (`403`, no events, invite and
  challenge left unconsumed) when the current policy does not allow synced
  passkeys. Delays come only from the verified policy and the
  injected clock, never an env var or flag. ES256/P-256 is the only accepted
  algorithm in v0.1. `createEnrollInvite` and `revokeKey` both go through proposals: an invite needs an applied one, and a revoke creates one. Adding someone takes one approval round by default: the
  signed `person.add` covers the person, roles and one first-key invite link,
  created only when the current policy still says one round and the person has
  never enrolled a key; its signed login authorizes the invite for an unlinked
  person. A second round (`governance.person_add_rounds: 2`) keeps a separate
  `key.enroll` approval, and an expired/used link needs a new `key.enroll`
  approval. Every proposal-bound link re-verifies the applied proposal and
  re-derives the expected login on GitHub link; `finishEnroll` re-checks the
  first-key rule under the org lock (`409 conflict`). Error text is fixed:
  wrong account is `403` without naming the expected login (GitHub always shows
  its account picker, so the next try can use the right one), expired/used/
  unknown links share one `401`, and failed/cancelled GitHub sign-in another.
  `internal/keys.VerifyAndRecordAssertion` is the one shared
  assertion verification/counter path for sign-in and enrollment.

### Add another key

A signed-in person can add another key to their own account without a link or a
second GitHub sign-in, on My keys in the browser they are signed in with. What the page shows is in
[web UI](web-ui.md); it decides nothing itself.

1. **Begin** (`beginAddKey`) finds the person's applied `key.enroll` approval
   that has not been used, or an approved one still waiting to apply, or opens
   the request. An approved request waits as long as the change delay, however
   often someone asks again. If an admin rejected the request, begin opens a new
   one.
2. **Confirm** (`confirmAddKey`) checks a fresh signature from the key the
   person signed in with, which must be past its own waiting time. It signs a
   new `key.add` action that names the org, person, request, session, a nonce
   and an expiry. When the person's own approval is the last one missing, they
   sign the request itself instead: that one signature is recorded as the normal
   approval, applies the request and confirms, or none of it happens. So the
   only admin signs once, and everyone else still waits for the approvals and
   the change delay the rules ask for. An approval given anywhere else never
   counts as the confirmation.
3. **Finish** (`finishAddKey`) registers one key and uses up the approval in one
   transaction, through the same checks as the link flow and the rules as they
   are at that moment: the waiting time for new keys, synced passkeys and key
   models. A refused key leaves the window open for another one.

One approval gives one key or one link. `finishAddKey` adds an already used
`enroll_invites` row for the request, so the unique index on `proposal_id`
covers both ways; its token is dropped and never shown.

Each step runs out after 5 minutes. The open step is kept in memory, one per
session, so it only works in that browser, a second begin replaces it, and a
restart of the gate means confirming again; the approval is not lost. If the
gate ever runs as several copies, this state needs a table. Confirm and finish
check the session again after they take the org lock, so a sign-out or a revoked
key counts even while they wait. The registration challenge is never logged or
written to an event.

### Enrollment API

- **Enrollment API (spec in [`docs/spec/api.md`](../spec/api.md)):** the four public operations are `beginEnrollGitHubLink` (`POST /v1/enroll/github/start`), `finishEnrollGitHubLink` (`POST /v1/enroll/github/finish`), `redeemEnrollInvite` (`POST /v1/enroll/redeem`) and `finishEnroll` (`POST /v1/enroll/register`). Invite tokens are body-only (`^[A-Za-z0-9_-]{43}$`), unknown/expired/consumed tokens are `401 unauthenticated`, identity or coordinate mismatches are `403 forbidden`, duplicate/used challenge or credential is `409 conflict`, malformed bodies/fields are `400 invalid_parameter`, and every response is `Cache-Control: no-store`. Begin sets the sealed `__Host-mc_oauth` cookie; finish checks cookie, state, expiry, PKCE exchange, `GET /user` and approved-person match and clears the cookie. Redeem returns a fresh `chl_` + 32-byte challenge (10m expiry) and flat `WebAuthnCreationOptions` from `gate_rp`. Finish verifies with go-webauthn, consumes invite and challenge atomically, appends `credential.enrolled`, enforces first-key zero delay / policy delay on later keys, and seeds the first policy for bootstrap. Enrollment approval assertions use the shared `internal/keys.VerifyAndRecordAssertion` helper also used by sign-in.
- **Transient enrollment state (migrations `00016_enrollment.sql` and `00020_enroll_invite_proposal.sql`):** `enroll_invites(org_id, invite_id, token_hash UNIQUE, kind bootstrap|enroll, person_id, approved_github_login, expires_at, created_at, redeemed_at, consumed_at, created_by, proposal_id)` and `enroll_challenges(org_id, challenge_id, invite_id, challenge 32 bytes, expires_at, created_at, consumed_at)` are a named non-projection exception, like `blobs`: they are rebuildable operational state, consumed with UPDATE and never deleted. `proposal_id` is nullable, allowed only for `kind = 'enroll'` (`^prp_[0-9a-f]{32}$`), and covered by unique partial index `(org_id, proposal_id) WHERE proposal_id IS NOT NULL`, so one applied `key.enroll` or `person.add` (with `first_key: true`) proposal authorizes exactly one invite or one key added by a signed-in person; bootstrap and assertion-authorized invites keep it NULL. `mc_app` has SELECT/INSERT/UPDATE only, no role gets DELETE and `mc_signer` gets nothing. Only the SHA-256 invite token hash is stored; the plaintext token exists only in the URL fragment and request body.

### Attestation

- **Known gap: an allowlist refuses the key models FIDO knows.** The server
  asks for direct attestation when the policy lists AAGUIDs, but the web UI
  always asks the browser for none. The checks below then refuse any listed
  model that is in the FIDO metadata, because it arrives without the
  certificate they need. Only listed models missing from the metadata can be
  enrolled in the browser today. It fails closed: no key is let in wrongly.

- **Offline MDS3 attestation (spec in
  [`docs/spec/mds3-attestation.md`](../spec/mds3-attestation.md)):** the
  app-only, stdlib-only `internal/mds3` package verifies the operator-bundled
  FIDO MDS3 BLOB at `MC_MDS3_METADATA` offline (reads once, no network or
  HTTP import, no runtime download or refresh; no FIDO metadata or vendor
  data committed, because of the FIDO Metadata Usage Terms). The JWS trust
  anchor is pinned in source to GlobalSign Root R46 with no override env or
  flag; tests inject synthetic roots. Verification is strict compact JWS
  (`ES256`/`RS256` only, rejecting `none`/HMAC/unknown, duplicate JSON keys,
  unexpected headers), verified x5c chain to the pinned root, non-empty
  `legalHeader`, `no >= 1`, `nextUpdate` strictly after the verification
  clock, indexed lowercase 32-hex AAGUID entries with matching
  metadataStatement AAGUIDs (real MDS3 entries without a payload `aaguid`
  are ignored when indexing; an entry with an empty
  `attestationRootCertificates` array stays known with an empty root pool so
  `VerifyAttestation` fails closed with `ErrAttestationChain` instead of
  the rule for unknown models). The latest status report (selected by
  `effectiveDate`; later array item on a tie; an entry with more than one
  report must date every report and a mixed dated/undated list is
  `ErrMetadataMalformed`, while a sole undated report is used as-is) must be
  a known MDS3 status and
  not `REVOKED`, `RETIRED`, `ATTESTATION_KEY_COMPROMISE`,
  `USER_KEY_REMOTE_COMPROMISE`, `USER_KEY_PHYSICAL_COMPROMISE` or
  `USER_VERIFICATION_BYPASS` (missing, unknown and refused statuses fail
  closed; no certification-level policy in v0.1). The pinned GlobalSign Root
  R46 anchor is general-purpose with no leaf identity pin, and no offline
  CRL/OCSP is checked: accepted v0.1 residual risk, recorded in the spec.
  Direct attestation requires `fmt: packed` with non-empty `x5c` and
  `alg` ES256/RS256, signature over `authData ‖ sha256(clientDataJSON)` by a
  non-CA valid leaf certificate, optional non-critical AAGUID extension
  matching the authData AAGUID, and a chain through `x5c` intermediates to one
  of the entry's `attestationRootCertificates` at the verification clock using
  `x509` (never system roots). `redeemEnrollInvite` returns
  `WebAuthnCreationOptions.attestation: direct` only when the verified policy
  has a non-empty `release.aaguids` allowlist, otherwise `none`. In the
  enrollment write transaction, `finishEnroll` refuses unlisted AAGUIDs,
  requires valid metadata and entry status plus verified direct packed x5c
  attestation for allowlisted AAGUIDs known in MDS3, lets explicitly
  allowlisted unknown AAGUIDs pass, fails closed on
  missing/unreadable/tampered/expired metadata with a non-empty allowlist
  before entry lookup, and needs no metadata when the allowlist is empty. All
  refusals are `403 forbidden`, write no events and leave invite and challenge
  unconsumed. The bootstrap first key and pre-existing credentials are not
  retroactively attested; no bypass flag or env exists. Settings read
  `MC_MDS3_METADATA` (non-secret path, passed to `mc dev` serve) and `mc serve`
  wires the verifier into `httpapi.Options`/`enroll.Options`.
- **Enrollment gate (spec in [`docs/spec/mds3-attestation.md`](../spec/mds3-attestation.md)):**
  offline FIDO MDS3 verification and the AAGUID allowlist enrollment gate.
  The app-only, stdlib-only `internal/mds3` package verifies the unmodified
  operator-bundled BLOB at the non-secret setting
  `MC_MDS3_METADATA` against pinned GlobalSign Root R46 (strict compact JWS
  with ES256/RS256 only, x5c chain, duplicate-free JSON, `legalHeader`/`no`/
  `nextUpdate` strictly after the verification clock, lowercase 32-hex
  AAGUID entries with matching metadataStatement AAGUIDs; non-AAGUID U2F/UAF
  entries are ignored when indexing and an empty parsed
  `attestationRootCertificates` array stays a known entry whose direct
  attestation fails closed with `ErrAttestationChain`; no `net/http`, no
  download/refresh and no committed FIDO metadata), checks latest entry
  status refusals (`REVOKED`/`RETIRED`/compromise/`USER_VERIFICATION_BYPASS`/
  unknown/missing fail closed; mixed dated/undated status reports are
  malformed), and verifies packed x5c direct attestation (signature over
  `authData ‖ sha256(clientDataJSON)`, non-CA valid leaf with
  digitalSignature usage, optional non-critical AAGUID extension matching
  authData, chain through x5c intermediates to the entry's
  `attestationRootCertificates` at the clock, never system roots) with
  distinct refusal sentinels. `WebAuthnCreationOptions.attestation` has the
  additive policy-gated `direct` enum value (`redeemEnrollInvite` returns
  `direct` iff the latest verified policy has a non-empty `release.aaguids`,
  otherwise `none`); `finishEnroll` refuses unlisted AAGUIDs, requires valid
  metadata/status/direct attestation for allowlisted AAGUIDs known in MDS3,
  lets explicitly allowlisted unknown AAGUIDs pass, fails
  closed on missing/tampered/expired metadata with a non-empty allowlist and
  needs no metadata for an empty allowlist; every refusal is `403 forbidden`,
  writes no events and leaves invite/challenge unconsumed. Settings and
  `mc dev` pass `MC_MDS3_METADATA` to serve; `cmd/mc` wires
  `mds3.NewVerifier(MC_MDS3_METADATA, PinnedRoots())`. Tests use synthetic fixtures and injected roots only.

### Packages

- `internal/mds3/`: offline FIDO metadata and packed attestation checks, app only; `mds3test/` builds synthetic metadata for tests
- `internal/enroll/`: shared bootstrap, invite/GitHub OAuth link, WebAuthn registration (by link and for a signed-in person) and enrollment approvals
- `internal/api/addkey.go`, `addkey_store.go`: the three steps for adding another key, and the in-memory step per session

## Not built yet

- `mc keys recover` for lost keys and the quorum guard (#198).
- The browser asking for direct attestation when the server does, so an AAGUID allowlist works with models in the FIDO metadata (#281).
- The new look of My keys, and live updates while a request waits there (#450).
- A person adding their own later key with a key they already have, without an admin (#240).
- Approvals that bind the numeric GitHub id (#263).
- A certification-level rule for key models, and attestation formats other than packed (after v0.1).
- A reminder that the operator's FIDO metadata file is about to expire. Today expired metadata refuses enrollment when an allowlist is set.
