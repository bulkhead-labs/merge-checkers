# Keys: WebAuthn with passkeys and hardware keys

## Goal

Every release, approval and settings change is a WebAuthn signature over the exact action, checked by the app and again by the signer.

## How it works today

- **Libraries:** go-webauthn handles registration in the app and is the
  test-only cross-check oracle; assertions are verified by the stdlib-only
  `internal/webauthn` package shared by the app and the signer (the signer
  links no go-webauthn or CBOR). Offline FIDO MDS3 verification lives in the
  app-only, stdlib-only `internal/mds3` package (no `net/http`, no new
  dependency); the signer links neither it nor go-webauthn/CBOR. A thin
  TypeScript wrapper runs in the browser. User verification is required (PIN
  or touch); credentials are discoverable, so sign-in needs no username.
- **The RP ID is the gate's hostname, fixed at init.** `mc init keys --rp-id HOST --origin URL` sets it, without asking
  or warning, and it can't be changed afterwards: keys are bound to it, so a
  new hostname would mean enrolling every key again. WebAuthn needs HTTPS
  except on `localhost`, so the operator puts something like `tailscale serve`
  or Caddy with a DNS-01 certificate in front; neither is shipped. The
  immutable `gate.rp_configured` event records it per org.
- **Key facts:** the RP ID/origin, people, credentials, revocation, accepted
  assertions, counter regressions and sessions are app-written events specified
  in [`docs/spec/key-events.md`](../spec/key-events.md). `credential.enrolled`
  carries ES256/P-256 SPKI, AAGUID, backup-eligible, the person link and
  `usable_after` fixed at enrollment; each accepted assertion records its nonce
  and sign counter in the same append transaction as the projection update; a
  counter regression is recorded and refused without auto-revoking; sessions
  store only the SHA-256 token hash. Discoverable sign-in and sessions use these facts (sign-in assertions use the canonical challenge as
  `credential.asserted.nonce` with `action: ""`; session auth requires the
  session active/unexpired and its credential unrevoked).
- **Hardware key or passkey is read from the authenticator, not trusted.**
  Synced passkeys set the backup-eligible flag; hardware keys don't. "Hardware
  keys only" requires the flag off, plus an optional allowlist of key models
  (AAGUIDs) checked against FIDO MDS3 read offline from the operator-configured `MC_MDS3_METADATA` path; no FIDO metadata is committed to the repo. With an allowlist set, browser enrollment refuses
  listed models that are in the metadata; see [enrollment](enrollment.md).

### Events and projections

- **Key facts and projections** (migration `00015_keys_projections.sql`, spec
  [`docs/spec/key-events.md`](../spec/key-events.md)): `gate.rp_configured`,
  `person.added`, `person.github_linked`, `credential.enrolled`,
  `credential.revoked`, `credential.asserted`,
  `credential.counter_regression`, `session.started` and `session.ended` are
  written by `mc_app` and projected in the same transaction into `gate_rp`,
  `persons`, `credentials`, `nonce_uses` (primary key
  `(org_id, credential_id, nonce)` enforcing single-use nonces per credential;
  the purpose is `sign_in`, `enroll`, `release`, `proposal`, `revoke`, `deny`
  (migration `00025_deny_purpose.sql`) or `reject`, for rejecting a suggested
  change (migration `00026_proposal_rejected.sql`))
  and `sessions` (`token_hash` is the 32-byte SHA-256 at rest, unique).
  `gate.rp_configured` is immutable per org and refused once a person or
  credential exists; `credential.enrolled` stores algorithm, SPKI P-256 DER,
  AAGUID, backup-eligible flag, person link and `usable_after` fixed at
  enrollment; revocation is honored immediately; assertions carry the accepted
  sign counter; counter regressions are recorded without changing the counter,
  inserting a nonce or auto-revoking; sessions store only the token hash.
  Projectors enforce these rules on append and on `events.Replay`; the verified
  loaders in `internal/facts` check hash, strict decode, copied columns, writer
  and exact payload and are shared by app and signer. `mc_app` has SELECT/INSERT
  plus the needed UPDATE grants with no DELETE anywhere; `mc_signer` has SELECT
  only on all five tables. The loaders use the existing
  `(org_id, type, subject)` index from `00002`, and nonce uniqueness is the
  `nonce_uses` primary key. Key projectors run on `mc serve` and `mc worker`, not on `mc signer`.

### Confirming a new key

- To add another key to their own account, a person signs with the key they
  signed in with: `sha256(JCS({action: "key.add", org, person_id, proposal_id,
  session_id, nonce, expires}))`, or the `key.enroll` request itself when their
  approval is the last one missing. The accepted signature is a
  `credential.asserted` with purpose `enroll` and the proposal id as `action`
  (purpose `proposal` in the second case), so the log ties the confirmation to
  its approval, and the nonce can't be used again. See
  [enrollment](enrollment.md#add-another-key).

### Verifying

- **What the verifier checks:** `internal/webauthn.VerifyAssertion` is a
  pure, stdlib-only function shared by the app and the signer, with no I/O or
  clock. It verifies the WebAuthn assertion over
  `authenticatorData ‖ sha256(clientDataJSON)` with the stored SPKI ES256
  P-256 public key: `type` is `webauthn.get`; the origin matches exactly (no
  normalization); `crossOrigin` and `topOrigin` are refused; the challenge is
  the exact canonical unpadded base64url action digest; `authenticatorData`
  is exactly 37 bytes with no attested-credential or extension data; RP ID
  hash, UP and UV; the backup-eligible flag equals the enrolled value; and
  the sign counter is checked last (stored 0 accepts 0 as "no counter";
  otherwise the new counter must strictly increase, and any regression is
  `counter_regression`, returned only for an otherwise valid signature).
  ES256/P-256 is the only algorithm in v0.1. Every failure is a distinct
  reason code in
  [`docs/spec/webauthn-assertion.md`](../spec/webauthn-assertion.md). The
  `release.recorded.assertions` wire shape is the API contract's
  `WebAuthnAssertion` strict object, decoded by
  `internal/facts.DecodeReleaseAssertion` (see
  [`docs/spec/decision-events.md`](../spec/decision-events.md)).
- The assertion parser refuses duplicate JSON keys and anything it doesn't expect, so two parsers can never read one signature differently.

### Listing keys

- **`listKeys` (spec in [`docs/spec/api.md`](../spec/api.md)):** `GET /v1/keys` serves read bearer and session principals: inside one `REPEATABLE READ, READ ONLY`
  transaction after credential revalidation it loads the org's `credentials`
  projection rows, verifies each credential's `credential.enrolled` /
  `credential.revoked` facts and its person facts (including the GitHub link)
  through `internal/facts`, cross-checks every projection field and the
  enrolled/revoked sequence numbers and timestamps, and checks that the
  projection set matches the org's `credential.enrolled` event subjects. It
  returns `CredentialSummary` items (`algorithm: ES256`, `aaguid`,
  `backup_eligible`, `sign_count`, `enrolled_at`, `usable_after`, `status:
  active|revoked`, `revoked_at`, person summary); any missing, mismatched or
  tampered row or fact fails closed `500 chain_invalid` with no partial list.

### Tests

- **Tests** use a Go software authenticator
  (`internal/webauthn/webauthntest`, stdlib only, test-only and never linked
  by `cmd/mc`) that makes real `none`/`packed` and packed x5c
  direct-attestation registrations with a configurable synthetic certificate
  chain and signing key, plus signed assertions with controllable flags,
  counter, origin and challenge; `internal/mds3/mds3test` builds synthetic
  metadata BLOBs and chains with injected trust roots only; a
  test-only cross-check runs a mutation corpus and committed fixed vectors
  (`internal/webauthn/testdata/assertions.json`) through both the verifier
  and go-webauthn, documenting where go-webauthn is more lenient. Chrome's
  virtual authenticator through Playwright adds browser coverage, with its
  backup flags set to exercise both policies. Chromium (and Brave, by
  executable path) covers the passkey flows through the CDP virtual
  authenticator; WebKit (Safari's engine) runs the main passkey path (S-201-9),
  adding another key (S-369-1), denying a pull request (S-436-1) and rejecting a suggested change (S-379-1) through Playwright's own test passkeys over an HTTPS gate, which report a
  hardware or device key with an all-zero AAGUID and no synced backup;
  Firefox, which has no CDP virtual authenticator and no test passkey, runs
  the passkey-free screens only. The harness pins
  `playwright@1.66.1` and Chromium revision **1260** (`e2e/web/` owns the
  lockfile) and drives the virtual authenticator through the CDP WebAuthn
  domain. Its AAGUID is fixed and nonzero
  (`01020304-0506-0708-0102-030405060708`), so tests allowlist it through
  config the way a team adds a YubiKey model. It creates discoverable
  (resident) ES256/P-256 credentials with UV required (`isResidentCredential`
  true, discovery `get()` with empty `allowCredentials` returns the credential
  and `userHandle`; `isUserVerified: false` makes UV-required creation fail
  with `NotAllowedError`), returns `none` attestation with an empty `attStmt`,
  accepts CTAP2.0/2.1/2.2 (the harness pins `ctap2Version: "ctap2_1"` on
  `internal`), and its `defaultBackupEligibility`/`defaultBackupState`
  options map directly to the BE/BS flags on registration and assertion and to
  the CDP credential properties across all four combinations, so passkey and
  hardware-key policies can both be exercised. Assertions keep 37-byte
  authenticator data with UP+UV and no AT/ED/extension data, matching the
  verifier contract; the signature counter starts at 1 after registration and
  increments on every assertion. Nothing bypasses keys; trying a real YubiKey by
  hand is part of the release checklist, and no automated test covers it. The browser tests drive the real
  React UI and Chrome virtual authenticator end to end: bootstrap invite
  enrollment, discoverable sign-in, pull request list and PR detail diff+findings, release
  confirmation and proposal approval; hardware (`defaultBackupEligibility`/
  `defaultBackupState` false) vs synced-passkey (true/true) keys; the fixed
  virtual-authenticator AAGUID positive/wrong allowlists; two-person quorum
  with two keys of one person counting once; and the initiator rule. An
  in-test loopback controller performs backend setup only through product
  paths: propose-bearer proposals (including `key.enroll`), ghfake
  pushes/PRs/merges and check-run observation; browser specs create enrollment
  invites through the real proposal approval page's "Create enrollment
  invite" button (the controller has no invite prepare/finish routes; its
  `/expire-invite` route makes a login's newest unused invite run out, for the
  expired-link test). Every controller route
  requires a per-run 32-byte random bearer token checked in constant time
  before method, content-type or body handling (401 JSON `{"error":"unauthorized"}`,
  no CORS or echo); the token reaches Playwright only through the allowlisted
  `MC_E2E_CONTROL_TOKEN` child variable and is registered for redaction. Policy
  changes before a push poll verified `facts.LatestPolicy` and the matching
  verified `policy.version` event from `/v1/events` with a bounded timeout
  instead of sleeping. No seeded software credential or test-only
  signature/key bypass exists; product and ghfake tokens, invite URLs and
  webhook secrets stay in Go memory/register for redaction, and bounded
  Playwright JSON/stdout/stderr, SSE transcript and Go HTTP trace are the
  allowlisted failure artifacts after secret scan.

### Packages

- `internal/keys/`: the people, credential, session and relying-party events: drafts, preconditions, writers and projections
- `internal/webauthn/`: stdlib-only assertion verifier shared by app and signer; webauthntest/ software authenticator, tests only, never linked by cmd/mc

## Not built yet

- A warning in `mc init keys` that the RP ID can't be changed without enrolling every key again.
- Checking policy approvals in the signer (v0.3).
- A guard that stops a revoke or policy change from leaving too few keys, and `mc keys recover` for a team that lost them (#198).
- Algorithms other than ES256, and assertions that carry extension data (after v0.1).
