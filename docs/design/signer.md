# The signer

## Goal

The signer recomputes every decision from verified facts and is the only role that can put a passing check on GitHub.

## How it works today

- **The signer** (`mc signer`, loopback only) answers two JSON calls on the
  internal network, `POST /internal/v1/mint-read-token` and
  `POST /internal/v1/settle`; v0.1 has no caller authentication, since the
  internal network is the boundary (nothing enforces that yet). The typed internal client
  stays out of `/v1`. It boots with required non-secret settings
  (`MC_DATABASE_URL`, `MC_LISTEN_ADDR`, `MC_GITHUB_API_URL`,
  `MC_SECRETS_DIR`, `MC_AGE_IDENTITY_FILE`, `MC_GITHUB_APP_ID`), loads the App
  key only through the encrypted secrets path, destroys the bundle and PEM
  copy after parsing, connects only as `mc_signer` (it refuses another
  session user) and never links SOPS itself.
  `mint-read-token(repo, purpose)` uses a fixed table and nothing else: for
  ingest, contents, pull requests and members read; for doctor, administration,
  organization administration and organization rulesets read as well. Never
  checks write. It limits
  the token to that one repository and refuses the token unless the returned
  permissions match the request (only an added `metadata:read` is allowed; any
  broader permission, write or checks permission fails). Mint failures are
  classified only on this call: a GitHub transport error, timeout, 5xx or 429
  returns `github_unavailable` (`502`), a 404 stays `not_found`, and a
  suspended or unapproved App (403) or malformed/overbroad response stays
  `github_error`; `settle` and other callers keep `github_error`.
  `settle(decision)` carries identifiers only (`org`, `repo`, `pr`, `head`,
  `base`, `base_ref`, `policy_hash`, `decision_id`) and rejects unknown fields;
  `base_ref` is required and must equal the latest snapshot's `base_ref`. It loads
  the current policy, latest snapshot, verdicts and releases in one
  `REPEATABLE READ, READ ONLY` transaction, checks every loaded row's hash,
  copied columns, writer and strict payload (`docs/spec/decision-events.md`),
  builds the engine input from those facts (never from the request), including
  the change class from policy paths and the snapshot, recomputes with the
  same `engine` package, and verifies releases through the `ReleaseVerifier`
  seam with `WebAuthnVerifier`, which delegates to the shared
  `internal/release.Verify` used by the app: it loads verified key facts
  (RP configuration, person and GitHub link, credential enrollment, revocation
  and assertion timeline) in the same read-only transaction, refuses missing,
  tampered or revoked facts, verifies every assertion in every record, takes
  `signed_at` from the `release.recorded` row `at`, matches the single
  `credential.asserted` timeline entry (purpose `release`, action = decision
  id, nonce) for the counter baseline, verifies each assertion over the
  action digest with `internal/webauthn`, merges records with identical
  actions into one `engine.Release`, and omits actions whose `now > expires`
  on the signer's own clock so an expired action can never count and never
  poisons other actions for the same decision. The signer never reads an
  `engine.Signature` from an event or request, stays SELECT-only and writes no
  nonce rows; verifier failures fail closed as `recompute_error`. A
  request whose policy hash, head, base or base branch is not current is
  stale: 409 and nothing posted; a missing/invalid/over-long `base_ref` is
  refused 400 before posting, and the app's settle client treats that 400 as
  terminal while `engine.Decide` records `base_ref_unencodable` for a branch
  name that is valid but cannot fit the check-name limit. It posts the per-base check
  `checkname.ContextFor(base_ref)` (`merge-checkers/<encoded branch>`; the
  plain `merge-checkers` name is never posted) with its own single-repo
  `checks:write` token (never returned), `status: completed` and `external_id`
  equal to the decision id. Conclusion is `success` only if
  `Decide(...).Passes()` and the decision id matches; held, pending,
  needs-person, invalid, load and recomputation failures on a current key all
  post `failure`, never `neutral`, with fixed minimal titles (`Approved`,
  `Released`, `Held`, `Pending`, `Needs a person`, `Error`) followed by
  ` (base <7-char base SHA>)` and a summary with `base_ref` (a Markdown code
  span that safely fences backticks, `<`, `@` and other branch punctuation),
  full `base_sha`, the decision id and reason codes, so the gated base branch
  and commit are visible in the check output without Markdown injection. After posting it appends a
  `signer.settled` fact as `mc_signer`. Its database role can read only the tables settling
  needs (events, policy, decisions, runs, verdicts, releases, people, keys and
  the like, never API tokens, enrollment links or proposals) and can write only
  `signer.*` events. **One signer replica only:** the per-head settle
  lock is in-process (`internal/signer`), so v0.1 supports a single signer
  replica; a database advisory lock is needed before more
  replicas are allowed.

### Release verifier

- **The signer verifier:** `signer.WebAuthnVerifier` runs inside
  settle's `REPEATABLE READ, READ ONLY` transaction. It loads `gate.rp_configured`,
  the enrolled person and GitHub link, and `LoadCredentialState` (enrollment,
  revocation and the assertion/regression timeline) through the verified
  `internal/facts` loaders, refusing missing, tampered, revoked or malformed
  facts. It uses its own clock for expiry: actions with `now > expires` are
  fully verified (tampered, malformed or revoked facts still fail closed) but
  omitted from the returned releases, so they can never count and never fail
  the whole set for other actions on the same decision. It takes `signed_at`
  from the `release.recorded` row `at` (Unix seconds), requires exactly one
  matching `credential.asserted` timeline entry (purpose `release`, action =
  decision id, nonce = action nonce), passes the counter accepted before that
  entry as the verifier baseline, and requires the verified result's sign
  counter to equal the entry's `sign_count`. It builds `engine.Signature`
  entirely from log facts and the verified result, merges records with
  identical actions into one `engine.Release`, and fails closed on any
  verifier error (`recompute_error`). The nonce is single-use (the app owns
  the unique `(credential, nonce)` row in its transaction); the signer stays
  SELECT-only, reads no `nonce_uses` rows and writes no nonce rows.
  `usable_after`, backup-eligible, the AAGUID and the person's linked GitHub
  id all come from the event log, never from the request.
- The signer never posts `neutral`, because GitHub counts a neutral check as passing.
- A stale settle job posts nothing, so replaying an old job can never put an old success back.

### Packages

- `internal/signer/`: the signer's two internal calls, the settle recomputation, token minting, the release verifier and the typed client the other roles use

## Not built yet

- A database lock across signer replicas. The settle lock is in-process, so run one signer only.
- Caller authentication on the internal endpoints; today the boundary is the network, which nothing enforces yet (#152).
- Network rules that keep the signer to GitHub (#152).
- Clearing an old success as soon as the policy or base branch moves (#190).
