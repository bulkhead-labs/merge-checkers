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
  the current policy, latest snapshot, verdicts, releases and the denies on the commit in one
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
  stale: 409, and it can never post a success (see Denies); a missing/invalid/over-long `base_ref` is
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
  `Released`, `Released, overrules a deny`, `Denied`, `Held`, `Pending`,
  `Needs a person`, `Error`) followed by
  ` (base <7-char base SHA>)` and a summary with `base_ref` (a Markdown code
  span that safely fences backticks, `<`, `@` and other branch punctuation),
  full `base_sha`, the decision id and reason codes, so the gated base branch
  and commit are visible in the check output without Markdown injection. After posting it appends a
  `signer.settled` fact as `mc_signer` (and, in an org with a deny, `signer.posting` before a success, see Denies). Its database role can read only the tables settling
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
- **Same release as the app:** the signer reads the whole signature history of
  each releasing key, for every purpose, and refuses one it doesn't know. An older
  signer would fail every release by a key that has also rejected a suggested
  change (purpose `reject`). Deploy the signer and the app from the same release.
  It doesn't read proposals or rejects themselves: a rejected change writes no
  `policy.version`, so there is nothing for it to act on.
- The signer never posts `neutral`, because GitHub counts a neutral check as passing.
- A stale settle job never posts a success, so replaying an old job can never put an old success back. It posts nothing at all, except the failure described under Denies.

### Denies

- **What it verifies:** `internal/release.LoadDenies` finds every deny on the
  commit and checks each signature the way a release is checked: the same key
  loaders, counter baseline and WebAuthn verifier, over the deny action's digest,
  with purpose `deny` and the deny id as the action. Each deny is judged as of its
  own event, against the policy then in force: the person had to be on the release
  list with a key that could release. Revoking the key, removing the person or
  changing the list later leaves the deny standing. The initiator rule does not
  apply, so an author can deny their own PR.
- **What a deny covers:** every commit that the denied PR's snapshots name, and
  the commit in the signed action, on every base branch, whether the PR is open
  or closed and whichever PR now points at the commit. Repository names match
  without case.
- **When it can't tell:** a deny, snapshot or policy row that can't be read or
  verified is `recompute_error` and posts a failure. It is never read as "no deny".
- **Writing a success down first:** the signer can't know whether a post reached
  GitHub when its answer was lost or the signer stopped. So once the org has a
  deny, it appends `signer.posting` before it posts a success. It does that while
  it holds the org's log, and reads the denies once more there: if they changed
  since it judged the decision, it posts nothing and answers 500, so the caller
  retries.
- **What proves that a check is failing:** only a verified `signer.settled` failure
  recorded after the org's first deny, with no later `signer.settled` or
  `signer.posting` for the same commit and base branch. The signer handles one
  settle at a time per check, so such a failure was posted after every success.
  Everything else (nothing recorded, an older failure, a damaged row) counts as a
  possible success. The app and its sweep use the same rule.
- **Taking an old success away:** when the request is not for the current
  decision and denies stop the commit, the signer posts `failure` (`Denied` or
  `Error`) and records `signer.settled` with it, then still answers 409. It leaves
  the check alone when it is proven to be failing, or when the last success it
  wrote down since the first deny still passes. For that it judges that decision again,
  with its own policy and checks, the newest snapshot of the same commit and base,
  and today's denies; one that can't be verified doesn't pass. This path has no
  way to post a success. A database error answers 500, so the caller retries.
- **A release that already counted:** when the app recorded a pass, the releases
  before that record are judged as they stood at the record. A request that
  expired, a key that was revoked or a GitHub account that was linked again since
  doesn't undo them. Every other release is judged as of now, so a key revoked
  before the pass was recorded never helps a decision to pass. Who worked on the
  commit is always judged from the newest snapshot: a person whose release
  overruled a deny and who is later found to be an initiator of the same commit
  no longer counts, and the check goes back to `Denied`.
- **Releases of the current decision** are judged as of now, denied or not. So
  when an old policy comes back and the check must be posted again, a release that
  overruled a deny and has expired or lost its key since doesn't give a success.
- **Limits:** the signer acts only when serve asks it to settle. It can't notice
  a deny that someone with database access hides from it, and it can't undo a
  merge that happened before the deny. The gate doesn't record merges. A success
  shows on a denied commit until the failure is posted, so for as long as GitHub
  or the signer is down.
- **A post GitHub handles late:** when a success gets no answer, the signer posts
  the next result after it. If GitHub still holds the first request and creates
  that check run after the later failure, the commit shows a success and the gate
  can't notice, because it doesn't read checks back.

### Packages

- `internal/signer/`: the signer's two internal calls, the settle recomputation, token minting, the release verifier and the typed client the other roles use

## Not built yet

- A database lock across signer replicas. The settle lock is in-process, so run one signer only.
- Caller authentication on the internal endpoints; today the boundary is the network, which nothing enforces yet (#152).
- Network rules that keep the signer to GitHub (#152).
- Clearing an old success as soon as the policy or base branch moves (#190).
