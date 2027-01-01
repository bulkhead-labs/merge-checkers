# REST API specification

The REST API is served under `/v1`, defined first in `api/openapi.yaml`
(OpenAPI 3.1) and generated with oapi-codegen v2.9.0. This document covers the
full `/v1` contract (37 operations). All 37 are backed (#55, #54, #56,
#58, #59, #125, #126 PR 1, #164, #195 PR2, #201 PR 2, #259 V6a, #359, #386, #438): the ten read
operations
`streamEvents` (the SSE stream and its JSON page form), `listPRs`, `getPR`,
`getPRContent`, `getDecision`, `getPolicy`, `listPeople`, `getProposalPolicy`,
`explainHold` and `runDoctor`; discoverable WebAuthn
sign-in (`beginSignIn`, `finishSignIn`) and browser sessions (`getSession`,
`endSession`, `Session.org`); public setup status (`getSetupStatus`) and the
four public enrollment operations (`beginEnrollGitHubLink`,
`finishEnrollGitHubLink`, `redeemEnrollInvite`, `finishEnroll`) plus public
`inspectEnrollInvite` and session-only `createEnrollInvite`; `listKeys` and
`revokeKey`; the three session-only steps for adding another key to your own
account (`beginAddKey`, `confirmAddKey`, `finishAddKey`); the two session-only steps for denying
a pull request (`beginDeny`, `finishDeny`); the three release-request operations (`createReleaseRequest`,
`getReleaseRequest`, `approveReleaseRequest`); and the seven proposal
operations (`createProposal`, `listProposals`, `getProposal`,
`getProposalPolicy`, `approveProposal`, and the session-only
`beginRejectProposal` and `finishRejectProposal`). No operation returns
`501 not_implemented`. Token issuance is host-only
through `mc token`; there is no HTTP, MCP or UI token path.

The MCP endpoint at `/mcp` is specified in [`mcp.md`](mcp.md). M6-B added no
`/v1` operation: its tools map one-to-one to existing operations (`listPRs`,
`getDecision`, the JSON page of `streamEvents`, `getPolicy`, `createProposal`)
and call the same `api.Service` methods with bearer tokens only. M6-C adds the
two read operations `explainHold` and `runDoctor`, which back the
`explain_hold` and `run_doctor` MCP tools (read scope, also session).

## Credentials

- Operations that declare `bearer` accept `Authorization: Bearer <token>`
  (or the session cookie). Missing, malformed, unknown, expired and revoked
  tokens all get the same `401` problem+json response with
  `WWW-Authenticate: Bearer`; public operations use `security: []` and take
  no API credential.
- Token format: `mct_` followed by the canonical base64url (no padding)
  encoding of 32 random bytes. The parser checks prefix, length and canonical
  alphabet before any database lookup.
- Only `sha256(token)` is stored, in the `api_tokens` projection. The hash is
  also in the `api_token.issued` event body; the SHA-256 of a 256-bit random
  token is not invertible. The plaintext token is never written to Postgres,
  the event log, server logs or error responses.
- `api_tokens` is built from `api_token.issued` and `api_token.revoked`
  events (see [`decision-events.md`](decision-events.md)), so it can be
  rebuilt from the log. Tokens are bound to their org.
- Tokens are never accepted on argv and there is no token path or schema in
  `api/openapi.yaml`; the OpenAPI document has no token route and exposes no
  token hash.

### Session cookie

`components.securitySchemes.session` is an `apiKey` credential in a cookie,
named `__Host-mc_session`. A browser obtains it from `finishSignIn` after a
discoverable WebAuthn sign-in; the session token is `mcs_` followed by the
canonical unpadded base64url encoding of 32 random bytes, strictly parsed
before lookup, and only `sha256(token)` is stored (`session.started.token_hash`
and `sessions.token_hash`). The plaintext token appears only in `Set-Cookie`
and never in Postgres, the event log, logs or errors. The cookie carries
`Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`, and `Max-Age` equal
to the remaining lifetime of an absolute 12-hour session expiry (test-injectable
clock/TTL through server options, never an environment variable).

- A request sends either the session cookie or a bearer token, never both;
  sending both is `400 invalid_parameter` before either credential is checked.
  A malformed or duplicate `__Host-mc_session` cookie is also
  `400 invalid_parameter`; unknown, expired, ended or revoked-credential
  sessions are `401 unauthenticated`.
- Session validity is revalidated from verified facts on every request and
  every SSE poll: the `session.started` and `session.ended` facts are loaded
  and verified, `expires_at > now`, the person exists and the session's
  credential is not revoked. Any unverified key fact fails closed.
- Session-authenticated writes (POST/PUT/PATCH/DELETE with the cookie) require
  Go `http.CrossOriginProtection` and exactly one `Origin` header byte-equal
  to the org's verified `gate.rp_configured` origin; missing, multiple,
  different or scheme-mismatched origins are `403 forbidden` with
  `Cache-Control: no-store` and no state change. Bearer and public writes need
  no Origin header.
- Session-only operations (session, enrollment invites, key revocation and
  both approve operations) return `401 unauthenticated` without a session and
  `403 forbidden` for a valid session on an operation that does not declare
  `session`. A bearer on a session-only operation is `403 insufficient_scope`.
- Public operations ignore any session cookie (a stale or expired cookie never
  blocks sign-in); a request with both a cookie and a bearer header is still
  `400 invalid_parameter`.
- Every operation's `security` lists exactly the credentials it accepts:
  public operations use `security: []`; session-only operations list only
  `session`; read/propose operations list `bearer` with the scope and also
  `session`.

### Public and invite-token operations

Sign-in begin/finish, setup status, enrollment GitHub-link begin/finish,
invite inspect/redeem and key registration declare `security: []`: no API
credential is accepted and all were backed by #55/#54/#259. Enrollment instead
authenticates with a one-time invite token or first-admin setup code passed in
the request body (`invite_token`, schema `InviteToken`: 32 random bytes as
unpadded base64url `^[A-Za-z0-9_-]{43}$`, or a setup code of 20 characters in
five groups of four from the look-alike-free alphabet
`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, 100 random bits; case, spaces and dashes
are ignored when normalized). A first-admin setup code is stored only as
`SHA-256(normalized code)` in `enroll_invites` and its link is
`<origin>/create-organization#code=XXXX-XXXX-XXXX-XXXX-XXXX`; other invites
keep `<origin>/enroll#token=<43 chars>`. Neither token nor code is ever in a
path or query parameter, never logged, never in an error, and both stay in the
fragment. Invites and setup codes expire after 15 minutes and are single-use;
a setup code also works only for the approved GitHub login. `getSetupStatus`
(GET `/v1/setup`, public) returns only `{setup_required}` (true before the
first run and until the first key exists, false afterwards including revoked
keys). `inspectEnrollInvite` (POST `/v1/enroll/inspect`, public, body
`{invite_token}`) returns only `kind` (`create_organization` or `join`), `org`
and `expires_at`, never the expected login or token material; unknown,
malformed, used and expired values all get the identical `401`, and the invite
or setup code is never consumed. There is no rate limiter in v0.1; a public
deployment needs request limits at the proxy in front of the gate. Every
enrollment operation responds with `Cache-Control: no-store`; malformed
bodies/fields are `400 invalid_parameter`, unknown/expired/consumed invite
tokens are `401 unauthenticated` with the identical body/message "This link
has expired, was already used or isn't valid. Ask an admin for a new link.",
a wrong GitHub account or approved-person mismatch is `403 forbidden` with
"This isn't the GitHub account the invite was made for. Switch accounts and
try again." (the fixed message never names the expected login),
cancelled/timed-out/failed GitHub sign-in or missing/invalid OAuth state is
`401 unauthenticated` with "GitHub sign-in didn't finish. Open the invite link
again. If it still fails, ask for a new one.", and duplicate/used challenge or
credential is `409 conflict`.

A bearer token presented to any operation that does not declare `bearer`
(public or session-only) is refused `403 insufficient_scope`; an invalid,
malformed, expired or revoked bearer is `401 unauthenticated`.

## Host-only token CLI (`mc token`)

The first token for an install with no WebAuthn keys yet is issued on the gate
host by `mc token`. The package `internal/tokenadmin` is imported only by
`cmd/mc` and the test helper `internal/api/apitest`; the API, MCP and UI never
link it. `mc token` talks directly to Postgres as `mc_app`, appends real
`api_token.issued` / `api_token.revoked` events through the event log with
`api.TokenProjector`, and writes no other table.

Shared rules:

- **Connection:** `--dsn CONNINFO`, else `MC_DATABASE_URL`, else the libpq
  `PG*` environment defaults. A connection string carrying a password or
  password source (`password`, `passfile`, URL userinfo password, `service`,
  `servicefile`) is refused with exit 2; `PGPASSWORD`, `PGPASSFILE`,
  `PGSERVICE` and `PGSERVICEFILE` in the environment are refused too. Any
  implicit `~/.pgpass` password is cleared and never used.
- **Role:** after connecting, the command checks `SELECT current_user = 'mc_app'`.
  Any other role exits 1 with `must connect as mc_app (connected as "X")` and
  appends nothing.
- **`--org ORG`** is required on every subcommand; there is no inference.
- **Exit codes:** 0 ok, 1 operational failure (database, not found, role), 2
  usage or validation.
- User text (`org`, `owner`) is quoted with `strconv.Quote` in output so it
  cannot inject terminal control characters.
- The token id is `tok_` plus 32 lowercase hex characters; a token is never
  accepted on argv.

| Command | Behaviour |
| --- | --- |
| `mc token create --org ORG --scope read\|propose --owner LABEL [--ttl 30d] [--dsn CONNINFO]` | `--scope` and `--owner` are required; there is no default scope. `owner` is 1–128 bytes of UTF-8 with no control characters. `--ttl` takes `<n>h` or `<n>d`, from `1h` to `365d` (default `30d`). Generates the token with `api.GenerateToken` and id with `api.NewTokenID`, then appends `api_token.issued` (actor `host-cli`, writer `mc_app`). **stdout:** exactly the token and one newline, nothing else. **stderr:** `issued token_id=tok_… org="acme" scope=read owner="ci-bot" expires_at=2027-01-19T12:00:00Z (shown once; it cannot be shown again)`. |
| `mc token revoke --org ORG TOKEN_ID [--dsn CONNINFO]` | Takes the token id only (otherwise exit 2), never the plaintext. Locks the org head, reads the row and appends `api_token.revoked` (actor `host-cli`) when the token is not yet revoked. Prints `revoked token_id=tok_…`; an already revoked token prints `already revoked token_id=tok_…` and exits 0 with no event. An unknown id exits 1 with `no token tok_… in org "acme"`. Expired tokens can still be revoked. |
| `mc token list --org ORG [--json] [--dsn CONNINFO]` | Lists every token for the org, newest first. Text columns: `TOKEN_ID SCOPE OWNER CREATED EXPIRES STATUS`, with status `active`, `expired` or `revoked`. `--json` prints an array of `{token_id, scope, owner, created_at, expires_at, revoked_at, status}`. The hash and plaintext are never shown. |

Revocation needs no stream-specific mechanism: `streamEvents` revalidates the
token on every poll, so an open SSE stream ends within one poll interval with
the terminal `event: error` `unauthenticated`; the next JSON page or read
request gets `401`. Expiry behaves the same way.

## Scopes

There are exactly two token scopes:

- `read`: read operations, including event stream/page, PR content, decision,
  policy, people list, key list, release request and proposal reads.
- `propose`: `read` plus proposing changes (`createReleaseRequest` and
  `createProposal`). Starting a proposal or release request changes no gate
  state. No token scope can release, approve, revoke a key, enroll a key or
  change a setting; those operations are session-only (and approvals also
  require a fresh WebAuthn assertion).

### Permissions and built-in roles (#231 PR 1)

`internal/authz` defines the fixed ten-permission list and the
operation-to-permission registry: `gate.read`, `code.read`, `audit.read`,
`release.request`, `policy.propose`, `settings.propose`, `people.propose`,
`people.invite`, `backtest.read` and `backtest.run`. Every `/v1` operation,
MCP tool and proposal action is registered with its permission (an operation
can be `PermissionNone` only when it is public sign-in/enrollment, a
self-service session operation or a key-signed approval). Each new feature
adds its own permission; a test fails if an operation has no registered
permission or a permission guards no operation, proposal action or MCP tool.

The seven built-in roles (`admin`, `maintainer`, `member`, `host_manager`,
`people_manager`, `backtest_runner`, `viewer`) and their permission sets are
defined and golden-tested in `internal/authz`. **In PR 1 they are not
enforced differently yet:** the only roles persisted today are `admin` and
`member`, and any verified session keeps today's exact behavior (reads,
proposal starts and `createReleaseRequest` work for both; session-only
operations keep their existing separate checks). Until #231 PR 3,
`backtest.read` is allowed for any signed-in person and `backtest.run` /
`settings.propose` require an effective admin of the current policy, as #200
specified. Tokens keep their `read`/`propose` scopes; `people.invite`,
`settings.propose`, `backtest.read` and `backtest.run` are session-only and no
bearer carries them. A missing permission is designed to return `403
forbidden` for a session and `403 insufficient_scope` for a token once PR 3
enforces roles.

`Operation.Permission` records the registered permission, and
`createProposal` chooses it from the action type (`policy.change` ->
`policy.propose`, `person.add`/`key.enroll`/`key.revoke` -> `people.propose`,
and reserved `settings.change` -> `settings.propose`). Sessions carry their
verified roles from authentication (`Principal.Roles`); `authorize` and
`revalidate` take a permission instead of a scope, and the single shared
`api.Service.RequirePermission` (backed by the transaction-scoped
`requirePermission`) authorizes and revalidates the caller's token or session
and verified roles. MCP tools and future backtest/settings handlers call the
same check.

`api.LookupOperation(method, path)` matches operation templates segment by
segment (`{name}` matches one non-empty segment) and returns the declared
credentials, `x-mc-fresh-assertion` flag, whether a handler backs the
operation, and kind helpers (`SessionOnly`, `ReadOrProposeStart`,
`PrivilegedAction`). `api.RequiredScope(method, path)` returns the bearer
scope for operations that declare `bearer` and `false` for public/session-only
routes. `Server.Auth` enforces the credential table before routing or
parameter binding: a request with both a cookie and a bearer is `400
invalid_parameter`; missing/invalid bearer is `401`; a valid bearer without
the required scope or on a non-bearer operation is `403 insufficient_scope`;
public operations pass and ignore any session cookie; a valid session is
revalidated from verified facts and a session on an operation without session
access is `403 forbidden`; cookie-authenticated writes also pass the CSRF and
exact-Origin checks.

Principals now carry a credential kind: `bearer` (org, token id, scope) or
`session` (org, session id, person id, credential id, absolute expiry and the
verified `Roles` loaded with the session). A zero, incomplete or mixed
principal is always `ErrUnauthenticated`; a bearer on a session-only service
method is `ErrInsufficientScope`. The per-operation credential table lives in
`internal/api/scopes.go` with each operation's `authz.Permission` and is
checked against `api/openapi.yaml`, the `internal/authz` registry and the
generated `ServerInterface` by tests. The service layer
(`internal/api.Service`) is the single door future MCP tools call:
`RequirePermission` (the shared transaction-scoped `requirePermission`), the
read methods, session methods, release-request methods and proposal methods
each take a `Principal`, authorize it for the required permission by kind and
then revalidate its token or session (verified facts and current roles), so a
token or session revoked mid-request is refused. Read and propose-start
service methods accept a session; `GetSession`, `EndSession`, `revokeKey`,
`CreateEnrollInvite`, the three add-key methods and both approve methods are session-only and refuse
bearers. Sign-in lives on a separate `api.SignInService` (`BeginSignIn`,
`FinishSignIn`) so every `Service` method still takes a `Principal`; one-door
tests cover both services and every exported service method.

### Credential table

`security` in `api/openapi.yaml` uses: `none` = `[]`; `session` =
`[{session: []}]`; `read` = `[{bearer: [read]}, {session: []}]`; `propose` =
`[{bearer: [propose]}, {session: []}]`.

| Operation ID | Method path | Credentials | Permission | Status |
| --- | --- | --- | --- | --- |
| `streamEvents` | GET `/events` | read | `audit.read` | backed |
| `listPRs` | GET `/prs` | read | `gate.read` | backed |
| `getPR` | GET `/prs/{owner}/{repo}/{number}` | read | `gate.read` | backed |
| `getPRContent` | GET `/prs/{owner}/{repo}/{number}/content` | read | `code.read` | backed (#59) |
| `getDecision` | GET `/decisions/{decision_id}` | read | `gate.read` | backed |
| `getPolicy` | GET `/policy` | read | `gate.read` | backed (#125) |
| `explainHold` | GET `/prs/{owner}/{repo}/{number}/explain` | read | `gate.read` | backed (#164) |
| `runDoctor` | GET `/doctor` | read | `gate.read` | backed (#164) |
| `beginSignIn` | POST `/auth/sign-in/begin` | none | none (public) | backed (#55) |
| `finishSignIn` | POST `/auth/sign-in/finish` | none | none (public) | backed (#55) |
| `getSession` | GET `/session` | session | none (self) | backed (#55) |
| `endSession` | DELETE `/session` | session | none (self) | backed (#55) |
| `getSetupStatus` | GET `/setup` | none | none (public) | backed (#259 V6a) |
| `beginEnrollGitHubLink` | POST `/enroll/github/start` | none (invite token in body) | none (invite token) | backed (#54) |
| `finishEnrollGitHubLink` | POST `/enroll/github/finish` | none (invite token in body) | none (invite token) | backed (#54) |
| `inspectEnrollInvite` | POST `/enroll/inspect` | none (invite token in body) | none (invite token) | backed (#259 V6a) |
| `createEnrollInvite` | POST `/enroll/invites` | session | `people.invite` | backed (#126 PR 1, #201 PR 1) |
| `redeemEnrollInvite` | POST `/enroll/redeem` | none (invite token in body) | none (invite token) | backed (#54) |
| `finishEnroll` | POST `/enroll/register` | none (invite token in body) | none (invite token) | backed (#54) |
| `listPeople` | GET `/people` | read | `gate.read` | backed (#201 PR 2) |
| `listKeys` | GET `/keys` | read | `gate.read` | backed (#59) |
| `revokeKey` | POST `/keys/{credential_id}/revoke` | session | `people.propose` | backed (#126 PR 1) |
| `beginAddKey` | POST `/keys/add/begin` | session | `people.propose` | backed (#359) |
| `confirmAddKey` | POST `/keys/add/confirm` | session + fresh assertion | none (self, key-signed) | backed (#359) |
| `finishAddKey` | POST `/keys/add/finish` | session | none (self, key-signed) | backed (#359) |
| `beginDeny` | POST `/prs/{owner}/{repo}/{number}/deny/begin` | session | `gate.read` + on the release list | backed (#386) |
| `finishDeny` | POST `/prs/{owner}/{repo}/{number}/deny/finish` | session + fresh assertion | none (key-signed) | backed (#386) |
| `createReleaseRequest` | POST `/release-requests` | propose | `release.request` | backed (#56) |
| `getReleaseRequest` | GET `/release-requests/{request_id}` | read | `gate.read` | backed (#56) |
| `approveReleaseRequest` | POST `/release-requests/{request_id}/approve` | session + fresh assertion | none (key-signed) | backed (#56) |
| `createProposal` | POST `/proposals` | propose | per action (see below) | backed (#58) |
| `listProposals` | GET `/proposals` | read | `gate.read` | backed (#58) |
| `getProposal` | GET `/proposals/{proposal_id}` | read | `gate.read` | backed (#58) |
| `getProposalPolicy` | GET `/proposals/{proposal_id}/policy` | read | `gate.read` | backed (#195 PR2) |
| `approveProposal` | POST `/proposals/{proposal_id}/approve` | session + fresh assertion | none (key-signed) | backed (#58) |
| `beginRejectProposal` | POST `/proposals/{proposal_id}/reject/begin` | session | `gate.read` + may approve it | backed (#438) |
| `finishRejectProposal` | POST `/proposals/{proposal_id}/reject/finish` | session + fresh assertion | none (key-signed) | backed (#438) |

`createProposal` picks the permission from the action type: `policy.change` ->
`policy.propose`, `person.add` / `key.enroll` / `key.revoke` ->
`people.propose`, and reserved `settings.change` -> `settings.propose` (the
action itself arrives with #200 PR 5). The `none (key-signed)` approval
operations still require a browser session, a fresh WebAuthn assertion and
the policy's key lists/admin quorum; a role never grants signing power.

`approveReleaseRequest`, `approveProposal`, `confirmAddKey`, `finishDeny` and
`finishRejectProposal` carry
`x-mc-fresh-assertion: true`; their body is only
`AssertionApprovalRequest = {"assertion": WebAuthnAssertion}` over the
server-computed digest, never a client-supplied action. Except for a deny and a
reject, all other privileged acts go through creating a release request or proposal first.

## Errors

Every error is `application/problem+json` following RFC 9457:

```json
{"type":"about:blank","title":"Bad Request","status":400,"code":"invalid_cursor","detail":"..."}
```

`type` is always `about:blank`; `detail` is optional; `code` is a stable
string an agent can act on:

| Code | HTTP status | Meaning |
| --- | --- | --- |
| `unauthenticated` | 401 | missing, malformed, unknown, expired or revoked bearer token; missing, unknown, expired, ended or revoked-credential session; failed sign-in assertion; malformed, unknown, expired or consumed enrollment invite token or challenge/cookie; missing/malformed/tampered/expired/mismatched `__Host-mc_enroll` sign-in proof cookie on redeem or register, or cancelled/failed GitHub sign-in (fixed sign-in-failed message) |
| `insufficient_scope` | 403 | valid token whose scope does not allow the operation or required permission, or a valid bearer on an operation that does not declare `bearer` (including session-only operations) |
| `forbidden` | 403 | authenticated caller or valid assertion refused: missing session permission (from #231 PR 3), not an admin, wrong GitHub account or approved-person mismatch, backup-flag/AAGUID policy refusal, release initiator policy refusal, a deny by someone not on the release list or without an accepted key, a reject by someone who could not approve the proposal or whose own key or admin place it removes, missing/failed fresh assertion, origin/CSRF mismatch, a session on an operation that does not declare `session` |
| `invalid_parameter` | 400 | malformed query, header, body or path parameter, including binder errors, both cookie and bearer, malformed/duplicate session cookie, malformed sign-in body/assertion fields, bad limits/patterns |
| `invalid_cursor` | 400 | malformed or out-of-range cursor |
| `not_found` | 404 | no such operation or resource (another org's resource is 404) |
| `invalid_state` | 409 | resource exists but its state refuses the act: expired/superseded/redeemed invite, request or proposal closed, decision not held or denied, stale base policy hash, expired `key.enroll` action, current policy hash on `policy.change`, new policy governance admin that is not an existing admin person, invitation for a proposal that is not a verified applied `key.enroll` or `person.add` (with signed `first_key: true`) proposal, a `person.add` without `first_key`, a `person.add` invite under a current policy that no longer uses one approval round, a target who already enrolled a key (including a revoked one), an unlinked `key.enroll` target with no applied `person.add` approved login, already authorized invite, revocation of an already revoked credential, no open step for adding a key in this session (never begun, run out, used, or its approval used or changed), a session key still in its waiting time, no begun deny for this PR in this session, a deny by a person whose deny of the PR still stands or who has signed 64 denies for the commit that no release has overruled, a deny or a reject by a person whose accepted keys are all still waiting, no begun reject for this proposal in this session, or a reject of a proposal that is closed, expired or based on an old policy |
| `conflict` | 409 | duplicate, race, replay or idempotency conflict: nonce reuse, credential already enrolled, consumed/used registration challenge, duplicate `person.add` GitHub login (linked or waiting, ignoring case), a `person.add` first-key invite registering after a key already exists, same `Idempotency-Key` with a different body |
| `method_not_allowed` | 405 | path exists, method does not (`Allow` lists every method declared for the path) |
| `not_acceptable` | 406 | `Accept` allows neither `text/event-stream` nor `application/json` |
| `too_many_streams` | 503 | concurrent stream cap reached (`Retry-After` set) |
| `not_implemented` | 501 | declared operation not backed yet (kept in the enum; no current operation declares it) |
| `internal` | 500 | internal failure |
| `chain_invalid` | 500 or terminal SSE error event | a stored event row failed hash-chain verification, or a verified PR list or content fact/manifest/blob, policy fact, proposal/approval/projection or enrollment-invite person/proposal fact is missing, mismatched or tampered |

Every operation declares the applicable codes in `x-mc-error-codes`, a subset
of the `Problem.code` enum; tests check consistency with credentials, path
parameters and the fresh-assertion flag. All declared operations are backed
and none declares `not_implemented`; the code remains in the enum and error
mapper for the stub status. `make check` includes
`make api-check` (generated Go drift) and `make web-check` (generated
TypeScript drift, typecheck and tests), so the committed generated files match
the spec.

### Stub status and fallbacks

All 24 M2 operations are backed; no operation returns `501 not_implemented`.
Path-only `405`/`Allow` fallbacks are generated from the same credential table
for every declared path; unknown `/v1` paths are `404 not_found`.

Successful read responses are `200 application/json` with
`Cache-Control: no-store` (the SSE stream uses `text/event-stream` with
`Cache-Control: no-store`). For the JSON form of `/v1/events` and for the PR
and decision endpoints, a row that fails verification is a `500` problem with
code `chain_invalid` and never a partial or unverified body. On the SSE form,
a bad row ends the stream with a terminal `event: error` carrying
`code: chain_invalid` and is never sent; if the first batch fails, the stream
still starts with `200 text/event-stream` and sends only the terminal error
event.

## `GET /v1/events` (`streamEvents`)

The same operation serves an SSE stream by default and a JSON page form when
negotiated.

- Cursors: `after` query (int64, `>= 0`, default `0`) and `Last-Event-ID`
  header (decimal digits, int64). When `Last-Event-ID` is present it wins over
  `after`, as SSE reconnects expect. A malformed or negative value is
  `invalid_parameter`. A cursor greater than the org's head seq is
  `invalid_cursor` (it may come from another log).
- **Negotiation:** SSE stays the default for a missing `Accept`, `*/*` and
  `text/event-stream`. JSON is chosen only when `application/json` is listed
  explicitly with a q value at least as high as `text/event-stream` (or
  `text/event-stream` is absent). Neither allowed is `406 not_acceptable`.
- **JSON page form** (`Accept: application/json`): body is
  `{"events":[EventRecord],"next_after":int64,"head":int64,"more":bool}`.
  `limit` is 1–500 (default 100); `limit` sent with the SSE form is
  `400 invalid_parameter`. An empty org returns
  `{"events":[],"next_after":0,"head":0,"more":false}`. The JSON form takes no
  stream slot: with the stream cap full, JSON still returns 200. Records are
  the same verified `EventRecord`s the stream sends, built by the same
  `ListEvents`.
- **UI `/audit` view:** the Activity log screen is read-only and uses only this JSON
  page form (no SSE, no new endpoint or operation). It probes
  `after=0&limit=1` for `head`, loads the newest page
  `after=max(head-100,0)&limit=100` newest first, pages older with
  `limit=min(100, firstSeq-1)` and `after=firstSeq-1-limit` (prepended,
  deduped by `seq`), checks for new events with `after=lastSeq&limit=100`
  (appended, deduped), and offers manual Refresh that replaces the loaded
  rows with the newest page (so more than 100 new events cannot leave an
  unfillable gap), with no automatic tail or timers. It reports the full log
  loaded only when every loaded row has a finite `seq` and the loaded rows
  are contiguous `1..head`; otherwise it reports the loaded count and
  contiguity (contiguous `seq X–Y` range or a not-contiguous count) and
  points at `mc audit verify` for full-log verification. Payload details are
  shown as plain text capped at 8 KiB of UTF-8 bytes with a "truncated for
  display" marker. A `500 chain_invalid` response shows an explicit failure
  indicator and adds no rows from the failed page.
- **SSE form:** at most 64 concurrent streams per process; over the cap is
  `503 too_many_streams` with `Retry-After: 1`. A successful response is `200
  text/event-stream`, starting with `retry: 1000`. Each event is one message:
  `id: <seq>` and `data: <EventRecord JSON>` on a single line, followed by a
  blank line. JCS escapes newlines, so a payload never spans data lines. The
  default SSE event name is `message`.
- `EventRecord` carries the decoded envelope (`v`, `org`, `seq`, `at`,
  `type`, `actor`, `subject`, `writer`, `payload`) plus `prev_hash` and `hash`
  in lowercase hex, so a client can re-canonicalize and check the chain.
- Every row is checked against the hash chain before it is sent/returned:
  contiguous `seq`, `prev_hash` chaining (the first row chains from row
  `after`'s hash, or the 32-zero-byte genesis when `after` is 0),
  `hash = sha256(prev_hash || body)`, strict envelope decoding and copied
  columns matching the body. Any failure returns `ErrChainInvalid` and no row
  from that batch is returned.
- Wake-up is polling, not `LISTEN/NOTIFY`: the server polls the log (default
  every 1s in production; tests shorten the interval through a `Server`
  option, never an environment variable). Every poll re-checks the token;
  expiry or revocation ends the stream with a terminal `event: error` carrying
  `code: unauthenticated`. `: keepalive` comments are sent every 15s while
  idle. Each write sets a 30s deadline through `http.ResponseController`, so a
  stalled client is dropped.
- Appends serialize on the org's head-row lock, so sequence numbers are dense;
  the stream also checks contiguity and fails closed on any gap or duplicate.

## M2 operations

Sign-in and session (#55), the four public enrollment operations (#54), the
three release-request operations (#56), the four #58 proposal operations plus
`getProposalPolicy` (#195 PR2),
`listKeys`/`getPRContent` (#59), `getPolicy` (#125), `listPeople` (#201 PR 2),
key invite creation and revocation (#126 PR 1), adding another key (#359), and the read-only
`explainHold`/`runDoctor` (#164) are backed; no stubs remain. Every non-GET operation
declares the optional `Idempotency-Key` header and validates it. On the create
and request operations, replaying a key with the same body returns the same
resource, and the same key with a different body is `409 conflict`.
`createEnrollInvite` validates the header but does not replay it: the invite
URL is shown once and only its hash is stored, so retrying the same proposal is
`409 invalid_state`. The three add-key operations validate the header and do
not replay it either. `approveProposal` validates the header but does not replay approvals: each
approval consumes the proposal nonce, so replaying the same assertion or
`(credential_id, nonce)` is `409 conflict`, while a different valid assertion
from the session credential is only accepted if the proposal is still open
and records another approval. Identifiers use fixed patterns: `person_id` `^per_[0-9a-f]{32}$`,
`proposal_id` `^prp_[0-9a-f]{32}$`, `release_request_id` `^rrq_[0-9a-f]{32}$`,
`invite_id` `^inv_[0-9a-f]{32}$`, `challenge_id` `^chl_[0-9a-f]{32}$`,
`credential_id` `^[A-Za-z0-9_-]{1,1365}$`, invite tokens or setup codes (`InviteToken`), and digests the unpadded base64url of the 32-byte JCS
hash (43 characters).

### Two-phase approve flow

Anything that needs keys is two phases. `createReleaseRequest` / `createProposal`
accept a `propose` token (or session) only to start a pending request and
return the exact signed action, `digest` (unpadded base64url of the 32-byte
JCS digest), server-rendered defensive `display` text and `approve_url`
(origin-relative `/release-requests/{release_request_id}` for #56 and
`/proposals/{proposal_id}` for #58, served by UI #59 at `/prs`,
`/prs/{owner}/{repo}/{number}` and `/release-requests/{request_id}` for the
release screens and `/proposals/{proposal_id}` for the proposal approval
screen; the UI accepts only same-origin known `approve_url` paths and falls
back to `/release-requests/{id}`/`/proposals/{id}`). A person opens
`approve_url`, reads, and sends `{"assertion": WebAuthnAssertion}` to
`approveReleaseRequest` / `approveProposal` with a session and a fresh WebAuthn
assertion over the server-computed digest. The action is never
client-supplied. Each approval of a release request records one
`release.recorded` event (and one adjacent `credential.asserted`); each
proposal approval records one `proposal.approved` event (and one adjacent
`credential.asserted`) and applies its change when admin quorum is met and
`applies_at` has passed, otherwise the periodic sweep applies it at
`applies_at` (governance/delay settings are optional/configurable per #46).

### Auth and session

- `POST /v1/auth/sign-in/begin` (`beginSignIn`, public, backed #55) — loads
  the install's single verified `gate.rp_configured` (no/multiple configured
  orgs fail closed `500 internal`) and returns `SignInBeginResponse =
  {challenge_id, options: WebAuthnRequestOptions}` for discoverable sign-in:
  a canonical 32-byte base64url challenge, `rp_id`, `timeout_ms: 60000`,
  `user_verification: required` and no `allow_credential_ids`. Challenges live
  in a bounded in-process store (5-minute default TTL, tunable in tests, max
  1024 entries, expired entries pruned) bound to the org, RP ID and origin;
  no table or migration is added and a restart only aborts in-flight
  sign-ins. Each challenge is single-use and burned atomically on the first
  finish attempt even when the assertion fails.
- `POST /v1/auth/sign-in/finish` (`finishSignIn`, public, backed #55) — body
  `SignInFinishRequest = {assertion: WebAuthnAssertion}`. Fields are decoded
  strictly as canonical unpadded base64url (malformed body/fields are
  `400 invalid_parameter`). The canonical challenge is parsed from
  `client_data_json` with the shared strict parser (`internal/webauthn`
  helper); unknown/expired/consumed challenge, malformed client data, unknown
  or ambiguous credential, revoked credential or any verifier failure is
  `401 unauthenticated` with no state change. Verification uses the shared
  `webauthn.VerifyAssertion` over the credential's verified fact state; sign-in
  does not apply `usable_after` or release backup/AAGUID policy, but UP, UV,
  exact origin, RP ID, backup-flag and counter rules still apply. A counter
  regression is recorded as `credential.counter_regression` (purpose
  `sign_in`, empty action, canonical challenge nonce, presented/stored counts)
  and refused `401` without changing the counter, inserting a nonce,
  auto-revoking or creating a session. On success, `credential.asserted`
  (purpose `sign_in`, empty action, nonce = canonical challenge, sign count)
  and `session.started` (fresh `ses_` id, token hash, absolute expiry) are
  appended atomically in one transaction under the org head lock; anything
  that fails rolls back both. The response is `200 Session` with the
  `__Host-mc_session` cookie; the plaintext token appears only in
  `Set-Cookie`. Exact `Origin` is not required for this public call.
- `GET /v1/session` (`getSession`, session, backed #55) — revalidates the
  session and returns the current `Session` built from verified facts,
  including `org` for the app shell header. An unlinked person has
  `github_login: ""` and `github_id: null`.
- `DELETE /v1/session` (`endSession`, session, backed #55) — Origin/CSRF
  checked; appends `session.ended`, clears the cookie (`Max-Age=0` with the
  same attributes) and returns `204`. Expired, ended or revoked-credential
  sessions get `401 unauthenticated`.

`Session = {org, person, expires_at}`;
`Person = {person_id, github_login, github_id|null, roles:[admin|member]}`;
`PersonSummary = {person_id, github_login}`. `x-mc-fresh-assertion` stays on
`approveReleaseRequest`, `approveProposal`, `confirmAddKey`, `finishDeny` and
`finishRejectProposal` as session-only table entries; all verify the fresh
assertion over the server-computed digest (#56, #58, #359, #386, #438).

### Enrollment

All four public operations are backed (#54) and return `Cache-Control:
no-store`. Invite tokens are body-only; unknown, expired or consumed tokens
are `401 unauthenticated`; identity/coordinate mismatches are `403
forbidden`; duplicate/used challenge or credential is `409 conflict`;
malformed bodies/fields (including unknown fields and non-canonical
base64url) are `400 invalid_parameter`.

- `POST /v1/enroll/github/start` (`beginEnrollGitHubLink`, public, invite
  token in body) — body `EnrollGitHubStartRequest = {invite_token}`; returns
  `EnrollGitHubStartResponse = {authorize_url}`. The URL targets the App's
  OAuth authorize endpoint at `MC_GITHUB_WEB_URL` (`/login/oauth/authorize`)
  with exact redirect URI `<origin>/enroll/github/callback`, random state,
  PKCE `S256`, `prompt=select_account` and **no scopes**. The response sets `__Host-mc_oauth` (sealed
  AES-256-GCM with a key derived from the App OAuth client secret; `Secure;
  HttpOnly; SameSite=Lax; Path=/`; no `Domain`; 10m default TTL) containing
  state, verifier, invite hash and expiry; the plaintext invite token is not
  in the cookie.
- `POST /v1/enroll/github/finish` (`finishEnrollGitHubLink`, public, invite
  token in body) — body `EnrollGitHubFinishRequest = {invite_token, code,
  state}` and the `__Host-mc_oauth` cookie. Missing/malformed/tampered/expired
  cookie, state mismatch, invite hash mismatch, or OAuth code/PKCE/redirect
  refusal is `401 unauthenticated` (expired/used/unknown invite uses the link
  message; cancelled/timed-out/failed sign-in or missing/invalid state uses
  the sign-in message) and appends nothing. The token exchange
  uses the App client id/secret from `app.sops.yaml`, reads `GET /user` and
  discards the token (never stored, logged, returned or refreshed). For a
  proposal-bound invite the applied proposal is re-verified with
  `LoadVerified`; for an unlinked person the signed login is re-derived from
  the proposal (`person.add` signed login, or `key.enroll`'s applied
  `person.add` approved login) and must equal the invite row (a changed row is
  `500 chain_invalid` and links nothing), then the GitHub login must match the
  invite's approved login case-insensitively; an already-linked person requires
  the stored `github_id` to match exactly, otherwise `403 forbidden` with the
  wrong-account message and no event. A successful
  link appends `person.github_linked` (or is a no-op for an already-linked
  match), clears the OAuth cookie, sets the sealed `__Host-mc_enroll` browser
  sign-in proof cookie (AES-256-GCM with a separate key derived from the App
  OAuth client secret; `Secure; HttpOnly; SameSite=Lax; Path=/`; no `Domain`;
  lifetime `min(10m, invite expiry)`; carries the invite token hash, org,
  person id, linked GitHub id and expiry, never the plaintext invite token;
  rotated on each successful finish) and returns
  `EnrollGitHubFinishResponse = {person}`.
- `POST /v1/enroll/invites` (`createEnrollInvite`, session-only, backed #126
  PR 1, widened #201 PR 1) — body `EnrollInviteCreateRequest = {proposal_id}`
  only (strict JSON, optional `Idempotency-Key` 1..128 bytes validated but not
  replayed). Requires a verified, applied proposal (pending,
  approved-but-not-applied, superseded, expired or another action is `409
  invalid_state`; missing or other-org proposal is `404 not_found`). Two
  proposal kinds are accepted: (a) applied `key.enroll` — the session person
  must be the target person or a current effective admin who is also an
  effective admin of the base policy (`403 forbidden` otherwise); the approved
  login is the linked login, or for an unlinked target the login approved by
  their applied `person.add` (no applied `person.add` is `409 invalid_state`);
  (b) applied `person.add` with signed `first_key: true` — the session person
  must be a current effective admin who is also an effective admin of the base
  policy (`403 forbidden` otherwise, so a former admin cannot mint from an old
  proposal), the current policy must still have `governance.person_add_rounds`
  1, and the person must never have enrolled a key including revoked ones,
  otherwise `409 invalid_state`; the login is the signed `github_login`, or
  the linked login when already linked. A `person.add` without `first_key` is
  `409 invalid_state`. `201`
  `EnrollmentInvite = {invite_id, url, expires_at, person}` (`person.
  github_login` is the approved login until the person links); the shared
  `internal/enroll` mint helper uses the existing 32-random-byte token,
  SHA-256 hash at rest, `<origin>/enroll#token=` fragment and 15-minute TTL,
  sets `created_by` to the session person and writes no events or extra
  assertions (the applied proposal's verified admin-quorum approvals authorize
  it). Migration `00020_enroll_invite_proposal.sql` adds nullable
  `enroll_invites.proposal_id` (only `kind = 'enroll'`) and a unique partial
  index `(org_id, proposal_id) WHERE proposal_id IS NOT NULL`, so one proposal
  authorizes exactly one invite; a repeat or concurrent request is `409
  invalid_state` and never returns a second URL (an expired link needs a new
  `key.enroll` approval). Tokens/URLs never appear in events, DB plaintext,
  errors or logs. A tampered proposal, approval, projection or fact fails
  closed `500 chain_invalid`. No bearer token can create an invite. The
  assertion-authorized `enroll.Service.IssueEnrollInvite` path (existing
  usable key/admin quorum, JCS-SHA-256 `key.enroll` action, `credential.asserted`
  purpose `enroll`, counter regression recorded/refused) is unchanged and not
  exposed by this endpoint. UI note (#126 PR 2, #201 PR 1): the existing
  proposal approval page (`/proposals/{proposal_id}`) shows "Create enrollment
  invite" for an applied `key.enroll` proposal or an applied `person.add` with
  signed `first_key: true` (its sentence says "This change covers one invite link for
  their first key.", and the help text when the gate makes the link, that it lasts 15 minutes
  and that another one needs a new `key.enroll` approval); the returned URL is rendered once in
  a read-only field from component-only state, cleared on
  dismiss/refresh/unmount/proposal change/failure, and never stored, logged,
  navigated to or echoed in errors (errors redact invite fragment/token
  material). Every proposal-bound invite is re-verified with `LoadVerified`
  on start/redeem/finish. `Enroll.tsx` shows the same fixed wrong-account,
  link-unavailable and sign-in-failed messages as the API.
- `POST /v1/enroll/redeem` (`redeemEnrollInvite`, public, invite token in
  body) — body `EnrollRedeemRequest = {invite_token}` and the sealed
  `__Host-mc_enroll` proof cookie. Requires the proof cookie issued by
  `finishEnrollGitHubLink` for the same invite, org, person and the person's
  current linked GitHub id, unexpired; a missing, malformed, tampered,
  expired or mismatched proof cookie is `401 unauthenticated` with the
  sign-in-failed message (active invite lookup and proposal verification still
  run first, so expired/used/unknown links keep the identical link message).
  The proof cookie also binds `finishEnroll`, so an invite link alone (or
  another browser) cannot register a key as the linked person. Returns
  `EnrollRedeemResponse = {person, expires_at, challenge_id, options:
  WebAuthnCreationOptions}`. Each redeem issues a fresh stored challenge (10m
  expiry) bound to the invite and the verified `gate_rp`; options exclude the
  person's active credential ids. `options.attestation` is `direct` when the
  current verified policy has a non-empty `release.aaguids` allowlist and
  `none` otherwise (bootstrap, no policy or an empty allowlist; invalid policy
  facts fail closed as before).
- `GET /v1/setup` (`getSetupStatus`, public, backed #259 V6a) — returns only
  `SetupStatus = {setup_required}`. It is true before the first run and until
  any credential exists, false once any key has ever been enrolled (even if
  revoked), and reveals no org name or setup-code state.
- `POST /v1/enroll/inspect` (`inspectEnrollInvite`, public, backed #259 V6a) —
  body `EnrollInspectRequest = {invite_token}` (strict JSON, optional
  `Idempotency-Key` validated but not replayed); returns `200
  EnrollInviteInspection = {kind: create_organization|join, org, expires_at}`.
  It never returns the expected GitHub login, token hash, invite id or person
  id; malformed/unknown/used/expired invite values share the identical `401
  unauthenticated` link-unavailable body; a tampered proposal-bound invite is
  `500 chain_invalid`; it never consumes the invite or appends events.
- `POST /v1/enroll/register` (`finishEnroll`, public, invite token in body) —
  body `EnrollRegisterRequest = {invite_token, challenge_id, attestation:
  WebAuthnAttestation}` and the sealed `__Host-mc_enroll` proof cookie;
  `201` `EnrollRegisterResponse = {person, credential: CredentialSummary}`.
  Missing/mismatched/tampered/expired proof is `401 unauthenticated`
  (sign-in-failed message) and is cleared by the response; successful
  registration clears the proof cookie. The app verifies the registration with
  go-webauthn against the verified `gate_rp` (ES256/P-256 only, discoverable
  credential, UV required, active credential exclusions), re-verifies any
  proposal-bound invite, re-checks the proof against the current linked GitHub
  id under the org lock, and requires the person
  to be GitHub-linked (`403 forbidden` if not), consumes the invite and
  challenge atomically, rejects duplicate credentials (`409 conflict`), and
  for a `person.add` first-key invite re-checks under the org lock that the
  person never enrolled a key including revoked ones (`409 conflict`);
  appends `credential.enrolled`, and fixes `usable_after` at enrollment: the
  first credential in an org uses enrollment time (zero delay); every later
  credential uses enrollment time plus the current verified policy's
  `governance.enrollment_delay_seconds` (omitted = 24h default, explicit 0
  disables). The bootstrap invite transaction also seeds the first policy
  (`checks.M1Policy` with the first person id as approver,
  `governance.admins=[person]`, `admin_quorum=1`, default 24h delay) with
  `release.allow_synced_passkeys: true` so new installs allow synced passkeys
  by default (`checks.M1Policy` and stored policies keep their bytes/hashes and
  stay strict). When the current verified policy does not allow synced
  passkeys, registering a backup-eligible credential is refused early with
  `403 forbidden` and the fixed synced-passkey message, writing no events and
  leaving the invite and challenge unconsumed for another key. Delays come only
  from policy plus the injected clock, never an env var or flag. Registration
  does not record an assertion beyond the enrollment fact.
  When the latest verified policy has a non-empty `release.aaguids` allowlist,
  enrollment also applies the offline MDS3 gate
  ([`mds3-attestation.md`](mds3-attestation.md)) in the write transaction: an
  unlisted AAGUID is `403 forbidden`; an allowlisted AAGUID known in the
  verified metadata bundle requires acceptable entry status and a valid direct
  packed x5c attestation against that entry's `attestationRootCertificates`; an
  allowlisted AAGUID absent from a valid bundle passes per decision 9. Missing,
  tampered, untrusted or expired metadata with a non-empty allowlist fails
  closed `403 forbidden` even before entry lookup; an empty allowlist needs no
  metadata. Every refusal writes no events and leaves the invite and challenge
  unconsumed. No new error codes are added.

`WebAuthnCreationOptions` is the flat field set the UI maps to
`navigator.credentials`: `challenge`, `rp_id`, `rp_name`, `user_id`,
`user_name`, `user_display_name`, `timeout_ms`, `attestation: none|direct`
(`direct` only when the verified policy has a non-empty AAGUID allowlist),
`resident_key: required`, `user_verification: required`,
`exclude_credential_ids`.

### People

- `GET /v1/people` (`listPeople`, read, backed #201 PR 2) — returns
  `PersonList = {items: [PersonEntry]}` ordered by `person_id`.
  `PersonEntry = {person_id, roles, added_at, github_login, github_id,
  link_status: linked|awaiting_link, linked_at, added_by_proposal_id,
  open_invite_expires_at}`. `roles` is a list of role id strings (today
  `admin` and `member`; future roles add values without breaking the list).
  `github_login` is the linked login, or the approved login signed by the
  applied `person.add` while awaiting link, and `""` when unknown (for example
  the first admin before linking); `github_id` and `linked_at` are null until
  linked. `added_by_proposal_id` is the applied `person.add` proposal id only
  while awaiting link, and null once linked or when the person was added
  without a proposal. `open_invite_expires_at` is the latest expiry of the
  person's open (unconsumed and unexpired at read time) enrollment invite,
  else null; the token, URL and hash are never returned. For the first admin
  that invite is the current setup code: only its expiry is shown, never the
  code, its link or the login it is bound to. Key counts stay out
  (`listKeys` owns key health). Every person projection row and roster/link
  fact is cross-checked, applied `person.add` facts and proposal rows are
  loaded once per request, and every waiting person's applied `person.add` is
  re-verified through `proposals.ApprovedPersonAddLogins` against one shared
  verified roster history (the same full signature, quorum, event-chain and
  projection verification as `LoadVerified`), inside one
  `REPEATABLE READ, READ ONLY` transaction; any missing, mismatched or
  tampered row or fact is `500 chain_invalid` with no partial list. The
  `proposals` row must agree with the verified `proposal.created` and
  `proposal.applied` facts (`status`, `action_type`, created/applied/
  superseded columns), so a changed status or action type fails closed rather
  than hiding the proposal. `open_invite_expires_at` is read from the
  `enroll_invites` projection, which has no events behind it: it is the one
  field taken on trust, and it can show an invite that would now be refused
  (for example after a policy changes to two approval rounds). `roles`
  reports role ids from the verified access grants (or legacy `person.added`
  roles) without filtering grant `ends_at` or repository scope; no writer
  sets `person.roles_set` yet, so that filtering stays for the #236
  role-changing follow-up. Responses are `Cache-Control: no-store`, and the
  read appends no events. No MCP tool is added (`propose_change` already
  covers `person.add` and `key.enroll`).

### Keys

- `GET /v1/keys` (`listKeys`, read, backed #59) — returns `KeyList = {items:
  [CredentialSummary]}`. `CredentialSummary = {credential_id, person,
  algorithm: ES256, aaguid, backup_eligible, sign_count, enrolled_at,
  usable_after, status: active|revoked, revoked_at|null}`. `status` is
  `revoked` once a verified `credential.revoked` exists for the key, with
  `revoked_at` that event's time, and `active` until then;
  `CredentialSummary.status` in [`api/openapi.yaml`](../../api/openapi.yaml)
  says what each value means. Every projection
  row is cross-checked against verified `credential.enrolled`,
  `credential.revoked` and person facts (and the org's `credential.enrolled`
  subjects) in one `REPEATABLE READ, READ ONLY` transaction; any missing,
  mismatched or tampered row or fact is `500 chain_invalid` with no partial
  list. `x-mc-error-codes` includes `chain_invalid` and no `not_implemented`.
- `POST /v1/keys/{credential_id}/revoke` (`revokeKey`, session-only, backed
  #126 PR 1) — a thin wrapper around the shared proposal-creation core with
  `ActionRequest{type: "key.revoke", credential_id}`: `201` new `key.revoke`
  proposal or `200` the existing open one for the same action (no new event),
  idempotency replay/conflict and stale/expired supersede rules matching
  `createProposal`. Malformed credential or Idempotency-Key header is `400 invalid_parameter`,
  unknown credential `404 not_found`, already revoked `409 invalid_state`,
  tampered proposal/approval/projection/fact `500 chain_invalid`. No bearer
  token and no direct revocation path exist; approval still requires admin
  quorum with fresh WebAuthn assertions and apply appends
  `credential.revoked` and updates the credential projection. UI note (#126
  PR 2): the existing My keys screen (`/keys`) shows a "Revoke key" action on
  active own-key rows only; it starts the `key.revoke` proposal and navigates
  only to the sanitized same-origin `approve_url` (fallback
  `/proposals/{id}`), with no direct revocation path.

Three session-only operations add another key to the signed-in person's own
account (#359). None takes a person or proposal id: both come from the session
and the event log. Each needs the exact `Origin`, and a bearer token gets `403
insufficient_scope`. There is no MCP tool.

- `POST /v1/keys/add/begin` (`beginAddKey`, no body) — returns `200 {proposal:
  ProposalSummary, confirm?: AddKeyConfirmation}` with `AddKeyConfirmation =
  {display, expires_at, options: WebAuthnRequestOptions}`;
  `allow_credential_ids` holds only the session's key. It continues with the
  first that exists: the person's applied `key.enroll` proposal that gave no key
  or link yet; an approved one still waiting to apply; the open request, or a
  new one under the `createProposal` rules.

  | The person's request | `confirm` | What it signs |
  | --- | --- | --- |
  | applied, not used | present | a new `key.add` action ([`key-events.md`](key-events.md#enrollment-notes-54)) |
  | pending, and this person's approval is the only one missing and nothing delays it | present | the proposal's own digest |
  | pending otherwise, or approved and waiting | absent | nothing: someone else approves at `approve_url`, or time passes; call it again |

  A call replaces the step open in this session. `409 invalid_state` when the
  session's key is still in its waiting time, with nothing created; `403
  forbidden` when the person has not linked GitHub.
- `POST /v1/keys/add/confirm` (`confirmAddKey`, `{assertion}`) — returns `200
  {proposal_id, expires_at, options: WebAuthnCreationOptions}` and opens a
  window of 5 minutes for this session. `expires_at` from begin is 5 minutes
  ahead too, or the request's own expiry if sooner. The assertion must come from
  the session's key. The first attempt uses up the confirmation, right or wrong.
  When it signs the proposal, the approval is recorded and the proposal applied
  in the same transaction, or nothing is kept. A wrong key or signature is `403
  forbidden`; a counter regression is recorded and is `403 forbidden`.
- `POST /v1/keys/add/finish` (`finishAddKey`, `{attestation}`) — returns `201
  EnrollRegisterResponse`, with `usable_after`, and uses up the approval in the
  same transaction. The current policy's waiting time, synced-passkey and AAGUID
  rules apply, as in `finishEnroll`: a refused kind of key is `403 forbidden`
  with a fixed reason and leaves the window open for another key. A key already
  enrolled is `409 conflict`.

Confirm and finish answer `409 invalid_state` with one fixed "start again"
message whenever this session has no open step or its approval can't be used any
more: it ran out, was used, belongs to another session, was lost in a restart,
the approval made a link, someone else finished the approval, or the rules
changed. The next step is always `beginAddKey`; an applied approval that gave
nothing is offered again. After a lost `finishAddKey` answer, `listKeys` shows
whether the key was added.

### Denying a pull request

Both operations are backed (#386), need a session and an exact `Origin`, and
return `Cache-Control: no-store`. An `Idempotency-Key` is only checked for its
format. Neither says whether the PR has merged: the gate doesn't know.

- `POST /v1/prs/{owner}/{repo}/{number}/deny/begin` (`beginDeny`, `{reason}`) —
  returns `200 {deny_id, action, display, needed, expires_at, options:
  WebAuthnRequestOptions}` and writes nothing. `reason` is 1 to 500 characters
  under the rules in [`decision-events.md`](decision-events.md#denyrecorded).
  `DenyAction` mirrors `engine.DenyAction`: `action` (`deny`), `org`, `repo`,
  `pr`, `head`, `base`, `base_ref`, `decision`, `policy_hash`, `reason`, `nonce`,
  `expires`, for the PR's latest snapshot, with or without a decision.
  `display` is that action in words, one quoted field per line.
  `options.challenge` is its digest, `deny_id` the same digest in hex, and
  `options.allow_credential_ids` the caller's keys that may sign. It lasts 5
  minutes and replaces a deny begun earlier in this session. `needed` is how
  many different people in all must deny the PR's latest commit to stop it: the
  number in the policy that `action` names, or a lower one that a deny still
  standing on the commit carries. It isn't part of what is signed.
- `POST /v1/prs/{owner}/{repo}/{number}/deny/finish` (`finishDeny`,
  `{assertion}`) — returns `200 {deny_id, seq, at}`. In one transaction it
  appends one `credential.asserted` (purpose `deny`, action the deny id) and one
  `deny.recorded` and enqueues `deny.apply`, or keeps nothing. The one exception
  is a counter regression, which is recorded and is `403 forbidden`. The first
  well-formed attempt uses up the begun deny, right or wrong. A push since begin
  doesn't matter.

A deny **stands** while no counted release overrules it on the decision for the
PR's latest commit, base and policy. A release on another base or under other
rules doesn't count there, so an overruled deny can stand again after either
changes. The `detail` of a refusal is a sentence for the person, in the past
tense, so a page can keep showing it, except where the table says "the general
one":

| Answer | When | `detail` |
| --- | --- | --- |
| `403 forbidden` | not on the release list | You weren't on the release list, so you couldn't deny it. |
| `403 forbidden` | begin: no key the release rules accept | You had no key that the rules accepted. |
| `403 forbidden` | the gate has no policy, or finish: a wrong key or signature | the general one |
| `404 not_found` | another org, or the gate has never seen the PR | the general one |
| `409 invalid_state` | begin: the only accepted keys are still waiting | Every key you could deny with was still waiting before it could be used. My keys shows until when. |
| `409 invalid_state` | the caller's own deny of this PR still stands | You had already denied this pull request, and that deny still stood for its latest commit. |
| `409 invalid_state` | at least 64 of the caller's denies for the PR's latest commit from other PRs still stand (other people's never count) | You had already signed at least 64 denies from other pull requests for this one's latest commit, and they still stood. |
| `409 invalid_state` | begin: the PR's base branch isn't stored | The gate didn't know this pull request's base branch. If it is open, try again later. |
| `409 invalid_state` | finish without a begun deny for this PR in this session: it ran out, was used, was replaced, or was lost in a restart | The gate had no open deny of this pull request from this sign-in. It may have run out, been used or replaced, or the gate may have restarted. Start again. |
| `409 conflict` | finish: the rules changed since begin | The rules changed after you started. Read them, then start again. |
| `500 chain_invalid` | the PR, the rules, a key or a deny on the commit can't be verified | the general one |

### Release requests

All three operations are backed (#56) and return `Cache-Control: no-store`.
`ReleaseAction` mirrors `engine.ReleaseAction` exactly: `action` (`release`),
`org`, `repo`, `pr`, `head`, `base`, `base_ref`, `decision`, `policy_hash`,
`nonce`, `expires`, `overrules`. `overrules` is the ids of the denies the
release overrules, sorted and joined by `,`; it is `""` when there are none, and
then not part of the signed bytes. `base_ref` is the gated base branch and is part of the
signed action digest; legacy pre-#187 actions may carry an empty string so
old digests still verify, while new requests always set it. `ReleaseRequest =
{release_request_id, action, digest, display,
approve_url, created_at, expires_at, status: open|released|expired|superseded,
approvals:[Approval], quorum: QuorumState, overrules:[OverruledDeny]}`.
`OverruledDeny = {deny_id, pr, person_id, reason, at}` describes each id in
`action.overrules`, oldest first; `reason` is untrusted text. An id that isn't a
verified deny on the commit is `500 chain_invalid`.
`Approval = {person_id, credential_id, signed_at, seq}` where `signed_at` is
the `release.recorded` event time and `seq` its event seq;
`QuorumState = {required_people, approved_people, satisfied}` where
`required_people` is `policy.release.required`, `approved_people` is the
number of distinct people the engine counts for that exact action (two keys of
one person count once) and `satisfied` is whether the engine counts a release
for that exact action.

- `POST /v1/release-requests` (`createReleaseRequest`, propose) — body
  `{decision_id}` only (`^[0-9a-f]{64}$`), strict JSON and optional
  `Idempotency-Key` (1..128 bytes); bad body/key is `400 invalid_parameter`.
  An unknown or other-org decision is `404 not_found`. A stale decision
  (newer policy, head, base or base ref), an unrecorded/deciding decision, a
  decision that is not releasable or already passes, or an existing request
  whose quorum is satisfied is `409 invalid_state`. Whether it passes is judged
  with the denies on the commit now, so a passed decision that denies stop now
  does not count as passing. The request lists every deny on the commit in
  `overrules`, also when they are too few to stop it. While an existing request
  for the decision is current, unexpired (`now <= expires`) and lists every
  deny, a new call
  returns it `200` (same id/action/nonce/expires and same `base_ref`, no new
  event), so approvals for different requests can never add up; otherwise a
  fresh request is created
  `201` with `expires = event.at Unix seconds + policy release request TTL`.
  The policy clock is the optional `release.request_ttl_seconds` (1..604800,
  default 3600 when omitted or zero; omitted when zero so policy hashes stay
  unchanged). The server renders `display` from a fixed multiline template
  over the exact action fields, including `base_ref: "<branch>"` when set,
  quoting every string value with `strconv.Quote` and rendering `expires` as
  RFC3339 UTC; it states that the release is for one commit only and a new
  push holds again. `digest` is
  unpadded base64url of the 32-byte action digest and `approve_url` is
  `/release-requests/{release_request_id}`. Replaying an `Idempotency-Key`
  with the same body returns the same resource `200` without new events; the
  same key with a different body is `409 conflict`.
- `GET /v1/release-requests/{request_id}` (`getReleaseRequest`, read) —
  returns the derived `ReleaseRequest`; unknown or other-org ids are
  `404 not_found`; a projection row that disagrees with the verified
  `release.requested` event at created_seq, or any verified fact that fails
  verification, is `500 chain_invalid`. A release signed with a key that was
  revoked later still verifies when the decision's latest recorded result is a
  pass from between the signature and the revocation. `status` is worked out on
  every read and never stored. The first that fits wins: `superseded` when the latest
  verified policy hash, latest snapshot head/base/base_ref or latest decision
  for `(repo, pr)` (as in `getPR`, not the one `listPRs` shows) differs from the
  action, or when the engine counts no release for the action and a deny on the commit isn't in `overrules`; `released` when
  the engine counts a release for the exact action; `expired` when
  `now > expires`; otherwise `open`. `ReleaseRequest.status` in
  [`api/openapi.yaml`](../../api/openapi.yaml) says what each value means and
  when it can change back. `approvals` lists
  verified `release.recorded` records whose action equals the request action,
  ordered by `seq`. For superseded requests quorum is computed with the policy
  version at `action.policy_hash` and the decision's snapshot_seq so historical
  state renders; missing or tampered facts fail closed.
- `POST /v1/release-requests/{request_id}/approve` (`approveReleaseRequest`,
  session + fresh assertion) — body `AssertionApprovalRequest` only (strict
  JSON, exact fields, canonical unpadded base64url; malformed is
  `400 invalid_parameter`); session cookie and exact `Origin` required. The
  fresh WebAuthn assertion is verified over the stored action digest with the
  shared `internal/webauthn` verifier and engine policy precheck (the request
  state checks and the precheck are the functions `explainHold` uses for
  `viewer`); the app then
  appends one `credential.asserted` (purpose `release`, action decision id,
  nonce action nonce) and one `release.recorded` (exactly one assertion) in
  one transaction and enqueues `decision.combine`. A missing/invalid session
  is `401`, a bearer token is `403 insufficient_scope`, missing/wrong Origin
  or a refused assertion is `403 forbidden`, an unknown request is `404`, a
  superseded/expired request, one that doesn't list exactly the denies on the
  commit, or a non-releasable/already passing/satisfied
  decision is `409 invalid_state`, and an approval whose `(credential_id,
  nonce)` was already used is `409 conflict` before verification (replay never
  records a counter regression). A valid assertion with a regressed counter
  records `credential.counter_regression` and is refused `403` without
  changing the counter, inserting a nonce or recording a release. Two keys of
  one person are allowed to record and count once toward quorum; policy
  refusals (expired signed_at, revoked, not-yet-usable, signed before complete,
  UV, synced passkey, AAGUID, not an approver, initiator, incomplete
  initiators) roll back without a release. Replaying an `Idempotency-Key`
  with the same body returns the current request view `200` without events;
  the same key with a different body is `409 conflict`. Returns the updated
  `ReleaseRequest` (released if quorum is met).

### Proposals

All four operations are backed (#58) and return `Cache-Control: no-store`.
`ProposalActionRequest` request bodies are a discriminated union on `type`
(the `*ActionRequest` schemas in `api/openapi.yaml`): `policy.change`
(`{type, policy: PolicyDocument}`), `person.add` (`{type, github_login,
roles}`), `key.enroll` (`{type, person_id}`) and `key.revoke` (`{type,
credential_id}`). `PolicyDocument` mirrors `engine.Policy` JSON
(`checks` with `id/mode/weight/class_weights` and optional `kind` (`rule`/`llm`),
`rule` (`{type: "protected_paths", classes: ["privileged"|"sensitive", ...]}`
with sorted unique classes; a legacy `ci-workflow-edits` check may omit it) and
`llm` (`prompt`, `model`, `max_input_bytes`, `max_output_tokens`,
`max_cost_micros`, `timeout_seconds`, `rate_limit {runs, window_seconds}`,
`spend_cap {micros, window_seconds}` and optional `fallback`), `thresholds` with
`ordinary/sensitive/privileged`, `release` with
`required/approvers/allow_initiators/allow_synced_passkeys/aaguids` and
optional `request_ttl_seconds` and `denies_required` (how many people must deny
a PR to stop it, 1 when omitted), optional `class_paths`/`repos`, and optional
`models` mapping a model ref to `{provider, model, base_url, key_name, price
{input_micros_per_mtok, output_micros_per_mtok}, limits {context_tokens,
max_output_tokens}, capability {v, structured_output_tier, reasoning_output
{think_tags, reasoning_content}, refusals}}`). Every optional field is
additive and omitted when empty so existing rule-only policy bytes and hashes
remain identical; `ModelEndpoint.key_name` names a worker SOPS key, never the
key value. `kind`/`llm`/`models` were added in #90 PR 2 with regenerated Go
and TypeScript types and no new API operation, event type, migration or UI
screen. The optional check `rule` (`PolicyRuleCheck` in `api/openapi.yaml`,
`omitempty` so existing policy bytes/hashes are unchanged) was added in #206:
`engine.ValidatePolicy` validates its type/classes/path coverage and refuses a
rule on an LLM check, while newly proposed policies also pass
`checks.ValidateNewPolicy` (refusing path-matcher traps such as `deploy.` or
`straße`, rule checks with no implementation and more than 256 class paths);
stored policies with such paths still load unchanged and the current M1
bootstrap policy remains a legacy `ci-workflow-edits` check without `rule`.
`release.aaguids` entries are compared exactly and case-sensitively against
the credential's 32-lowercase-hex AAGUID (`credential.enrolled.aaguid`);
operators must write MDS3's hyphenated UUIDs in 32-lowercase-hex form, and
UUID-form or uppercase entries never match and fail closed. In
`api/openapi.yaml` `PolicyReleaseRule.aaguids` is `type: [array, 'null']` to
match stored policy JSON, which serializes a nil allowlist as `null`; the
generated Go and TypeScript types accept `null` and the UI treats it as `[]`.
`PolicyDocument`
also carries the optional `governance` block (`admins`, `admin_quorum`,
`enrollment_delay_seconds`, `change_delay_seconds`, `person_add_rounds`).
`engine.Policy` carries
that optional `governance` block itself; `omitempty` on the whole block keeps
existing policy bytes and hashes unchanged. Numeric fields are pointers to
distinguish omitted from explicit 0; validation requires sorted unique
`per_…` admin person ids, quorum 0 or 1..admins, delays 0..30 days and
`person_add_rounds` exactly 1 or 2 when present (omitted means 1; `Policy.AddRounds()`
returns the effective value). For
enrollment, omitted `enrollment_delay_seconds` means 24h and explicit 0
disables the delay; for proposal application, omitted or explicit 0
`change_delay_seconds` means no delay and a positive value delays every
proposal action type by that many seconds (`applies_at = created_at +
change_delay_seconds`). `admin_quorum` 0/unset means all effective admins
(`governance.admins` when set, otherwise verified people with the `admin`
role, each of whom must hold that role). The person who starts a change counts
towards `admin_quorum` like any other effective admin; teams that want a
second person set it to 2. `release.allow_initiators` affects releases only
(PR authors, pushers and approvers releasing their own PR) and does not change
who may approve a proposal. Installations with several admins and
`admin_quorum` 1 get looser for proposals after this change; set
`admin_quorum` to 2 before upgrading to keep two people.

`Proposal = {proposal_id, action, digest, display, base_policy_hash,
applies_at, expires_at, created_at, status: pending|approved|applied|expired|superseded|rejected,
approvals:[Approval], rejection?: Approval, quorum: QuorumState, approve_url,
effect, policy_diff?}`; `ProposalSummary` carries the same list fields without
`approvals` and without `policy_diff`. `rejection` is present exactly when
`status` is `rejected`: who rejected the change, with which key, when, and the
`proposal.rejected` event's seq ([Rejecting a proposal](#rejecting-a-proposal)). `effect` (required on both) is
`{kind: loosening|tightening|neutral, egress, waits, delay_seconds}` computed
by `internal/policydiff.Classify` against the signed base policy; `waits` and
`delay_seconds` come only from the signed `applies_at - created_at` in whole
seconds (never from a live classification or `Result.Waits`), so stored
proposals stay truthful after later rule changes. There is no waiting by
default in PR 2: changes apply as soon as quorum is met unless the base
policy's existing `change_delay_seconds` is positive, and a positive delay
still delays every action type until #195 PR3 adds opt-in categories.
`policy_diff` is present only on `Proposal` for `policy.change` and is
`{base_policy_hash, policy_hash, changes[], total_changes, omitted:
{loosening, tightening, neutral}}`. Each change is
`{path, area, effect, egress, summary, before, after, before_bytes,
after_bytes, truncated}` ordered loosening+egress, loosening, other egress,
tightening, neutral, then path. Values are bounded quoted plain text with
control, HTML, direction and non-ASCII lookalike characters ASCII-escaped,
including every element of list values (URLs, prompts, approvers, admins,
AAGUIDs, class paths and protected paths cannot visually disguise their
destination or markup). Every added or removed check emits its per-class
weights (`checks.<id>.class_weights.<class>`), prompt, model ref, LLM settings
and rule type/classes as their own `checks.<id>.class_weights.*`,
`checks.<id>.llm.*` and `checks.<id>.rule.*` paths alongside the compact
add/remove record, and a check gaining or losing an `llm` block emits every
LLM field, so class weights, a prompt or a rule cannot hide behind a new check
or block change.
At most 200 changes and 64 KiB of encoded changes JSON are returned; the
lowest-risk tail is dropped first so loosening is dropped last, `total_changes`
is the pre-limit count and every dropped change is counted in `omitted` by
effect. The diff is computed from the signed base and proposed policies, never
the latest policy, so an applied proposal shows the same diff forever.
The response `action` is the
exact signed action object (`ProposalAction` in `api/openapi.yaml`, a
discriminated union on `action`): `{action, org, base_policy_hash, applies_at,
nonce, expires}` plus the action type fields (`policy_hash` for
`policy.change`, `github_login` + `roles` and optional `first_key: true` for
`person.add`, `person_id` for `key.enroll`, `credential_id` for `key.revoke`).
`first_key` is server-set only when a `person.add` is created against a base
policy with `governance.person_add_rounds` omitted or 1; it is not a request
field (sending it is `400 invalid_parameter`), strict decode accepts only JSON
true on `person.add`, and a `first_key` under a two-round base policy fails
closed `chain_invalid`. Absent is always valid: older proposals keep their
exact bytes and digest and never gain invite rights. Its schema mirrors
`engine.ProposalAction` and `facts.ValidateProposalAction`: 64-lowercase-hex
hashes, canonical base64url nonce, `int64` timestamps in `1..9007199254740991`,
sorted unique non-empty roles for `person.add`, and precise id/credential
patterns. It never carries `type` or `policy`; the full policy is stored in
the `proposal.created` fact for `policy.change`.
`Approval = {person_id, credential_id, signed_at, seq}` where
`signed_at` is the `proposal.approved` event time and `seq` its event seq;
`QuorumState = {required_people, approved_people, satisfied}` counts distinct
approved people (two keys of one person count once). Facts and projections are
specified in [`proposal-events.md`](proposal-events.md).

- `POST /v1/proposals` (`createProposal`, propose) — body
  `CreateProposalRequest = {action: ProposalActionRequest}` only (strict JSON, max
  1 MiB; unknown, duplicate, trailing or server fields such as `org`,
  `base_policy_hash`, `applies_at`, `nonce`, `expires`, `policy_hash` or
  `digest` are `400 invalid_parameter`). Server validates the action:
  `policy.change` requires a valid policy whose hash differs from the current
  policy (`409 invalid_state` if unchanged); `person.add` requires a valid
  GitHub login and sorted unique `admin|member` roles and sets `first_key: true`
  when the base policy uses one round (`409 conflict` if the login is already
  linked or approved for someone waiting to link, ignoring case); `key.enroll` requires an existing person (`404`);
  `key.revoke` requires an existing, non-revoked credential (`404`/`409
  invalid_state`). The server computes org, base policy hash, `applies_at`,
  `expires_at` (24h policy lifetime), nonce (32 random bytes canonical
  base64url), digest, defensive plain-text `display` and `approve_url`.
  An open proposal (pending/approved) for the same action and base policy is
  returned `200` without a new event; same-action open rows whose base policy is
  out of date, or that expired before they had their approvals, are superseded
  (`stale_base`/`precondition`) and a new proposal is created `201`. An approved
  one waiting for `applies_at` never expires. A rejected proposal is closed, so
  it does not block a new one for the same action. An optional
  `Idempotency-Key` (1..128 bytes) is stored on
  `proposal.created`: the same key with the same action returns the existing
  proposal `200`, also when that one is closed (applied, superseded, expired or
  rejected), so a client that wants a new one sends a new key; the same key with a
  different action is `409 conflict`.
  `propose` bearer or session accepted; bearer cannot approve. A stored fact
  or projection that fails verification is `500 chain_invalid` / `internal`.
- `GET /v1/proposals` (`listProposals`, read) — query `limit` 1–100 (default
  50), opaque canonical base64url `proposals.v1.<created_seq>` `cursor`
  (malformed is `400 invalid_cursor`), and `status` filter including derived
  `expired`; returns `ProposalList = {items:[ProposalSummary],
  next_cursor|null}`, newest first. Every listed row is verified and any bad
  row is `500 chain_invalid`.
- `GET /v1/proposals/{proposal_id}` (`getProposal`, read) — returns `Proposal`;
  unknown or other-org ids are `404 not_found`, malformed ids
  `400 invalid_parameter`. `status` is the first of these that
  fits: `applied`, `rejected` or `superseded` (its closing event), `superseded`
  (base policy hash is not the latest), `approved` (quorum met), `expired`
  (`now > expires_at` on the policy clock), `pending`. `Proposal.status` in
  [`api/openapi.yaml`](../../api/openapi.yaml) says what each value means and
  when it can change back; `ProposalSummary` uses the same rule.
  `display` is recomputed from the stored action as defensive plain
  text (quoted, control characters escaped, `<`/`>`/`&` escaped, capped,
  UTF-8); digest is recomputed from the stored action.
- `GET /v1/proposals/{proposal_id}/policy` (`getProposalPolicy`, read) —
  returns the verified full `{base_policy_hash, policy_hash, base:
  PolicyDocument, proposed: PolicyDocument}` tied to a `policy.change`
  proposal, for the approval screen's full prompt and shortened-value text
  and for #200. It loads and verifies the proposal facts in one repeatable
  read-only transaction, compares both documents with the signed
  `base_policy_hash`/`policy_hash` (never the latest policy), and fails
  closed `500 chain_invalid` on any tampered or mismatched fact. Only
  `policy.change` has a proposed policy: other actions, unknown ids and
  other-org ids are `404 not_found`; malformed ids are `400`, missing or
  revoked credentials follow the shared gate (`401`/`403`). Responses are
  `Cache-Control: no-store`. The UI approval screen at `/proposals/{id}`
  shows the gate's change records grouped by risk, every other value that differs
  between the two documents, and old and new full prompts or shortened values from this
  operation (derived `checks.<id>.rule.protected_paths` values are resolved from the
  rule's classes and `class_paths`; rule changes, omitted changes and values that resolve
  on neither side show both full policies; values with hidden or direction-changing
  characters carry a warning). Approve is never disabled because a change is
  risky: it is disabled while the diff or these two documents have not loaded or
  do not match the signed hashes, with a Retry button, when the action has something the page
  doesn't know, after a read that would sign something else, while a signature is on its
  way, and after a lost answer until the next read. The `/policy` proposals table
  adds an Effect column,
  and `formatChangeDelay(undefined)` stays "Default (0s / no delay)".
- `POST /v1/proposals/{proposal_id}/approve` (`approveProposal`, session +
  fresh assertion) — body `AssertionApprovalRequest` only (strict JSON,
  canonical base64url; malformed is `400 invalid_parameter`); session cookie
  and exact `Origin` required. The session credential must equal the
  assertion credential. The fresh WebAuthn assertion is verified over the
  server-computed digest against the credential's verified facts and recorded
  through `keys.VerifyAndRecordAssertion` with purpose `proposal`, action =
  proposal id and nonce = proposal nonce. The approver must be an effective
  admin of the base policy; the person who started the proposal counts like
  any other effective admin towards `governance.admin_quorum`, and a
  bearer-created proposal has no starter. `release.allow_initiators` affects
  releases only. Synced passkeys, AAGUID allowlist, `usable_after`, revoked
  credentials and failed assertions are refused `403 forbidden` with rollback
  (a revoked session credential is `401 unauthenticated`). A counter regression is recorded as
  `credential.counter_regression` and refused `403` without changing the
  counter, inserting a nonce or recording an approval. A stale base policy
  hash is `409 invalid_state` before recording anything. Replaying a used
  `(credential_id, nonce)` is `409 conflict` before verification. A closed,
  expired or already-approved proposal is `409 invalid_state`; unknown or
  other-org is `404 not_found`. Quorum is the base policy's admin quorum
  (distinct people; two keys of one person count once). One valid approval
  appends `credential.asserted` + `proposal.approved` atomically; when quorum
  is met and `now >= applies_at`, the effect events (`policy.version`,
  `person.added`, `credential.revoked`, or none for `key.enroll`), plus
  `proposal.applied` and supersedes for a new policy, commit in the same
  transaction. A `person.add` apply precondition (duplicate linked/waiting
  login ignoring case) supersedes with `precondition`. If an apply precondition fails (for example a stored proposal
  with an unresolvable governance admin) it is superseded with `precondition`
  instead of failing; reinstalling a historical policy hash (A -> B -> A) is
  applied normally. Otherwise the
  proposal stays `approved` until the periodic `proposals.sweep` job (serve,
  every minute, unique by args) applies it at `applies_at`; each swept
  proposal is isolated in a savepoint so one failing row never starves later
  rows or orgs. The optional `Idempotency-Key` header is validated (1..128
  bytes) but approvals are not replayed: nonce replay is `409 conflict`.
  Returns the updated `Proposal`.

### Rejecting a proposal

Both operations are backed (#438), need a session and an exact `Origin`, and
return `Cache-Control: no-store`. An `Idempotency-Key` is only checked for its
format. There is no MCP tool for them.

- `POST /v1/proposals/{proposal_id}/reject/begin` (`beginRejectProposal`, no
  body) — returns `200 {action, display, expires_at, options:
  WebAuthnRequestOptions}` and writes nothing. `RejectAction` mirrors
  `engine.RejectAction`: `action` (`proposal.reject`), `org`, `proposal_id`,
  `proposal_digest`, `nonce`, `expires`. `display` is that action in words,
  followed by the change it rejects. `options.challenge` is the action's digest and
  `options.allow_credential_ids` the caller's keys that may sign. It lasts 5
  minutes and replaces a reject begun earlier in this session.
- `POST /v1/proposals/{proposal_id}/reject/finish` (`finishRejectProposal`,
  `{assertion}`) — returns `200 Proposal` with `status: rejected` and
  `rejection`. Everything begin checked is checked again. In one transaction it
  appends one `credential.asserted` (purpose `reject`, action the proposal id) and
  one [`proposal.rejected`](proposal-events.md#proposalrejected), or keeps nothing.
  The one exception is a counter regression, which is recorded and is `403
  forbidden`. The first well-formed attempt uses up the begun reject, right or
  wrong.

One person's reject is enough, whatever `admin_quorum` says, also when they
suggested or approved the proposal. `expires_at` ends this for a pending proposal
but not for an approved one. The table lists every refusal, so there may be nobody
who can reject a proposal: the only admin can't reject a change that revokes their
own key.

| Answer | When |
| --- | --- |
| `403 forbidden` | not an admin of the base policy, no key it accepts, or a wrong key or signature |
| `403 forbidden`, "nobody can reject that for themselves" | the proposal revokes one of the caller's own keys or takes them off the admin list, whichever key they use |
| `404 not_found` | no such proposal in this org |
| `409 invalid_state` | applied, superseded, rejected, expired, or based on an old policy |
| `409 invalid_state`, "Every key you could reject with was still waiting" | the only accepted keys are still waiting |
| `409 invalid_state`, "Start again." | finish without a begun reject for this proposal in this session: it ran out, was used or replaced, or was lost in a restart |
| `500 chain_invalid` | the proposal or a key can't be verified |

## Read endpoints

Mapping: the token's org id is the GitHub owner, and `decisions.repo` /
`pr.snapshot.repo` hold the bare repository name. Path parameters are
validated by the handlers/service: owner `^[A-Za-z0-9-]{1,39}$`, repo
`^[A-Za-z0-9._-]{1,100}$`, number int64 >= 1, decision id
`^[0-9a-f]{64}$`; anything else is `400 invalid_parameter`. `{repo}` is
matched case-insensitively. These endpoints are read-only projections plus
verified facts from `internal/facts`; there are no new tables, events or write
paths.

### `GET /v1/prs` (`listPRs`)

- Lists one item per `(repo, PR)` that has at least one decision and shows one
  decision for it, selected as described below. A PR's **latest** decision is the
  one with the greatest effective order: the later of
  `opened_seq` and the newest `policy.version` seq for the decision's policy
  hash, then `opened_seq` newest first. Pages are ordered by the
  shown decision's `opened_seq` newest first (the cursor is its
  `opened_seq`). Reinstalling a historical policy hash (A -> B -> A)
  therefore makes the existing decision under that hash the latest one
  again. PRs with a
  snapshot but no decision yet are not listed; they still resolve on the
  detail endpoint. GitHub's open/closed state is not recorded by ingest, so it
  is not exposed. The UI `/prs` screen lists these items newest first with
  cursor Load more and links to `/prs/{owner}/{repo}/{number}`, and states
  that the list has no open/closed state and omits PRs without decisions.
- Query parameters: `limit` 1–100 (default 50), opaque `cursor`, `repo` (bare
  name, case-insensitive), `status`
  (`deciding|held|pending|approved|needs_release`). `held` and `pending` are
  the recorded outcome, which a release never changes, so they include
  released PRs. A denied PR keeps the outcome its checks gave it, so `approved`
  can include one: read `deny_state`. `needs_release` is every PR whose shown
  decision is recorded with `passes` false: held, pending or denied. A new deny
  is in `deny_state` at once and in this filter when `decision.combine` has
  recorded it, a moment later. The filter runs before the page
  limit, so pages are full and a PR released between two pages only drops
  out; the cursor is a position, so nothing is skipped or repeated. A closed
  PR stays in `needs_release`, because the gate does not record closing.
- Body: `{"items":[PRSummary], "next_cursor": string|null}` with
  `PRSummary = {owner, repo, number, title|null, passes|null, decision:
  DecisionSummary, outdated_by: "pull_request"|"rules"|null, decided_in_pr:
  int|null, released_by: string[]|null, denied_by: {people:[string], needed:int, reason:string|null}|null}`
  and
  `DecisionSummary = {decision_id, head_sha, base_sha, base_ref, policy_hash,
  class, status, complete, valid, opened_seq, recorded_seq|null,
  verdicts:[{check, kind}], deny_state}`. `status` is `deciding` while
  `outcome` is NULL, otherwise the outcome of the decision's latest
  `decision.recorded`. `DecisionSummary.status` in
  [`api/openapi.yaml`](../../api/openapi.yaml) says what each value means;
  `Decision` uses the same rule.
- One decision is selected per `(repo, pr)`
  across all its base branches: the PR's own one for the head, base and base ref
  of its latest snapshot, else the latest in the effective order above, which
  also decides between several. A PR that went back to a commit it had before gets
  no new decision, so its row is that commit's. The filters and the cursor use
  the selected decision, and `base_ref` is
  the decision key's base branch.
- `complete`, here, in `getPR` and in `getDecision`, is true once every check in the
  decision's policy has a verdict, also when the last one came after the result was
  recorded. No release can start before that. It is false while nothing is recorded or
  when `valid` is false. A verified `decision.recorded` fact that says `complete` settles
  it, and the policy and the verdicts aren't read again for it. For a valid one that
  says `complete: false`, it comes from the verified policy and `verdict.recorded`
  facts, and the answer is `chain_invalid` when those are missing or don't match the
  decision and its `verdicts` rows.
- `outdated_by` uses the same comparison as `getPR`'s `current`: the latest
  verified snapshot differs in head, base or base ref means `pull_request`
  (which wins), else a different latest policy hash means `rules`, else null.
  `getPR` still takes the latest decision, so the two can differ after a PR went
  back to an earlier commit.
- `decided_in_pr` is set only on an outdated row, when the decision for its latest
  snapshot and the latest rules was opened for another PR of the repo, which had
  the same head, base and base ref then. That PR may have moved on since, so its
  own row can be about another version: don't read this PR's result from it. That
  decision is fixed, so this PR gets no checks of its own, and the other fields of
  the row are about its own older decision, whether that one was held, passed,
  released or denied.
  `released_by` is the sorted distinct people of the counted releases of the
  decision that passes because of a release or of the overruling judgement;
  it is null when the decision was not released or a deny stops it.
  `denied_by` is the verified denies on the latest decision's commit: sorted
  distinct person ids, the lowest number needed to stop it, and the reason
  only when there is exactly one deny (untrusted text, rendered as text only);
  null when `deny_state` is `none`. One page reads the policy once and only
  verifies the denies once; rows never read findings, diff or content.
- `title` is the title in the PR's latest recorded input, the same source as
  `getPRContent`: **untrusted text written by the PR author**, to be rendered
  as text only. Invalid UTF-8 becomes U+FFFD and it is capped at 1 KiB on a
  character boundary. It is null only when the PR has no `pr.input`. The list
  never reads the diff.
- `deny_state` is `none`, `below` (fewer people denied the commit than needed),
  `stops` (denied) or `overruled` (a counted release overrules the denies),
  judged from the log at the time of the read.
- `passes` comes from the verified `decision.recorded` fact and is null while
  deciding. Unless `deny_state` is `stops`, a held or pending decision with
  `passes: true` was released.
  Just after an approval it stays false until `decision.combine` records the
  release.
- Verification: every returned row must match its verified
  `decision.recorded` fact, and every title's `pr.input`, manifest blob and
  text blob must verify. Anything missing, altered or mismatched is
  `500 chain_invalid` with no partial page, never a null title. Limit: a row
  that a `status` filter excludes is not checked by that read, so tampering
  could hide a PR from a filtered list, but never release one; `mc audit
  verify` finds it.
- `x-mc-error-codes`: `unauthenticated`, `insufficient_scope`,
  `invalid_parameter`, `invalid_cursor`, `chain_invalid`, `internal`.
- **Cursor format:** opaque `base64url_nopad("prs.v1." + <decimal opened_seq>)`.
  Keyset: `opened_seq < cursor`. Strict parse requires canonical base64url,
  exact prefix, decimal with no leading zeros, and range 1..2^63-1; anything
  else is `400 invalid_cursor`. It is not MACed because a forged cursor can
  only move within the caller's own org. `next_cursor` is null on the last
  page. A PR that gets a new decision during traversal moves to the front of
  the list.

### `GET /v1/prs/{owner}/{repo}/{number}` (`getPR`)

- `{owner}` must equal the token's org case-insensitively; a mismatch returns
  `404 not_found`, which does not reveal whether another org exists. The repo
  is case-insensitive.
- Body: `{owner, repo, number, snapshot: {seq, head_sha, base_sha, base_ref,
  complete}|null, input: {input_hash, readable, reasons}|null, current: bool,
  decision: Decision|null, denies: DenyView, viewer_deny: ViewerDeny|null,
  history: [DecisionSummary], history_truncated: bool}`.
- `DenyView = {state, needed, people, items:[{deny_id, pr, head_sha, person_id,
  reason, at, overruled}]}`: the verified denies on a commit, oldest first, from
  every PR that has pointed at it. `head_sha` is the commit that the deny was
  signed for. `state` is as `deny_state`, `people` counts distinct
  people and `needed` is how many it takes (0 without denies). `reason` is
  **untrusted text**. The top-level `denies` is for the latest snapshot's commit,
  also when the gate has no decision for it yet; the one in `decision` is for
  that decision's commit. A deny that can't be verified is `500 chain_invalid`,
  never "no deny".
- `ViewerDeny = {state, key_usable_at?}`: whether the signed-in person could deny
  the PR now, by the same checks as `beginDeny`. The two can still differ when the
  gate's record of its sign-in address is missing or damaged, because only
  `beginDeny` reads that. `state` is the first that applies, in the order
  `beginDeny` checks: `not_on_release_list`, `key_waiting`, `key_refused`,
  `already_denied`, `deny_limit`, `no_base_branch`, else `can_deny`.
  `key_usable_at` comes only with `key_waiting`: the earliest `usable_after` of
  their keys that aren't revoked and that the policy accepts. `viewer_deny` is
  null for a bearer token, for a PR without a snapshot and without a policy. It is a
  hint: `beginDeny` and
  `finishDeny` never read it. One of the person's own keys that can't be verified
  is `500 chain_invalid`.
- `snapshot` and `input` come from the latest verified `pr.snapshot` and
  `pr.input`; `decision` is the latest decision (highest effective order:
  later of `opened_seq` and the newest `policy.version` seq for its policy
  hash, then `opened_seq`) with its verified
  `decision.recorded` and `signer.settled` facts. `history` holds the newest
  20 decisions (effective order, newest first) and `history_truncated` is
  true when older ones exist.
- `current` is true only when the latest decision's head/base/base_ref equal
  the latest verified snapshot's and its `policy_hash` equals the latest
  `policy.version`. UI note: the PR detail screen shows the base branch, the
  per-base GitHub check name `merge-checkers/<branch>` and the short base
  commit SHA under it in smaller text, and the release confirmation shows the
  same context plus the signed action's `base_ref`.
- Returns `404 not_found` when the PR has neither a snapshot nor a decision.
  A verified row that fails verification is `500 chain_invalid`.

### `GET /v1/prs/{owner}/{repo}/{number}/content` (`getPRContent`)

- Read operation accepting `read` bearer or session, returning the latest
  verified PR input's review content for the release screen. `{owner}` must
  equal the token's org case-insensitively and `{repo}` is matched
  case-insensitively; malformed parameters are `400 invalid_parameter`, another
  org or an unknown PR is `404 not_found`, and a PR with a snapshot but no
  `pr.input` is also `404 not_found`. Every verification failure is
  `500 chain_invalid` with no partial body; responses are
  `Cache-Control: no-store`.
- Verification: the latest verified `pr.input` names the content-addressed
  manifest blob; the blob is fetched through the content-addressed store with
  digest/size verification and strictly decoded (canonical JCS, exact fields
  and types) by the shared `internal/prinput` decoder, then checked against
  `pr.input` repo/pr/head/base, complete, readable and reasons. The manifest's
  PR-text blob (always marked untrusted) is fetched and strictly decoded into
  `title`/`body`; the diff blob is fetched with digest verification and its
  byte count checked against the manifest (`ok`/`binary`); `too_large` and
  `unavailable` states carry no blob. For the latest decision (whose projection
  row is cross-checked against its verified `decision.opened` fact), every
  verified `run.recorded` fact for that decision is loaded, its check id must
  be one of the decision's checks, and its output blob is fetched with digest
  verification. Missing, mismatched or tampered facts, manifests, blobs or
  projection rows fail closed `500 chain_invalid`.
- Body: `PRContent = {owner, repo, number, input_hash, head, base, title, body,
  title_truncated, body_truncated, diff: {state: ok|binary|too_large|unavailable,
  text, truncated}, runs: [PRContentRun]}` where
  `PRContentRun = {check, run_id, output, truncated, findings:
  [PRContentFinding], findings_truncated, summary?}` and
  `PRContentFinding = {check, kind, side, status, path, normalized, protected,
  line, message}`. All text is untrusted and rendered as text only by the UI.
  Bounds: title and body are each capped at 64 KiB, diff text at 1 MiB (ingest's
  cap), each run output at 64 KiB, and findings at 200 entries, with the
  corresponding `*_truncated` flag; invalid UTF-8 in diff/output is replaced
  with U+FFFD for display. Run output that strictly decodes as a path-rule
  result populates typed `findings`. Otherwise, when the output strictly
  decodes as a canonical `llm-run-output-v1` record with a verdict and an
  outcome equal to the recorded run outcome, its verdict findings populate
  `findings` with `check` set to the run check, `kind: "model"`, `path`,
  `line` and `message` set and the other strings empty, and its summary, if it
  has one, becomes `summary` (at most 1,024 bytes). Any other output,
  outcome mismatch, malformed record or oversized output keeps the raw
  `output` text with an empty findings list and no `summary` and still returns
  200; findings
  are capped at 200 per run with `findings_truncated`. `explainHold` with
  `detail=true` remains path-rule only. `summary` is an AI check's explanation of
  the change: untrusted text the PR author can steer, to be shown as plain text
  and never linkified. It is omitted, never null or empty, when there is none,
  and the response doesn't say why; `getPR` has the run's `error`. After a new
  push and before its decision, `runs` are still the latest decision's, so a
  client matches them by `run_id`. `runs` is empty when the PR has no decision yet. No new tables,
  events or migrations are added; `httpapi.Options.Blobs` defaults to `pgblob`
  over the server pool and `mc serve` passes its existing blob store.
- `x-mc-error-codes`: `unauthenticated`, `insufficient_scope`,
  `invalid_parameter`, `not_found`, `chain_invalid`, `internal`.

### `GET /v1/decisions/{decision_id}` (`getDecision`)

- A decision in another org returns `404 not_found`.
- `Decision` = `DecisionSummary` fields plus `{repo, number, input_hash,
  snapshot_seq, passes|null, reasons:[{code, subject?, run?}]|null,
  verdicts:[{check, kind, at, seq, run: {run_id, attempts, outcome, error,
  provider, model, output_digest, cost_micros, tokens_in, tokens_out,
  latency_ms}|null}], settlement: {conclusion, check_run_id, seq}|null,
  denies: DenyView}`, without `deny_state`.
- `passes` and `reasons` come from the verified `decision.recorded` fact at
  `recorded_seq`; they are null for a deciding decision. `settlement` comes
  from the latest verified `signer.settled` fact; its `seq` is that event's
  sequence. Verdicts join `runs` on `run_id` (null when there is no matching
  run row). A row that fails verification is `500 chain_invalid`.

### `GET /v1/prs/{owner}/{repo}/{number}/explain` (`explainHold`)

- Read operation accepting `read` bearer or session, returning the derived
  `ExplainHold` body. `{owner}` must equal the token's org
  case-insensitively and `{repo}` is case-insensitive; malformed path
  parameters are `400 invalid_parameter`, another org or a PR with no
  decision is `404 not_found`, and every verification failure is
  `500 chain_invalid` with no partial body. Responses are
  `Cache-Control: no-store`.
- Body:
  `{repo, number, decision_id, outcome: deciding|held|pending|approved, held,
  passes, reasons:[{check_id, verdict: pass|deny|grey|error, weight}],
  pending_checks:[string], requires_person, release:{allowed,
  required_approvals, initiator_rule: initiators_allowed|initiators_excluded,
  approve_url?}, denies: DenyView, viewer?, summary}`. With `detail=true` the response also carries
  `findings:[PRContentFinding]` and `findings_truncated` (the verified latest
  decision's decoded path-rule findings, capped at 200); without detail both
  fields are omitted.
- Facts: the latest decision row is cross-checked against its verified
  `decision.opened` fact and decision id; the decision's policy is loaded by
  hash and the snapshot at its `snapshot_seq`; verified `verdict.recorded` and
  `release.recorded` facts are recomputed through `changeclass` and
  `engine.Decide`. A recorded decision must match a recomputation from the
  snapshot, verdicts and releases the log held when it was recorded; any
  difference is `chain_invalid`. What `decision.combine` would record now is
  computed by the function combine itself uses (`release.DecideLatest`), from
  the latest policy, snapshot, verdicts and releases; it decides whether the
  decision is current and can be released. `reasons` lists each present policy check's effective
  verdict and class weight; `pending_checks` lists checks with no verdict.
  `requires_person` is true when the decision is recorded, valid, complete,
  releasable and not passing; `release.allowed` additionally requires the
  decision to be current (latest policy hash and snapshot head/base/base_ref
  match) and still releasable and not passing on the latest snapshot, so a
  stale or retargeted decision cannot be released. `approve_url` is the
  sanitized `/release-requests/{id}` path only when `release.allowed` is true
  and an open release request exists for the decision. While the decision is
  `deciding`, `passes` is true only if combine would record a pass now. `summary` is static text built from outcome,
  weights/thresholds, the release rule and counts, plus verified release facts
  (person id(s) and signing time) when the decision was released; it never
  echoes untrusted PR titles/bodies, prompts, deny reasons or event prose. A
  decision that denies stop keeps its `outcome`, reports `passes: false`, and has
  a `summary` starting `Denied:` that says whether it can be released now. A
  release that overruled a deny says so in its `Released:` summary. Both are
  true as soon as the deny or the last approval is in the log. A released
  held/pending decision keeps its held/pending `outcome`, reports `passes:
  true`, `requires_person: false`, `release.allowed: false` and a `summary`
  starting `Released:`. Once `decision.recorded` passes, that holds after the
  release request expires, when a newer policy makes the decision stale and
  when a later snapshot changes who worked on the PR: the recorded release is
  verified as of its newest `release.recorded` time. Between the last approval
  and `decision.combine`, it holds only while combine would record the pass.
  If the policy or snapshot changes first so that the approval no longer
  counts, or the request expires first, the PR gets the normal held or stale
  view instead.
- `viewer` tells a signed-in person whether they could sign a release now. It
  is a hint: `approveReleaseRequest` runs the same checks through the same
  code and still decides. It is **omitted, never null**, for bearer tokens
  (so also over MCP), when `release.allowed` is false, and when approval
  would refuse for a reason not in the table. It always answers for the
  session's own person, considers all of their unrevoked keys, and never
  reports a refusal caused by someone else. The first match wins:

  | `viewer` | When | Approving |
  | --- | --- | --- |
  | `already_signed` | they have a verified approval on the current open request | same key `409 conflict`; another of their keys `200`, but they still count once, or `403` if approval now refuses them, for example because they have since counted as having worked on the PR |
  | `authors_unknown` | the policy excludes people who worked on the PR and the gate cannot list them all | `403` for everyone |
  | `not_on_release_list` | they are not in `release.approvers` | `403` |
  | `worked_on_pr` | they worked on the PR and the policy excludes that | `403` |
  | `can_sign` | at least one of their keys would be accepted | `200` with that key |
  | `key_waiting` | no key works yet and at least one only has to wait for `usable_after` | `403` until then |
  | `key_type_refused` | the policy refuses every key they have (synced passkey or authenticator model) | `403` |
- `x-mc-error-codes`: `unauthenticated`, `insufficient_scope`,
  `invalid_parameter`, `not_found`, `chain_invalid`, `internal`.

### `GET /v1/doctor` (`runDoctor`)

- Read operation accepting `read` bearer or session. The org comes from the
  principal. Query parameters are strictly validated: only `repo`
  (`OWNER/REPO`, at most once) and `branch` (repeatable, at most 50 unique
  valid branch names) are allowed; unknown keys, duplicate `repo`, empty
  values, duplicate branch values, more than 50 branches, malformed encoding
  and invalid values (including a repo owner other than the principal's org)
  are `400 invalid_parameter`. `repo` and `branch` are optional; without
  `repo` the report is the org-only unknown `MC-D-012`, and without `branch`
  the repository default branch is used.
- Body: the canonical `mc-doctor-report-v1` `DoctorReport`
  `{schema:"mc-doctor-report-v1", findings:[{id, scope, target, severity,
  status, evidence, expected, fix, person_only}]}` from
  `internal/doctor.Run`, using the existing signer doctor-purpose read token
  per repository (never an admin token and no signer purpose/permission
  change). Bounded read gaps report `unknown`, never a false `ok`. Report
  output is bounded: `target`, `evidence`, `expected` and `fix` are
  sanitized and capped at 512 bytes each, at most 353 findings (seven branch
  probes for 50 branches plus the three org/repo probes) are accepted, and the
  serialized report is capped at 1 MiB; a report over any bound fails closed
  `500 internal` with no partial body instead of returning an unbounded
  response. Missing GitHub or signer dependencies fail closed `500 internal`.
  Read-only: no report caching, events or writes.
- `x-mc-error-codes`: `unauthenticated`, `insufficient_scope`,
  `invalid_parameter`, `internal`.

### `GET /v1/policy` (`getPolicy`)

- Read operation accepting `read` bearer or session, with no request
  parameters, returning the org's current verified policy. Responses are
  `Cache-Control: no-store`.
- Body: `PolicyView = {policy: PolicyDocument, policy_hash, policy_seq}`.
  `policy` is the latest verified `policy.version` payload, `policy_hash` is
  its content hash (`^[0-9a-f]{64}$`) and `policy_seq` is that event's
  sequence (int64 `>= 1`). The hash is recomputed from the payload and
  checked against the event subject; the row hash, writer, envelope and
  strict payload are verified inside one `REPEATABLE READ, READ ONLY`
  transaction after the caller's credential is revalidated. The read appends
  no events and no new tables, events or migrations are added;
  `facts.LatestPolicyWithSeq` exposes the seq while `facts.LatestPolicy`
  keeps its existing signature.
- Errors: missing, malformed, unknown, expired or revoked credentials are
  handled by the shared credential gate; an org with no `policy.version` is
  `404 not_found`; any tampered, mismatched or unverified policy fact is
  `500 chain_invalid`; other failures are `500 internal`.
- `x-mc-error-codes`: `unauthenticated`, `insufficient_scope`, `not_found`,
  `chain_invalid`, `internal`.
- The UI `/policy` read view shows all sections, policy hash/seq and the
  existing proposals list (linking to `/proposals/{proposal_id}`); prompts
  and base URLs are rendered as plain text only. Its Edit link opens the
  protected `/policy/edit` structured editor (#125 PR 2), which covers the
  full policy document (checks with rule/LLM prompt and model refs, weights
  and class weights, optional rule type/covered classes preserved across
  unrelated edits; model endpoints with `key_name` only and never a key
  value; thresholds; class paths; gated repos; governance with raw person ids
  sorted/de-duplicated, omitted-vs-explicit-0 fields and approval rounds to
  add someone (1 default or 2, round-tripped so an unrelated edit keeps 2);
  release rules with
  raw approver person ids, allow flags, optional/nullable aaguids and optional
  request TTL). Client-side validation mirrors `engine.ValidatePolicy` and the
  `checks.ValidateNewPolicy` rule/path-matcher traps but the
  server stays authoritative; optional fields are omitted when untouched/empty
  to preserve canonical bytes (`aaguids` null/omitted stays null, `[]` stays
  `[]`). The `/policy` and `/posture` screens display approval rounds to add
  someone alongside the other governance fields. Before submitting, the editor re-reads `getPolicy` and stops with a
  reload prompt if `policy_hash`/`policy_seq` changed instead of proposing
  against a newer base. It sends only
  `POST /v1/proposals` `{action: {type: "policy.change", policy}}` (no direct
  mutation, no person.add/key UI, existing approval flow unchanged), treats
  both `201` and `200` as success, navigates only to the sanitized same-origin
  `approve_url` (`/proposals/{proposal_id}` fallback), and maps 401 to the
  session gate, 403 refusal, 404 not-found, 409 `invalid_state`/`conflict` to a
  reload prompt without overwriting edits, 400/422 server rejection and
  500/network failures without leaking secrets. The operation count at that PR
  was 24 operations / 24 backed / 0 stubs; it is now 26 operations / 26
  backed / 0 stubs after #164 added `explainHold` and `runDoctor`, and it is
  now 37 operations / 37 backed / 0 stubs after #195 PR2 added
  `getProposalPolicy`, #259 V6a added `getSetupStatus` and
  `inspectEnrollInvite`, #201 PR 2 added `listPeople`, #359 added
  `beginAddKey`, `confirmAddKey` and `finishAddKey`, #386 added `beginDeny`
  and `finishDeny`, and #438 added `beginRejectProposal` and
  `finishRejectProposal`.
- The UI `/posture` view reads `getPolicy` for policy-derived posture
  (gated repositories, checks and model/vendor mapping, thresholds, class
  paths, raw release/governance values, sorted model cards) and `runDoctor`
  per connected repo for the "Does GitHub enforce the gate?" cards (default
  branch only; first 10 repos at most two at a time, the rest on demand),
  listing branches other than the default, the event-log mirror, deploy keys,
  other Apps with write access, org owners and where models run under "What
  this page doesn't check" (host doctor findings and jurisdiction facts
  remain follow-up #127); it adds no API change.

### Index and queries

Additive migration `00014_decisions_pr_index.sql` adds
`decisions(org_id, repo, pr, opened_seq DESC)` for latest-decision-per-PR and
PR history lookups; migration `00017_release_requests.sql` adds the rebuildable
`release_requests` projection and the transient `api_idempotency` table.
Queries are in `db/queries/flow.sql`, `db/queries/api_tokens.sql`,
`db/queries/events.sql` and `db/queries/releases.sql`.
