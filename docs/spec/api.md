# REST API specification

The REST API is served under `/v1`, defined first in `api/openapi.yaml`
(OpenAPI 3.1) and generated with oapi-codegen v2.9.0. This document covers
the built slice: `streamEvents` (the SSE stream and its JSON page form),
`listPRs`, `getPR`, `getDecision` and scoped bearer authentication. Token
issuance is host-only through `mc token`; there is no HTTP, MCP or UI token
path.

## Credentials

- Every `/v1` request needs `Authorization: Bearer <token>`. Missing,
  malformed, unknown, expired and revoked tokens all get the same `401`
  problem+json response with `WWW-Authenticate: Bearer`.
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

- `read`: all read operations, including the event stream/page and the PR and
  decision endpoints.
- `propose`: `read` plus proposing changes. No token scope can release,
  approve, enroll a key or change a setting. No such write operation exists in
  this slice.

`api.RequiredScope` matches operation templates segment by segment (`{name}`
matches one non-empty segment), so the `Auth` middleware enforces the table
scope before routing. Every operation in `api/openapi.yaml` is `GET` and
requires `read`. No operation or service method name matches release, approve,
enroll, setting, key or token.

The per-operation scope table lives in `internal/api` and is checked against
`api/openapi.yaml` and the generated `ServerInterface` by a test. The service
layer (`internal/api.Service`) is the single door future MCP tools call:
`CheckScope`, `ListEvents`, `ListPRs`, `GetPR` and `GetDecision` each take a
`Principal`, authorize its scope and then revalidate the token inside one
`REPEATABLE READ, READ ONLY` transaction, so a token revoked mid-request is
refused. The handler and middleware enforce the same scopes before any work.

## Errors

Every error is `application/problem+json` following RFC 9457:

```json
{"type":"about:blank","title":"Bad Request","status":400,"code":"invalid_cursor","detail":"..."}
```

`type` is always `about:blank`; `detail` is optional; `code` is a stable
string an agent can act on:

| Code | HTTP status | Meaning |
| --- | --- | --- |
| `unauthenticated` | 401 | missing, malformed, unknown, expired or revoked bearer token |
| `insufficient_scope` | 403 | valid token whose scope does not allow the operation |
| `invalid_parameter` | 400 | malformed query, header or path parameter, including binder errors and bad limits/patterns |
| `invalid_cursor` | 400 | malformed or out-of-range cursor |
| `not_found` | 404 | no such operation or resource (another org's resource is 404) |
| `method_not_allowed` | 405 | path exists, method does not (`Allow: GET` set) |
| `not_acceptable` | 406 | `Accept` allows neither `text/event-stream` nor `application/json` |
| `too_many_streams` | 503 | concurrent stream cap reached (`Retry-After` set) |
| `internal` | 500 | internal failure |
| `chain_invalid` | 500 or terminal SSE error event | a stored event row failed hash-chain verification |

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

- Lists one item per `(repo, PR)` that has at least one decision, using each
  PR's **latest** decision (highest `opened_seq`), newest first. PRs with a
  snapshot but no decision yet are not listed; they still resolve on the
  detail endpoint. GitHub's open/closed state is not recorded by ingest, so it
  is not exposed.
- Query parameters: `limit` 1–100 (default 50), opaque `cursor`, `repo` (bare
  name, case-insensitive), `status` (`deciding|held|pending|approved`).
- Body: `{"items":[PRSummary], "next_cursor": string|null}` with
  `PRSummary = {owner, repo, number, decision: DecisionSummary}` and
  `DecisionSummary = {decision_id, head_sha, base_sha, policy_hash, class,
  status, complete, valid, opened_seq, recorded_seq|null, verdicts:[{check,
  kind}]}`. `status` is `deciding` while `outcome` is NULL, otherwise the
  outcome.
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
- Body: `{owner, repo, number, snapshot: {seq, head_sha, base_sha,
  complete}|null, input: {input_hash, readable, reasons}|null, current: bool,
  decision: Decision|null, history: [DecisionSummary], history_truncated:
  bool}`.
- `snapshot` and `input` come from the latest verified `pr.snapshot` and
  `pr.input`; `decision` is the latest decision with its verified
  `decision.recorded` and `signer.settled` facts. `history` holds the newest
  20 decisions (newest first) and `history_truncated` is true when older ones
  exist.
- `current` is true only when the latest decision's head/base equal the latest
  verified snapshot's and its `policy_hash` equals the latest
  `policy.version`.
- Returns `404 not_found` when the PR has neither a snapshot nor a decision.
  A verified row that fails verification is `500 chain_invalid`.

### `GET /v1/decisions/{decision_id}` (`getDecision`)

- A decision in another org returns `404 not_found`.
- `Decision` = `DecisionSummary` fields plus `{repo, number, input_hash,
  snapshot_seq, passes|null, reasons:[{code, subject?, run?}]|null,
  verdicts:[{check, kind, at, seq, run: {run_id, attempts, outcome, error,
  provider, model, output_digest, cost_micros, tokens_in, tokens_out,
  latency_ms}|null}], settlement: {conclusion, check_run_id, seq}|null}`.
- `passes` and `reasons` come from the verified `decision.recorded` fact at
  `recorded_seq`; they are null for a deciding decision. `settlement` comes
  from the latest verified `signer.settled` fact; its `seq` is that event's
  sequence. Verdicts join `runs` on `run_id` (null when there is no matching
  run row). A row that fails verification is `500 chain_invalid`.

### Index and queries

Additive migration `00014_decisions_pr_index.sql` adds
`decisions(org_id, repo, pr, opened_seq DESC)` for latest-decision-per-PR and
PR history lookups. Queries are in `db/queries/flow.sql`,
`db/queries/api_tokens.sql` and `db/queries/events.sql`.
