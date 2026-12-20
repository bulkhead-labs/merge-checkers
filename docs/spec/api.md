# REST API specification

The REST API is served under `/v1`, defined first in `api/openapi.yaml`.
This document covers the built slice (#23): the design-named
`GET /v1/events?after=<seq>` SSE stream and its scoped bearer authentication.
Token issuance UX and the PR/decision read endpoints are follow-up #36.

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
- Until #36 decides first-token issuance, tokens are issued only by the
  test-only `internal/api/apitest` helper, which appends real events through
  the real projector. `cmd/mc` does not link it.

## Scopes

There are exactly two token scopes:

- `read`: read operations, including the event stream.
- `propose`: `read` plus proposing changes. No token can release, approve,
  enroll a key or change a setting.

The per-operation scope table lives in `internal/api` and is checked against
`api/openapi.yaml` and the generated `ServerInterface` by a test. The service
layer (`internal/api.Service`) authorizes every exported method and is the
single door future MCP tools call. The handler and middleware enforce the
same scopes before the stream starts.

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
| `invalid_parameter` | 400 | malformed query or header parameter, including binder errors |
| `invalid_cursor` | 400 | cursor is beyond the org's event head |
| `not_found` | 404 | no such operation |
| `method_not_allowed` | 405 | path exists, method does not (`Allow` set) |
| `not_acceptable` | 406 | `Accept` does not allow `text/event-stream` or `*/*` |
| `too_many_streams` | 503 | concurrent stream cap reached (`Retry-After` set) |
| `internal` | 500 | internal failure |
| `chain_invalid` | terminal SSE error event | a stored row failed hash-chain verification |

`chain_invalid` is sent only as a terminal SSE `event: error`; it is never an
HTTP problem response once the stream has started. If the first batch fails
verification the stream still starts with `200 text/event-stream` and sends
only the terminal error event, never a bad row.

## `GET /v1/events` SSE stream

- Cursors: `after` query (int64, `>= 0`, default `0`) and `Last-Event-ID`
  header (decimal digits, int64). When `Last-Event-ID` is present it wins over
  `after`, as SSE reconnects expect. A malformed or negative value is
  `invalid_parameter`. A cursor greater than the org's head seq is
  `invalid_cursor` (it may come from another log).
- `Accept` must allow `text/event-stream` or `*/*`; otherwise `406
  not_acceptable`.
- At most 64 concurrent streams per process; over the cap is `503
  too_many_streams` with `Retry-After: 1`.
- A successful response is `200`, `Content-Type: text/event-stream`,
  `Cache-Control: no-store`, starting with `retry: 1000`.
- Each event is one message: `id: <seq>` and `data: <EventRecord JSON>` on a
  single line, followed by a blank line. JCS escapes newlines, so a payload
  never spans data lines. The default SSE event name is `message`.
- `EventRecord` carries the decoded envelope (`v`, `org`, `seq`, `at`,
  `type`, `actor`, `subject`, `writer`, `payload`) plus `prev_hash` and
  `hash` in lowercase hex, so a client can re-canonicalize and check the
  chain.
- Every row is checked against the hash chain before it is sent: contiguous
  `seq`, `prev_hash` chaining (the first row chains from row `after`'s hash,
  or the 32-zero-byte genesis when `after` is 0), `hash = sha256(prev_hash ||
  body)`, strict envelope decoding and copied columns matching the body. Any
  failure returns `ErrChainInvalid` and no row from that batch is sent; the
  stream ends with a terminal `event: error` carrying `code: chain_invalid`.
- Wake-up is polling, not `LISTEN/NOTIFY`: the server polls the log (default
  every 1s in production; tests shorten the interval through a `Server`
  option, never an environment variable). Every poll re-checks the token;
  expiry or revocation ends the stream with a terminal `event: error` carrying
  `code: unauthenticated`.
- `: keepalive` comments are sent every 15s while idle. Each write sets a 30s
  deadline through `http.ResponseController`, so a stalled client is dropped.
- Appends serialize on the org's head-row lock, so sequence numbers are dense;
  the stream also checks contiguity and fails closed on any gap or duplicate.
