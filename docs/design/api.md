# The HTTP API

## Goal

The API is the product: the UI, the CLI and the MCP server should all be its clients, and agents should be able to do everything except the act that needs a key.

## How it works today

- **REST under `/v1`**, defined by the OpenAPI spec. Errors are problem+json
  with stable codes an agent can act on; the main writes take idempotency keys; the PR
  and proposal lists page by cursor.
- **Live updates:** `GET /v1/events?after=<seq>` streams the event log over
  SSE. The UI reads the head once (`after=0&limit=1`) and opens one
  same-origin `EventSource` at that cursor, refetching its screen on relevant
  event types (never rendering payloads), closing the stream while the tab is
  hidden, retrying a closed stream at 5 s..60 s, and falling back to Refresh
  when updates are off or the log fails its check.
- **Two credentials.** A browser session, created by a WebAuthn sign-in.
  Scoped API tokens for the CLI and agents: `read`, or `read` + `propose`. No
  token can release, approve, enroll a key or change a setting.
- **Two phases for anything that needs keys.** A call creates a proposal or a
  release request and returns the exact text to be signed and an
  `approve_url`. A person opens it, reads, and touches their key. Setup
  is the exception: `mc init`, `mc token` and `mc enforce` work on the host, not
  through the API.
- **One door, tested.** MCP tools call the same service layer as the API
  handlers. A test fails if any tool lacks a matching API operation or skips
  its authorization check.

### Contract

- **Credentials and errors (spec in [`docs/spec/api.md`](../spec/api.md)):** every `/v1` operation declares `bearer` (`mct_`, read/propose) and `session` (cookie
  `__Host-mc_session`: `Secure; HttpOnly; SameSite=Strict; Path=/`, no
  `Domain`, hash at rest; browser writes need exact `Origin` and
  `http.CrossOriginProtection`; cookie and bearer are mutually exclusive), or both; `x-mc-fresh-assertion: true` on
  `approveReleaseRequest`, `approveProposal`, `confirmAddKey`, `finishDeny` and `finishRejectProposal` whose body is only the
  WebAuthn assertion over the server-computed digest; per-operation
  `x-mc-error-codes` over an extended `Problem.code` enum adding `forbidden`,
  `invalid_state`, `conflict` and `not_implemented`; optional
  `Idempotency-Key` on every non-GET operation. Only creating a release
  request, approving a release, creating a proposal and revoking a key replay a
  repeated key. Creating an invite, approving a proposal, the three steps for
  adding a key (`beginAddKey`, `confirmAddKey`, `finishAddKey`), the two for
  denying a PR (`beginDeny`, `finishDeny`) and the two for rejecting a proposal
  (`beginRejectProposal`, `finishRejectProposal`) only check its format, and sign-in, enrollment and session operations ignore it. `internal/api.LookupOperation`
  holds the credential table (no bearer on approve, revoke, enroll, session or
  other privileged operations; bearer reaches only reads and the two propose
  starts), and `Server.Auth` refuses a valid bearer on any operation that does
  not declare bearer with `403 insufficient_scope`. Path-only `405`/`Allow` fallbacks are generated from the same table. Generated Go is `internal/api/apigen/apigen.gen.go` and generated TypeScript is `web/src/api/schema.d.ts`.
- The generated server is not oapi-codegen's strict server, because the event stream needs the raw `ResponseWriter`. OpenAPI 3.1 has no schema for stream items, so the spec names it in `x-mc-sse-data`.
- Tokens are stored as a plain SHA-256. That is enough because a token is 256 random bits.

### Events and tokens

- **Event stream (spec in [`docs/spec/api.md`](../spec/api.md)):** `GET
  /v1/events?after=<seq>` streams verified `EventRecord` messages over SSE;
  `Last-Event-ID` wins over `after`; each message carries `id: <seq>` and one
  `data:` line with the decoded envelope plus `prev_hash`/`hash`; keepalive
  comments every 15s; polling (1s default) instead of `LISTEN/NOTIFY` so the
  event-log trigger is untouched; every poll re-checks the token; expiry or
  revocation ends the stream with a terminal `event: error` (`unauthenticated`),
  and a row failing chain verification ends it with `chain_invalid` and is
  never sent; at most 64 concurrent streams; server shutdown closes every open
  stream at once so it does not wait for them while requests in progress still
  finish. Bearer tokens are `mct_` plus
  base64url of 32 random bytes, strict-parsed before lookup, stored only as
  SHA-256 in `api_tokens`, scoped `read` or `propose` (propose includes read;
  no token can release, approve, enroll or change settings), and bound to one
  org. Errors are problem+json with stable `code` values: `unauthenticated`,
  `insufficient_scope`, `invalid_parameter`, `invalid_cursor`, `not_found`,
  `method_not_allowed`, `not_acceptable`, `too_many_streams`, `internal`,
  `chain_invalid`. Every service method takes a `Principal`; tests check
  per-operation scopes against the spec and generated interface and reflect
  every exported service method.
- **Token commands and JSON reads (spec in [`docs/spec/api.md`](../spec/api.md)):** host-only
  `mc token create|revoke|list` issues, revokes and lists scoped tokens
  through the real event log and `api.TokenProjector`, connecting directly to
  Postgres as `mc_app` and refusing any other role or a password in the DSN;
  the token is printed once on stdout and only its SHA-256 hash is stored
  (actor `host-cli`). There is no token path in OpenAPI, HTTP, MCP or UI;
  `internal/tokenadmin` is imported only by `cmd/mc` and
  `internal/api/apitest` (repotest-checked), and `cmd/mc` still never links
  `apitest`. `GET /v1/prs` (`listPRs`) lists one item per PR with a decision
  using its own decision for the commit and base of its latest snapshot, also after
  it went back to a commit it had before, else its latest decision; newest
  `opened_seq` first, with opaque base64url
  `prs.v1.<opened_seq>` cursor paging and `repo`/`status` filters. Each item
  carries the untrusted `title` from the PR's latest verified input, the
  recorded `passes`, `outdated_by` (`pull_request` when the latest snapshot
  changed head, base or base ref; `rules` when only the policy hash differs;
  null when current), `decided_in_pr` (the other PR that the
  decision an outdated row would wait for was opened for, else null; that PR had the
  same commit and base then and may have moved on since), `released_by` (sorted distinct person ids of the counted
  releases when the decision passes because of one or a release overruled a
  deny; null otherwise or when a deny stops it) and `denied_by` (`people`,
  `needed` and, for one deny, the untrusted `reason`; null when
  `deny_state` is `none`). `status=needs_release` lists recorded PRs that
  don't pass: held, pending or denied ones that nobody has released yet. A
  row or title blob that fails verification, including a release, verdict,
  snapshot or deny that cannot be verified, fails the whole page. A
  release that a recorded pass counted is judged with its key as it was at that
  pass: revoking the key later doesn't fail the page, a key revoked before the pass
  or an altered release does;
  `GET /v1/prs/{owner}/{repo}/{number}` (`getPR`) returns the latest verified
  snapshot/input, the `current` flag, the latest decision and the 20 newest
  decision summaries; `GET /v1/decisions/{decision_id}` (`getDecision`)
  returns the decision with verdict/run joins, verified `passes`/`reasons`
  from `decision.recorded` and verified `settlement` from `signer.settled`.
  `GET /v1/events` keeps SSE as the default and adds a JSON page form when
  `Accept: application/json` is negotiated explicitly (with `limit` 1–500 and
  no stream slot). All four operations are `GET` and require `read`; every
  service method revalidates the token in one `REPEATABLE READ, READ ONLY`
  transaction and fails closed with `500 chain_invalid` on any unverified
  fact. Migration `00014` indexes `decisions(org_id, repo, pr, opened_seq DESC)`.

### Pull requests, decisions and policy

- **Denies:** `getPR`, `getDecision` and `explainHold` return `denies` (state,
  people, number needed, and who denied which commit and why) and every decision summary has
  `deny_state`: `none`, `below`, `stops` or `overruled`. They are read from the
  log on each request, so they are right before `decision.combine` has recorded
  a deny. A decision keeps its `status`, so it can be `approved` and `stops`.
  `internal/api/denies.go` is the one place that works this out. It verifies each
  deny once per list or PR read, judges a decision again only when denies stop
  its commit, and answers `chain_invalid` when a deny, or the row whose commit
  it looks up, can't be verified. It never says "no deny" then.
  A decision that the engine calls invalid, for example because its base branch's
  name is too long for a check name, isn't damage: it can't pass or be released,
  so the denies alone decide its state.
- **Who can deny:** `getPR` returns `viewer_deny`: whether the signed-in person
  could deny the PR now, or the first reason why not. `loadDenyStanding` in
  `internal/api/deny.go` answers both it and `beginDeny`, so the two agree on the
  same facts. It decides nothing: `beginDeny` and `finishDeny` never read it, and
  `finishDeny` makes its own checks under the org lock. Only `beginDeny` reads the
  gate's record of its sign-in address, so it can still fail when that is damaged. `beginDeny` also returns
  `needed`, how many people it takes to stop the PR's latest commit. It isn't
  signed. Most refusals have their own sentence under the shared problem code; the table
  in the spec names the few that keep the general one
  ([`docs/spec/api.md`](../spec/api.md#denying-a-pull-request)).
- **`complete`:** `listPRs`, `getPR` (its history too), and `getDecision` say whether every
  check in the decision's policy has a verdict now. A hold is recorded as soon as
  one check gives it, so its record can be older than the last verdict. A verified
  record that says `complete` settles it. For a valid one that says `complete: false`,
  `internal/api/complete.go` works it out in the same read, from the verified
  policy and verdict facts, and answers `chain_invalid` when they are missing or
  disagree with the decision and its `verdicts` rows. It is false when nothing is recorded or the
  decision isn't valid.
- **Per-base fields and UI:** `DecisionSummary`, `Decision`,
  `PRSnapshotSummary` and `ReleaseAction` carry a required `base_ref`; the
  release display text and signed action include `base_ref`; superseded and
  current checks compare `base_ref`. PR detail (in Technical details) and
  release confirmation show the base branch, the per-base GitHub check name
  `merge-checkers/<branch>` and the short base commit hash under it in smaller
  text; MCP `list_prs`/`get_decision` small outputs include `base_ref`.
- **`getPRContent` (spec in [`docs/spec/api.md`](../spec/api.md)):** `GET
  /v1/prs/{owner}/{repo}/{number}/content` (`getPRContent`, read bearer or
  session) verifies the latest PR input and returns its untrusted title/body
  text, diff state/text and the latest decision's check run output/findings
  inside one `REPEATABLE READ, READ ONLY` transaction after credential
  revalidation. The manifest blob is fetched by `input_hash` with digest/size
  verification and strictly decoded (canonical JCS, exact fields/types) by
  `internal/prinput`, the manifest reader extracted from ingest and reused by
  both ingest and the API; it is checked against `pr.input` repo/pr/head/base,
  complete, readable and reasons. The PR-text blob is fetched with digest
  verification and strictly decoded; the diff blob is fetched and its byte
  count checked against the manifest for `ok`/`binary` (with `too_large` and
  `unavailable` carrying no blob); the latest decision projection row is
  cross-checked with its verified `decision.opened` fact and every verified
  `run.recorded` fact is loaded through the `internal/facts` loader, with
  each check in the decision's checks and each output blob fetched with digest
  verification. Output is bounded (title/body 64 KiB each, diff 1 MiB, run
  output 64 KiB, findings 200 entries) with `*_truncated` flags; invalid UTF-8
  is replaced with U+FFFD for display; path-rule output is strictly decoded
  into typed plain findings and an AI check's `llm-run-output-v1` record is
  decoded into `kind: "model"` findings when its outcome matches the recorded
  verdict (a mismatch, malformed or oversized output keeps an empty list and
  the raw output, never an error). The same record gives `runs[].summary`, the AI
  check's short explanation (at most 1,024 bytes), left out when there is none:
  a rule check, a check that errored, a record without a summary or one that
  doesn't decode. The PR author can steer that text, so it is untrusted: show it
  as plain text and never turn it into links. `explainHold` and the MCP tools
  don't carry it, so an agent never reads "approved" there;
  `explainHold?detail=true` stays path-rule only. Missing
  PR input is `404 not_found`, malformed parameters `400 invalid_parameter`,
  and any missing, mismatched or tampered fact, projection row, manifest or
  blob is `500 chain_invalid`; responses are `Cache-Control: no-store`. Blob
  storage is wired through `api.Options.Blobs`; `httpapi` defaults it to
  `pgblob` over its pool and `mc serve` passes its existing blob store.
- **`getPolicy` (spec in [`docs/spec/api.md`](../spec/api.md)):** the read-only `GET /v1/policy` (`getPolicy`, read bearer or session,
  no request parameters) returns `PolicyView = {policy: PolicyDocument,
  policy_hash, policy_seq}` from the latest verified `policy.version` event.
  `facts.LatestPolicyWithSeq` returns the event seq; `Service.GetPolicy` revalidates
  the principal and loads/verifies the row inside one `REPEATABLE READ, READ
  ONLY` transaction. An org with no policy is `404 not_found`, any
  tampered/mismatched fact is `500 chain_invalid`, other failures `500
  internal`; responses are `Cache-Control: no-store`. `PolicyReleaseRule.aaguids` is nullable (`type: [array, 'null']`) to
  match stored policy JSON that serializes a nil allowlist as `null`.

### Packages

- `internal/api/{apigen,httpapi,apitest}`: generated contract, HTTP/SSE handlers, test-only token helper
- `internal/tokenadmin/`: host-only token create/revoke/list via the event log (cmd/mc + apitest only)

## Not built yet

- An API operation for the enforce plan; today only the `mc enforce` CLI prints it. There is no MCP tool for it in v0.1.
- Backtest operations (#200).
- Correct answers for a release the signer no longer honours (#286), and for `explainHold` on two untampered histories it refuses (#287).
- Operations for roles, tokens tied to people, and the sign-in App (#231).
