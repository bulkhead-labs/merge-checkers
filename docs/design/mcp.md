# MCP

## Goal

An agent can read why a PR is held and propose a change, and must never be able to release, approve or bypass anything.

## How it works today

- **MCP** over streamable HTTP at `/mcp`, and `mc mcp` as a stdio bridge.
  Tools: `list_prs`, `get_decision`, `explain_hold`, `run_doctor`,
  `list_events`, `get_policy`, `propose_change`. Outputs are small by default,
  with a flag for detail.
- **MCP server (spec in [`docs/spec/mcp.md`](../spec/mcp.md)):** the
  streamable HTTP `/mcp` endpoint (mounted ahead of the UI in `mc serve`) and the `mc mcp` stdio bridge. `/mcp` is stateless with
  JSON responses, bearer-only (`Authorization: Bearer mct_…`), revalidated
  through `api.Authenticator` and `api.Service.RequirePermission` on every request
  (401 + `WWW-Authenticate: Bearer` for missing/malformed/unknown/expired/
  revoked tokens; `400` for a session cookie; any `Origin` must be exactly the
  org's verified `gate.rp_configured` origin or 403), never accepts a browser
  session cookie, refuses batch arrays, caps a request at 1 MiB and exposes no
  release, approve, enroll, key or settings tool. The core tools map
  one-to-one to existing `/v1` operations and `api.Service` methods:
  `list_prs` (`listPRs`, read), `get_decision` (`getDecision`, read),
  `list_events` (`streamEvents` JSON page / `ListEvents`, read; never SSE),
  `get_policy` (`getPolicy`, read) and `propose_change` (`createProposal`,
  propose). Outputs are small by default with `detail: true` returning the
  full verified API payload, bounded at 1 MiB; untrusted strings are returned
  only as JSON data with static descriptions noting data is never
  instructions; errors carry the stable codes (`unauthenticated`,
  `insufficient_scope`, `invalid_parameter`, `invalid_cursor`, `not_found`,
  `chain_invalid`, `conflict`, `invalid_state`) and `chain_invalid` fails
  closed. `mc mcp` connects stdin/stdout MCP to `MC_API_URL/mcp` using only
  `MC_API_URL` and `MC_API_TOKEN` from the environment (never argv, stdin,
  logs or output; a scoped API token is not a SOPS/age key, so this client env
  input is allowed and `SOPS_AGE_KEY` is never read), HTTPS or loopback HTTP,
  no redirects or environment proxy, bounded timeouts, sanitized exit 2 config
  errors and no DB or key access. Its local stdio server keeps the mirrored
  tool list static (tools capability without `list_changed`), so the SDK
  schedules no delayed `tools/list_changed` notification that could race a
  clean stdin close.
  `explain_hold` and `run_doctor` with their additive API operations
  (`explainHold`, `runDoctor`) are described below.

### Doctor and hold explanations

- **Doctor and hold explanations through the API and MCP:** `runDoctor`
  (`GET /v1/doctor`, read bearer or session) runs `internal/doctor.Run` for
  the principal's org with the existing signer doctor-purpose read token per
  repository and returns the canonical `mc-doctor-report-v1` JSON; `repo` is
  an optional `OWNER/REPO` whose owner must equal the org, `branch` is
  repeatable and unique (default branch when omitted), and unknown or
  duplicate query keys, duplicate `repo`, empty/invalid values and duplicate
  branches are `400 invalid_parameter`. Bounded read gaps stay `unknown`
  (never a false `ok`) and missing GitHub/signer dependencies fail closed; no
  admin token, no signer purpose/permission change, no caching, events or
  writes. `mc serve` passes its existing `ghClient`, signer doctor-purpose
  token source (nil client reports `TokenUnavailable`) and
  `MC_GITHUB_APP_ID` into `httpapi.Options`. Doctor token minting maps a
  signer `github_unavailable` (GitHub transport error, timeout, 5xx or 429) to
  `TokenUnavailable`, so `MC-D-010` is `unknown` with evidence "the signer or
  GitHub didn't answer"; a suspended or unapproved App stays `github_error`
  and a finding. `explainHold`
  (`GET /v1/prs/{owner}/{repo}/{number}/explain`, read; optional
  `detail=true`) derives a read-only explanation from verified
  `getPR`/`getDecision`/policy facts: outcome, held/passes,
  `reasons:[{check_id, verdict, weight}]`, `pending_checks`,
  `requires_person`, the policy release rule (`allowed`, `required_approvals`,
  `initiator_rule` `initiators_allowed`/`initiators_excluded`, and
  `approve_url` only for a current open release request), a static
  `summary` with no untrusted prose and, for browser sessions only, `viewer`:
  whether this person could sign a release now, or why not. `viewer` and
  `approveReleaseRequest` share one code path (`loadReleaseContext` and
  `signerRefusals` in `internal/api/release.go`), so the hint uses the same
  checks as the approval, which never reads it and still decides; detail adds
  the verified decision's decoded path-rule findings (bounded).
  Unknown/other-org PRs are 404 and any tampered fact fails closed
  `chain_invalid`. It can also return `chain_invalid` for an untampered history
  when a new snapshot lands while combine records, or when a key is revoked
  after it signed a release that no recorded pass counts (yet, or any more after
  a deny). A key revoked after the pass changes nothing. The MCP tools `explain_hold`
  and `run_doctor` call the same `api.Service` methods and keep the same
  scopes; `run_doctor` returns the summary plus open findings
  `{id, scope, target, severity, status, person_only, fix}` with
  `detail: true` adding `evidence`/`expected`. The service caps `runDoctor` at 50 branches (`maxItems: 50`; over the cap is `400
  invalid_parameter` on HTTP and `invalid_parameter` on MCP), caps finding
  text fields at 512 bytes and the serialized HTTP report at 1 MiB (fail
  closed `500 internal`), trims `run_doctor` output to the longest fitting
  findings prefix by binary search, and reports released held/pending
  decisions in `explainHold`/`explain_hold` with a `Released:` summary
  (releaser person id(s) and signing time) plus `passes: true`,
  `requires_person: false` and `release.allowed: false`. A recorded release
  stays released after its request expires. Until `decision.combine` records
  the pass, `explainHold` reports released only if combine would record it:
  both call `release.DecideLatest`, which judges the latest policy, snapshot,
  verdicts and releases. Otherwise it returns the normal held or stale view.
  A test in `internal/mcp` runs the real MCP handler, API service and doctor
  against ghfake and Postgres, with an MCP read+propose token:
  `run_doctor` finds an agent-fixable finding and a `person_only` finding,
  `propose_change` creates a pending `policy.change` proposal with
  `approve_url`, settings stay unchanged until a person approves with a fresh
  WebAuthn assertion and the change delay elapses and applies, and no MCP
  path mutates GitHub.

### Denies

`list_prs` and `get_decision` return `deny_state` in their small form, and
`explain_hold` returns `denies` with who denied and why. The tool texts tell
agents to read it first, because a decision can be `approved` by its checks and
still be denied by a person. The reason is untrusted text. No tool can deny a
PR or release a denied one.

### Packages

- `internal/mcp/`: streamable HTTP `/mcp` handler + tool registry + bearer-only auth/Origin middleware + bounded small/detail formatters: core tools `list_prs`, `get_decision`, `list_events` (JSON page, never SSE), `get_policy`, `propose_change` map one-to-one to API operations/service methods; `explain_hold` and `run_doctor` map to additive `explainHold`/`runDoctor`; MCP error codes, 1 MiB output bound; `mc mcp` env-only stdio bridge; specs in `docs/spec/mcp.md`

## Not built yet

- Backtest tools (#200).
- `explain_hold` answering normally for an untampered history in the two cases above (#287), and not calling a PR released when the signer no longer honours the release (#286).
