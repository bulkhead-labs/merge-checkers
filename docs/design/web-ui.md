# The web UI

## Goal

A person can see why a PR is held and sign for it in the browser, and hostile text from a PR must never become markup or a link.

## How it works today

### Build and serving

The UI uses Node pinned in `.nvmrc` (also in `web/package.json` engines) and
exact-pinned npm dependencies installed with `npm ci --ignore-scripts`. The
pinned `openapi-typescript` dev dependency generates `web/src/api/schema.d.ts`
from `api/openapi.yaml` (`make web-api-gen`); the generated file is committed
and `make web-check` (part of `make check`) regenerates to a temp file and
`cmp`s it against the committed copy, then runs `tsc --noEmit` and Vitest unit
tests. `make web-deps` installs the packages, `make web` builds Vite and copies
`index.html` and hashed `assets/` into `internal/webui/assets/` while keeping
the committed `placeholder.txt`; those copies are gitignored. `make build`
depends on `web`, while `go build`, `go vet`, `go test` and a clean checkout
need no npm or Node: `internal/webui` embeds the placeholder, reports
`ui_not_built` until the real build is present, and serves CSP
`default-src 'self'; frame-ancestors 'none'` plus `X-Content-Type-Options:
nosniff` and `Referrer-Policy: no-referrer` on every UI response.

- **Serving:** `httpapi.Server.Handler` keeps `/v1/` on the existing
  bearer-auth API mux and sends every other non-webhook path to
  `internal/webui`, which serves the embedded SPA from the `go:embed`
  directory (static assets, index, and SPA fallback for extension-less client
  routes; traversal, directory listings and unknown assets are refused). When
  the real `index.html` is absent (a clean checkout embeds only the committed
  placeholder) it returns an RFC 9457 `application/problem+json` with stable
  code `ui_not_built` and status 503, `Cache-Control: no-store`, no HTML; this
  is a UI response, not a `/v1` operation, so it does not widen the OpenAPI
  error-code enum. Every UI response carries
  `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`,
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`; `/v1`
  responses keep their existing behavior. `mc serve` keeps `/webhooks/github`
  ahead of the UI fallback in its root mux, and `httpapi.Options.UIFS` lets
  tests inject a deterministic filesystem.

### Look and shell

The UI adds no router, state library, UI kit or npm dependency.
`web/src/styles.css` imports small files under `web/src/styles/`: `tokens.css` carries the Bulkhead
Brand Board colours as CSS variables for light and dark `prefers-color-scheme`
(background/surface, text/muted, accent, accent-ink, accent-text, good,
warning, bad, divider, input-border, plus the mockup's `sunken` and `hover`
fills and 9%/12% chip tint), the 120 ms control and 200 ms panel motion tokens
with `cubic-bezier(.2,.7,.2,1)` and zero durations under
`prefers-reduced-motion`, 4–8 px radii, and a 208 px rail width; primary
buttons use dark `accent-ink` text on the accent because white on the accent
fails contrast, focus outlines use `accent-text` (about 5.1:1 on the light
background), and disabled controls use muted text on a `sunken` fill rather
than transparency. Panels are flat with 1 px dividers and no card shadows,
status chips are tinted square icon + word + colour badges, labels and the
wordmark stay mixed case, Big Shoulders Display appears only on page titles
(weight 700), and Big Shoulders Stencil stays on the wordmark and sign-in
headline (weight 800). `fonts.css` self-hosts Latin `woff2` files from
`web/src/fonts/` (Big Shoulders Stencil Display for the wordmark and sign-in
headline only, Big Shoulders Display for page headings, Atkinson Hyperlegible
for body text and JetBrains Mono for code and hashes) with their OFL licence
texts under `web/src/fonts/licenses/`. Vite sets `assetsInlineLimit: 0` so
fonts are emitted under `/assets/` rather than `data:` URLs and emits the OFL
licence texts under `/assets/licenses/`, and `internal/webui/handler.go`
serves `.woff2` as `font/woff2` with the existing immutable `assets/` caching;
the content policy stays `default-src 'self'; frame-ancestors 'none'`.
`AppShell` renders a 208 px left rail on wide screens and a top bar on narrow
ones with Pull requests (`/holds`, plus `All PRs` `/prs`),
Policy, Posture and Audit, the org line when the session carries one, My keys
and (for admins) Setup in the person menu (which closes on navigation, Escape
and an outside click), and a Local label on `localhost`; the narrow shell grid
uses `minmax(0, 1fr)` so table pages scroll inside their wrapper instead of
overflowing the page. A plain shell variant hides the primary nav for Create
organization and for `/setup` until the policy lists a repo, keeping
`signed-in-user` and `sign-out-button`.
Hand-written components with no new dependencies live in
`web/src/components/`: Button, StatusBadge (always icon, word and colour tone;
released adds a key icon), Card, PageHeader, Callout, EmptyState, Skeleton,
Stepper (completed steps announced to screen readers), CopyField (copy
success/failure announced and reset on value change), `<dialog>` Dialog (one
close notification on Escape or parent close) and Details. Sign-in and Enroll
are restyled; other screens pick up the tokens and type through their existing
class names, and exact signed-action row headers stay lower-case with no text
transform. Vitest computes the contrast of every semantic token pair in both
themes, checks the font/OFL assets, layout/focus/case rules and component
markup, and a browser check asserts the fonts load as `font/woff2` with
no CSP violation, the OFL texts are served, signed field names render
lower-case, the 208 px rail, no 390 px page overflow, the person menu closes,
and the policy editor error summary stacks.

### Routes and shared rules

`web/src/routes.ts` parses `window.location.pathname` and uses
`history.pushState`/`popstate` for `/sign-in`, `/create-organization`, protected
`/setup`, `/enroll`, `/enroll/github/callback`, `/keys`, the protected `/prs`
(PRs list), `/policy` (Policy read view) and `/policy/edit` (Policy editor),
`/posture` (Posture), `/audit` (Audit) and `/holds`, PR detail
(`/prs/{owner}/{repo}/{number}`) and release confirmation
(`/release-requests/{request_id}`) routes, and proposal approval
(`/proposals/{proposal_id}`, the `approve_url` the API returns). Signed-out
visits to `/`, `/sign-in` or a protected route ask `getSetupStatus` and show
Create organization when setup is still required, otherwise sign-in; a
session-check failure on `/` shows the retryable session error instead of
staying on "Redirecting…"; `/create-organization` (also while signed in) and
the GitHub callback of a setup code ask `getSetupStatus` too, so a claimed gate
shows "This gate is already set up." rather than the code form or the rerun
command. Only a real `false` means claimed: a failed call or an answer without
a boolean stays unknown, which shows sign-in on `/`, `/sign-in` and protected
routes and the code form on `/create-organization`; signed-in `/` and sign-in with no explicit `returnTo` send
an admin whose policy lists no repo to `/setup` and everyone else to `/holds`
(an explicit `returnTo` wins), and unknown routes show a plain not-found. `web/src/api/client.ts` is a typed
`get`/`post`/`delete` client over the generated OpenAPI paths (same-origin
cookie credentials, JSON 200/201 and 204 void responses, optional
`Idempotency-Key`, `application/problem+json` to `ProblemError`); UI code
never passes or stores an API token. `web/src/auth/webauthn.ts` maps server
options to discoverable sign-in (`allowCredentials` omitted, UV required),
resident ES256 `none`-attestation enrollment (UV required) and fresh
assertions over a server digest (UV required, session credential hint from
`sessionStorage` when known, otherwise discoverable); both release and
proposal confirmation use the same fresh-assertion wrapper. All screens render all untrusted strings (PR title/body,
PR list metadata/verdicts, diff, findings/output, display text, action fields,
policy/prompt/base URL/posture model text, event envelope/payload text,
problem details) only as
React text nodes (no HTML sinks, `eval`, inline styles or scripts, all CSS in
`web/src/styles.css`); the CSP stays exact `default-src 'self';
frame-ancestors 'none'`. Invite tokens and setup codes are read only from the URL fragment,
validated (43 base64url characters, or a 20-character setup code), kept in memory and `sessionStorage`
across the OAuth redirect, removed from the address bar and never rendered
(any `#code=` or `#token=` fragment is stripped on load and `hashchange`, valid
or not, on both `/create-organization` and `/enroll` (N5); a later `hashchange`
on `/enroll` starts a valid new invite or shows the invalid-link state; and one
shared redaction helper hides codes with or without
dashes in any case (N7));
redirected GitHub authorize URLs must be http(s), and API `approve_url`s
resolve only to same-origin known UI paths with the
`/release-requests/{id}`/`/proposals/{id}` fallback. Stable `data-testid`
hooks live in `web/src/testids.ts`; `make check`
stays browser-free.

### Screens

- **Holds and release screens:** Holds (`/holds`, held PRs newest first with cursor Load more and
  empty/loading/problem states; `/` redirects to `/holds`), PR detail
  (parallel `getPR` + `getPRContent`, content 404 shown as "No recorded input",
  text-only untrusted title/body/diff, verdict metadata/findings/reasons/
  policy/history, stale warning, release start only for a current, recorded,
  complete and valid held/pending non-passing decision, calling
  `createReleaseRequest` and navigating only to a same-origin known
  `approve_url` or `/release-requests/{id}` fallback, with 409 refresh) and
  release confirmation (exact signed action fields with raw Unix `expires` and
  UTC, digest, plain display text, one-commit note, quorum and approvals with
  "You", fresh WebAuthn assertion approval over the digest with UV required
  and session-credential hint/discoverable fallback, released/waiting state
  updates, 409 refresh, 403 refusal, 401 session gate and two-person quorum).
- **Proposal approval screen:** the proposal approval UI at
  `/proposals/{proposal_id}`, the route the API returns as `approve_url`. `getProposal` renders the action type, status (pending/approved/
  applied/expired/superseded), the exact signed action fields (`action`, `org`,
  `base_policy_hash`, `applies_at`, `nonce`, `expires` plus the type fields
  `policy_hash` for `policy.change`, `github_login`+`roles`+`first_key` when
  true for `person.add`, `person_id` for `key.enroll` and `credential_id` for
  `key.revoke`) as a
  labelled table and plain JSON `<pre>`, digest in monospace, the server's
  defensive `display` text as plain text in `<pre>` (no policy HTML
  re-rendering), UTC applies/expires/created times, quorum
  (`required_people`, `approved_people`, `satisfied`), approvals with "You"
  for the session person, and the delay note when approved. While pending it
  requests a fresh WebAuthn assertion over the digest bytes with UV required
  (session credential from sign-in as `allowCredentials`, else discoverable),
  posts only `{assertion}` to `approveProposal`, shows the returned updated
  proposal (pending/approved/applied, quorum and approvals) and handles `409
  invalid_state` with refresh, `409 conflict` replay, `403 forbidden` with a
  refusal and hint to sign in with a different key, and the `401` session gate;
  a link signs out on the same route so a different key can sign in. Hostile action/display/approval/problem
  strings are rendered as React text nodes only.
- **Approval screen:** it adds "What changes" (default wording
  "May loosen the gate: N changes in all. Applies as soon as enough admins
  approve."; closing wording for applied/expired/superseded proposals; group
  headings May loosen the gate/Sends code or keys somewhere new/Tightens the
  gate/Other changes, loosening and egress callouts), "Full text" old/new
  prompts, rule fields and shortened values from `getProposalPolicy` (derived
  `checks.<id>.rule.protected_paths` resolved from rule classes and
  `class_paths`, unresolved shortened paths fall back to both full policies,
  rule changes and any omitted change show both full policies, hidden/direction
  characters warned in values and full policies), and a red loosening callout
  directly above Approve (also for loosening `person.add` admin grants);
  Approve is never disabled for riskiness, only while the text to approve is
  missing (diff failed to load, or a changed prompt or rule check, a shortened
  value, or any change omitted by the diff cap needs full policy text that has
  not loaded) with a Retry button; the
  `/policy` proposals table adds an Effect column and
  `formatChangeDelay(undefined)` stays "Default (0s / no delay)". All strings render as React
  text nodes.
- **Policy read view:** `/policy` (nav link, hash/seq, all policy sections with prompts
  and base URLs as plain text, thresholds with effective ranges, defaults for
  omitted governance/release fields, proposals list with cursor Load more
  linking to `/proposals/{id}`, loading/empty/error states, stable testids).
- **Policy editor:** the protected `/policy/edit` screen creates `policy.change` proposals and is linked from the `/policy` read view.
  A structured form covers the full policy document: checks (id, mode, weight,
  per-class weights, kind, and LLM prompt/model ref/bounds/rate/spend/fallback),
  model endpoints (ref, provider, model id, base URL, `key_name` only — never a
  secret key value, price, limits, capability), thresholds, class paths, gated
  repos, governance (raw person ids sorted/de-duplicated on submit,
  omitted-vs-explicit-0 quorum and delays) and release rules (required, raw
  approver person ids, allow flags, aaguids and optional request TTL). Client
  validation (`web/src/policy/validate.ts`, `web/src/policy/form.ts`) mirrors
  `engine.ValidatePolicy` and its model/LLM/class-path/repo/governance/release
  helpers with the same regexes and bounds, plus `checks.ValidateNewPolicy`
  rule/path-matcher traps for editor proposals, but the server remains
  authoritative; server 400/422 rejections surface as errors. Rule checks show
  an optional `rule` selector (`protected_paths`, or none for the legacy
  default) and class coverage checkboxes, and the form preserves a loaded
  `rule` across unrelated edits. Optional fields
  are omitted when untouched/empty to preserve canonical bytes (`models`,
  `governance`, `class_paths`, `repos`, rule `kind`/`llm`/`rule`, `fallback`
  false, blank `request_ttl_seconds`); loaded explicit representations are preserved
  instead of silently stripped (an explicit check `kind: "rule"`, an empty
  `governance: {}` block, present `class_paths` entries with empty arrays such
  as `{"sensitive": []}`, and untouched approver lines round-trip without
  re-trimming), so such a loaded policy is not shown as changed until edited;
  `release.aaguids` preserves null/omitted vs `[]` and becomes an array when
  filled; unknown fields are never sent.
  Submitting re-reads `getPolicy` first and stops with a reload prompt if
  `policy_hash`/`policy_seq` differ from the loaded base rather than
  overwriting or proposing against a newer policy; it then sends only
  `POST /v1/proposals` `{action: {type: "policy.change", policy}}` (no direct
  mutation, no idempotency key, no person.add/key UI), accepts 200/201, navigates only through the sanitized same-origin
  `approve_url` (`/proposals/{id}` fallback), and maps 401 to the session gate,
  403 refusal, 404 not-found, 409 `invalid_state`/`conflict` to a reload
  prompt without overwriting edits, 400/422 server policy rejection and
  500/network failures. All strings render as React text nodes.
- **Create organization and Setup screens:** `/create-organization` (and the
  signed-out setup gate) uses a dedicated Create organization screen: a typed
  code (or valid link code from the stripped fragment) is inspected through
  `inspectEnrollInvite` to confirm "This gate will protect ORG on GitHub" and
  Continue with GitHub; the code stays in the existing `sessionStorage` slot
  with a non-secret GitHub-done marker; reload with the marker tries redeem
  first and falls back to the GitHub step on 401; wrong account (never naming
  the expected login), GitHub-down, already-set-up and malformed/invalid code
  copies are distinct, and a used/expired setup code tells the first admin to
  run `mc init keys` again (N6; ordinary invites keep "Ask an admin for a new
  link."); on an already claimed gate (from `getSetupStatus` false, signed in
  or out, never from a failed check) any used, invalid or malformed code shows
  "This gate is already set up." instead of the rerun command. The tab keeps
  its stored invite or setup code until the server refuses that same one, it is
  used, a newer accepted one replaces it, or the gate is known to be claimed
  (which drops a stored setup code but never an ordinary invite); a malformed
  link or a refused other code leaves it alone; after the key the Continue
  button signs in with it and lands on
  `/setup`; synced-key refusal shows "This key type isn't accepted" and keeps
  the invite usable. `/setup` (protected, person menu link for admins) renders
  the one five-step list (`setup/steps.ts`: Create your organization · Sign in
  with GitHub · Create your key · Connect a repo and sign the starter rules ·
  Require the check on GitHub; steps 1–3 done once signed in, 4 when the
  current policy lists a repo, 5 only when MC-D-002 and MC-D-003 are `ok` for
  the first gated repo). Step 4 takes a repo name with the org fixed (pasting
  `ORG/name` works), runs `runDoctor`, allows Continue only when MC-D-010 is
  `ok` (missing or unknown shows "Couldn't check", never OK; MC-D-010 finding
  blocks Continue with "We can't find that repo, or the App isn't installed on
  it." plus doctor's evidence and fix), offers **No wait** or **24 hours** and the working-alone checkbox (No wait and
  off preselected for the starter policy; any other policy starts from its
  current values, with a third "Keep the current wait" choice when that is
  neither 0 nor 24 hours), always writes the wait explicitly, and submits through `submitPolicyChange` (which
  re-reads the policy; a moved policy shows "The rules changed while you were
  here. Check them again." at page level, even when the reloaded policy now
  lists a repo); a repo check result is discarded when the repo input changed
  while it was running; a `policy.change` already open on the same base
  offers Continue instead; non-admins see a read-only note. `policy/setup.ts`
  `buildStarterPolicy` changes only `repos` (never adding the same repo twice,
  ignoring case), `governance.enrollment_delay_seconds` and
  `release.allow_initiators`; `matchStarterChange` returns the choices only
  when rebuilding from base equals the proposed policy exactly and the base is,
  as a whole document, the policy a new install is seeded with for the
  signed-in reader. `policy/firstPolicy.json` is that policy with the person id
  replaced (the only part that varies per install); any edited, added or
  unknown field fails the match. A Go test enrolls a first key and requires
  `GET /v1/policy` to equal the file, so the seed and the web can't drift
  apart. Only on a match do Setup and the approval page show the plain starter
  summary (and the applied "Next: require the check on GitHub" link), and only
  for that policy does Setup say "Your first key works now" and what happens to
  the reader's own workflow edits; otherwise Setup uses wording that is true
  for any policy and says no plain summary is available, and the approval page
  shows only the exact diff and fields. Step 5 shows `mc enforce --org ORG OWNER/REPO` for the first gated
  repo, explains it only prints `gh api` commands for a GitHub admin, and
  Check again re-runs doctor: amber "Not enforcing yet: holds warn but don't
  block" while the check isn't required, a separate amber text while it is
  required but not pinned to the App (a pass from somewhere else can count),
  "Couldn't check" for unknown, and
  the MC-D-011 fix when a private Free repo can't be enforced. When the policy
  lists more than one gated repo, Setup warns that only the first is checked
  here and does not mark step 5 done, so another repo is never implied to be
  enforced. Open change, repo, enforce, stale-rules and "Couldn't check" states
  render in component tests. Enroll keeps "Join ORG" through the GitHub
  callback route, and an invite link pasted into that tab afterwards replaces
  the old invite on the page as well as in storage. The approval page shows the same plain summary above the
  sign button only when `matchStarterChange` matches, and once applied
  "Next: require the check on GitHub" -> `/setup`; key labels are shared in
  `components/KeyType.tsx` (Synced passkey / Hardware or device key, plus
  Approved key model when allowlisted).
- **PRs screen:** the protected `/prs` UI screen lists PRs that have
  a decision using `GET /v1/prs` (`listPRs`). The page is titled "Pull requests with a decision" and
  explains that the list has no open/closed state and omits PRs without a
  decision. Rows link to `/prs/{owner}/{repo}/{number}` and show decision
  status, class, short head/base SHAs, each check's verdict badges and the
  short decision id (the list response has `title` and `passes`, which this
  screen does not show yet, and no updated times);
  Refresh, cursor Load more, loading/empty/error states and stable `prs*`
  testids are included, with an `All PRs` nav link. `listPRs` is called without
  status filters via `loadPRsPage`; missing/partial decision fields render
  safely as text. All untrusted strings render as React text nodes only.
- **Posture screen:** the protected `/posture` UI screen derives posture
  from the verified `GET /v1/policy` (`getPolicy`), reusing its `PolicyView` types and `loadPolicy` helper. It adds a
  `Posture` nav link and shows the policy hash/seq; gated repositories with a
  note that repositories not listed are not gated and no full repository
  inventory exists yet; checks with mode, kind, weight, class weights, model
  ref, resolved vendor and endpoint host, and LLM prompts as plain `<pre>`
  text; thresholds; class paths; raw release quorum/rules and governance
  values (omitted fields show "Not set", never client-invented defaults);
  sorted model/vendor cards with provider, model, endpoint host parsed from
  `base_url` (safe fallback), key name only, price/limits/capability and the
  checks that use each model; and an explicit "Not available yet" section for
  drift, doctor host findings and jurisdiction/compliance provider checks
  marked unavailable / not yet implemented, with no fake OK.
  Refresh, loading, no-policy (`404`) empty and escaped error states are
  included with stable `posture*` testids. All policy/model strings render as
  React text nodes only (no data-built links).
- **Audit screen:** the protected `/audit` UI screen shows
  the event log read-only using the verified `GET /v1/events` JSON page form (SSE and stream slots are not used). It adds an `Audit` nav link and `loadEventsPage` in
  `web/src/auth/flows.ts`. It probes `after=0&limit=1` for the head, loads the
  newest page `after=max(head-100,0)&limit=100` newest first, pages older with
  `limit=min(100, firstSeq-1)` and `after=firstSeq-1-limit` prepended deduped,
  checks for new events with `after=lastSeq&limit=100` appended deduped and
  updates the head, and offers manual Refresh that replaces the rows with the
  newest page (so more than 100 new events cannot leave an unfillable gap)
  with no auto SSE tail or timers; buttons are disabled while busy. Rows show
  seq, at, type, actor, subject, writer, short hash with full hash/prev_hash
  in a collapsed details and payload in a native collapsed `<details>` as
  bounded pretty-printed plain-text `<pre>` (8 KiB UTF-8 byte cap plus
  "truncated for display" marker, never splitting a character). The chain
  indicator is honest: "Full log loaded; every row verified against the hash
  chain (head #H)" only when every loaded row has a finite seq and the rows
  are contiguous 1..head; otherwise it reports the loaded count and
  contiguity ("loaded rows are contiguous seq X–Y; N of head #H loaded" or
  "loaded rows are not contiguous; N rows loaded of head #H") plus
  "full-log verification: mc audit verify"; an empty log says nothing to
  verify, and a `chain_invalid` problem shows an explicit failure
  indicator/banner and never appends bad rows. Loading, empty, error and 401
  states are handled; all event fields and payloads render as React text
  nodes only (no data-built links). Stable testids are
  `audit`, `audit-table`, `audit-chain-status`, `audit-refresh-button`,
  `audit-load-older-button`, `audit-load-newer-button` and `audit-empty`.
- **Invites and key revocation:** on `/proposals/{proposal_id}`, an applied `key.enroll` or
  `person.add` proposal with signed `first_key: true` shows "Create enrollment invite" when status is
  `applied` and shows "Includes first key: yes, one invite link" while pending; the invite help text says the link works once and expires in 15 minutes and that an already-used/expired link needs a new `key.enroll` approval. Clicking calls `createEnrollInvite`
  with only `{proposal_id}` (session cookie, same-origin credentials and the
  server's exact-Origin CSRF gate), keeps the returned invite URL in
  component-only React state (a reducer that drops it on dismiss, refresh,
  unmount, proposal change, a new attempt or failure), renders it once as
  plain selectable `<pre>` text with invite id, person and UTC expiry plus an
  explicit shown-once/not-stored-or-logged/15-minute warning, never puts it
  in storage, cookies, URL/history, console/logs, analytics or error text,
  and handles 401, 403 refusal, 404, 409 `invalid_state` (refresh proposal
  and "invite already issued or not applied"), 409/500/network failures with
  invite URL/token material redacted from error text. On `/keys`, each active
  own-key row has a "Revoke key" action (revoked rows show no action) that
  calls `revokeKey` with the encoded credential id and navigates only to the
  same-origin sanitized `approve_url` or `/proposals/{id}` fallback, with a
  disabled/busy state, 401 gate, 403 refusal message, 404/409 list refresh,
  and existing active/revoked status display preserved. Shared additions:
  `createEnrollInviteFlow`, `requestKeyRevokeFlow`, `keyRevokeStartPath` and
  `redactInviteMaterial` in `web/src/auth/flows.ts`; `EnrollmentInvite` type
  in `web/src/api/client.ts`; stable testids `keys-revoke-button`,
  `proposal-invite-panel`, `proposal-invite-url`,
  `proposal-invite-create-button`, `proposal-invite-dismiss-button`; minimal
  `.invite-panel` CSS; `navigate` passed from `App.tsx` to `KeysPage`. The
  source scan also forbids `console` output in UI source.
- **Control locks and policy round trips:** on `/proposals/{proposal_id}`, while an
  enrollment invite request is in flight (`inviteState.kind === "busy"`),
  Refresh, the page's sign-out link/control, every app-shell primary nav link
  and the header Sign out button are disabled, and their handlers, app-shell
  `go`/sign-out and browser back/forward (`popstate`) guard against a route
  change or reset that would unmount the page and drop the one-time 201
  response (retry is 409). `ProposalPage` reports the in-flight state to `App`
  through `onInviteBusyChange` (with an unmount cleanup), `App` locks
  `AppShell` controls (disabled/`aria-disabled`/title explanation) and ignores
  route/sign-out changes while locked, with a minimal `.app-nav
  a[aria-disabled="true"]` disabled style in `web/src/styles.css`, and controls
  re-enable after the invite
  settles (created/idle/error) or the page unmounts without affecting other
  pages. The policy editor
  preserves loaded explicit representations through `policyToForm`/`buildPolicy`
  so valid policies with an explicit check `kind: "rule"`, an empty
  `governance: {}`, present empty-array `class_paths` entries (e.g.
  `{"sensitive": []}`), untouched whitespace class-path entries and untouched
  untrimmed approver lines round-trip exactly and do not show as changed
  immediately or get stripped on submit, while untouched/empty optional fields
  remain omitted for new/unset forms and edited class-path/approver lines are
  trimmed as before. The client validator defensively flags missing or
  undefined threshold `hold`/`pass` (and a missing thresholds block), skips
  threshold diagnostics when no required check exists (matching the engine's
  early "policy has no required check" error instead of adding an `out of
  range 1..0` message), and drops the redundant
  `llm.max_output_tokens > MAX_LLM_OUTPUT_TOKENS` check so the mirror matches
  `engine.ValidateLLMCheck`'s endpoint-limit check (still bounded by the
  endpoint's `limits.max_output_tokens` ≤ 1,000,000).
- The remembered credential hint is cleared only after `DELETE /v1/session` succeeds; a `401` counts as signed out.
- The policy editor's submit button stays disabled while the form equals the loaded policy.

### Signing in the browser

- **Browser wrapper:** `web/src/auth/webauthn.ts` maps the API's WebAuthn
  options to `navigator.credentials` with no library: discoverable sign-in
  omits `allowCredentials` and requires user verification; enrollment creates
  a resident ES256 credential with attestation `none`, user verification
  required and active exclusions; fresh release/proposal assertions sign the
  server digest with user verification required, binding the session
  credential id remembered in non-secret `sessionStorage` when available and
  falling back to discoverable. Sign-in, the dedicated Create organization
  screen (code typed or from the stripped fragment, org confirmation, GitHub
  link, code and GitHub-done marker in `sessionStorage`, reload redeem-first
  fallback, error copies, key creation then sign-in on `/setup`; synced-key
  refusal shows "This key type isn't accepted" and keeps the invite usable),
  invite enrollment on `/enroll` ("Join ORG" after inspect; fragment token read
  and stripped, GitHub OAuth redirect restricted to http(s), key creation in
  the click handler, retry with a fresh redeem, same key-type-refused state),
  the Setup screen and the approval page's starter-rules summary described
  above, My keys
  (filtered to the signed-in person; read-only status display plus a
  per-active-key "Revoke key" action that starts a `key.revoke` proposal via
  `revokeKey` and navigates only to the sanitized same-origin `approve_url`
  or `/proposals/{id}` fallback, with busy/disabled and 401/403/404/409/500
  handling and no direct revocation path), Holds (held list newest
  first, cursor Load more) and PR detail (exact decision state, untrusted PR
  text/diff/findings, release start only for releasable current decisions)
  render all untrusted strings as text only; release confirmation shows the
  exact signed action fields, digest, display text, quorum and approvals, posts
  only the fresh assertion over the digest, updates quorum/released state and
  refreshes on 409 with 403/401 handling, supporting two-person quorum across
  sessions; proposal approval shows the exact signed action fields for all four
  action types (table and plain JSON), digest, plain display text, UTC times,
  quorum and approvals, applies any delay note for approved proposals, posts
  only the fresh assertion over the digest from the session credential (the
  server requires the assertion credential to equal the session credential),
  and handles stale/replay/refusal/session errors plus sign-out to switch keys;
  for a `policy.change` proposal the screen also shows the server's "What
  changes" diff groups and effect sentence, a red loosening callout above
  Approve, "Full text" old and new prompts/rule fields/shortened values and
  both full policies for rule or omitted changes loaded via
  `getProposalPolicy`, and retries only when the text to approve is missing
  (never because the change is risky); for an applied `key.enroll` proposal
  or an applied `person.add` proposal with signed `first_key: true` the same
  screen offers "Create enrollment invite" (with "Includes first key: yes, one
  invite link" and the 15-minute help text), calls `createEnrollInvite` with
  only `{proposal_id}`,
  shows the returned one-time invite URL once as plain `<pre>` text in
  component-only state with a shown-once/15-minute expiry warning, and clears
  it on dismiss, refresh, unmount, proposal change or failure (never written
  to storage, cookies, URL/history, console/logs or error text; errors redact
  any invite fragment/token material), with 403 refusal, 404, 409
  `invalid_state` refresh/retry message, 401 session and generic failure
  handling; sign-out failures other than 401 keep the local session so the
  user can retry, and session-boot failures other than 401 show a retryable
  error instead of the sign-in screen.

### Packages

- `internal/webui/`: embedded UI handler: assets/ placeholder, SPA serving, ui_not_built, CSP/security headers
- `web/`: React + TypeScript Vite UI: routes, typed API client, WebAuthn wrapper, text-only components and screens, committed generated API types

## Not built yet

- Tabs on Pull requests (#258), the People screen (#276) and the Overview screen (#259).
- Plainer Policy, Posture and Audit screens, and an accessibility pass (#261).
- Drift, host doctor and jurisdiction facts on the Posture screen (#127).
- Showing price, limits and capability of added or removed models in the policy diff (#254).
- A link from the GitHub check to the gate (#266).
- Requesting direct attestation in the browser. `web/src/auth/webauthn.ts` always asks for `none`, so a key model on the allowlist that FIDO metadata knows is refused (#281).
