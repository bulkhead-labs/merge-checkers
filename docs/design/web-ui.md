# The web UI

## Goal

A person can see why a PR is held and sign for it in the browser without leaving the page they are reading, and hostile text from a PR must never become markup or a link.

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
ones. The menu has Home (`/`), Pull requests (`/prs`, also current on
`/prs/*` and `/release-requests/*`), Rules (`/policy`, also current on
`/policy/edit` and `/proposals/*`) and People (`/people`), then a group
labelled "Gate" with Status (`/posture`) and Activity log (`/audit`). It has
no count badges. Each item has a decorative icon (`NavIcon`, inline SVG,
`aria-hidden`) on wide screens only. For a signed-in person the shell also has
the org line when the session carries one, their login, and an "Account" nav of
plain links: My keys and, for admins, Setup, then the Sign out button. None of
them needs a menu to open. They sit at the bottom of the rail, or above the menu
in the narrow top bar. The shell also shows a Local label on
`localhost`. Below 960 px the bar wraps, every link stays in view with its
whole focus ring at 390x844, and "Gate" stays as a small label before its two
links. The narrow shell grid
uses `minmax(0, 1fr)` so table pages scroll inside their wrapper instead of
overflowing the page. While an invite link is being created, the menu, the
account links and Sign out are disabled ("Control locks" below). Once the link
is on screen they work again, and leaving the page drops the link without
asking. A plain shell variant hides the menu for Create organization, for the
GitHub callback of a setup code, and for `/setup` until the rules list a repo
(also when the first read of them fails). A signed-in person keeps the account
links, `signed-in-user` and `sign-out-button` there.
Hand-written components with no new dependencies live in
`web/src/components/`: Button, StatusBadge (always icon, word and colour tone;
released adds a key icon), Card, PageHeader, Callout, EmptyState, Skeleton,
Stepper (completed steps announced to screen readers), CopyField (copy
success/failure announced and reset on value change), `<dialog>` Dialog (one
close notification on Escape or parent close; the focus goes to its title, so a
key still held down presses nothing, and back when it closes or goes away),
KeyConfirmation (below), Details and TechnicalDetails
(the shared "Technical details" section, below). Sign-in and Enroll
are restyled; other screens pick up the tokens and type through their existing
class names, and exact signed-action row headers stay lower-case with no text
transform. Vitest computes the contrast of every semantic token pair in both
themes, checks the font/OFL assets, layout/focus/case rules and component
markup, and a browser check asserts the fonts load as `font/woff2` with
no CSP violation, the OFL texts are served, signed field names render
lower-case, the 208 px rail, the screen-fit check below, the menu's names,
and the Edit rules error summary stacks. The shared screen-fit check
(`e2e/web/tests/support/overflow.ts`, `expectScreenFits`) waits for loaded
content (fonts, layout frames, no visible loading view) and fails when the page
scrolls sideways or a fixed or sticky element escapes the window (R1), a
container that cannot scroll clips its content (R2; text in a closed section
is not drawn, so the sweep checks Rules, Edit rules, Status, My keys and People
again with Technical details open), a
scrolling container is too short for one line of text or collapsed to its
border (R3), or visible content with text collapsed to no size (R4). Each
failure names the screen, the viewport, the element and the rule. Content
shortened on purpose is one short list in the helper, matching only when the
computed style proves the clamp or ellipsis and only on the clipped axis: the
two-line `.pr-row-name` clamp, the three-line `.pr-detail-title` clamp and the
`.signed-in-user` ellipsis. Focus rings are out of scope.

### Routes and shared rules

`web/src/routes.ts` parses `window.location.pathname` and uses
`history.pushState`/`popstate` for `/sign-in`, `/create-organization`, protected
`/setup`, `/enroll`, `/enroll/github/callback`, protected `/people` and `/keys`, the protected `/prs`
(PRs list), `/policy` (Rules) and `/policy/edit` (Edit rules),
`/posture` (Status), `/audit` (Activity log) and `/prs` (the pull request
list; `/holds` parses to the same screen and the address is replaced with
`/prs`, so Back doesn't return to `/holds`), PR detail
(`/prs/{owner}/{repo}/{number}`) and release confirmation
(`/release-requests/{request_id}`) routes, and proposal approval
(`/proposals/{proposal_id}`, the `approve_url` the API returns). Signed-out
visits to `/`, `/sign-in` or a protected route ask `getSetupStatus` and show
Create organization when setup is still required, otherwise sign-in; a
session-check failure on `/` shows the retryable session error instead of
staying on "Redirecting…", and a signed-in `/` shows Home (while a sign-in
started on `/` is still finishing, the sign-in screen stays up so Home
never flashes or starts its reads); `/create-organization` (also while signed in) and
the GitHub callback of a setup code ask `getSetupStatus` too, so a claimed gate
shows "This gate is already set up." rather than the code form or the rerun
command. Only a real `false` means claimed: a failed call or an answer without
a boolean stays unknown, which shows sign-in on `/`, `/sign-in` and protected
routes and the code form on `/create-organization`; `/` stays outside the
protected-route list because it has its own setup and sign-in handling; sign-in with no explicit `returnTo` sends
an admin whose policy lists no repo to `/setup` and everyone else to `/`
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
dashes in any case (N7)). The GitHub callback's `code` and `state` leave the
address bar before the page sends them to the gate, whatever the outcome. "This
link has expired, was already used or isn't valid" is only for a value the server
refused or a malformed link; what the browser itself lost or can't do has its
own text, decided without asking the server, so it says nothing about whether a
code is valid: back from GitHub with nothing stored says this browser no longer
has the code or invite and to open the same link again, and `/enroll` with no
link and nothing stored says there is no invite open in this tab. Continue with
GitHub checks two things before it leaves: the `redirect_uri` origin in the
authorize URL is this page's origin (otherwise it names both origins and stays;
a URL with no readable `redirect_uri` goes on), and the stored code or invite
reads back (otherwise it says the browser isn't letting this site save data).
Both checks only guide the person; state, PKCE, the invite and the proof cookie
still decide on the server. Opening another link in the same tab loads no new
page, so each opened link or typed code is one attempt (`web/src/auth/attempt.ts`):
an answer for an earlier attempt, or for a page the person has left, shows
nothing, stores nothing, drops nothing and opens nothing, and a waiting GitHub
start or finish call is cancelled so its late answer can't change the sign-in
cookie. The one exception is a finished key registration: it drops its own
used-up code or invite, and still shows as done if the same link was opened
again meanwhile. Signing in with the first key goes to Setup only if the person
is still on that page. Also,
redirected GitHub authorize URLs must be http(s), and API `approve_url`s
resolve only to same-origin known UI paths with the
`/release-requests/{id}`/`/proposals/{id}` fallback. Stable `data-testid`
hooks live in `web/src/testids.ts`; `make check`
stays browser-free. A screen's own test id (`overview`, `prs`, `keys`, `people`,
`policy`, `policy-edit`, `posture`, `audit`, `pr-detail`, `release-request`,
`proposal`, `setup`, `create-org`) is on the page only once its data is shown
(loaded or a loaded empty state), set with `screenTestId(TEST_IDS.x, loaded)`;
while the first load runs or has failed the screen id is absent and the loading
view carries `<screen>-loading` (for example `release-request-loading`). A
quiet or live refresh, or a Refresh that keeps the old content, keeps the
screen id; screens whose Refresh replaces the page (Rules, Edit rules,
Status, Setup, PR detail, release confirmation and proposal) hide it while
that loading view shows. A Vitest source check in `make check` fails naming any
screen that puts its id directly on a screen container or lacks its loading id
or loading view, so waiting for a screen id means the screen has loaded. Enroll
has no screen id and later, separate loads (people's names, People's keys and
policy facts, the proposals list on Rules, the policy diff, invite and roster,
Setup's enforce check, Home's doctor check and row hints, and Keys' hints)
stay separate. Every e2e spec that
renders a signed-in screen calls the shared screen-fit helper at a loaded
state, including states the sweep does not reach. Every protected route kind
and every signed-in screen test id has a row in the S-305 screen sweep
(`e2e/web/tests/s305_screen_overflow.spec.ts`), which runs the check on each
screen at 1280x720 and 390x844 and reads `web/src/routes.ts`,
`web/src/testids.ts` and `web/src/screens/*.tsx` so a new route or screen
fails `make e2e` until it is swept at both widths.

**Technical details.** Rules, Edit rules, Status, My keys, People (one per opened
person), PR detail, the signing pages and the success cards of Enroll and Create
organization have a section called "Technical details"
(`components/TechnicalDetails.tsx`) for hashes, ids and raw fields. It always
starts closed and its summary never changes, so nothing outside it says that
something inside needs attention. On the release page the exact signed fields,
the signed text, the digest and the warnings are outside it. On Approve a change
they are inside it, except the warnings, and outside it when the page doesn't know
the whole action. The key confirmation has its own closed section, "Exactly what
your key signs"; its warnings are always outside it. On PR detail Technical details
also holds the raw output of each check run, which is shown nowhere else. A run's
recorded error, and the note on output that may be from another decision, are on the
page as well.
Activity log has no such section: event numbers are in view and each row has its
own closed Raw JSON. The read-facts check (below) can't see text
in a closed section, so a value that shows a read answered needs a visible
claim too.

### Screens

**Home** (`/`, signed in)

- Four blocks: Needs you, Setup, Gate health and Recent activity. Six reads
  load, fail and refresh on their own: held PRs (`listPRs`
  `status=needs_release&limit=100`), pending changes (`listProposals`
  `status=pending&limit=100`), the policy (`getPolicy`; 404 is no policy),
  people (`listPeople`), keys (`listKeys`) and the last 100 verified events
  (`streamEvents` as JSON: `loadEventHead` then
  `initialPageQuery`). Every read uses `withTimeout(60 s)`, a 401 signs out, a
  403 shows "Your role can't see this." in that block without signing out,
  and a failed live refetch keeps the old data. Doctor and row hints (one
  `explainHold` per shown PR row, and `getProposal` for a shown change only
  when `quorum.approved_people > 0`) are separate later loads; doctor runs on
  load, on Refresh, on Check again and when the first gated repo changes, and
  every completed answer shows when it last ran (on the Healthy line or the
  App row, and beside step 5 or in the closed 5 of 5 line). A failed hint
  re-read drops that hint instead of keeping old advice.
- The screen id `overview` appears once all six reads have settled and at
  least one succeeded; until then `overview-loading` shows and blocks appear
  as their own data arrives. If all six fail, one error banner shows with
  Refresh, no blocks and no `overview` id.
- Needs you: a count line ("2 pull requests need a decision, 1 change needs
  approval"; `+` past one page of 100), only the newest five held PR rows
  that the list's state table puts in Needs a decision, read with
  `needs_release&limit=100`; a hint from `explainHold` only for the first five
  of those rows and only when its `decision_id` is the row's ("Needs N
  people to release it." and "You can release it." or `viewerReasonText`; no
  hint without an answer or `viewer`), with the row button grey when the hint
  says this person can't sign (and when an AI check objected), and the newest
  five pending changes with the action sentence
  (`peopleSentence` for person and key actions, `Rules change:` for policy
  changes) and an effect sentence from `effect` ("May loosen the gate.",
  "Tightens the gate.", "Sends code or keys somewhere new." when egress is
  true, both where they apply, or "No proven gate effect."), quorum ("0 of 1
  people approved"), "You've approved it. Waiting for someone else." when the
  viewer's approval is on the change, and Review change (orange, or grey when
  the reader has already approved it; or, when `isEffectiveAdmin` is false,
  "An admin has to approve this." with a grey View change) to the sanitized
  `approve_url`. Changes with status `approved`
  are left out. More than five rows, a cursor, or rows left out because they
  are not in Needs a decision adds See all to `/prs`; changes link to
  `/policy`. "Nothing needs you. New holds and changes appear here." shows
  only when both lists answered, neither failed, the held read is not stale,
  no held row fell under state table rows 1, 1b or 10, and both lists are empty.
  Home reads only `needs_release`, so it isn't told about a pull request whose own
  older decision passed or whose checks were started for another one;
  one failed list shows its error beside the other list's rows.
- Setup: the same five step labels as Setup and Create organization, built by
  `setupSteps`: steps 1 to 3 done when signed in, step 4 when
  `gatedRepoList(policy)` is not empty (admin: Finish setup link to `/setup`;
  others: Ask an admin; policy read failed: "Couldn't check" with step 5 left
  open) and step 5 when MC-D-002 and MC-D-003 are `ok` and only one repo is
  gated. Step 5 shows `enforceHeadline` from `setup/enforce.ts` so Setup and
  Home use the same copy for every doctor answer: amber "Not enforcing
  yet: holds warn but don't block", the not-pinned text, "Couldn't check" (never "Not enforcing" or done), the cannot-enforce text
  with evidence and fix, "Checking GitHub…" while doctor runs, or, with more
  than one gated repo, the checked repo named and step 5 left open. Step 5
  links to `/setup` while it is not done, and a completed doctor answer shows
  `Checked YYYY-MM-DD HH:MM UTC` beside step 5. Check
  again runs doctor. Optional, not counted, and labelled optional:
  Second person (another linked person; an awaiting-link person reads "carol
  is invited") and Second key (two of the reader's active keys); a failed
  first read or a still-loading read says "Couldn't check" or "Checking…" and
  keeps Setup open, and a failed refresh keeps the last value as
  "Couldn't check (last known: …)" (or "Your role can't see this. (last
  known: …)") and keeps Setup open. At 5 of 5, once both optional reads have
  answered, Setup is one closed line that names the checked time and any
  optional item left; it is open otherwise, so a failed or loading optional
  read is never named as left. A failed policy refresh keeps the last-known
  checklist open with "Couldn't check (last known: N of 5 done.)". When the
  policy has never loaded there is no count, only "Couldn't check" or "Your
  role can't see this.". The `mc enforce` command stays on Setup; Home links there.
- Gate health: **GitHub App and signer** from doctor MC-D-010
  (`evaluateRepoDoctor`): "The signer answered and the App can read
  ORG/REPO" with the time checked; a finding is red with its evidence and
  fix; unknown or missing in a completed answer is "Couldn't check" with the
  time checked, and a failed call is "Couldn't check" with no time; a failed
  policy read or refresh makes the App row "Couldn't check" with the error as
  detail, and no gated repo says "Connect a repo to check this". Every
  completed doctor answer shows `Checked YYYY-MM-DD HH:MM UTC` on its row.
  **AI model** from the newest AI `run.recorded` in the last 100 events
  (matched by the policy's `kind: "llm"` check or a non-empty `provider`, so
  failed runs with an empty provider still match): "Last AI check finished
  YYYY-MM-DD HH:MM UTC" (or "at an unknown time"), amber "The last AI check
  couldn't finish" with the code and the run's time, grey "No AI check ran in
  the last 100 events", or grey "No AI checks in the rules". Without the rules a
  run with an empty provider may be a failed AI run, so unless a newer run names
  its provider the row says "Checking…" while the policy loads and "Couldn't
  check" after it failed. A failed events
  read or refresh, or a failed policy read or refresh (without a fresh
  provider match), makes the AI row "Couldn't check" with the error as detail
  and never shows the old AI line. **Event log** has no row unless any read
  (live refetches included), doctor or row hint returns `chain_invalid` or the
  live feed says `unhealthy`, then it is red with the existing "Don't release
  anything…" text; a source's `chain_invalid` warning stays until that source
  answers successfully, and a later plain error from it does not clear it. A
  row hint's `chain_invalid` warning is tracked per decision and per proposal:
  only that row's own successful `explainHold` or `getProposal` clears it,
  other rows answering do not, and if the row leaves the top five the warning
  stays until that row is read successfully again or the page is reloaded.
  Healthy is one "Healthy" line only when the App row is ok and nothing is
  amber or red, with the checked repo, the checked time and the green or grey
  AI line beside it; otherwise the block opens with its rows, so a failed
  events or policy refresh opens the block instead of saying Healthy.
- Recent activity: up to eight rows from the same 100 events, newest first,
  each with its time, and Open activity log to `/audit`. `decision.recorded`
  takes its words from `deny` first: "was stopped by a deny", or "was released,
  overruling a deny". Without it they come from `outcome` and `passes`: "was released" when
  `passes` is true on a held or pending decision, "passed" for
  `approved`, "is waiting for a release" for `pending`, "was held" for
  `held`, and "had a decision recorded" for an unknown or inconsistent
  outcome. With `decision.opened` in the same page the subject is "storefront
  #3" and it links to the PR; without it the subject is "A pull request" and
  there is no link. `release.recorded` says
  "<login> signed a release of storefront #2" (one event per signature, never
  "released"), with the login from the assertion's `credential_id` in
  `listKeys`; `proposal.created` says "<login> proposed <what>" with a link,
  where `<what>` comes from the signed action: "a rules change", "adding
  carol as a Member" (or "an Admin"), "letting carol add a key" or "revoking
  a key of carol"; without a proposer it says "A change was proposed: <what>"
  (or "A change was proposed" when nothing is known), and a missing or
  unknown action falls back to "a change"; `policy.version` "New rules took
  effect"; person and credential events say "carol was added", "carol linked
  GitHub", "carol created a key", "A key of carol was revoked";
  `credential.counter_regression` is amber; API token events say issued or
  revoked; every other event type is left out. Payloads are read field by
  field with type checks, repos and logins are checked against the existing
  patterns before they enter a sentence, a missing or malformed field uses a
  general sentence, and every string is a React text node. No rows reads "No
  activity yet." at head 0, otherwise "Nothing to show from the last 100
  events."; an empty line shows only when the events read has no error, so a
  failed Refresh shows its error instead of the empty claim.
- Live updates: one feed refetches the six reads and row hints on
  `decision.*`, `release.recorded`, `policy.version`, `pr.input`,
  `pr.snapshot`, `run.recorded`, `deny.recorded`, `proposal.*`, `person.*`,
  `credential.enrolled` and `credential.revoked`. Doctor is not live. When a live
  refetch of any of the six fails, the page keeps what it had and shows the
  out-of-date line (Live updates and screen states). A row's hint that doesn't
  know a deny the row shows is left out.
- The page has `overview`, `overview-loading`, `overview-needs`,
  `overview-setup`, `overview-health`, `overview-activity`,
  `overview-refresh-button` and `overview-check-button`.

**Pull request list** (`/prs`; `/holds` opens it)

- The nav has one Pull requests item, to `/prs`. It is current on `/prs`,
  `/prs/*` and `/release-requests/*`. It has no counts. `/holds` opens the
  same screen and its address is replaced with `/prs`, so Back doesn't bounce;
  it also works as the place to return to after sign-in.
- The screen has the id `prs` once rows are loaded (`prs-loading` while the
  first load runs, and no id or loading view when the first load fails). Tests
  ids: `prs`, `prs-loading`, `prs-refresh-button`, `prs-load-more-button`,
  `prs-empty`, `pr-row-reason`, `prs-needs`,
  `prs-needs-empty`, `prs-waiting`, `prs-decided`. Each part is a `section`
  with a heading and rows are keyed by owner, repo and number, so a live
  update keeps focus on the same row.
- One load is two reads, one after the other: `GET /v1/prs` (everything), then
  `GET /v1/prs?status=needs_release`. A held PR older than the first page is
  still on top because the second read brings it; the second answer is newer
  and its row wins when both carry the same PR. Rows are joined by owner, repo
  and number and sorted by `decision.opened_seq`, newest first. The two reads
  are one answer: if either fails the whole load fails and nothing on screen
  changes. The hook keeps one sequence number, `busyRef`, `missedRef`, the
  60 s live-read limit and `LIVE_PAGES_MAX` (4 pages of each read). Live
  refreshes reread up to that many pages of both reads. A live event on
  `pr.snapshot` also refetches the list.
- One Load more button shows while either read has a cursor. It fetches the
  next page of each read that has one, in that order; if either fails both
  pages are dropped, the error shows and the cursors stay so pressing again
  works. A row in a newly arrived page replaces the one on screen.
- People's names (`usePeopleNames`) and the policy's check kinds do not block
  or fail the page: rows show first, names and kinds appear when they arrive
  and the known ones stay on a failed refresh. Kinds are used only when the
  policy hash equals the row's (`rowPolicyKinds`); otherwise a check is
  "Check `x`". A failed policy read never fails the page. The role wording is
  in `lib/prlist.ts` and `lib/prwords.ts`.
- The parts, first match wins, are decided by `classifyRow` in
  `lib/prlist.ts`:

  | # | When | Part | Badge |
  | --- | --- | --- | --- |
  | 1 | A field the row needs is missing or has an unknown value | Not decided yet | Unknown |
  | 1b | `decided_in_pr` is set, whatever the row's own older decision says | Not decided yet | Unknown |
  | 2 | `outdated_by` is `pull_request` | Not decided yet | Checking |
  | 3 | `deny_state` is `stops` | Decided | Denied |
  | 4 | `deny_state` is `overruled` | Decided | Released |
  | 5 | status `deciding`, or `recorded_seq` null | Not decided yet | Checking |
  | 6 | `held` or `pending`, `passes` true | Decided | Released |
  | 7 | `approved`, `passes` true | Decided | Passed |
  | 8 | `held` or `pending`, `outdated_by` is `rules` | Not decided yet | Held |
  | 9 | `held` or `pending`, `passes` false (also `complete: false`) | Needs a decision | Held |
  | 10 | Anything else | Not decided yet | Unknown |

  "Denied" and "deny" appear only when `denied_by` or `deny_state` says so. A
  check never "denied". Parts are Needs a decision, then Not decided yet and
  Decided, each only when it has rows. Not decided yet is headed "Not decided yet, or
  unknown" while it has a row under 1, 1b or 10, which may be decided. No rows at all
  after a good answer shows only "No pull requests with a decision yet.".
- Row words (`rowReason` returns a `Sentence`, drawn through `Words.tsx` with
  names and reasons as untrusted `<bdi>` text):
  - Checks that didn't pass: "AI check `x` found a problem.", "Rule `x` found
    a problem." or "Check `x` found a problem."; "wasn't sure" and "couldn't
    finish"; AI checks first, three at most, then "and N more.".
  - Needs a decision: those phrases, or "The checks can't pass this on their
    own."; when `valid` is false, "The gate can't accept a release for this
    decision. Open it to see why.".
  - Row 2: "It changed after the last decision. Wait for the new checks.",
    adding "The version before was denied by alice." when a deny stops it.
    The API sends `pull_request` only when the PR has no decision of its own for
    its current commit and base, so a PR that went back to an earlier commit shows
    that commit's decision (held, released or denied) and isn't told to wait.
  - Row 1b: "The checks that count for this version were started for pull request #4,
    which had the same commit then. This row can't show their result." #4 can move on,
    be released or still be checking, and this row isn't told, so it says only what
    stays true. A deny is told as what happened, because a release on #4 may have
    overruled it: "This commit was denied by alice: “reason”" after a rules change,
    "The version before was denied by alice." after a push. Too few denies add
    "1 of 2 denies, by bob." or "The version before had 1 of 2 denies, by bob.".
  - Row 5: "Checks are still running." plus any check phrases.
  - Row 8: the check phrases, then "The rules have changed since. It has to be
    checked again first.".
  - Rows 1 and 10: "The gate's answer for this one is incomplete. Open it to
    see more.".
  - Released: "Released by alice." (names joined with "and", no Oxford comma),
    "Released by 1 person." until names load, or "Released with a key." when
    `released_by` is null or empty; overruling adds ", overruling a deny".
  - Passed: "Every check passed." when every verdict is pass and there is at
    least one, "Passed." with no verdicts, else "Passed, but not every check
    did." then the check phrases.
  - Denied: one deny with a reason shows "Denied by alice: “reason.”"; two or
    more show "Denied by alice and bob."; a reason with hidden characters
    shows "Denied by alice. Open it to read the reason.".
  - Any row other than rows 1 and 10 with `deny_state` `below` adds "1 of 2
    denies, by bob.".
  - Review is a link button on Needs a decision rows, named "Review app #1",
    grey when an AI check found a problem or Home's hint says the reader can't
    sign. No other row has a button; a denied one can still be overruled on
    its page.
- Needs a decision shows "Nothing needs a decision." only when the newest load
  succeeded, there is no error, the rows are not stale, the needs read has no
  cursor left and no row is under rows 1, 1b or 10. With a cursor left it says
  "None in the part loaded so far. Use Load more to see the rest."; with an
  error or stale rows it shows no empty line. Once rows are loaded the
  footnote says "The gate can't tell yet when a pull request was closed on
  GitHub, so a closed one may still be listed. A pull request isn't listed until
  checks were started for it.". The second sentence matters when a pull request's only
  version was checked for another one: it has no row at all.
- First load failure shows only the error banner and never "Nothing needs a
  decision."; a failed Refresh keeps the rows with the banner and stale note;
  a failed live refetch keeps the rows with the stale note only, and an older
  answer that arrives late changes nothing. A 401 on either read signs in and
  returns to `/prs`.

**Pull request page** (`/prs/{owner}/{repo}/{number}`)

- Order in the page: title and badge; the state banner; the decision box; What held
  it; What changed (the diff); the author's description (closed, labelled
  untrusted); passed checks and History (closed, with their counts); Technical
  details (closed).
- What held it has one card per deny and per check that didn't pass, tagged Rule check or
  AI check (Check when it has no run), with each finding's path, message and place in the diff.
  It has that name only when all that is in it holds the pull request, or stops it. Else
  it is "What the checks found", or "What people and checks said" with a deny in it. With
  no card it says "No check objected.", or "No check has objected so far." before the
  checks have finished. Passed checks list their findings the same way.
- **What a check's result means** (`internal/engine/decide.go`). The status `approved`
  means that the required checks that passed have enough weight. It doesn't mean that every
  check passed: an advisory check can object or be unsure, and so can a required one whose
  weight is under the threshold. The page isn't told which checks are advisory or what they
  weigh, so it never takes a check that didn't pass for the cause. `holdingChecks`
  (`lib/prwords.ts`) names what holds a decision, from the engine's reasons:

  | Reason | What holds it, as far as the page knows |
  | --- | --- |
  | `check_error` | Every check that couldn't finish, an advisory one too |
  | `deny_threshold` | The check that objected, when only one did |
  | `needs_person` | The check that objected or wasn't sure, when only one did. The required checks of a valid policy can pass it together, so one of them didn't |
  | any other, or no reason | Nothing it can name |
- The error that a check's run recorded is on its card, as untrusted text: "It
  reported: …", cut at 300 characters, with a warning when it has hidden or
  direction-changing characters. Technical details has all of it.
- Every warning is outside the closed sections, except the ones about the text of the
  description itself, which are beside that text and also in the key confirmation.

**State banner** (`PRState`, `pr-summary`)

- It says what happened, never who can release it: "Held: it edits a workflow",
  "Denied by bob" with the reason, "Released by alice", "Passed", "Checking now".
  "Held" has a cause, and says why a workflow needs a person, only when the page knows
  which check holds it (`holdingChecks`), that check finished, and its findings fit in a
  few words. With two objections it is "Held" alone.
- Denies that are too few to stop it have a banner of their own beside the first:
  "1 of 2 denies", who and why, and how many more people it takes. Overruled denies
  aren't counted, until there is a newer version: a release covers one commit, and a deny
  covers them all.
- It quotes three reasons at most. The cards below have all of them.
- `lib/decisionbox.ts` works out the banner and the box from one state.
- The decision (`getPR`) and the content (`getPRContent`: title, description,
  diff, findings and output) are separate reads, so either can be older.
  `lib/prcontent.ts` decides what the page may show together. A run's findings
  and output show only under the verdict with the same run id. The title and
  description show only when the input hash is the one `getPR` names; the diff
  also when it is for the decision's exact head and base.
- Anything that doesn't match is left out, and the page says it isn't loaded,
  for example "The latest findings aren't loaded. Use Refresh." "No
  findings were recorded" and "No recorded input" mean the gate recorded none.
- Output of a check that has no verdict in the decision is in Technical details. A
  card under What held it says that it is there and may be from another decision.
- A finding about a line links to it as "Line 12"; one about the whole file
  (line 0) links to the file's header as "Whole file". When there is no marker
  to link to, the card says why: no diff, not in the diff shown,
  past the lines shown, or not marked on this diff.
- The main view shows commits as 7 characters. Full hashes, ids, event numbers,
  decision reasons, costs, tokens and raw output are in Technical details.
- The page warns when the title or description has hidden or
  direction-changing characters. Titles in the lists have no such warning.
- A failed `explainHold` or `listPeople` never fails the page or signs anyone
  out. A 401 on the PR or its content does.
- People's names load beside the PR, release and proposal pages
  (`usePeopleNames`), one request at a time. No page or live refetch waits for
  them. Until they arrive a person shows as "Unknown person" with a short id.

**What the page knows** (`lib/releasefacts.ts`)

- The banner, the badge, the decision box, the key confirmation and the deny cards
  all read one record of what the page has been told (`Known`), so they can't
  disagree. Every answer goes into it by itself (`learn`): `getPR`, `explainHold`
  (also when the `getPR` beside it failed, or when it was read for the reason of a
  refusal), a release request, the answer to a signature or a start, and their 409s.
- Apart from denies, the badge is about the decision on screen alone. It can still say
  Released while the banner and the box say that a newer version is waiting.
- Two answers can disagree, and either can be the newer one. They are ordered by what
  only grows: denies, signatures, requests that ran out or were replaced by another
  one, finished checks. Everything else can be taken back, because the policy, the base
  or the commit can change back. There an answer is newer only when it was asked for
  after the other one had arrived. Where neither helps, the answer that offers less
  wins, until a later answer settles it.
- A check that has a verdict in any answer keeps it. Every check has one once `getPR`
  says `complete`, `explainHold` names none that is pending, or a release request
  exists.
- **What the checks concluded comes from `getPR` alone.** The cards, the passed checks,
  History and Technical details can only draw that answer. When another answer has a
  verdict or a result that it misses (`isBehind`), every part of the page says that there
  is something newer, and none says what the checks concluded or that something isn't there
  yet:

  | Part | While `getPR` is behind |
  | --- | --- |
  | Banner, badge and box | `behind`, or `finished` once every check has a verdict; never Held, `waiting` or a release button |
  | What the checks found, no passed checks, Checks and verdicts | "There are newer results than the ones here. Use Refresh to see them." |
  | Passed checks | The count says "loaded" |
  | Output of a check whose verdict only another answer has | Its result isn't loaded |
  | Status, History and Decision records, when `getPR` has no result | "Newer result", never "deciding" |
  | Decision state, and a missing settlement | "a newer result isn't loaded", "not loaded" |

  The states above these two in the table under Decision box go first, because they are true
  whatever the checks said. So once an answer says that a release counts, the box says
  Released, without a word about what GitHub shows. When a new verdict is known and no
  result yet, it still says "Checking now". The next live read or a Refresh brings the rest.
- The decision reasons in Technical details are headed "as recorded": a hold recorded
  early keeps the reasons that it had then.
- Facts are kept per decision. A decision that `explainHold` names and that is neither
  `getPR`'s nor in its `history` is a newer one. So is one from the `history` when
  `explainHold` was asked after that `getPR` arrived: installing an old policy again
  makes its decision the latest one. A newer decision hides everything that the page
  could say about the decision it shows, until a later answer names that one again.
- Denies are joined by id from every answer. The number of people is counted from that
  list, and the cards show it.
- A release is known from `getPR`, from `explainHold` or from a complete request. Only
  a deny that this answer didn't know undoes it, or a later answer that names who can
  sign. A `getPR` that still says `passes: false` doesn't, because the record follows
  a moment later. A request that enough people signed and that doesn't count was undone
  by a deny. That undoes only a release that overrules no more than this request lists,
  however late it is read.
- A release that isn't on `getPR`'s record shows while that decision is current, or once
  an answer asked for after that `getPR` shows that it is current again: an open or
  released request, or an `explainHold` that allows a release. An `explainHold` that says
  it passes doesn't show that, because it says so of an old decision too. Until then a
  newer version may be waiting, and the denies stand. After a change was taken
  back the box offers a release again only when `getPR` says that the decision is
  current, because the rest of the page is from that read too.
- A request is over for good once it expired, once it misses a known deny and isn't
  complete, once another one was made after it, or once `explainHold` allows a release
  and doesn't name it. Of two requests the newer one is the one that the gate made
  later, that lists more denies, or that is open in an answer asked for after the other
  one was known. When none of these tells, neither ends, and the page offers a key for
  neither until a later answer settles it.
- An `explainHold` that allows a release and names no request can overlap an answer that
  shows the reader's signature on an open one. That request may have run out since, so
  the page says neither that the reader has signed nor that they can sign, until a later
  answer settles it. A request that the reader hasn't signed keeps its key meanwhile.
- `superseded` isn't final. The gate works it out at each read from the current policy
  and commit, and the same request is `open` again when a change is taken back. An
  answer asked for since that shows it open ends it. So does one that shows that the
  decision is current and this request is over: then it ran out or was replaced, and the
  page says so. The same request being open again also ends a 409 to a signature: until
  then the key isn't offered again for that request.
- A signature belongs to a request. No missing or failed `explainHold` takes it away.
  While that request is `superseded`, or may be over, an `explainHold` that wasn't asked
  for since doesn't tell the reader that they can sign.
- A Refresh in which every read worked starts again, except for signatures and ended
  requests. `superseded` and a 409 stay too, until an answer as above ends them. This
  only decides what the page offers. The gate decides what counts.

**Denied pull requests** (`lib/denywords.ts`)

- The badge, the banner, the decision box, History and the decision state in
  Technical details look at the denies before `passes`, `status` and the settled
  check. The record and GitHub's check can be older than a deny, so a denied PR
  never reads as passed or released.
- A deny on the latest commit counts as well as one on the decision, whichever answer
  named it. While only a newer decision is known to be denied, that counts.
- When only a release request shows that a deny undid the release, no answer names the
  deny yet: "Someone denied this, so the release doesn't count. Use Refresh to read
  the deny."
- What held it starts with one card per deny (`pr-denies`): who, when and the
  reason. A deny made on another PR with the same commit names that PR. After a release
  it says "Overruled by a release." Only the banner says how many more it takes.
- The banner says "Denied by bob" or "Denied by 2 people", the reasons, and that a new
  push still needs a person. The box is titled "Denied", and its button is
  "Overrule and release". `data-deny` on the box is the state: none, below, stops or
  overruled.
- A deny names the commit it was signed for (`head_sha`). When every deny is from an
  earlier commit of this pull request the box says "Denied before, so a person
  decides", with who and why. It adds "Every check passes on this one." only when the
  decision has results and each of them is `pass`, and "Not every check passes on this
  one." when any isn't, whatever the decision's status.
- An `explainHold` answer that doesn't know every deny on the page is from before
  it, and is treated as no answer.
- A reason is untrusted text: a text node in its own `<bdi>`, never a link or
  markup, with a warning when it has hidden or direction-changing characters.

**Decision box** (`DecisionBox`, `release-panel`)

- It has a title, a sentence or two, the state's own button, and Deny beside it when the
  reader can deny. `data-state` is the first state that matches:

| State | Title | Button | Deny |
| --- | --- | --- | --- |
| `log`: the event log failed its check | Don't release anything | none | no |
| `unconfirmed`: a signature without an answer | We can't tell if that went through | Refresh | no |
| `sent`, `recorded`, `outdated`: what became of an attempt | Waiting for the gate; Your signature is recorded, or Release recorded; This can't be signed any more | none; Refresh for `outdated` | no |
| `changed`: a newer decision than the one the reader was reading | This changed while you were reading | Show the new version | no |
| `deny_recorded`: the gate recorded the reader's deny, and no answer names it yet | Your deny is recorded | Refresh | no |
| `none` | Not checked yet | none | no |
| `blocked`: the gate takes no release for this decision now | This can't be released now | none | no |
| `undone`: a deny that no answer names yet | Denied | Refresh | no |
| `stale` | A newer version is waiting | none | no |
| `released` | Released | none | yes |
| `approved` | Passed | none | yes |
| `behind`: another answer has a newer result than `getPR`, and a check has no verdict yet | There's a newer result | Refresh | no |
| `finished`: the same, and every check has a verdict | The checks have finished | Refresh | no |
| `waiting`: one check already holds it, and another has no verdict yet | Waiting for the other checks | none | yes |
| `deciding` | Checking now | none | no |
| `invalid`: the gate couldn't work out a result | This can't be released | none | yes |
| `already_signed` | 1 of 2 people released this, or You've signed | Open the request | yes |
| `can_sign` | Your decision; Denied; or Denied before, so a person decides | Release, or Overrule and release | yes |
| `worked_on_pr` | You can't release your own work | Open a request for someone else | yes |
| `not_on_release_list` | You can't release yet | Open a request for someone else | no |
| `key_waiting` | Your key is still waiting | Open a request for someone else | no |
| `key_type_refused` | Your key can't release here | Open a request for someone else | yes |
| `authors_unknown` | Nobody can release this | none | yes |
| `unknown`, no answer about who can release it | Couldn't check who can release it | Release, or none right after a refusal | yes |

- **Deny** (`deny-start-button`) shows in the states above with a yes, when `getPR` says
  `viewer_deny.state` is `can_deny` and the page knows of no deny that stops it or that
  the reader made and nothing overrules. In the other states the gate may take a deny too, but there
  is something newer to read first, or nothing to read yet. `viewer_deny` is a hint, as old as the last good `getPR`: the
  gate checks again. The box adds "You can still deny it." to `approved` and `released`.
  Release is the stronger button, except when an AI check objected: then Deny is. Deny is off while a
  release starts.
- For `key_waiting`, "Yours can be used from" a time, rounded up to the minute, shows
  when `getPR` says too that the reader's key is waiting. It never says that they can
  deny from then. The page reads itself again just after that time.
- While a deny stops it, the states before anyone can decide have the title "Denied".
- An objection or a failed check holds a pull request at once, and the gate takes no
  release before every check has a verdict. Until then the box is `waiting`: the banner
  and the badge say Held, and the box (`behind` too) names the checks without a verdict ("Still waiting
  for `first-check`."), or says "Still waiting for at least one check." when no
  `explainHold` named them. The last verdict (`verdict.recorded`) makes the page read
  again, and then the box offers the release.
- Nothing else on the page calls such a decision incomplete or says that it can't be
  released. The decision state in Technical details says "a check has no verdict yet"
  while the box is `waiting`. For a decision that isn't valid it says "invalid", and nothing
  about the checks.
- The hint about who can release it never locks signing; the server decides. Release
  opens the key confirmation on this page. "Open the request" and "Open a request for
  someone else" open the request's own page, to share.
- `changed` hides the release button until the reader chose "Show the new version",
  which reads the page again and moves focus to its title.
- Beside the state it says what the AI checks couldn't: "The AI review couldn't
  finish." when an AI check's run ended in an error, and "No AI opinion." when no AI
  check looked. A check is an AI check when its run names a provider.
- When the key confirmation closes, or a late answer to a signature arrives, the
  box says that newer thing, and the page is read again. What the page knows decides
  when such a line goes:
  - At once, also when the page read it before the line: a new decision, the
    release, or the reader's signature (that one doesn't replace a line that says
    enough people signed). A line that says that the reader's signature was recorded
    also goes when that request is over, and any line in the state's place when a deny
    is known that its request doesn't list.
  - The reader has signed, enough people have, or the pull request changed
    (`recorded` or `outdated`): the line takes the place of the page's state and its
    button. Any later read of the page ends it. A page that already says that
    nobody can sign this decision now, for example because there is a newer
    commit, base or policy, is never covered by such a line.
  - The result isn't known (`unconfirmed`): the line takes the place of the state too,
    and has only Refresh, so nobody signs twice by mistake. It stays through live
    updates and goes with a Refresh.
  - The prompt was cancelled ("Nothing was signed."), signing failed, or the request
    expired or would sign something else: the line is below the page's state. It
    stays through live updates, and goes with a Refresh or when the reader starts
    again.
  - `sent` goes only with the gate's answer, or with what ends every line at once.
  - A read that fails, or that can't say who may sign the same decision (`unknown`),
    ends no line. The gate gives no hint while it records a release.
- A line about a deny has its own rules (`denyLineEnds`), because a new decision or a release says
  nothing about whether the gate has the deny. It goes when an answer names that deny, or
  with a Refresh in which every read worked, which doesn't end `sent`. "We can't tell if that went
  through" stays through every other read. A line about a deny that was cancelled or
  refused also goes once the page knows of another deny by the reader. The line of a release
  never takes the place of a deny that was sent and has no answer yet.
- `finishDeny` says only that the deny is recorded, not whether it stops the pull
  request. So `deny_recorded` takes the place of everything that the deny could have made false, in
  the banner and the badge too, until an answer names the deny. An answer without it is
  an older one, whenever it was asked for, because a deny never goes away. Meanwhile a release request
  that doesn't list the deny gets no key.
- When the answer to a signature arrives after a deny that ended that request, the
  line is "Your signature was recorded, but someone has denied this pull request
  since.", beside the page's own state.
- When the gate refuses to start a release the page is read again. It says "This
  decision is no longer releasable; the state was refreshed." only when it was released,
  has a newer decision or can't be released now, and otherwise "The release couldn't
  start. Read what changed, then try again." Until an answer says that a release can
  start (`release.allowed`, or a deny that stops it), "Couldn't check who can release
  it" and "Needs a person" have no button. Focus moves to the page's title when the button
  that had it is gone.
- After a failed signature, or when the page's last reread failed as the
  confirmation closed, the box doesn't repeat an older "You can.". It says "Couldn't
  check who can release it" until the page is read again. It says the same while the
  reader's signature is on a request that may be over, or on a `superseded` one when the
  `explainHold` was asked for before that signature was read.
- `log` also shows after the confirmation has closed. A Refresh in which every read
  worked ends it, and connects live updates again.
- A released PR says who released it by login, using the summary only when it
  is for the decision shown and describes a release, or "Signed with a key." It adds "GitHub may
  not show it as passed." until the check run is settled as a success. It doesn't say that GitHub
  hasn't been updated: the check can say "Error" when the release's key was revoked.
- From 1100 px it is a sticky second column. Below that it is a bar fixed to
  the bottom, at most 40vh, with padding so it never covers content or focus. A
  long reason scrolls and the button stays in view.
  The order in the page is the same at every width.
- `web/src/testing/wholePage.ts` lists the words that no part of the page may say, closed
  sections too, once an answer has made them false. The same walks check it after every
  step, and `s457_waiting.test.tsx` checks it for orders of answers written by hand.
- `web/src/s419_random_steps.test.tsx` takes the banner, this box, the key
  confirmation and the deny dialog through random steps. It fails when a sentence contradicts what its row
  in `web/src/testing/releaseLines.ts` says makes it false. The rows are written by hand,
  so it finds only what they look for. It also fails when the answer to a deny was lost and
  the box doesn't say so. At the end it refreshes the page, and fails when the
  gate would take the reader's signature or deny and the page doesn't offer it. It doesn't notice a
  sentence that is missing, and its gate never goes back to a decision once it has made a
  newer one. Its reader is on the release list, off it, one who worked on it, or one whose
  deny already stands (the seeds pick among them), and the walks also check the words that
  claim the reader may release or deny. The other hints about who can sign or deny
  (`key_waiting`, `key_type_refused`, `authors_unknown` and the other `viewer_deny`
  states) don't come up; `web/src/lib/decisionbox.test.ts` and `web/src/s436_deny.test.tsx`
  have those.

**Diff** (`DiffView`, `pr-diff`)

- `lib/diff.ts` reads each hunk by the line counts in its `@@` header, never by
  line prefix, and drops no line. Lines have old and new numbers, `+` or `-`,
  and a tint, and each is its own isolated text node.
- File names come from the `---`/`+++` and rename lines, and from the `diff
  --git` line only when both halves are quoted or name the same path. Git does not quote
  spaces, so an ambiguous name stays unknown rather than being guessed: a PR
  author could otherwise pick a file name that takes another file's findings.
- A finding is matched to an exact path and new-file line, in any entry for that
  path. Marker ids come from the finding's index only. Markers are amber on a
  neutral background, and name the check and message for screen readers.
- When the counts don't add up, which includes most diffs cut at the 1 MiB cap,
  the lines are shown without numbers and the page says so, and that any
  findings can't be marked.
- Findings aren't marked, and the page says why, when the recorded content is
  for another commit or base than the decision.
- The first 2,000 lines show, or as many as needed to reach a marked line up to
  10,000, with a notice above and below and Show all.
- Lines with hidden or direction-changing characters are counted and marked,
  including a carriage return inside a line and blank fillers.

**Key confirmation** (`KeyConfirmation`, `key-confirmation`; for a release
`ReleaseConfirmation`)

- A dialog over the pull request. It opens once the release request exists, and
  only when that request is for the decision and commit on the page.
- It says what will happen: "You're letting acme/app #7 merge into main.", or
  "You're agreeing to let …" when more people must sign after this one. The
  sentence, the commit and the exact text come from what is signed, never from
  the page. The title in the heading comes from the page and isn't signed.
- When the request overrules denies the heading and the sentence say so ("This
  overrules 1 deny."), and a list has who denied it, when and why
  (`OverruledDenies`, `release-overrules`). It comes from the denies the request
  names, never from what the page read. The signed fields have one `overrules`
  row per deny id.
- Below that: the commit it covers, who has signed when more than one person is
  needed, and the login it is recorded as.
- What the page says is missing, cut off, hidden or not as expected in the title,
  the description, the findings of checks that didn't pass, the diff or its
  commits is repeated here, and so is the line that the pull request changed while
  it was read. Both take these lines from `pageWarnings` in `lib/prcontent.ts`.
  The dialog has the ones from when it opened and any the page adds while it is
  open.
- "Don't release anything until an admin has looked at it." shows when live
  updates or a reread report a failed event log. A failed reread, or closing and
  opening the dialog, doesn't clear it: only a good answer from what reported it
  does, or a Refresh in which every read of the page works.
- "Exactly what your key signs" has the signed fields, text and digest. It
  starts closed. Without fields (step 1 of adding a key) the text has it all.
- The key button and any error stay in view while the rest scrolls. The button
  asks for a fresh assertion over the same digest as the request's own page.
- The key button goes away, with the reason beside it, when the pull request has
  a new decision, or the request ran out, was released, was replaced, would sign
  something else, or already has the reader's signature. A release comes before
  running out. The page or the request can show the release, the new decision and
  the signature first; either is enough. While only the page shows the signature, once
  another request has released it, or after the gate refused the signature, the count of
  people who have signed is left out. What was being signed
  stays on screen; it is never swapped for something newer.
- It also goes away as soon as any read of the page or the hint shows a deny that
  the request doesn't name: "Someone denied this pull request, so this can't be
  signed any more. Close this and read the new deny." After closing, the page
  shows the deny and Overrule and release starts a new request. When only the
  request says that it was replaced the reason isn't known, so the dialog says the
  pull request "changed or was denied". When only `explainHold` shows that the
  request is over it says "This request ran out or was replaced, so it can't be signed
  any more. Close this and start again." When the page can't tell whether another
  request is newer, or `explainHold` says that the request is open again and its own last
  read doesn't, it says "We can't tell whether this request can still be signed. Close
  this and start again." It says that too when the reader signed the request and it may
  have run out since.
- After a 409 to the signature the key isn't offered again for that request, also when
  the read that follows fails, until a later answer says that it is open for the reader: "The gate refused your signature, so this can't be signed
  any more. Close this and read what changed."
- It also goes away while the result of a signature isn't known: after a lost
  answer, until a read of the request succeeds.
- "Nothing was signed" and "Nothing was released" are about one attempt. They go
  once a later read shows a release, a new decision, that the request ran out, or
  the reader's signature.
- When live updates are off or a reread failed it says that it may not notice a
  change, and that the gate checks again.
- After the gate has answered with a failure the button says "Checking the latest
  state…" until the reads that follow are done.
- It can always be closed. Closing during the key prompt ends the prompt and
  sends nothing. A signature already sent can't be taken back, so the box says
  that it was sent, and then the answer as described under Decision box.

**Deny dialog** (`DenyDialog`, `useDenySigning`)

- Two steps over the pull request. The first (`deny-dialog`) asks why, and Continue calls
  `beginDeny`. The second is the key confirmation, for what the gate answered; its key button
  calls `finishDeny`. Back goes to the reason, until the signature is on its way.
- The field takes what the gate takes (`facts.ValidateDenyReason`): up to 500 code
  points, and no character that isn't printed or renders as nothing; the dialog names the first one that it
  can't use. Line breaks, tabs and other spaces become plain spaces as they are typed, so that what is on screen
  is what is signed. It says that everyone who can read this gate can see the reason.
- The reason stays in the page's memory while the page is open, also after a failure or
  after closing the dialog, and goes once the deny is recorded. It isn't stored anywhere.
- No key prompt opens unless the gate's answer is a deny of this pull request with
  exactly this reason, names at least one key, and its challenge is the `deny_id`. The
  page doesn't work out the digest again, as with a release. Otherwise it says "The gate's answer isn't for what you
  asked, so nothing was signed." Any of the keys that the gate named can sign.
- The sentence and the exact text come from what is signed. The heading has the
  page's title only when it belongs to the version on screen and has no hidden characters, and else
  "Deny app #7?". The title isn't signed.
- It says what the deny does: with one person needed, that the gate won't pass it unless a
  release overrules the deny, and that it can still merge until GitHub is updated when the last
  settled check is a success; with more, how many it takes. Always that it doesn't undo a
  merge, and "GitHub doesn't show your reason." (`onGitHub` in `lib/denywords.ts`). It doesn't say
  what the check will show, because the page can't know: "Denied"; "Error", for example when the key
  of an earlier release was revoked; or no change while more people are needed.
- Five minutes after the gate's answer arrived the dialog goes back to the reason, by elapsed time.
  It does so too when the page reads that the reader has denied it somewhere else.
- It uses the page's one refresh gate, which `useReleaseSigning` owns: nothing is read
  while the key prompt is open, and a release and a deny can't be signed at once.
- It shows the text of a refusal only for the gate's own refusals of a deny, by their problem
  code. For anything else, such as a proxy's 429, it says that the gate gave no usable answer.
- After a refused signature the page is read before the dialog says why. When an
  answer names the deny, it was recorded after all, and the dialog closes.

**Signing pages** (Release confirmation and Approve a change)

- Approve a change uses the pull request page's layout and is described below.
- The release page shows what is being approved first, then `SignPanel`. From
  1100 px the panel is a second column, sticky with a scrolling body when the
  window is at least 600 px high; below that width it follows the evidence.
- The panel's scrolling body has the quorum, the signers by login and the exact
  signed text. Its footer, always in view while the panel is sticky, has the
  digest, messages and the Sign button. When space is short the
  messages scroll on their own; the digest and the button stay in view.
- On both, the key button asks for a fresh WebAuthn assertion over the request's
  digest with user verification, and posts only `{assertion}`.
- Technical details has the request or proposal id and each approval's
  credential id and event number.
- Each request, proposal and PR has its own page state: moving to another one,
  with Back or Forward too, starts clean. An answer that arrives after the
  reader has left changes nothing and opens no page, except that a 401 still
  asks for sign-in. The same goes for a closed key confirmation, except that the
  decision box still says what became of a signature that was already sent, unless the page
  already shows as much or, for one that was recorded, that nobody can sign that
  decision any more. That answer
  never closes a newer confirmation.

**Release confirmation** (`/release-requests/{request_id}`)

- The main column links to the PR and shows the exact signed fields with
  Created and Expires.
- When the release overrules denies it lists them as the key confirmation does, and
  says "A new push needs a new release, because the deny stays."
- States: open, released ("Release complete:"), expired ("This request expired
  before enough people signed it." with a link back to the PR; it doesn't say that
  nothing was released, because a newer request may have done it) and superseded
  ("by a newer commit, base, policy or deny"). Expiry
  sends no event, so the page refetches just after `expires_at`.
- Leaving while the key prompt is open closes the prompt and sends nothing, also
  when the key is touched just then. A signature already sent can't be taken
  back.

**Approve a change** (`/proposals/{proposal_id}`, the `approve_url` the API
returns)

- The page keeps two kinds of facts apart. **The change** never changes: its title,
  sentence and warnings come from the signed action, the effect the gate worked out and
  the key list (`changeWords` in `lib/changewords.ts`). **Its state** can change
  while the page is open. The decision box, the button and the key confirmation all
  take it from one answer of the gate through one function (`changeState` in
  `lib/changestate.ts`), so they can't disagree.
- The title says what the change does: "Add carol as a member", "Let bob add a key",
  "Add a key to your account", "Remove a key of bob", "Remove bob's last key", "Start
  with these rules" or "Change the rules". The lines under it say what is
  in the change, and the warnings come next (`ChangeRisks`).
- The decision box (`ChangeBox`) says how it stands, how many more admins are needed,
  when it starts or runs out, and who approved it. It is laid out as on the pull
  request page: a second column from 1100 px. On narrower screens the whole box is
  pinned to the bottom of the window, covers up to 40% of its height and scrolls inside,
  with its buttons always in view. There, why Approve is off and what a failed try came to
  stand first in the box. What it covers, warnings too, is reached by scrolling the page.
- States: "Waiting for approval", "You approved this", "Approved, not in effect yet",
  "Applied", "This ran out", "Out of date" and "Rejected" ("bob rejected this change on
  <time>. It was not applied.", with "An admin" while bob's name isn't loaded). They say no more than `api/openapi.yaml` does: an applied change may
  have been replaced since, and an out-of-date one may have failed when it was due.
  A status the page doesn't know says so and offers nothing.
- Approve opens the key confirmation (`ChangeConfirmation`), which asks the title as a question,
  repeats the sentence, every warning and the state, and has the signed fields, text and
  digest one click away. Once the change can't be approved any more, it says why and
  the key button goes away.
- Reject stands beside Approve while the change waits for approval or is approved and not in
  effect yet, for everyone with the Admin role (`canBeRejected` in `lib/rejectwords.ts`). Nothing
  that turns Approve off because the change can't be read turns Reject off: not being able to read a
  change is no reason to let it stand.
- Two changes can't be rejected by the person they are about, and the box says so instead of
  showing the button: one that removes the reader's own key (from `listKeys`), and one that leaves
  them off the admin list (from `getProposalPolicy`; an empty list counts every admin). Both are
  fixed in the change, so the line stays. The button is off while that is being read. When the read
  fails the button is on, and the gate decides.
- Reject calls `beginRejectProposal` first and opens its key confirmation (`RejectConfirmation`,
  `useRejectSigning`) only when the answer rejects this exact change, names at least one key, and its
  challenge isn't the change's own digest, which would approve it. Otherwise the box says "The gate's
  answer isn't for what you asked, so nothing was signed." The key button calls
  `finishRejectProposal` with only the assertion. Any key that the gate named can sign.
- That confirmation says "Your key rejects this change. It doesn't approve it.", that one admin's
  reject is enough, that it changes no rules, people or keys, and that anyone can suggest the same
  again. The signed fields, text and digest are the reject's own. An approval by somebody else doesn't
  stop it. A change that is closed meanwhile does, and the dialog says how it stands.
- A reject runs out five minutes after the gate's answer arrived, by elapsed time. The dialog then
  closes and the box says so. After any answer to a signature it closes too, because the gate takes
  each started reject once.
- Approve and Reject share the page's refresh gate and its one line about the last try, so
  only one of them can run at a time.
- Warnings are on the page and in the key confirmation, never in a closed section:
  a loosening change, an added admin, code or keys sent to a new destination, hidden
  characters in the rules, and somebody's last key. None of them turns Approve off.
- Approve is off:
  - while the text to approve is missing (for a rule change, the list of changes or the
    two rules documents, with Retry in the same line) or doesn't match the signed hashes;
  - when the action has a field, a kind or a role that this page doesn't know. Then the page
    says "We can't put this change in plain words" and shows the whole signed action
    outside Technical details;
  - after a read that would sign something else, until the page is loaded again;
  - while a try is running, and after a lost answer until the next read that succeeds.
- No answer says whether this reader may approve, and an Admin whom the rules leave out of
  their admin list may not. So the page says "Only admins can approve or reject", never that the
  reader, or whoever started the change, may.
- The page is shown for good, long after the change was applied too. So its sentences say
  what is in the change, not what will happen next or what somebody can do now. No answer it
  reads says whether an invite link was made or used, so the invite section says when the
  gate makes one: once, only for an admin (or, for `key.enroll`, the person it is for), and
  not once the person has a key, the approval was used for one, or the rules ask for two
  rounds. It shows for good as well.
- **What changes**, for a rule change, has the gate's own list grouped by risk, with
  the old and new values. "Also in this change" lists every value that differs between
  the two rules documents and that no record of that list shows (`unlistedChanges` in
  `lib/policyleaves.ts`). It knows no field by name, so a new field is listed too. The two
  lists can overlap, so the page gives no number of all changes. A test changes
  every field a policy can have, with the gate's real records
  (`internal/policydiff/s367_test.go` writes them), and fails when one isn't on the page.
- **Full text** has old and new prompts, rule fields and shortened values from
  `getProposalPolicy`. Rule changes, omitted changes and shortened values that match no
  field show both full policies there; otherwise both are in Technical details. Values with
  hidden or direction-changing characters carry a warning.
- The starter summary shows when the change is exactly Setup's starter change.
- When the release or admin list changes, "People in this change" shows the login next
  to each id and who is added to, removed from or stays on each list; it leaves that
  out when the lists were shortened and the full policies didn't load. Logins found by
  id come from `listPeople` and `listKeys`, so the page says that they are not part of
  what is signed, and where the signed id is: beside the name in this list, and under
  Technical details for a key.
- Signed fields are `action`, `org`, `base_policy_hash`, `applies_at`, `nonce`
  and `expires`, plus `policy_hash` for `policy.change`, `github_login`,
  `roles` and `first_key` (when true) for `person.add`, `person_id` for
  `key.enroll` and `credential_id` for `key.revoke`.
- A 403 says the account or key may not approve and suggests a different key. A link in
  the box signs out to use one on the same page.
- A pending `key.revoke` shows the last-key warning (below), a short "Checking"
  line until the keys, rules and people load, and a line saying it can't tell
  when the keys fail. The page rereads all three on every live refresh
  (`useRevokeFacts`), because another change can make this the last key while
  the page is open. The last answer stays until the next one arrives, and a
  failed read replaces it.
- An applied `person.add` without a first key, and the invite section, say that another
  link needs a new approval, and for whom People has New invite link: somebody with no open
  link and no usable or waiting key. A 409 says only that no link was made and that
  the gate said this change can't give one.
- A change that runs out or becomes due sends no event at that moment, so the page
  rereads it just after `expires_at` and `applies_at`, and every 30 seconds while the
  gate still has to catch up.
- `web/src/s367_random_steps.test.tsx` takes the page through random steps, with lost,
  late and old answers, other admins and a reader who approves, rejects, makes the invite link, cancels
  or fails. The reader is an admin that the rules list, an Admin that they don't, or a Member
  (the kinds in `web/src/testing/readers.ts`), and sometimes the person the key is for. The change may have been applied before the page
  opens, with its link not made, made or used. It fails when a sentence on the page or in the
  key confirmation is false for what the page has been told or for the link, or has no row in `web/src/testing/changeModel.ts`.

**People** (`/people`)

- Everyone on the gate, by GitHub login, with role, status, keys and whether
  they can release. The list, the keys and the rules (`listPeople`, `listKeys`,
  `getPolicy`) load separately, and only a 401 on the list signs out. When the
  keys or rules fail, the list still shows and every action is off.
- Status is one of Active, "Key waiting until …", "Invite open until …", "No
  open invite link" and "No usable key". `lib/keystate.ts` decides what a key
  can do from the facts on the page: usable, waiting, refused by the release
  rules, or revoked. These are hints. The gate decides when a key is used.
- When the keys or the release rules didn't load, the status says "Keys not
  loaded" or, for someone with an active key, "Rules not loaded", because the
  rules may refuse that key. A notice says which actions wait for them, and
  every action is off, Review and sign in an open form included, and an open
  Revoke question closes. A failed first load or Refresh does this; a failed
  live update keeps the last answer. When the People list fails on Refresh, its
  rows stay, but "No open invite link" becomes "Invite link not loaded" without
  its buttons, and the last-key warning says that a new link depends on admins.
- Opening a person's keys shows each key's type, state and date. Technical
  details there has the same raw fields as on My keys, for that person's keys.
- Actions show only for a person with the Admin role. Members see the same list
  without them. Hiding them protects nothing; the server checks every request.
  An Admin whom the rules leave out of the admin list is marked "Can't approve
  changes yet".
- Every action starts a change and opens its approval page through the
  sanitized same-origin `approve_url`. Nothing on this page signs or applies
  anything.
- **Add person** takes a GitHub username and Member or Admin. It checks the
  username like the server and that nobody on the list has it, then starts
  `person.add`. A refetch never changes what was typed in an open form. While the
  rules aren't loaded the form says that it can't tell when there is an invite
  link, because the rules may ask for a second signed change first.
- **Get invite link** opens the `person.add` change that brought the person in,
  where the first link is made. It shows while they have not linked GitHub and
  no link is open, unless the rules ask for two approval rounds. **New invite
  link** starts `key.enroll`; it also shows for a linked person with no usable
  or waiting key.
- **Allow to release** shows for someone with a usable key who is not on the
  release list. It adds them at the end and leaves the rest of the policy as it
  is. It reads the policy again first, and stops when it changed.
- **Revoke** starts `key.revoke`. It asks first when there is a last-key warning.
- At 720 px or less each person is a card and every value has a visible label.
- People can't be removed, roles can't be changed and an open invite link can't
  be cancelled; the page says so.

**My keys** (`/keys`)

- The signed-in person's keys with their state. The hint says how adding a key
  works and how long a new key waits, and suggests two keys while fewer than two
  are usable. It says "Checking the release rules…" until the policy read
  settles, and "Couldn't check the release rules." when it failed.
- "Usable now" shows only once the keys and the rules answered, because the
  rules may refuse the key. After a failed key list the old rows stay, but until
  a retry succeeds nothing says whether a key is usable, waiting or refused, the
  hint doesn't suggest two keys, Revoke is off and an open Revoke question
  closes. A failed key list and a failed Revoke or Add have separate errors.
  Reads of the list are numbered, and an older answer never replaces a newer one.
- Each key shows its type, state and dates. Technical details below the table
  has each key's credential ID, AAGUID, algorithm and sign count, under the
  key's type and date. A Revoke button is named by the same type and date.
- Revoke asks first (`RevokeKeyDialog`) when there is a last-key warning.

**Adding a key** (My keys; `useAddKey`, `AddKeyDialog`, `AddKeyStatus`, texts in
`lib/addkey.ts`; the gate's side is in [enrollment](enrollment.md#add-another-key))

- "Add another key" asks the gate to begin. That is no read (it can open a
  request and it replaces the open step), so it only runs on that click.
- Step 1 confirms with the key of this session, in the shared key confirmation.
  When the reader's own approval is the last one missing, it says that the
  signature also approves the request. No dialog opens when the answer is for
  another person or org, or would sign something other than the request shown.
- Step 2 creates the new key. It has its own button, because browsers want a
  click for each key prompt.
- Each step says until when it is open, and closes by itself after that. Closing a
  dialog or leaving the page aborts the prompt, and a key touched late sends
  nothing. While the new key is on its way, closing only hides the dialog.
- The page never retries. When a step can't go on, the dialog closes, the page
  says why, and Add another key starts again. A cancelled prompt or a refused key
  leaves the step open.
- "Your new key was added." needs the gate's 201 or the key in the key list.
  After any other answer the page reads the list first, and says "Checking whether
  your new key was added…". The sentence is worked out from the newest list each
  time.
- After a lost answer the gate may have added the key, or may still do it. That
  stays on the page, as "About an earlier try: …", also while and after the person
  tries again, until a key list settles it. Leaving or reloading the page
  forgets it, and the list shows the keys the account has by then. So a try that failed
  only says "No key was added this time", never that the account has no new key.
- When the request still needs approval or time, a panel says so, with the count,
  the times and a link. It never says who has approved, because the answer that
  opens it doesn't: an admin reads that they can sign "if you haven't signed it
  yet". Refresh rereads the request. The panel isn't kept over a reload; Add
  another key shows it again without a second request.
- `web/src/s369_random_steps.test.tsx` takes the flow through random steps, with
  lost and late answers, a second tab and gate restarts. It fails when the page and the
  gate disagree on whether a key was added, or when the page forgets a key whose
  answer was lost.

**Last-key warning** (My keys, People and the approval page; `lastKeyWarning` in
`lib/keystate.ts`)

- It shows for the last usable key, for the only active key, for a waiting key
  when the release rules refuse the others, and when the page doesn't have the
  rules (still loading or failed) and the person has other active keys. On My
  keys, a question asked only for that last reason closes when the rules arrive
  and leave nothing to warn about. A waiting or refused key is never called
  usable. There is no warning when another usable key stays, or for a refused
  key when another active key stays.
- It says what the person can't do without the key. They can still sign in with
  a waiting or refused key, but not release or approve.
- It then says how they get a new key. When another key is only waiting, it says
  when that key becomes usable. Otherwise it depends on the other admins: a new
  invite link takes `governance.admin_quorum` of them, or every effective admin
  when that is not set. The page counts the other effective admins with a usable
  key and says that they can approve a link, or that there are not enough. It
  says that it depends on admins when the rules or people didn't load, or when
  enough admins have a key that is only waiting.
- It is advice; the server still allows the change.

**Other screens**

- **Rules:** `/policy` (menu link, all policy sections with prompts
  and base URLs as plain text, thresholds with effective ranges, defaults for
  omitted governance/release fields, proposals list with an Effect column, who rejected a
  rejected one and when ("by an admin" while no name has loaded), and cursor Load more
  linking to `/proposals/{id}`, loading/empty/error states, stable testids).
  Admins and approvers show by name: only a count while no names have loaded,
  and "Unknown person (per_aaaa…)" (the first 8 characters of the id and "…")
  for an id that isn't among the loaded names.
  Allowed key models show as "Any" or a count. Technical details after the release
  rules has the fingerprint, the version, the exact admin and approver ids and
  the AAGUID allowlist.
  A plain-words summary section (`policy-summary`, `policy/summary.ts`
  `policySummary(policy, names)`) comes first, above the
  detail sections, which stay in their order and, except Technical details, are
  never folded.
  `validatePolicyDocument` runs inside a try: a throw or any issue shows only
  the warning callout "This page can't put these rules in plain words. Read
  the details below.". Otherwise each line is text and code segments rendered
  as React text nodes (links are React Links): one line per check in policy
  order, required rules then required AI checks then advisory, first six then
  "N more checks are listed under Checks." ("1 more check is listed" for one);
  a protected_paths rule covers the
  classes its rule names (sensitive includes privileged), while legacy
  `ci-workflow-edits` without a rule and AI checks can object in all three
  classes; the subject is "Workflow edits" when the protected paths are
  exactly `.github/workflows`, otherwise "Changes to `a`, `b`, `c` and N more
  protected paths" (singular "the protected path `p`" and "1 more protected
  path" when there is one). A required check is held (`w >= hold` in every applicable
  class), needs a person (not held, but `w >= hold` or the other checks cannot
  reach `pass` in every applicable class) or counts (anything else), matching
  `engine.Decide`; an advisory line says its findings don't hold a pull
  request; an AI line adds endpoint host and model; an old rule check without
  a rule and id other than `ci-workflow-edits` gets its own "This page
  doesn't know what rule check ID does" line. Release lines give the required
  count, the release list (up to five names from `usePeopleNames`, none while
  loading or failed, `personName` for unknown ids), the People link and
  working-key note, the initiator rule, and the one-person or
  everyone-on-list nobody-can-release cases when `allow_initiators` is off
  and `required` equals the list length. Closing lines say when no release is
  needed and that a check that can't finish holds the PR, name one or several
  repos (first five then "and N more"), and link Status; with no repos a
  warning line comes first with an Open Setup link. Empty adds an Open Setup
  link, error uses `overviewErrorMessage` plus "Choose Refresh to try
  again.", proposals empty adds "Changes made with Edit rules appear here.",
  and a proposals error shows the error plus that hint and no empty text: a
  failed proposals read is unknown, not an empty list, so Refresh shows
  "Loading proposals…" until the retry answers.
- **Edit rules:** the protected `/policy/edit` screen creates `policy.change` proposals and is linked from Rules.
  Technical details after the form has the fingerprint and version the edit is based on.
  A structured form covers the full policy document: checks (id, mode, weight,
  per-class weights, kind, and LLM prompt/model ref/bounds/rate/spend/fallback),
  model endpoints (ref, provider, model id, base URL, `key_name` only — never a
  secret key value, price, limits, capability), thresholds, class paths, gated
  repos, governance (admins sorted/de-duplicated on submit,
  omitted-vs-explicit-0 quorum and delays) and release rules (required,
  approvers in order, allow flags, aaguids and optional request TTL). Admins and
  approvers are ticked by GitHub login (`PersonPicker`), with each person's role
  and "no usable key yet", which is left out while the keys aren't loaded. The admin picker lists people with the Admin role and
  says that ticking nobody lets every Admin approve. An id that is not on the
  People list stays visible and is kept. The exact ids stay in a closed "Person
  ids" section, and are the only fields when the People list fails. Client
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
  mutation, no idempotency key), accepts 200/201, navigates only through the sanitized same-origin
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
  copies are distinct, as are a setup code the browser lost during the GitHub
  redirect, a page open at another origin than the gate's and blocked storage
  (the server still has the code, so opening the same link again continues),
  and a used/expired setup code tells the first admin to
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
  the invite usable. `/setup` (protected, account link for admins) renders
  the one five-step list (`setup/steps.ts`: Create your organization · Sign in
  with GitHub · Create your key · Connect a repo and sign the starter rules ·
  Require the check on GitHub; steps 1–3 done once signed in, 4 when the
  current policy lists a repo, 5 only when MC-D-002 and MC-D-003 are `ok` for
  the first gated repo). The list shows only once the policy answered, because
  only the policy says which step is next. Step 4 takes a repo name with the org fixed (pasting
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
  summary (and the applied "Setup: require the check on GitHub" link), and only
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
  "Setup: require the check on GitHub" -> `/setup`; key labels are shared in
  `components/KeyType.tsx` (Synced passkey / Hardware or device key, plus
  Approved key model when allowlisted).
- **Status:** the protected `/posture` UI screen opens with "Does
  GitHub enforce the gate?" (`posture-drift-status`), one card per repo in
  `gatedRepoList` (`posture-repo`) from `GET /v1/doctor` (`runDoctor`), default
  branch only. `useRepoDoctors` runs doctor after the policy loads and on
  Refresh for the first 10 repos, at most two at a time with a 60 s timeout,
  leaving the rest for Check now; a newer run, Refresh or leaving the page
  drops older answers, a re-check clears the old answer first, a 401 signs
  out, and one repo failing never affects another. Each card (`repoPosture`
  in `setup/doctor.ts`) reads the repo's findings plus the org-scope
  `MC-D-012` and expects all ten probes (`MC-D-001` to `005`, `010` to
  `014`): a missing probe or a status other than `ok`, `finding` or `unknown`
  counts as "Couldn't check", repeated findings for one probe count by the
  worst status (`finding`, then `unknown`, then `ok`), an unknown probe id
  shows by its id, and the result is only good when all ten are ok. The headline picks the first of
  `evaluateEnforceDoctor` cannot-enforce, not-enforcing or not-pinned, an
  `MC-D-010` finding, done with problems, problems found so far, done with
  settings that couldn't be checked, couldn't check whether GitHub enforces
  it, or done when all ten are ok. Each card shows the repo name, the
  headline in `posture-repo-status`, "Checked YYYY-MM-DD HH:MM UTC.", "Only
  the default branch, main, was checked." when targets carry `@branch`,
  problem and couldn't-check rows (badge, probe label, evidence, Fix, and
  "Only a person can fix this." when `person_only`), passing probes in a
  closed Details ("N settings are OK"), the `mc enforce --org OWNER
  OWNER/REPO` command and Setup's `gh api` sentence for not-enforcing and
  not-pinned, and Check again (`posture-repo-check-button`) or Check now.
  Other states: Checking GitHub…, not checked yet after the first 10,
  Couldn't check with `overviewErrorMessage` and "Choose Check again. If it
  keeps failing, check that the gate and its signer are running." (never
  "GitHub didn't answer"), and a 403 "Your role can't see this. Ask an
  Admin.". No repos shows "No repos are connected, so there is nothing to
  check on GitHub." with an Open Setup link; no policy keeps its empty text
  and adds the Setup link; a policy error uses `overviewErrorMessage` plus
  "Choose Refresh to try again.". Under the cards "What this page doesn't
  check" lists branches other than the default (`mc doctor --org ORG --repo
  OWNER/REPO --branch NAME`), the event-log mirror (`mc doctor --host`),
  deploy keys, other Apps with write access and org owners, and where models
  run. Below it stays the policy-derived detail from `GET /v1/policy`
  (`loadPolicy`): gated repositories with the not-gated note, checks
  with mode, kind, weight, class weights, model ref, vendor and endpoint host
  and LLM prompts as plain `<pre>` text; thresholds; class paths; raw release
  quorum/rules and governance values, with people by name from `listPeople` (as
  on Rules), an empty approver list as "None", no key model list as "Any", and
  other omitted fields as "Not set", never client-invented defaults; and sorted model/vendor cards with provider,
  model, endpoint host (safe fallback), key name only, price/limits/capability
  and the checks using each model. Technical details at the bottom has the
  fingerprint, the version, the exact admin and approver ids and the AAGUID
  allowlist. Loading, no-policy (404) empty and escaped
  error states are included with stable `posture*` testids. All policy, model
  and doctor strings render as React text nodes only (no data-built links).
- **Activity log:** the protected `/audit` UI screen shows the event log in
  plain words, read-only, using the verified `GET /v1/events` JSON page form
  (SSE and stream slots are not used). It uses
  `loadEventsPage` in `web/src/auth/flows.ts`. It probes `after=0&limit=1`
  for the head, loads the newest page `after=max(head-100,0)&limit=100`, pages
  older with `limit=min(100, firstSeq-1)` and `after=firstSeq-1-limit`
  prepended deduped, checks for new events with `after=lastSeq&limit=100`
  appended deduped and updates the head, and offers manual Refresh that
  replaces the rows with the newest page (so more than 100 new events cannot
  leave an unfillable gap) with no auto SSE tail or timers. While busy, the
  buttons carry `aria-disabled` and ignore clicks instead of `disabled`, so
  focus is not lost; when Load older reaches event 1 and disappears, focus
  moves to a "That's the start of the log." line in its place only if focus
  was still on the button or had fallen to the page body, never from another
  control the user moved to. Rows are keyed by `seq` (the row index only when
  seq is missing), so open Raw JSON sections and Show all state survive
  Check for new events. The screen is
  a list (`audit-table` stays on the list element), not an eight-column table:
  each row (`audit-row`) shows the event time, `#seq`, its sentence and a
  closed Raw JSON section, in three columns above 720 px and one column at 720
  px or less. Every event type the gate records has a sentence: the 11
  Home types share `web/src/lib/activity.ts` wording and the other 20 live
  in `web/src/lib/auditwords.ts`, from an explicit `switch` whose default is
  the unknown row. A sentence contains only checked repos, logins, check ids
  (`^[a-z0-9][a-z0-9-]{0,62}$`), addresses, numbers and fixed words; never a
  branch name, file path, PR title, model name, error text or token owner; a
  missing or malformed field falls back to a general sentence and hostile
  text never enters a sentence. A `run.recorded` error outcome says the check
  couldn't finish on the PR and never that it ran, because the gate records
  an error when it refused to start the check or lost the run; with no usable
  outcome the sentence says a run was recorded. Its rows have no links
  (they ignore the link `activity.ts` returns for Home). The PR name
  (`app #1`) comes from
  a loaded `decision.opened`, `pr.snapshot` / `pr.input` and release actions
  carry their own checked repo and number, and proposal wording comes from
  the matching loaded `proposal.created` action (otherwise "a change"); words
  are worked out from all loaded rows on every render, so rows that straddle
  a page gain their PR or change name when the older page arrives. An unknown
  type is never guessed: its row (`audit-unknown-event`) says "This page
  doesn't know this event type:" with its name as text in `<code>` (hidden
  and direction-changing characters escaped as `\uXXXX`) and its Raw JSON.
  Raw JSON (`audit-raw-json`) is the whole event as the API
  returned it, including the hashes, in a native collapsed `<details>` whose
  summary has visually hidden text so its name is "Raw JSON of event 150";
  it is pretty-printed plain-text `<pre>` (React text nodes only) showing the
  first 8 KiB of UTF-8 bytes with a "truncated for display" marker that never
  splits a character, and a Show all button for the full text. Hidden and
  direction-changing characters are written as `\uXXXX` escapes, one per
  UTF-16 unit, so the raw JSON stays valid and parses back to the same value.
  Names for sentences come from `loadPeople` and `loadKeys` through
  `activityContext`, loaded beside the page on load and on Refresh; they
  never delay or fail it, and without them the general sentences show. The
  chain status keeps its three kinds, its test id and `role="status"`
  (`alert` for a failure): "This is the whole log: 150 events. The gate
  checked every one against the hash chain." only when every loaded row has a
  finite seq and the rows are contiguous 1..head; "Showing events 51 to 150
  of 150. The gate checked these against the hash chain. To check the whole
  log, run mc audit verify." for contiguous rows otherwise (with singular
  "1 event" and "Showing event 4 of 4" wording); and a gap says
  that some events between these aren't shown and never gives a range; an
  empty log says nothing to verify. Errors use `overviewErrorMessage` plus a
  next step naming the button that failed (Refresh, Load older or Check for
  new events); a 403 says "Your role can't see this. Ask an Admin."; an empty
  log says "Nothing has been recorded yet. Choose Refresh after a pull
  request or a change arrives."; a `chain_invalid` problem shows an explicit
  failure alert saying the gate's event log failed its check, not to release
  anything until an admin has looked at it, that the requested events aren't
  shown, and to run `mc audit verify`, and never appends bad rows; rows
  already loaded stay. That alert stays until the button whose read failed
  (Refresh, Load older or Check for new events) gets a good answer: the server
  checks only the events it returns, so another button's answer proves nothing
  about them. After a Refresh, Load older can ask for newer events than the
  ones that failed; its good answer then ends the alert, and the read that
  reaches the failed events brings it back. A plain error never removes it. A
  plain error stays until its own
  button or Refresh succeeds, and meanwhile no chain status and no empty text
  shows. Loading, empty, error and 401 states are handled (a
  401 signs out), and all event fields and payloads render as React text
  nodes only (no data-built links). Stable testids are `audit`,
  `audit-loading`, `audit-table`, `audit-row`, `audit-raw-json`,
  `audit-unknown-event`, `audit-chain-status`, `audit-refresh-button`,
  `audit-load-older-button`, `audit-load-newer-button` and `audit-empty`.
- **Invites and key revocation:** on `/proposals/{proposal_id}`, an applied `key.enroll` or
  `person.add` proposal with signed `first_key: true` shows "Create enrollment invite" when status is
  `applied`; the page's sentence says beforehand that the change covers one. The invite help text says when the gate makes the link, that it works once and runs out after 15 minutes, and that another link needs a new `key.enroll` approval. Clicking calls `createEnrollInvite`
  with only `{proposal_id}` (session cookie, same-origin credentials and the
  server's exact-Origin CSRF gate), keeps the returned invite URL in
  component-only React state (a reducer that drops it on dismiss, refresh,
  unmount, proposal change, a new attempt or failure), renders it once in a
  read-only field with a Copy button, with invite id, person and UTC expiry plus an
  explicit shown-once/not-stored-or-logged/15-minute warning, never puts it
  in storage, cookies, URL/history, console/logs, analytics or error text,
  and handles 401, 403 refusal, 404, 409 ("the gate said
  that this change can't give one"), 500/network failures with
  invite URL/token material redacted from error text. On `/keys`, each active
  own-key row has a "Revoke key" action (revoked rows show no action) that
  calls `revokeKey` with the encoded credential id and navigates only to the
  same-origin sanitized `approve_url` or `/proposals/{id}` fallback, with a
  disabled/busy state, 401 gate, 403 refusal message, 404/409 list refresh,
  and existing active/revoked status display preserved. Shared additions:
  `createEnrollInviteFlow`, `requestKeyRevokeFlow`, `keyRevokeStartPath` and
  `redactInviteMaterial` in `web/src/auth/flows.ts`; `EnrollmentInvite` type
  in `web/src/api/client.ts`; stable testids `keys`, `keys-loading`,
  `keys-revoke-button`,
  `proposal-invite-panel`, `proposal-invite-url`,
  `proposal-invite-create-button`, `proposal-invite-dismiss-button`; minimal
  `.invite-panel` CSS; `navigate` passed from `App.tsx` to `KeysPage`. The
  source scan also forbids `console` output in UI source.
- **Control locks and policy round trips:** on `/proposals/{proposal_id}`, while an
  enrollment invite request is in flight (`inviteState.kind === "busy"`),
  Refresh, the page's sign-out link/control, every app-shell menu and account
  link and the shell's Sign out button are disabled, and their handlers, app-shell
  `go`/sign-out and browser back/forward (`popstate`) guard against a route
  change or reset that would unmount the page and drop the one-time 201
  response (retry is 409). `ProposalPage` reports the in-flight state to `App`
  through `onInviteBusyChange` (with an unmount cleanup), `App` locks
  `AppShell` controls (disabled/`aria-disabled`/title explanation) and ignores
  route/sign-out changes while locked, with an
  `a[aria-disabled="true"]` style for `.app-nav` and `.account-links` in
  `web/src/styles/shell.css`, and controls
  re-enable after the invite
  settles (created/idle/error) or the page unmounts without affecting other
  pages. Edit rules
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
- The submit button on Edit rules stays disabled while the form equals the loaded policy.

### Signing in the browser

- **Browser wrapper:** `web/src/auth/webauthn.ts` maps the API's WebAuthn
  options to `navigator.credentials` with no library: discoverable sign-in
  omits `allowCredentials` and requires user verification; enrollment creates
  a resident ES256 credential with attestation `none`, user verification
  required and active exclusions; fresh release/proposal assertions sign the
  server digest with user verification required, binding the session
  credential id remembered in non-secret `sessionStorage` when available and
  falling back to discoverable; a deny and a reject instead allow each of the credential ids that
  the gate named. Sign-in, the dedicated Create organization
  screen (code typed or from the stripped fragment, org confirmation, GitHub
  link, code and GitHub-done marker in `sessionStorage`, reload redeem-first
  fallback, error copies, key creation then sign-in on `/setup`; synced-key
  refusal shows "This key type isn't accepted" and keeps the invite usable),
  invite enrollment on `/enroll` ("Join ORG" after inspect; fragment token read
  and stripped, GitHub OAuth redirect restricted to http(s), key creation in
  the click handler, retry with a fresh redeem, same key-type-refused state),
  the Setup screen and the approval page's starter-rules summary described
  above, My keys
  (filtered to the signed-in person; status, "Add another key" as described above and a
  per-active-key "Revoke key" action that starts a `key.revoke` proposal via
  `revokeKey` and navigates only to the sanitized same-origin `approve_url`
  or `/proposals/{id}` fallback, with busy/disabled and 401/403/404/409/500
  handling and no direct revocation path), the pull request list and PR detail (release start only for releasable
  current decisions)
  render all untrusted strings as text only; release confirmation shows the
  exact signed action fields, digest, display text, quorum and approvals (on the
  pull request page the key confirmation does, for the same request), posts
  only the fresh assertion over the digest, updates quorum/released state and
  reloads on 409 with 403/401 handling, supporting two-person quorum across
  sessions; proposal approval is described under Approve a change: it posts
  only the fresh assertion over the digest from the session credential (the
  server requires the assertion credential to equal the session credential),
  and handles stale/replay/refusal/session errors plus sign-out to switch keys;
  for an applied `key.enroll` proposal
  or an applied `person.add` proposal with signed `first_key: true` the same
  screen offers "Create enrollment invite" (with the 15-minute help text), calls `createEnrollInvite` with
  only `{proposal_id}`,
  shows the returned one-time invite URL once in a read-only field with Copy, in
  component-only state with a shown-once/15-minute expiry warning, and clears
  it on dismiss, refresh, unmount, proposal change or failure (never written
  to storage, cookies, URL/history, console/logs or error text; errors redact
  any invite fragment/token material), with 403 refusal, 404, 409
  `invalid_state` message, 401 session and generic failure
  handling; sign-out failures other than 401 keep the local session so the
  user can retry, and session-boot failures other than 401 show a retryable
  error instead of the sign-in screen.

### Live updates and screen states

The pull request list, the PR page, People and both signing pages update themselves through one
hook, `lib/useEvents.ts`, over the existing event stream.

- **Stream:** the page reads the head with `GET /v1/events?after=0&limit=1`,
  opens a same-origin `EventSource` from there, and refetches once on every
  open to cover the gap. It reads only an event's `type` and `seq`.
- **Events that refetch:** lists use `decision.*`, `verdict.recorded`,
  `release.recorded`, `deny.recorded`, `policy.version`, `pr.input` and
  `pr.snapshot`. The PR page adds
  `pr.snapshot`, `run.recorded`, `release.requested`, `signer.settled`,
  `credential.enrolled` and `credential.revoked`, and also refetches when the reader's
  waiting key becomes usable, which has no event. The
  release page uses `release.recorded`, `deny.recorded`, `decision.*`, `pr.snapshot` and
  `policy.version`; the proposal page `proposal.*` and `policy.version`. People
  uses `person.*`, `credential.enrolled`, `credential.revoked`,
  `proposal.applied` and `policy.version`, and also refetches when the next open
  invite runs out or waiting key becomes usable, which has no event. Home
  refetches its six reads and row hints on `decision.*`, `release.recorded`,
  `policy.version`, `pr.input`, `run.recorded`, `deny.recorded`, `proposal.*`,
  `person.*`, `credential.enrolled` and `credential.revoked`; its doctor check is not
  live.
- **Pace:** a refetch waits 250 ms, so a burst of events causes one. One runs at a time, and events
  that arrive meanwhile cause one more after it.
- **Connection:** the stream closes while the tab is hidden. A closed stream
  retries after 5 s, doubling to 60 s. A 403 on reading the head, or the server
  ending the stream for lack of access, stops it. `chain_invalid` stops it and
  shows the unhealthy warning. `LiveStatus` says "Live updates are off. Use
  Refresh." when it is off, and Refresh always works.
- **Quiet:** a live refetch never shows a loading state, and a failed one keeps
  the old data. Home, both lists, the PR page, the release page and the proposal
  page then say
  "Couldn't refresh. This may be out of date. Use Refresh." (`StaleNote`,
  `stale-note`) until a good read; on the PR page that is about `getPR`, which has
  the denies. When only `getPR` failed, the page still takes in what the `explainHold`
  beside it said, for example a deny, a release or a newer decision. Without old data there is only the error, and nothing about denies
  either way. A request of a live refetch without a full answer after 60 s
  counts as failed, so it can't hold up later ones. The two reads after a
  failed release signature, the reload and the reason for a refusal, have the
  same limit, because live updates wait for them. Signing, other actions and
  people's names have no such limit.
- **Failed or unanswered reads:** what a read would have said is unknown until
  it answers. A sentence that calls something empty, healthy, usable or done
  shows only when the last first load or Refresh behind it succeeded. The page
  says that it is loading or what went wrong, and that error stays until a retry
  succeeds, not until one starts. Rows already loaded may stay beside the
  error. Reads that only add names are silent when they fail.
  `web/src/s331_read_facts.test.tsx` checks this for every signed-in screen:
  each read has no answer, fails (500, 403, no connection, `chain_invalid`) on
  the first load and on Refresh, and is asked again. The sentences and the
  exceptions are in `web/src/testing/readFactRows.ts`. A sentence listed under
  one read is a problem under every other read of that screen too, and so is any
  line that waited for an answer and outlives its failure, until the row says
  that it may stand without that read.
- **Overlaps:** only the newest request may change a page. An event that
  arrives during a load, or during Load more, causes a refetch after it.
- **Lists** reload the pages already shown, up to 4; Load more brings back the
  rest. A list load is two reads (all, then needs_release), together one answer.
- **PR page:** the content (up to 1 MiB of diff) is reread only when the input,
  the decision, its verdicts or whether it is current changed since it was last
  read. After a failed read, or
  one that doesn't match the decision, the next refetch reads it again; the page
  never retries by itself. When the decision moves, the page says "This pull
  request changed while you were reading. You're now looking at commit abc1234."
  Until that commit's diff and findings are on the page it says "The decision
  shown is for commit abc1234." instead.

The signing pages and the pull request page have a refresh gate, which is
security-critical:

- It locks before the key prompt until the answer is applied, and while an
  invite is being created or on screen.
- While it is locked, no refetch starts and request, proposal or pull request
  answers already in flight are dropped, those of an explicit Refresh too. One refetch runs when it unlocks, or
  when the invite is dismissed.
- The page never swaps what is being signed. A refetch, or the reload after a
  failed signature, applies only when `digest`, `display` and `action` are
  identical. Otherwise the old view stays, Sign is disabled and the page says
  "This request changed. Reload the page before signing." (in the key
  confirmation: "What your key would sign has changed. Close this and start
  again.").
- A click signs only when the request drawn on screen signs the same as the
  newest answer. An answer that has arrived but isn't drawn yet is not signed.
- In the key confirmation a click also checks the newest answer about the pull
  request, so a new decision blocks it at once.

What a failed signature says:

| Case | Text |
| --- | --- |
| Prompt cancelled or timed out | "Nothing was signed. The key prompt was cancelled or timed out. Try again when you're ready." |
| Other key error | "Nothing was signed." and the reason |
| 403 on a release | "Nothing was released. You're not allowed to release this." and the viewer reason, when the PR's latest decision is the one being signed |
| 409, replay or changed state | What the server said, then a reload |
| 403 or 409 on a deny | What the server said, in the past tense, or "The gate refused your signature. Start again." when it gave no reason. Never that nothing was recorded |
| 403 or 409 on a reject | What the gate said when it has a sentence for the case, "The change was no longer open." for its general 409, and else "The gate refused your signature. Start again." Never that nothing was recorded. It goes once the change shows the reader's own reject |
| No answer, an unreadable one or 5xx after a deny's prompt | "We can't tell if that went through" on the page, until an answer names the deny or a Refresh works |
| No answer, an unreadable one or 5xx after the prompt | "We couldn't confirm that your signature arrived.", then a reload; it never retries by itself |

After the last one, neither signing page nor the key confirmation lets the reader
sign again until a read of the request or proposal succeeds, because the signature
may have counted.

After a reload the message adds "The latest state is shown." only if the reload
worked, and "We couldn't load the latest state. Use Refresh before you try
again." if it didn't. A later read corrects both: a good one changes the second to
the first, and a failed one removes the first. If a read found something else to
sign, the message adds neither, because the page says the request changed. "Nothing
was signed" goes when a later read shows the reader's signature, or that the request
or proposal is no longer open.

The key confirmation shows the state it read itself, so it adds nothing when the
newest read worked, and "We couldn't load the latest state. Close this and use Refresh
before you try again." when it didn't.

When a deny can't start, nothing was signed and the reason stays: the dialog says what the
server said for a 403 or 409, "The gate didn't accept this reason. Change it and try
again." for a 400, "The gate's event log failed its check, so it couldn't start the deny."
for `chain_invalid`, and "The gate gave no usable answer, so nothing was signed. Try again." for
no answer or another 5xx.

When a reject can't start, nothing was signed and the box says why: the gate's own sentence for a
403 or 409 that has one, "The change was no longer open.", "The gate didn't let you reject this
change. Only admins can, with a key that the rules accept.", or the same words as a deny for
`chain_invalid` and for an answer that isn't the gate's. None of them says that another admin can or has
to reject it: on a gate with one admin nobody can, and someone who became an admin after the change was
suggested can't either.

When a page can't load:

- `chain_invalid`: "The gate's event log failed its check. Don't release
  anything until an admin has looked at it."
- Any other 5xx: "The gate had an error." No answer: "Can't reach the gate."
- The API has no field for GitHub being unreachable. A missing `settlement`
  after a release only says "GitHub may not show it as passed."

### Packages

- `internal/webui/`: embedded UI handler: assets/ placeholder, SPA serving, ui_not_built, CSP/security headers
- `web/`: React + TypeScript Vite UI: routes, typed API client, WebAuthn wrapper, text-only components and screens, committed generated API types

## Not built yet

- Removing people and changing roles (#236), and a server check that refuses to
  revoke a key the gate can't do without (#198).
- Grouped sections on Edit rules and the accessibility pass on the other screens (#325).
- A count badge on the menu items (#374).
- Host doctor findings and jurisdiction facts on Status, and Status checks of branches other than the default one (#127).
- Showing price, limits and capability of added or removed models in the policy diff (#254).
- A link from the GitHub check to the gate (#266).
- Who denied a pull request and why, on the GitHub check (#469).
- An AI summary at the top of the pull request page (#371).
- Noticing closed pull requests on GitHub (#343); the list says a closed one
  may still be listed.
- After a push back to an earlier commit, the pull request page showing that commit's
  own decision; and Home and the list knowing of every pull request whose version was
  checked for another one that has moved on (#460).
- The random-step test for the rest of the pull request page (the badge and the deny
  cards).
- Rule changes in plain words on the approval page (#467). Until then it shows the
  gate's list of changed values.
- Requesting direct attestation in the browser. `web/src/auth/webauthn.ts` always asks for `none`, so a key model on the allowlist that FIDO metadata knows is refused (#281).
