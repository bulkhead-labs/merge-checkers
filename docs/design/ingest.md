# Ingest and the reconciler

## Goal

Every open PR on a gated repository should be read from GitHub itself and stored as facts. A webhook only says "look again"; its contents are never trusted.

## How it works today

- **The webhook receiver** (`internal/ingest.Receiver`) treats a delivery as
  a trigger: POST and `application/json` only, body capped at 1 MiB, the raw
  body is read before any parsing, and exactly one `X-Hub-Signature-256`
  (HMAC-SHA256, compared with `hmac.Equal`) must verify first; an empty secret
  is refused at construction, so there is no unauthenticated mode. Only then
  are `X-GitHub-Event`/`X-GitHub-Delivery` and minimal routing hints read:
  gated repo matched case-insensitively, and for `pull_request` and
  `pull_request_review` only the PR number; `push` triggers an immediate repo
  reconcile; `ping` is 200 and other events are ignored with 202. The payload
  is never trusted for SHAs, files, title or sender: the trigger re-reads the
  PR from the API. Triggers go through a bounded coalescing queue keyed by PR;
  a full queue returns 503 and flags the repo for reconcile. `mc serve` runs it with the webhook secret.
- **The reconciler** (`internal/ingest.Reconciler`) polls open PRs per gated
  repo with `If-None-Match`/ETag caching (a 304 does not count against the
  rate limit). It re-ingests a PR whose latest snapshot head/base/base_ref
  moved (including a retarget between branches at the same SHA, or an older snapshot with empty `base_ref`), whose manifest policy hash differs
  from the current policy, or whose last ingest failed. A per-owner rate gate updates from every response's rate headers,
  pauses below a remaining floor until Reset (clamped to 1 h), and honours a
  403/429 or `Retry-After`; 5xx and network failures back off exponentially
  with jitter (1 s to 5 min) per repo. `mc serve` runs it.
- **The flow:** ingest the PR → snapshot the diff and base files as
  content-addressed blobs → one run per check on the queue → each verdict is an
  event → combine into a decision → the signer settles it with GitHub. Ingest
  takes a repo-scoped read token from the signer's `mint-read-token` (purpose
  `ingest`, cached until 5 minutes before expiry, never logged). One pass
  reads the PR and files, merge base and diff, base files at the merge base,
  protected-path symlinks, initiators and PR text (one untrusted blob), then
  re-reads the PR and restarts up to three times if head, base, `base_ref` or
  `changed_files` moved. Only API truth is used; `base_ref` is the base
  branch ref read from GitHub's PR API, never the webhook payload, and is
  stored on both `pr.snapshot` and `pr.input`. `internal/ingest.Builder`
  (build.go) is the no-write builder for this pass, kept separate so backtests can reuse it;
  an empty diff with non-zero `changed_files` is recorded as `diff_unavailable`
  and the input is unreadable rather than readable "no changes". This
  fail-closed empty-diff rule applies to live ingest too (a model check records
  an error instead of judging an empty diff). Initiators are the PR author,
  commit authors and committers, and anyone who ever submitted an `APPROVED`
  review; a later `COMMENTED` or `CHANGES_REQUESTED` review does not erase an
  approval, and a `DISMISSED` review counts too because GitHub no longer
  reports its prior state (counting extra initiators only refuses more
  releases, never fewer). `initiators_complete` covers only the commit and review reads.
  Blobs are stored first, then
  `pr.snapshot` and `pr.input` are appended in one transaction under
  `mc_lock_head`; byte-identical payloads append nothing. `pr.snapshot` keeps
  paths byte-for-byte, sorts entries/links, sets `complete=false` on a
  truncated changed-file list (including the 3,000-file cap), invalid UTF-8
  path, or a cut-short/looping symlink walk, and records
  `initiators_complete=true` only when every commit and review page was read
  in full (`false` past 250 commits or `MaxCommits`, a leftover commit page,
  or a commit/review page bound cut short). Ingest records `pr.input` with
  the input hash (SHA-256 of the canonical JCS manifest blob) and `readable`
  plus sorted closed-set reasons; unreadable input means later checks wait,
  never pass.

### Packages

- `internal/prinput/`: PR input manifest types and strict decoders shared by ingest and the API
- `internal/ingest/`: PR snapshotter, webhook receiver and ETag reconciler; build.go exposes the no-write Builder that live ingest uses

## Not built yet

- Pushers as initiators, initiators of PRs that share a head commit, and PRs from forks (#196). `product.md` names anyone who pushed; today commit identities can be forged or unmapped.
- Backtests, which will reuse the builder (#200).
- A bound on event times that lie in the future (#199, #210).
