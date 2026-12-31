# Data model and the event log

## Goal

Everything the gate decides should be rebuildable and checkable from one insert-only, hash-chained log per organization.

## How it works today

### The log

Every fact is an event in an append-only, hash-chained log per org; the tables
people query are projections written in the same transaction.

- **The log:** `events(org_id, seq, at, type, actor, subject, writer, body,
  prev_hash, hash)` with `hash = sha256(prev_hash ‖ body)`. `body` holds the
  exact canonical JCS bytes (RFC 8785) produced and checked in Go, never a
  hashed `jsonb` column (`jsonb` rewrites numbers and key order); the other
  columns are copies of envelope fields kept for indexing and checked against
  the body. The full envelope, field rules, vectors and reason codes are in
  [`docs/spec/event-log.md`](../spec/event-log.md). `seq` starts at 1 with a
  32-zero-byte genesis `prev_hash`; `writer` is the database session user.
  `mc_lock_head(org)` is a `SECURITY DEFINER` function that creates and locks
  the org's `event_heads` row so concurrent appends serialize per org, and a
  `BEFORE INSERT` trigger refuses a wrong seq, `prev_hash`, hash, forged
  `writer`, an event type the session user may not append (writer-to-type
  matrix in Roles and grants) or mismatched columns and advances the head in
  the same transaction; `mc_lock_decision(org, decision_id)` is a
  `SECURITY DEFINER` row lock on `decisions` for the worker.
  No role has UPDATE or DELETE on the log, and triggers refuse UPDATE, DELETE
  and TRUNCATE even for the owner and under `session_replication_role =
  replica` (`ENABLE ALWAYS`). `event_heads` refuses delete/truncate and
  non-increasing seq the same way. `mc audit verify` walks the chain in a
  read-only `REPEATABLE READ` snapshot per org and compares the head.
  The Activity log screen shows server-verified event pages in plain words with the
  raw JSON on demand, reports the whole log only for contiguous 1..head and
  otherwise a partial or gap indicator, and points at `mc audit verify` for
  full-log verification. A new event type needs a sentence in
  `web/src/lib/auditwords.ts` (or `activity.ts` for Home types) and a
  realistic sample in `web/src/lib/testdata/auditEvents.json`; `make check`
  fails until both exist and the sample still decodes strictly into its Go
  struct.
- **Roles and grants:** `mc_owner` owns the schema and runs goose; `mc_app` is
  the app/serve and CLI role; `mc_worker` is the worker role (migration
  `00022_mc_worker.sql`); `mc_signer` reads only the tables settling needs (no API tokens,
  enrollment, proposals or queue) and can only append `signer.*` events; `mc_mirror` is the optional mirror reader/exporter role.
  `store.EnsureRoles` creates all five roles LOGIN without passwords and fails
  closed on privileged attributes, duplicate names or membership in another
  role (including `mc_owner`); `PrepareDatabase` grants schema `USAGE` and
  revokes `CREATE` for the runtime roles, and public gets nothing on the
  event-log objects.
  The `events_before_insert` trigger maps the database session user to the
  event types it may append: `mc_worker` may append only `run.recorded` and
  `verdict.recorded`; `mc_signer` may append only `signer.*`;
  `mc_app` may append everything except `signer.*`; anyone else (including
  the owner) may append nothing. `key.recovery_*` events (reserved, no writer yet) are refused for the worker and allowed for `mc_app`. `mc_app` and
  `mc_signer` get `SELECT, INSERT` on `events`, `SELECT` on `event_heads` and
  `signer_facts`, and `EXECUTE` on `mc_lock_head`. `mc_worker` gets
  `SELECT, INSERT` on `events`, `blobs`, `runs` and `verdicts`; `SELECT` on
  `decisions`; `SELECT, INSERT, UPDATE` on `river_job` and `river_queue` plus
  `USAGE` on `river_job_id_seq`, the `river_job_state` type and
  `river_job_state_in_bitmask`; and `EXECUTE` on `mc_lock_head` and
  `mc_lock_decision(org, decision_id)` (a `SECURITY DEFINER` row lock so the
  worker can serialize with serve's combine/sweep without `UPDATE` on
  `decisions`). It gets nothing on sessions, tokens, people, credentials,
  invites, proposals, releases, `event_heads`, `policy_versions`,
  `signer_facts`, `mirror_state` or `river_leader`. `mc_signer` has no write
  grant on any projection table; signer-written facts are read through the
  `signer_facts` view over `events`. The shared verified fact loaders in
  `internal/facts`, used by serve, the worker and the signer, accept
  `mc_worker` or `mc_app` for `run.recorded`/`verdict.recorded`; every other
  app fact stays `mc_app` only. This is not a full security boundary while database roles have no passwords.
- **Projections** are ordinary tables written by projectors inside the append
  transaction; a projector failure rolls the whole append back. A test replays
  the log through the same verifying reader into empty tables and compares,
  proving every table can be rebuilt from events. `api_token` is a projection
  of `api_token.issued` and `api_token.revoked`; the SHA-256 token hash is in
  the event body and the plaintext token never is. The token facts' actor is
  `host-cli` (from `mc token`) or `apitest` (tests).
- **Blobs:** `blobs(org_id, digest, size, data, created_at)` is
  insert-only content-addressed storage, keyed by `(org_id, digest)` where
  `digest` is the 32-byte SHA-256 of `data`. A `BEFORE INSERT` trigger refuses
  a mismatched digest/size or a row over 16 MiB, and `ENABLE ALWAYS` triggers
  refuse UPDATE, DELETE and TRUNCATE even for the owner; `mc_app` has SELECT,
  INSERT, `mc_signer` has SELECT, public nothing. `internal/blob.Store` is the
  interface (Postgres in `pgblob` now, S3 later); `Get` re-hashes and fails
  closed on a mismatch. `blobs` is not a projection: it cannot be rebuilt from
  events, and events refer to it by digest; manifest blobs pin the input hash.
- **`org_id` on every row** from day one. v0.1 runs one org per install; the
  managed tier needs the column. Goose's own `goose_db_version` bookkeeping
  table and River's tables (`river_job`, `river_migration`, `river_queue`,
  `river_leader`, `river_notification`) are the two named exceptions without
  `org_id`; every job's args carry the org. River's schema is committed as
  goose migrations (`00006`–`00013`) and checked by a drift test.
- **"Never rerolls" is in the schema:** a unique index on
  `decisions(org_id, repo, head_sha, base_sha, base_ref, policy_hash)`
  (migration `00024_base_ref.sql`; older rows keep `base_ref = ''`). The
  decision id is `sha256(JCS({org, repo, head, base, base_ref, policy_hash}))`
  with `base_ref` omitted when empty so old ids verify, and the policy hash
  is `sha256(JCS(policy))`, both computed by `engine`; the index columns are
  the decision id's inputs. `runs`, `verdicts` and `decision.recorded` are
  likewise unique per decision/check.
- **Flow projections** (migration `00005_flow_projections.sql`, all rebuildable
  from events): `policy_versions(org_id, policy_hash, seq, body)` primary key
  `(org_id, policy_hash, seq)` from migration `00021_policy_versions_seq.sql`
  so a reinstalled historical policy hash (A→B→A) keeps one row per event seq;
  `decisions` (key columns including `base_ref`, class, snapshot_seq,
  input_hash, opened_seq, outcome, complete, valid, recorded_seq), `runs` (input hash, check, attempts,
  outcome, error, provider, model, output digest, cost, tokens, latency, seq)
  and `verdicts(org_id, decision_id, check_id, kind, run_id, at, seq)` with
  unique `(org_id, decision_id, check_id)`. `mc_app` has SELECT/INSERT (plus
  UPDATE on `decisions` only); `mc_signer` has SELECT on all four; `mc_worker`
  has SELECT/INSERT on `runs` and `verdicts` and SELECT only on `decisions`
  (locking through `mc_lock_decision`), with nothing on `policy_versions`.
  Additive migration `00014_decisions_pr_index.sql` adds
  `decisions(org_id, repo, pr, opened_seq DESC)` for the PR read endpoints.
- The pure validators sit beside the decoders in `internal/facts`, so projectors and loaders apply the same rules.
- The down migration of `00024_base_ref.sql` fails when two decisions differ only by `base_ref`.

### Facts the flow reads

- **Decision facts:** `pr.snapshot` and `pr.input` carry `base_ref` (omitted on legacy rows without it); the decision key and signed release action carry `base_ref` (omitted when empty on legacy events so old ids/digests verify, while `engine.Decide` rejects empty `base_ref` so old decisions never pass). `policy.version`, `pr.snapshot`, `pr.input`,
  `decision.opened`, `decision.recorded`, `release.requested`,
  `release.recorded` and `deny.recorded` are written by `mc_app`; `run.recorded` and
  `verdict.recorded` are written by `mc_worker` for normal checks (the serve
  recovery sweep still records `run_lost` rows as `mc_app`; legacy `mc_app`
  rows stay valid for both); `signer.settled` and `signer.posting` are written by `mc_signer`. The
  signer reads the policy, snapshot, verdicts, releases and denies, and, to judge
  a success already on GitHub again, `decision.opened` and `decision.recorded`;
  `release.requested` and the other flow facts are app-only and documented under
  "App-written facts the signer does not read". `release.requested` projects into `release_requests` (migration
  `00017_release_requests.sql`) in the same transaction and `events.Replay`
  rebuilds it byte for byte; `mc_signer` has SELECT only. The envelope, exact payload fields and
  writers are in
  [`docs/spec/decision-events.md`](../spec/decision-events.md), and migration
  `00002` adds the additive `events(org_id, type, subject)` index the signer's
  fact loader uses. The gated repo list is in the policy document (`repos`),
  covered by the policy hash. For every loaded row the signer checks
  `hash == sha256(prev_hash || body)`, strict body decode, copied columns and
  the expected writer; any failure is an error, never a skip. The signer never
  reads `pr.input`; ingest and reconcile validate it through the same strict
  loader. A settle does not walk the whole chain (`mc audit verify` does).
  Migration `00025_deny_purpose.sql` adds the indexes that find a denied PR's
  events and decisions by commit: `events(org_id, type, lower(subject))` and
  `decisions(org_id, head_sha)`.
- **Migrations that can't be undone once used:** the down migration of
  `00026_proposal_rejected.sql` refuses while the log has a `proposal.rejected`
  event or a nonce used to reject, because older code would let a rejected change
  be approved.

### Entities

| Entity | What it holds |
| --- | --- |
| person | GitHub login and id, roles |
| credential | WebAuthn public key, AAGUID, backup-eligible flag, sign counter, enrolled and usable-after times |
| api_token | hashed token, scope (`read` or `propose`), owner, expiry |
| policy_version | checks, weights, thresholds, change classes, paths, gated repos; immutable, named by its content hash |
| proposal | a settings change, its approvals (key signatures), the time it applies, and who rejected it if someone did |
| run | one check on one input: input hash, check, attempts, outcome, error, provider/model (empty for rules), raw output blob digest, cost, tokens, latency. An AI check's summary is only inside that blob, so the event and its hash chain cover it by digest and no event, stream or mirror row carries the text |
| verdict | pass, deny, grey or error, with findings tied to diff lines |
| decision | the combined outcome for (org, repo, head, base, base branch, policy), unique per key; recorded once when complete or held |
| release | key signatures releasing one decision for one commit |
| deny | one key signature stopping a pull request, with the reason; read from the log, no table of its own |
| blob | content-addressed bytes in `blobs` (SHA-256 checked in the database, insert-only); Postgres in v0.1, S3 later behind `blob.Store` |

### Packages

- `internal/events/`: the event envelope, the append path, projector dispatch, replay and chain verification
- `internal/facts/`: strict event payloads, validators and the verified loaders the app, worker and signer share
- `internal/jcs/`: canonical JSON (RFC 8785; objects, arrays, strings, booleans, null and integers only)
- `internal/audit/`: mc audit verify: walks the chain and head; `--mirror` (host-only read-only, separate mirror-read credentials, bucket prerequisites, strict manifests/anchors/Parquet/chain/head comparison, warnings and exit semantics)
- `internal/blob/`: content-addressed blob Store interface; pgblob/ Postgres insert-only implementation
- `internal/store/queries/`: sqlc output (committed); storetest/ shares pgtest Options

## Not built yet

- `alert_endpoint` and `delivery` tables (#165), and a `secret` table for runtime secrets (#214).
- One Postgres login per service (#152).
- `key.recovery_*` events and the command that writes them (#198).
- Blob retention and garbage collection; decide it together with backup and restore.
- S3 as a blob store.
- A signed heartbeat that carries the chain head (#165).
