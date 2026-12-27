# The off-host event-log mirror

## Goal

A team can keep a second, write-once copy of the event log outside the gate's host, prove it matches, and load it into a data warehouse. It is optional and never sits in the gate's path.

## How it works today

- **The optional off-host mirror** (`mc mirror`) is a separate follower process/role, not inside
  `serve`, `worker` or `signer`, so it neither widens the worker's hostile-input
  surface nor adds S3 egress/credentials to the API/UI process. It connects as
  the least-privilege `mc_mirror` database role (read-only on
  `events`/`event_heads`, DML on its own `mirror_state`), holds only
  prefix-scoped read+write S3 credentials (no delete/retention changes) from
  `secrets/mirror.sops.yaml`, has no GitHub App/model keys and no inbound
  listener, and connects only to Postgres and the configured S3 endpoint
  host:443. The code keeps to that; no network rule enforces it yet.
  Verification (`mc audit verify --mirror`) uses separate host-side read-only
  credentials from `secrets/mirror-read.sops.yaml`, which are never mounted
  into the mirror; the spec, Parquet/JCS format, WORM requirements, verify
  reasons/exit codes and MinIO + ClickHouse e2e pipeline are in
  [`docs/spec/event-log-mirror.md`](../spec/event-log-mirror.md); the operator
  runbook is [`docs/runbooks/event-log-mirror.md`](../runbooks/event-log-mirror.md)
  and the optional compose overlay is `deploy/compose/compose.mirror.yaml`.
  Default `mc dev` roles do not include it and need no Docker.
- **Optional WORM mirror:** the head row catches tail truncation by someone who can bypass the trigger but does not rewrite the head; someone who can rewrite both is caught only by a copy outside the host. The optional off-host event-log mirror adds a second off-host copy to S3-compatible WORM storage per
  [`docs/spec/event-log-mirror.md`](../spec/event-log-mirror.md): optional
  `mirror` role/process follows the log, validates every row (writers
  `mc_app`, `mc_worker` and `mc_signer`), writes bounded streamed Parquet+zstd
  segments (`mc-event-mirror-v1`, one row per event, `body` exact canonical
  JCS BINARY) under write-once
  `v1/orgs/<org_sha256>/...date=YYYY-MM-DD/seg-...` keys, then a canonical JCS
  manifest (`mc-event-mirror-manifest-v1`, the segment commit point) and anchor
  (`mc-event-mirror-anchor-v1`), and only then advances its checkpoint. Bucket
  setup requires versioning + object lock with bucket default **Compliance**
  mode 365 days (operator-configurable), prefix-scoped read+write mirror
  credentials (`GetObject` + required `ListBucket` on the prefix for
  retry/compare/crash-recovery/missing-anchor repair/reconcile, with no
  Delete/PutObjectRetention/PutObjectLegalHold/BypassGovernance), TLS in transit,
  operator SSE at rest (no client-side encryption in v0.1 so ClickHouse/DWHs
  load Parquet directly), and egress only to the S3 endpoint host:443.
  Postgres remains primary and the mirror is best-effort, never blocking
  appends/decisions/holds/releases and never the restore source of record;
  failures/lag are retried and alerted, and `mc audit verify --mirror` verifies
  the Postgres chain, strict manifests/anchors, Parquet schema/footer, object
  SHA-256, row chain/body/columns and heads (reasons `mirror_behind`,
  `mirror_ahead`, `head_diverged`, `mirror_gap`, `mirror_truncated`,
  `mirror_reordered`, `mirror_missing_object`, `mirror_bucket_prerequisite`,
  `mirror_manifest_invalid`, `mirror_anchor_missing`, `mirror_anchor_invalid`,
  `mirror_object_hash_mismatch`, `mirror_object_invalid`,
  `mirror_body_invalid`, `mirror_chain_mismatch`; exit 0 only when Postgres and
  mirror agree, 1 on any mismatch including behind, 2 on usage/settings/
  connection/auth/bucket prerequisites).
  Retention expiry is a documented residual risk: after 365 days objects can be
  deleted/replaced and verification reports missing/hash/head mismatches.
- **Mirror state and `mc_mirror` (migration `00019_event_mirror.sql` ):**
  `mirror_state(org_id PRIMARY KEY, last_seq, last_hash, last_manifest_key,
  last_anchor_key, last_success_at, last_attempt_at, last_error,
  consecutive_failures)` is a named non-projection operational exception like
  `blobs`/`enroll_invites`, rebuildable from manifests and updated only after
  data + manifest + anchor PUTs succeed in one CAS transaction keyed on the
  prior `last_seq` (`last_error` has no secrets/bodies; failure updates only
  attempt/error/failure-count fields). `store.EnsureRoles` creates the runtime
  role `mc_mirror` (LOGIN without password, same fail-closed attribute,
  distinct-name and membership checks) with only `SELECT` on `events` and
  `event_heads`, `SELECT, INSERT, UPDATE` on `mirror_state`, nothing else and
  no `CREATE` on `public`; `mc_app` gets `SELECT` on `mirror_state` for serve's
  watcher/doctor so it can alert on mirror failure/lag without S3 credentials;
  `mc_signer` and `PUBLIC` get nothing; no role gets `DELETE`. `internal/mirror`
  runs short-lived advisory-locked exporter sessions per org
  (`mc_mirror:<org>`) on dedicated session connections outside the discovery
  query pool (capped at the pool's `MaxConns`/16), so discovery keeps pool
  capacity and every org progresses; it backfills from `seq 1` and never
  silently at head, plans segments from bounded metadata-only reads, streams
  and validates every row with `events.VerifyRow` one row at a time without
  materializing a full page, streams bounded Parquet segments to write-once
  keys (single conditional PUT or multipart with Abort on error), commits via
  manifest then anchor then CAS state, clears failure state on healthy
  caught-up passes (`MarkMirrorHealthy`) while preserving the checkpoint,
  reconciles the org prefix on startup and after backoff to repair missing
  anchors and advance only a contiguous verified chain without moving
  backward, and retries S3/verification failures with 1s..5m bounded
  exponential backoff while recording sanitized state.
  Duplicate segments after checkpoint regression are harmless (loaders/verify
  dedupe or read manifests only). `mc mirror` is an env-only role command
  (`MC_DATABASE_URL` as `mc_mirror`, sealed `secrets/mirror.sops.yaml` via
  SOPS+age, `MC_MIRROR_*` settings, no inbound listener); `mc dev` does not run it by default (the dev database role `mc_mirror` is
  provisioned with the other runtime roles, but no mirror process/service or
  credentials run by default). `mc audit verify --mirror` (host-only read-only
  with `secrets/mirror-read.sops.yaml`), the DB-only 30s serve watcher with
  episode dedupe/retry and optional signed `mirror.lag` webhook
  (`alert_webhook_url`/`alert_webhook_secret` in `app.sops.yaml`), and `mc doctor --host` read it; the MinIO + ClickHouse compose/e2e pipeline is optional (`deploy/compose/compose.mirror.yaml`
  with pinned `pgsty/silo`, `pgsty/mc` and `clickhouse/clickhouse-server`
  images, `deploy/mirror/policies/`, `docs/runbooks/event-log-mirror.md`,
  `e2e/mirror/` behind `mirrore2e`, `scripts/mirror-e2e.sh` and
  `make e2e-mirror`).
- The Parquet reader checks the footer and every page header before the Parquet library allocates memory, because a tiny hostile file can otherwise force a huge allocation.
- The exporter never calls `ListMultipartUploads`; only tests do.

### Secrets

- **Optional mirror secrets:**
  `secrets/mirror.sops.yaml` holds the prefix-scoped read+write S3 SigV4
  credentials (`s3_access_key_id`, `s3_secret_access_key`, optional
  `s3_session_token`), mounted/loaded only by the optional `mirror` role
  (`cmd/mc` loads it through the same SOPS+age path and builds a
  redacted/cleared credential source; never env, argv or plaintext);
  `secrets/mirror-read.sops.yaml` holds separate read-only credentials used
  only host-side by `mc audit verify --mirror`/doctor and is never mounted into
  the mirror service. Both use the same SOPS+age key-file path (`MC_SECRETS_DIR`
  / `MC_AGE_IDENTITY_FILE`, 0600 identity), flat string values with every leaf
  encrypted, bundle destroyed and copies cleared after use; values never appear
  in env, argv, stdin, plaintext files, logs, errors, `mirror_state` or the
  SigV4 `Authorization` header. Non-secret endpoint/region/bucket/prefix/tunables
  are `MC_MIRROR_S3_*`/`MC_MIRROR_*` settings in `internal/settings`; the `mc dev` database role
  `mc_mirror` is provisioned with the other runtime roles, but `mc dev` starts
  no mirror process/service and creates no mirror credentials by default.
  `mirror-read.sops.yaml` is loaded in `cmd/mc` and used
  host-side by `mc audit verify --mirror` and `mc doctor --host`. The compose
  `mirror` profile mounts only `mirror.sops.yaml` and its mode-0600 age
  identity read-only (plus an optional non-secret CA bundle); `mirror-read.sops.yaml`
  is never mounted into the mirror service. Fresh X25519 identities, sealing,
  rotation, restore/expiry and no-plaintext/no-env/no-argv/no-stdin rules are
  documented in [`docs/runbooks/event-log-mirror.md`](../runbooks/event-log-mirror.md).
  Serve also
  loads two optional flat encrypted keys from the existing `app.sops.yaml`,
  `alert_webhook_url` and `alert_webhook_secret`: both present enables the signed `mirror.lag` webhook, both absent keeps log-only mode, and a
  partial/invalid pair warns and disables delivery without failing serve. Details are in
  [`docs/spec/event-log-mirror.md`](../spec/event-log-mirror.md).

### Network and containers

- **The optional mirror's egress allowlist** is only the configured S3 endpoint
  host:443, with no wildcard; metadata/link-local (`169.254.0.0/16`) addresses
  are always refused, and only an explicitly configured RFC1918 private address
  may be named by the endpoint. The mirror endpoint must be HTTPS (plain HTTP
  only for localhost/loopback test doubles), no redirects, no env proxy, TLS
  1.2+, bounded timeouts/responses. The `mc mirror` role inherits these rules from `internal/s3`; `mc audit verify --mirror`
  runs host-side with separate read-only `mirror-read.sops.yaml`
  credentials, not in the mirror container, and `mc doctor --host` checks endpoint/address policy read-only with the same safe dialer
  rules. Compose network rules (`deploy/compose/compose.mirror.yaml`),
  `internal/s3` endpoint policy, `mc doctor --host` EGRESS checks and the e2e
  internal-only-network/zero-published-ports/doctor-refusal assertions are in place.
- **Optional mirror overlay:** `deploy/compose/compose.mirror.yaml` is
  a standalone opt-in overlay, never part of default compose, `mc dev`,
  `make check` or `make e2e`. Profile `mirror-e2e` runs the pinned Silo
  MinIO-compatible fork (AGPL-3.0-or-later; `pgsty/silo` tag + index digest)
  and pinned ClickHouse 25.8 LTS (Apache-2.0) on one `internal: true` network
  with no published ports, no console, no-new-privileges, dropped capabilities
  (ClickHouse keeps only the minimal entrypoint caps and a pids limit of 4096
  because low pids caps crash its background pools), memory limits/caps (Silo
  512 MiB; ClickHouse 1 GiB with `max_server_memory_usage` 768 MiB), and
  per-run certs/ClickHouse subdirectories mode 0755 under the mode-0700 run
  directory (test CA + server SANs `silo`/`localhost`/`127.0.0.1`/`::1`,
  server `private.key` mode 0600, CA private key never written), sealed
  SOPS/age files and mode-0600 ClickHouse `config.d` strict-CA/
  named-collection files. The test-only store/ClickHouse profile differs from
  the production `mirror` service: Silo's image default user writes its
  named data volume (no host data bind; not forced non-root/read-only), and
  the official ClickHouse entrypoint starts as root with minimal caps to
  chown its named volume then drops to uid 101; both remain internal-only,
  no published ports, `cap_drop: [ALL]` (plus minimal ClickHouse caps),
  no-new-privileges and memory/pids-limited. Because Docker does not publish
  ports from an internal-only network, the e2e test opens a loopback-only host
  forwarder `127.0.0.1:<port>` to the store's internal address for host
  `mc mirror`/verify/doctor. Profile `mirror` is an optional production wiring
  example using `${MC_IMAGE:?pinned mc image@sha256:...}` (no image is built
  here), `${MC_MIRROR_S3_PREFIX:?}` requiring an explicit non-empty prefix,
  non-root, read-only rootfs + tmpfs `/tmp`, cap_drop/no-new-privileges,
  memory limit, no published ports or inbound listener, only non-secret env
  (`MC_DATABASE_URL` as `mc_mirror` without password, `MC_MIRROR_*`,
  `MC_SECRETS_DIR`, `MC_AGE_IDENTITY_FILE`, `SSL_CERT_FILE`), and mounts only
  `mirror.sops.yaml` + its age identity + CA bundle on `mirror-internal`
  (internal) and `mirror-egress` (operator egress network). It is validated by
  `docker compose --profile mirror config` with a dummy `MC_IMAGE` and is not
  launched in local e2e.

### MinIO and ClickHouse pipeline

The mirror has an **optional full end-to-end MinIO +
ClickHouse pipeline** proving the format is usable by data warehouses: a
pinned MinIO-compatible store (the approved maintained fork `pgsty/silo`, same
S3 API/object-lock/versioning compatibility as archived MinIO CE) acts as the
local S3-compatible replica with versioning and object-lock bucket default
retention Compliance 365 days (operator-configurable) initialized by the
one-shot bucket-init runbook + checked-in policy templates, the optional
`mirror` role writes real Parquet segments/manifests/anchors to it,
`mc audit verify --mirror` verifies the mirrored objects, and a pinned
ClickHouse 25.8 LTS instance loads and queries the Parquet through `s3()`
using the DDL/queries in
[`docs/spec/event-log-mirror.md`](../spec/event-log-mirror.md).

The pieces:

- Optional standalone overlay `deploy/compose/compose.mirror.yaml` (never
  default compose, `mc dev`, `make check` or `make e2e`) with profiles
  `mirror-e2e` (pinned `pgsty/silo` + pinned ClickHouse, one `internal: true`
  network, no published ports, memory/cap/no-new-privileges limits, per-run
  generated certs/credentials only under `.mc/mirror-e2e/<run>/` (mode-0700
  run dir with mode-0755 certs/ClickHouse subdirs; mode-0600 SOPS files, age
  identities, server private key, ClickHouse named collection/config, and a
  mode-0600 ephemeral admin env file removed at cleanup) and `mirror` (the
  optional production wiring example described under "Network and containers").
- Approved pinned images (digests, licenses AGPL-3.0-or-later / Apache-2.0, trademark,
  SBOM/provenance and re-verification steps in
  [`docs/runbooks/event-log-mirror.md`](../runbooks/event-log-mirror.md)):
  `pgsty/silo:RELEASE.2026-12-16T00-00-00Z@sha256:e4c99e23...5022d8f`,
  `pgsty/mc:RELEASE.2026-12-16T00-00-00Z@sha256:6dbd022b...71f05080` (bucket
  init client) and
  `clickhouse/clickhouse-server:25.8.33.6@sha256:0152dd51...f5ee77`.
  `pgsty/silo` is an independent maintained community fork of the archived
  MinIO Community Edition (not affiliated/endorsed by MinIO, Inc.; “MinIO”
  identifies compatibility lineage); upstream `minio/minio`/`minio/mc` images
  are no longer anonymously pullable.
- Runbook `docs/runbooks/event-log-mirror.md` and checked-in policies
  `deploy/mirror/policies/{bucket,mirror,mirror-read}-policy.json`: bucket
  object-lock/versioning/Compliance 365d init and verification, bucket policy
  denying non-TLS access with anonymous access private/default-denied (no
  bogus `s3:authType` condition; applied and asserted in e2e), prefix-scoped
  mirror read+write (required
  ListBucket condition) and separate mirror-read identities/actions, fresh
  SOPS+age identities/mode 0600/sealing/rotation/restore, non-secret env
  table, egress/network rules and self-test status, ClickHouse/DuckDB/BigQuery/
  Athena loading, residual limits and troubleshooting.
- Local e2e `make e2e-mirror` (`scripts/mirror-e2e.sh`, Docker required,
  optional, `TMPDIR=/var/tmp`, MemAvailable >= 2 GiB, bounded output, trap
  cleanup) running `go test -tags mirrore2e -count=1 -timeout 30m
  ./e2e/mirror/...` (untagged `e2e/mirror/doc.go` keeps `go test ./...` and
  `make e2e` empty and Docker-free). The test performs real HTTPS Admin/S3
  bucket init with test-only SigV4/DARE encryption (never linked by `cmd/mc`),
  WORM/IAM denials and conditional-overwrite/retained-delete refusals, a real
  dev-stack held/approved PR flow, `mc mirror` backfill with allowlisted env
  (SOPS/age paths + `SSL_CERT_FILE`, no secrets in env), strict object/
  manifest/anchor/checkpoint assertions, `mc audit verify --mirror` exit 0
  with matching heads, `mc doctor --host` all findings ok and EGRESS refusal
  checks without dialing, ClickHouse `mc_events` DDL load via
  `s3(mc_mirror_read, format = 'Parquet')` with `SETTINGS
  use_hive_partitioning = 0` (required for `date=*` path globs in ClickHouse
  25.8; named collection credentials use `url`/`access_key_id`/
  `secret_access_key` and strict CA config) and exact row/type/count/body/
  chain/head/JSONExtract comparison to Postgres, object-store outage/restart
  with gate unaffected + sanitized `mirror_state` failures + same-process
  catch-up + no-flag verify while down + verify after catch-up, and an
  incremental `ReplacingMergeTree` `FINAL` load including outage events.
  Cleanup always runs compose down `--volumes --remove-orphans`, stops the dev
  stack and removes the run dir; only allowlisted, secret-scanned evidence at
  `.mc/e2e-artifacts/mirror-<run>/evidence.json` is kept (never SOPS, age
  keys, CA private key, compose env, ClickHouse config or raw env; withheld on
  any generated-secret/body-canary/generic-pattern match).
- Optional `.github/workflows/mirror-e2e.yml` is **workflow_dispatch-only**
  (zero cost; read-only, pinned action SHAs, 30-minute timeout, concurrency,
  uploads only the allowlisted evidence file). `ci.yml`, `make check` and `make e2e` stay Docker-free (in-process loopback fake S3 with
  `pgtest`/`sopsagetest`). The e2e does not launch the production `mirror` profile.

### Packages

- `internal/s3/`: stdlib-only SigV4 HTTPS S3 client for the optional event-log mirror: Put/Get/Head/ListObjectsV2, multipart create/upload/list-parts/complete/abort/list-uploads, bucket versioning/object-lock reads; redacted+zeroed credentials seam, HTTPS/TLS1.2+ except loopback HTTP, custom RootCAs only, no redirects/env proxy/DNS-rebinding dial checks, metadata/link-local refusal, RFC1918 allowed, bounded responses/timeouts/payload streaming SHA-256 verification that withholds the final payload byte until trailing-data/EOF and hash checks pass, typed sanitized errors, one signed attempt; keys and list prefixes stay on path-segment boundaries (exact configured-prefix listing needs a trailing slash), signed headers include all sent x-amz-meta-* headers and derived signing keys are cleared; no AWS SDK/SOPS/env reads and no Delete/PutRetention/LegalHold/Bypass surface
- `internal/s3/s3fake/`: loopback-only httptest fake S3 test double: buckets, versioning/object-lock/Compliance default retention, conditional writes 412/409, multipart lifecycle, ListObjectsV2 pagination, mirror/mirror-read path-segment prefix-scoped role permissions and result filtering, WORM/expiry, failure injection, redacted bounded request capture (all non-empty identity values) and independent SigV4 verifier rejecting any unsigned x-amz-* header; tests only, never linked by cmd/mc
- `internal/mirror/format/`: deterministic `mc-event-mirror-v1` Parquet+zstd writer/reader, strict JCS manifest/anchor/key layout (exported strict `ParseKey`), test vectors and binary fixture
- `internal/mirror/`: exporter for the optional mirror role's verified keyset reads, bounded streaming single-PUT/multipart Parquet segments, conditional write-once manifest/anchor commit, crash reconciliation, advisory-lock runner and mirror_state checkpoint; `internal/mirror/verify` read-only checker and `internal/mirror/watch` DB-only 30s River watcher
- `deploy/compose/compose.mirror.yaml`: optional standalone mirror overlay: profile `mirror-e2e` (pinned Silo MinIO-compatible store + pinned ClickHouse, internal-only network, no published ports, per-run certs/SOPS/config, memory/cap limits) and profile `mirror` (optional production wiring example: pinned `${MC_IMAGE}`, non-root/read-only/cap_drop/no-new-privileges/no ports, non-secret env, mounts only mirror.sops.yaml + age identity + CA bundle); never default compose/`mc dev`/`make check`/`make e2e`
- `deploy/mirror/policies/`: checked-in bucket hardening (`DenyInsecureTransport` via `aws:SecureTransport=false`; anonymous access denied by private bucket/no Allow statements), `mirror-policy.json` and `mirror-read-policy.json` IAM templates with `<bucket>`/`<prefix>` placeholders
- `docs/runbooks/event-log-mirror.md`: mirror deployment/operations runbook: pinned image/license/SBOM notes, bucket lock/Compliance init, IAM allowed/denied actions, SOPS+age identities/sealing/rotation/restore, env table, egress/network rules, ClickHouse/DuckDB/BigQuery/Athena loading, retention/limits and `make e2e-mirror` commands/evidence/troubleshooting
- `e2e/mirror/`: optional full Silo + ClickHouse mirror pipeline e2e behind the `mirrore2e` build tag (untagged `doc.go` keeps `go test ./...`/`make e2e` empty): test-only SigV4/Admin API bucket init, WORM/IAM denials, real gate flow -> mirror backfill -> verify/doctor -> ClickHouse s3() load/queries -> outage/catch-up + incremental ReplacingMergeTree -> allowlisted secret-scanned evidence/cleanup
- `scripts/mirror-e2e.sh`: Docker/Compose/Go/openssl/MemAvailable>=2GiB checks, `TMPDIR=/var/tmp`, bounded output, trap cleanup and `make e2e-mirror` runner

## Not built yet

- The egress proxy allowlist for the mirror and its must-not-connect self-test (#151).
- The `mirror` compose profile running from a published `mc` image (#152).
- A nightly run of the pipeline. The workflow is manual, so it costs nothing until someone starts it (#153).
- AWS IAM roles and workload identity (after v0.1).
