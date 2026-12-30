# Event log off-host mirror specification

This document is the accepted design for the optional off-host mirror of the
append-only event log to S3-compatible storage with WORM retention (issue
#72, approved 2026-12-22; no implementation code is part of the design PR).
The envelope, hash-chain rules and strict verification rules it relies on are
in [`event-log.md`](event-log.md).

Postgres remains primary. The mirror is a secondary copy and an off-host
anchor, never the sole source of truth and not a restore source of record. The
gate keeps operating when the mirror is absent, down, behind or failing; a
misconfigured or disabled mirror never changes the event log, decisions,
holds, releases or GitHub settlement.

Format summary:

| Object | Format id | Encoding |
| --- | --- | --- |
| Data segment | `mc-event-mirror-v1` | Apache Parquet, flat 10-column schema, DATA_PAGE_V2 + PLAIN, zstd level 3, bounded row groups/segments |
| Segment manifest | `mc-event-mirror-manifest-v1` | RFC 8785 JCS JSON, exact fields, UTF-8, write-once |
| Segment anchor | `mc-event-mirror-anchor-v1` | RFC 8785 JCS JSON, exact fields, UTF-8, write-once |

Manifest and anchor hashes are SHA-256 over their exact canonical JCS bytes
(never over a `jsonb` round-trip). The JCS implementation is the same one used
for the event log (`internal/jcs`). Hashes in manifests, anchors, footer
metadata and this spec are 64 lowercase hexadecimal characters representing
32 raw bytes. Timestamps in JSON are UTC with exactly six fractional digits
(`2006-01-02T15:04:05.000000Z`), matching the event envelope.

## Data object: Parquet schema `mc-event-mirror-v1`

One event is one row, in `seq` order. The schema is flat (no nested, list,
map or optional columns in v1), with Parquet root schema name
`mc_event_mirror_v1`. Every column is `REQUIRED`.

| Column | Parquet physical type | Logical/converted type | Rule and meaning |
| --- | --- | --- | --- |
| `org` | `BYTE_ARRAY` | `STRING` (`UTF8`) | Verified envelope `org`; valid UTF-8, 1 to 255 bytes, no control characters |
| `seq` | `INT64` | none | Per-org sequence, `>= 1`; contiguous and strictly increasing by 1 inside and across segments |
| `at` | `INT64` | `TIMESTAMP(isAdjustedToUTC=true, unit=MICROS)` | Event time from the envelope as microseconds since Unix epoch UTC; exact 6 fractional digits in the envelope |
| `type` | `BYTE_ARRAY` | `STRING` (`UTF8`) | Verified envelope event type |
| `actor` | `BYTE_ARRAY` | `STRING` (`UTF8`) | Verified envelope actor; may be empty |
| `subject` | `BYTE_ARRAY` | `STRING` (`UTF8`) | Verified envelope subject; may be empty |
| `writer` | `BYTE_ARRAY` | `STRING` (`UTF8`) | Database session role that wrote the event (`mc_app`, `mc_worker` or `mc_signer`) |
| `prev_hash` | `BYTE_ARRAY` | `STRING` (`UTF8`) | 64 lowercase hex characters of the previous 32-byte hash |
| `hash` | `BYTE_ARRAY` | `STRING` (`UTF8`) | 64 lowercase hex characters of `sha256(prev_hash || body)` |
| `body` | `BYTE_ARRAY` | none (`BINARY`) | **Exact canonical JCS envelope bytes** from `events.body`, byte-for-byte; never decoded, re-marshaled or UTF-8-replaced on export |

Encoding and bounds:

- All columns, including `body`, use Parquet zstd compression with default
  level 3. Writer output uses only `DATA_PAGE_V2` data pages with `PLAIN`
  encoding on every column (no dictionary pages and no expanding encodings
  such as `DELTA_*` or `RLE_DICTIONARY`/`PLAIN_DICTIONARY`). The reader
  accepts only this deterministic canonical subset; any other page type,
  dictionary page, `DataPageV1`, index page, or encoding is rejected before
  page decoding.
- Reader/verifier footer safety bounds: before `parquet-go` decodes the
  footer into metadata structs, an allocation-safe bounded Thrift compact
  protocol pre-scan validates the footer from the `ReaderAt` without
  allocating from untrusted lengths or counts. The schema list must have
  exactly 11 elements (root plus 10 flat columns); a segment has at most
  `MaxRowGroupsPerSegment` row groups (default 1,024); each row group has
  exactly 10 columns; footer key-value metadata must have exactly the eight
  keys; column key-value metadata must be empty; and strings, binary values,
  nested lists/maps and encoding/histogram/geospatial lists are bounded by the
  footer/object size and fixed caps. Unknown, duplicate, oversized,
  malformed or truncated footer fields are rejected with sanitized
  `ErrSchema`, `ErrFooterMetadata`, `ErrLimits`, `ErrInvalidParquet` or
  `ErrTruncated` before footer metadata allocation.
- Reader/verifier page safety bounds: before any page or row is read or
  allocated, every column chunk's page headers are scanned with a bounded,
  allocation-safe Thrift compact protocol parser (no allocation from untrusted
  header lengths). A page header is at most 64 KiB; each page's compressed and
  uncompressed body size is at most 4 MiB (uncompressed also at most
  `RowGroupMaxBytes`); a column chunk has at most 4,096 pages;
  `DictionaryPageOffset` must be zero; a page must be a `DATA_PAGE_V2` data
  page with `PLAIN` encoding and zstd compression (`IsCompressed=true`), with
  positive `NumValues` at most `RowGroupMaxRows` summing exactly to
  `ColumnMetaData.NumValues`, `NumNulls == 0` (REQUIRED columns),
  `NumRows == NumValues`, and zero definition/repetition level byte lengths.
  Before `parquet-go` opens a row group's pages, every page body is
  decompressed with bounded zstd (declared uncompressed size, window and
  memory caps) and checked for exact size and canonical `PLAIN` value shape:
  fixed-width `INT64` bodies must be exactly `8 * NumValues` bytes and
  byte-array bodies must be exactly `NumValues` 4-byte little-endian
  length-prefixed values bounded by the page bytes. Page offsets and the sum
  of header+body compressed/uncompressed sizes must exactly match
  `DataPageOffset`, `TotalCompressedSize`, `TotalUncompressedSize` and the
  object bounds.
  These safety bounds are configurable in `Limits`/`DefaultLimits`
  (`MaxPageBytes`, `MaxPageHeaderBytes`, `MaxPagesPerChunk`,
  `MaxRowGroupsPerSegment`) and fail closed with sanitized `ErrLimits`,
  `ErrInvalidParquet` or `ErrTruncated` before the Parquet library allocates
  any page buffer or decodes page bodies.
- A Parquet row group holds at most 2,000 rows or 4 MiB of uncompressed
  column data, whichever comes first (a single row is never split across row
  groups; a row is at most 1 MiB of body plus small columns), and a segment
  has at most 1,024 row groups. Rows are written
  in strictly increasing `seq` order and never reordered.
- A segment holds at most 10,000 events, 64 MiB of raw `body` bytes, or stays
  open for at most 5 minutes, whichever comes first (tunable settings below),
  and is closed when the exporter is caught up with a non-empty batch. Empty
  segments are never created.
- Inside a segment, `seq` is contiguous (`first_seq..last_seq`) and
  `count == last_seq - first_seq + 1`. A segment's first row has
  `prev_hash == first_prev_hash`; its last row has `hash == last_hash`.
  Segment boundaries chain across manifests: a following segment's
  `first_prev_hash` equals the previous segment's `last_hash`. The first
  segment for an org has `first_seq == 1` and all-zero
  `first_prev_hash == 0000000000000000000000000000000000000000000000000000000000000000`.
- `body` is valid UTF-8 canonical JCS JSON by the event-log envelope rules.
  Loaders may parse it for payload fields with JSON functions; no duplicate
  payload column is stored in Parquet.
- `writer` accepts `mc_app`, `mc_worker` and `mc_signer`; any other writer
  role is rejected. Adding `mc_worker` (M2, #209) does not change the format
  version, but verifiers built before #209 reject a segment containing an
  `mc_worker` row (`mirror_body_invalid`). Upgrade `mc`/`mc audit verify
  --mirror` before deploying a worker that writes `mc_worker` events.
- Hashes and `body` are preserved so the chain can be verified from the
  exported data alone: decode `prev_hash` from hex, check
  `hash == sha256(prev_hash_bytes || body)`, strictly decode/re-canonicalize
  `body`, and check the copied columns (`org`, `seq`, `at`, `type`, `actor`,
  `subject`, `writer`) against the decoded envelope with the same rules as
  `events.Verify` and `internal/events`. Any failure is an error, never a
  skipped row.

### Parquet key-value footer metadata

The Parquet file's key-value metadata set is exactly these eight keys (no
extra, missing or differently named keys in v1; the Parquet `created_by`
field is not constrained):

| Key | Value |
| --- | --- |
| `mc_format` | `mc-event-mirror-parquet` |
| `mc_schema_version` | `1` (decimal string) |
| `mc_org` | The envelope `org` string |
| `mc_first_seq` | Decimal `first_seq` |
| `mc_last_seq` | Decimal `last_seq` |
| `mc_first_prev_hash` | 64 lowercase hex `first_prev_hash` |
| `mc_last_hash` | 64 lowercase hex `last_hash` |
| `mc_segment_id` | 32 lowercase hex `segment_id` |

The footer makes an object self-describing when read without a manifest; the
manifest still pins its size and SHA-256. Verification requires the footer
values to match the manifest exactly. Unknown `mc_schema_version` values are
rejected, never guessed. Additive nullable columns in a new minor schema
version may be introduced later by name, with `body` always present and
event verification unchanged; breaking changes use a new schema id
(`mc-event-mirror-v2`) and a new `v2/` prefix. Verification supports only
explicitly implemented schema versions.

## Object key layout and write-once rules

`MC_MIRROR_S3_PREFIX` is an optional key prefix containing no leading or
trailing `/` (empty means the bucket root; path segments are joined with one
`/`). `org_sha256 = sha256(UTF8(org))` as 64 lowercase hex characters. The
`org` itself is arbitrary valid UTF-8 of 1 to 255 bytes with no control
characters; it appears in the Parquet column and manifest/anchor field, never
as a path component. `date=YYYY-MM-DD` is the UTC calendar date of the
segment's first event (layout/partitioning convenience only; data warehouses
partition by the `at`/`org` columns). Sequences are zero-padded 20-digit
decimal (`INT64` maximum width); `segment_id` is 32 lowercase hex characters
(128 random bits). For a segment `first_seq..last_seq` with id `segment_id`:

```
<prefix>v1/orgs/<org_sha256>/segments/date=YYYY-MM-DD/seg-<first_seq:020d>-<last_seq:020d>-<segment_id>.parquet
<prefix>v1/orgs/<org_sha256>/manifests/date=YYYY-MM-DD/seg-<first_seq:020d>-<last_seq:020d>-<segment_id>.json
<prefix>v1/orgs/<org_sha256>/anchors/date=YYYY-MM-DD/seg-<first_seq:020d>-<last_seq:020d>-<segment_id>.json
```

Every object key is write-once: no overwrites, no deletes and no mutable
`latest.json`. The segment id makes keys unique across retries and crashes. Use
conditional writes (`If-None-Match: *`) where S3/MinIO supports them and never
rely on overwrite semantics or a failed conditional PUT to replace bytes.

Data objects without a manifest (orphans left by a crash before commit) are
harmless: they are never a valid segment. Loaders should discover segments
from `manifests/` (or dedupe by `(org, seq)` in the data warehouse, for
example ClickHouse `ReplacingMergeTree` keyed by `(org, seq)`). Verification
ignores orphan data objects and reports them as warnings, never as valid
segments.

## Manifest and anchor (`mc-event-mirror-manifest-v1`, `mc-event-mirror-anchor-v1`)

### Manifest

One manifest is written per sealed segment and is the **commit point** for
that segment. Its canonical JCS bytes are UTF-8 JSON with exact keys (unknown,
missing or duplicate keys rejected) and these exact field rules:

```json
{"v":1,"format":"parquet","schema":"mc-event-mirror-v1","codec":"zstd","org":"acme","org_sha256":"822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757","segment_id":"0123456789abcdef0123456789abcdef","first_seq":1,"last_seq":500,"count":500,"first_prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","last_hash":"...","object_key":"v1/orgs/.../segments/date=2026-12-22/seg-00000000000000000001-00000000000000000500-0123456789abcdef0123456789abcdef.parquet","object_bytes":123456,"object_sha256":"...","writer_version":"mc 0.1.0","sealed_at":"2026-12-22T12:00:00.000000Z"}
```

The JSON above is illustrative formatting; stored bytes are canonical JCS.
Exact fields and types, all required, in any JCS order:

| Field | Type/rule |
| --- | --- |
| `v` | Integer `1` |
| `format` | String `parquet` |
| `schema` | String `mc-event-mirror-v1` |
| `codec` | String `zstd` |
| `org` | String, valid UTF-8, 1 to 255 bytes, no control characters, matches `sha256(org) == org_sha256` |
| `org_sha256` | 64 lowercase hex characters, equals `sha256(UTF8(org))` |
| `segment_id` | 32 lowercase hex characters |
| `first_seq` | Integer `>= 1` |
| `last_seq` | Integer `>= first_seq` |
| `count` | Integer, equals `last_seq - first_seq + 1` |
| `first_prev_hash` | 64 lowercase hex characters |
| `last_hash` | 64 lowercase hex characters |
| `object_key` | String, exactly the data-object layout for `org_sha256`, `date` of first event, `first_seq`, `last_seq`, `segment_id` and `<prefix>` |
| `object_bytes` | Integer `> 0`, equals the completed Parquet object's byte length |
| `object_sha256` | 64 lowercase hex characters, equals SHA-256 of the completed Parquet object bytes |
| `writer_version` | Non-empty UTF-8 string `mc <version>`, at most 128 bytes, no control characters |
| `sealed_at` | UTC timestamp string with exactly 6 fractional digits (`2006-01-02T15:04:05.000000Z`); must be `>=` the last event's `at` and is metadata only |

The manifest object is PUT only after the data object is complete (single PUT
or `CompleteMultipartUpload` succeeds). Once the manifest PUT succeeds the
segment is committed and visible to verification/loaders; a failure before
that leaves only an ignorable orphan data object. The manifest's SHA-256 is
computed over its exact canonical JCS bytes. S3 object metadata (for example
`x-amz-meta-mc-segment-id`, `x-amz-meta-mc-object-sha256`) may mirror manifest
fields as convenience, but is never authoritative and is not trusted by
verification.

### Anchor

Each sealed segment gets one small write-once anchor after its manifest. It
allows a cheap newest-head lookup without fetching every manifest:

```json
{"v":1,"org":"acme","seq":500,"hash":"<64 hex>","manifest_key":"v1/orgs/<org_sha256>/manifests/date=2026-12-22/seg-00000000000000000001-00000000000000000500-<segment_id>.json","sealed_at":"2026-12-22T12:00:00.000000Z"}
```

Exact fields and types, all required, in canonical JCS order:

| Field | Type/rule |
| --- | --- |
| `v` | Integer `1` |
| `org` | Same rule as manifest `org` |
| `seq` | Integer `>= 1`; equals the manifest `last_seq` |
| `hash` | 64 lowercase hex characters; equals the manifest `last_hash` |
| `manifest_key` | String, exactly the manifest-object key layout for the same segment |
| `sealed_at` | UTC timestamp with exactly 6 fractional digits; equals the manifest `sealed_at` |

The anchor key is the segment's anchor layout (`.../anchors/date=.../seg-...json`).
The newest anchor is the one with the greatest `seq` (then `sealed_at`, then
key) for the org. A manifest with no matching anchor is a verification failure
until the exporter's retry/startup reconcile (prefix `s3:ListBucket` +
`s3:GetObject`) writes the missing anchor; an anchor with no matching manifest is `mirror_truncated` when it is the missing chain tail or
`mirror_gap` when later manifests exist, as defined under verification.
Verification strict-decodes every manifest and anchor (exact keys, JCS byte
equality after re-canonicalization, field rules, keys under the configured
prefix and layout), never trusting object metadata alone.

### Commit order and crash recovery

The mirror identity has prefix-scoped read+write access (`s3:GetObject` +
required `s3:ListBucket` on its prefix, plus the write actions below; see
Credentials) so every retry and recovery step can inspect existing objects
without ever overwriting them.

1. Write the Parquet data object (PutObject or multipart parts + complete).
2. PUT the manifest (write-once) — **commit point**. If the conditional PUT is
   refused because the key already exists (`412`/`409`, or an ambiguous timeout
   after the object landed), fetch the existing manifest with prefix
   `s3:GetObject` and compare its exact canonical bytes and SHA-256 with the
   manifest that was being written. Equal means the segment is already
   committed; different is a sanitized error that never overwrites the object.
3. PUT the matching anchor (write-once). If the anchor key already exists,
   fetch it with prefix `s3:GetObject` and compare it with the expected anchor
   (byte-for-byte canonical JCS); equal means already written, different is a
   sanitized error and the object is never overwritten.
4. Update `mirror_state` in one Postgres transaction only after data, manifest
   and anchor PUTs report success (or already exist and match). On failure
   update `last_attempt_at`, `last_error` (no secrets) and
   `consecutive_failures`; never advance `last_seq`/`last_hash`.

If a crash happens after step 2 (manifest committed, anchor missing),
startup/retry lists the org prefix with the required prefix `s3:ListBucket`
permission, fetches the existing manifest with prefix `s3:GetObject`, validates
it, and writes the missing anchor from the verified manifest fields (`org`,
`seq`/`last_seq`, `hash`/`last_hash`, `manifest_key`, `sealed_at`) before
advancing `mirror_state`; it never overwrites an existing manifest or anchor.
The same prefix list+get path performs missing-anchor repair during startup
reconciliation and finds committed segments left behind by an earlier crash.
Reconciliation never moves the checkpoint backward unless an operator
explicitly resets it; a database restore that regresses `mirror_state` can only
produce duplicate segments, never overwrite history.

A crash after the manifest commit and before the state update can create a
duplicate segment on retry (a new random `segment_id` and new keys); it never
overwrites history. Loaders dedupe by `(org, seq)` or read manifests only.

## Streaming export, segments and multipart lifecycle

### Exporter and reading the log

The optional mirror role/process is separate from `serve`, `worker` and
`signer`, with its own least-privilege database role `mc_mirror` and its own
`secrets/mirror.sops.yaml`. It has no GitHub App key, model keys or inbound
listener. It may run as an optional compose service (internal network only,
no published ports) or be absent; `mc dev` default roles are unchanged and
require no Docker.

For each org, one exporter holds a Postgres advisory lock (or lease row) so two
mirror processes cannot race; a crash releases the lock. It keyset-paginates
`SELECT ... FROM events WHERE org_id = $1 AND seq > $cursor ORDER BY seq LIMIT 500`
(one org at a time, one transaction per page), validates every row with the
shared event verification rules before writing it (seq continuity, `prev_hash`,
`hash == sha256(prev_hash || body)`, strict canonical body and copied columns,
writer), and fails closed on any invalid row: never export it; record a
sanitized error and raise an alert. Initial enable/backfill exports from
`seq = 1` through the current head in segments and never silently starts at
the head. Steady state polls for new events (`MC_MIRROR_POLL_INTERVAL`,
default 2 s, bounds 1 s to 60 s). If there is no traffic, the open-segment
time bound (default 5 min, tunable) closes a non-empty segment so lag and
anchors stay bounded; empty segments are never written.

### Segment lifecycle and streaming multipart upload

A segment moves through `open` (accumulating rows and row groups) -> `sealed`
(bounds reached or closed after being caught up) -> `uploading` -> `committed`
(manifest PUT) with the Parquet footer written at seal/close. It never builds
a whole segment or the whole log in memory: memory is bounded to one row group
plus one part buffer per org.

- Part buffer is 8 MiB (tunable). When a part fills, call `UploadPart` with
  SigV4 and the payload SHA-256 known for the buffered part (no `aws-chunked`
  needed). On close, write the Parquet footer into the final part, upload it,
  then `CompleteMultipartUpload`.
- Segments smaller than the part size use one signed `PutObject` with the
  exact payload SHA-256.
- Write the manifest only after the data object is complete; then the anchor;
  then the `mirror_state` checkpoint. On any upload/complete error call
  `AbortMultipartUpload` and publish no manifest.
- Retries reuse the same verified page checkpoint; a failed part upload never
  leaves a manifest. Backoff is exponential with jitter, bounded from 1 s to
  5 minutes, for S3/network errors. The event log is immutable, so retries
  re-read the same `seq` range. Unique write-once keys and `If-None-Match: *`
  where supported make retries idempotent at the object level: on an existing
  manifest/anchor key the retry fetches and compares it with prefix
  `s3:GetObject` (never overwrites), and startup/retry reconciliation lists
  the org prefix with the required prefix `s3:ListBucket` permission to repair
  a missing anchor or find a manifest committed before a crash.

### Checkpoint state (`mirror_state`)

The mirror has one operational row per org, a named non-projection exception
like `blobs`/`enroll_invites` (rebuildable from manifests). The proposed next
free migration is `00019_event_mirror.sql`; it is not landed by this design
PR:

`mirror_state(org_id text PRIMARY KEY, last_seq bigint NOT NULL DEFAULT 0 CHECK (last_seq >= 0), last_hash bytea NOT NULL CHECK (octet_length(last_hash) = 32), last_manifest_key text, last_anchor_key text, last_success_at timestamptz, last_attempt_at timestamptz, last_error text, consecutive_failures integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0))`

A new row starts at `last_seq = 0`, `last_hash` = 32 zero bytes and null
keys/timestamps; it is updated in one transaction only after data + manifest +
anchor succeed, and on failure only the attempt/error/failure-count fields
change. `last_error` never contains credentials, signatures or event bodies.

Grants (created by `store.EnsureRoles` with the same fail-closed role checks;
new role `mc_mirror` LOGIN without password):

- `mc_mirror`: `SELECT` on `events` and `event_heads`; `SELECT, INSERT, UPDATE`
  on `mirror_state`; nothing else (no other projections, River tables, blobs,
  GitHub/OAuth secrets or `DELETE`).
- `mc_app`: `SELECT` on `mirror_state` for the watcher/doctor; no mirror write
  access.
- `mc_signer`, `mc_worker` and `PUBLIC`: nothing on `mirror_state` and no
  mirror write access. (`mc_worker`'s event/runs/verdicts/queue grants are
  documented in [`event-log.md`](event-log.md) and the technical design.) No
  role gets `DELETE` on `mirror_state`.

### Settings

Non-secret deployment settings live in `internal/settings` via `MC_*` env,
never in env as secrets; the mirror role reads only these plus path settings
for its SOPS file and age identity file (`MC_SECRETS_DIR`,
`MC_AGE_IDENTITY_FILE`), and never reads `mirror-read.sops.yaml`.

| Setting | Default | Rule |
| --- | --- | --- |
| `MC_MIRROR_S3_ENDPOINT` | required | HTTPS endpoint; plain HTTP only for localhost/loopback tests; no redirects or env proxy; metadata/link-local (`169.254.0.0/16`) addresses are always refused, and only an explicitly configured RFC1918 private address may be named; TLS 1.2+ |
| `MC_MIRROR_S3_REGION` | required | SigV4 region, non-empty |
| `MC_MIRROR_S3_BUCKET` | required | Bucket name |
| `MC_MIRROR_S3_PREFIX` | empty | Optional prefix, no leading/trailing `/` |
| `MC_MIRROR_S3_PATH_STYLE` | `false` | `true` for MinIO/path-style; `false` for virtual-host style AWS |
| `MC_MIRROR_POLL_INTERVAL` | `2s` | 1 s to 60 s |
| `MC_MIRROR_SEGMENT_MAX_EVENTS` | `10000` | Positive integer |
| `MC_MIRROR_SEGMENT_MAX_BYTES` | `67108864` (64 MiB) | Raw `body` bytes bound; positive |
| `MC_MIRROR_SEGMENT_MAX_OPEN` | `5m` | Positive duration |
| `MC_MIRROR_ROW_GROUP_MAX_ROWS` | `2000` | Positive integer |
| `MC_MIRROR_ROW_GROUP_MAX_BYTES` | `4194304` (4 MiB) | Positive uncompressed bound |
| `MC_MIRROR_PART_BYTES` | `8388608` (8 MiB) | Positive multipart part buffer bound |
| `MC_MIRROR_ALERT_FAILURES` | `3` | Consecutive failures before alert; integer 1 to 1000 |
| `MC_MIRROR_ALERT_LAG` | `5m` | Max lag before alert; duration 1 s to 24 h |

## Credentials, bucket/WORM requirements, encryption and egress

### Credentials and secrets

Static SigV4 credentials live only in encrypted SOPS+age files using the same
read path as the other services (`internal/secrets`, `internal/secrets/sopsage`;
`MC_SECRETS_DIR`/`MC_AGE_IDENTITY_FILE`, 0600 age identity, never env, argv,
stdin or plaintext, bundle destroyed and values cleared after use):

- `secrets/mirror.sops.yaml` (prefix-scoped read+write credentials, mounted/
  loaded only by the mirror service): flat string keys `s3_access_key_id`,
  `s3_secret_access_key` and optional `s3_session_token`.
- `secrets/mirror-read.sops.yaml` (separate read-only credentials, used only
  host-side by `mc audit verify --mirror`/doctor; never mounted into the mirror
  service): the same keys for the read-only identity.

Every leaf is encrypted as in the existing SOPS files; age X25519 keyslots.
Logs, errors, structured fields and the SigV4 `Authorization` header are
redacted; secret values never appear in error text, `mirror_state`, output or
artifacts. AWS IAM roles, instance profiles and workload identity are out of
scope for v0.1 (static keys in SOPS); note them as a later follow-up.

### Bucket, versioning and object lock (WORM)

Before any write, the bucket must have versioning enabled and object lock
enabled. The operator configures a default object-lock retention in
**Compliance** mode, recommended default **365 days** (operator-configurable
at bucket setup). Compliance mode applies retention to every uploaded object
automatically, so even a compromised host/root cannot overwrite or delete
retained objects before expiry and the mirror identity does not need
`PutObjectRetention` permission. Governance mode is explicitly weaker
(bypassable) and is not the default.

Bucket policy/IAM for the mirror identity is prefix-scoped **read+write (no
delete/retention changes)**. This amends approved choice 3 ("write-only") per
Abdul's 2026-12-22 confirmation: the spec requires retry/`412` fetch-and-
compare of existing manifests, "already exist and match" checks, crash recovery
between the manifest and anchor PUTs, missing-anchor repair derived from the
existing manifest, and startup reconcile over the prefix. Without prefix reads
those steps are impossible, and `ListBucket` returns only keys, never object
contents.

- allowed/required on the configured prefix only: `s3:GetObject` (covers
  GetObject and HeadObject for manifest/anchor fetch, compare, crash recovery,
  missing-anchor repair and reconcile), `s3:PutObject` (covers PutObject,
  UploadPart and CompleteMultipartUpload), `s3:AbortMultipartUpload`,
  `s3:ListMultipartUploadParts`, and **required** `s3:ListBucket` on the
  configured prefix (startup reconciliation and orphan/missing-anchor
  discovery);
- refused/not granted: `s3:DeleteObject`/`s3:DeleteObjectVersion`,
  `s3:PutObjectRetention`, `s3:PutObjectLegalHold`,
  `s3:BypassGovernanceRetention`, any `s3:GetObject`/`s3:ListBucket` outside
  the configured prefix, public access and any bucket administration/read of
  bucket configuration (the mirror identity does not call
  `GetBucketVersioning`/`GetBucketObjectLockConfiguration`).

MinIO equivalents: create the bucket with object lock enabled (which enables
versioning), set the **bucket default retention** to Compliance 365 days (or
the operator's configured days; S3/MinIO object-lock default retention is
bucket-level and therefore covers the prefix), and grant the mirror identity
only the allowed/required actions above scoped to the prefix. Bucket init is an
operator one-shot job/runbook using separate bucket-admin credentials (never
the mirror credentials); it verifies `GetBucketVersioning` enabled and
`GetBucketObjectLockConfiguration` default retention Compliance before the
mirror starts.

The separate read identity used by `mc audit verify --mirror` (and doctor) in
`secrets/mirror-read.sops.yaml` has only
`GetObject`/`ListBucket`/`GetBucketVersioning`/`GetBucketObjectLockConfiguration`
(read-only) on the bucket/prefix; it has no Put/Delete/Retention actions and is
not a gate service credential, and is never mounted into the mirror service.

### Encryption

TLS 1.2+ is required in transit between the mirror/verify client and the S3
endpoint. The endpoint URL must be HTTPS; plain HTTP is permitted only for
localhost/loopback test doubles. The S3 client refuses redirects, environment
proxies and metadata/link-local (`169.254.0.0/16`) addresses; only an
explicitly configured RFC1918 private address may be named as the endpoint. It
validates endpoints, uses bounded timeouts and response sizes, and signs every
request with SigV4
(`x-amz-content-sha256` = hex SHA-256 of the payload; no unsigned payload or
`aws-chunked`). At rest, rely on bucket/server-side encryption configured by
the operator (`SSE-S3` default, `SSE-KMS` where available, or MinIO SSE) and
document it. There is no client-side encryption in v0.1 because mirrored
Parquet must be directly loadable by ClickHouse/DuckDB/BigQuery/Athena; revisit
if required. No secrets belong in event bodies by rule; the mirror is still
sensitive audit data with restricted bucket access and audit logging.

### Egress and network rules

The optional `mirror` service may reach Postgres internally and, through the
egress proxy, only the configured S3 endpoint host on port 443. Egress keeps a
per-service allowlist, resolves DNS itself and uses no wildcards. Metadata/
link-local addresses (`169.254.0.0/16`) are always refused; only an explicitly
configured RFC1918 private address may be named by the S3 endpoint. `postgres`
still has no outbound route. Compose keeps every
network `internal: true` except the existing Caddy ingress and egress edges.
The egress self-test adds a mirror must-not-connect check; `mc doctor --host`
reports mirror egress/bucket prerequisites (configured-but-unreachable or
missing versioning/object-lock defaults) and structured `mc mirror` logs
report segment/commit/retry failures without secrets.

## Failures, lag visibility and alerts

`mc mirror` is a best-effort follower: S3 errors/timeouts/auth failures retry
with backoff and update `mirror_state`; no append, decision, hold, release or
GitHub settlement waits on the mirror. If the mirror is not deployed or
configured, nothing changes (default off; disabling means not deploying or
configuring the role, never a bypass flag in an enabled path).

Serve's existing watcher reads `event_heads` and `mirror_state` (`mc_app` has
SELECT on `mirror_state`) and raises the existing signed-webhook alert when
the mirror fails repeatedly or lags beyond a threshold: default 3 consecutive
failures (`MC_MIRROR_ALERT_FAILURES`) or `event_heads.seq - mirror_state.last_seq`
greater than 0 for more than 5 minutes (`MC_MIRROR_ALERT_LAG`), tunable
settings; immediate alert on verification failure. Product Alerts row (approved):
**"Mirror lag — the off-host event-log mirror is behind, unreachable, or failed
verification."** `mc doctor --host` adds a mirror configured-but-unreachable
or bucket-prerequisite-missing finding; `mc mirror` emits structured logs.
There is no new API/UI/SSE surface in the first slice; the existing heartbeat
chain head remains an independent off-host anchor.

### Watcher evaluation, deduplication and `last_error` convention

The mirror exporter writes a local event/format verification failure to
`mirror_state.last_error` with the machine-readable prefix `verify:<reason>`
(one of the fixed closed reason codes, for example `verify:hash_mismatch
first_bad_seq=3`); all other failures use sanitized non-`verify:` text that
never contains bodies, credentials or provider messages. A successful pass
clears `last_error` and the failure count.

Serve runs the mirror watcher as a fixed 30-second River periodic job. It
reads only Postgres as `mc_app`: orgs with a `mirror_state` row joined to
`event_heads`, plus the first unmirrored event's `events.at` at
`mirror_state.last_seq + 1` when `head.seq > last_seq`. Orgs without a
`mirror_state` row are skipped. The watcher never accesses S3, holds no mirror
credentials and adds no egress for the mirror. Invalid
`MC_MIRROR_ALERT_FAILURES` or `MC_MIRROR_ALERT_LAG` settings are logged by
serve and disable the watcher without failing serve or changing gate
behavior.

Per org the watcher evaluates four conditions:

- **Verification failure:** `last_error` starts with `verify:` (immediate, even
  on the first failure). If `last_seq > head_seq` or the first unmirrored event
  row is missing, the watcher emits an immediate
  `verify:mirror_state_inconsistent` alert for the state/DB inconsistency.
- **Consecutive failures:** `consecutive_failures >=
  MC_MIRROR_ALERT_FAILURES`.
- **Lag:** `head_seq - mirrored_seq > 0` and `now - first_unmirrored_event_at
  > MC_MIRROR_ALERT_LAG` (strictly greater; durable because it uses the event
  timestamp rather than process uptime).

Trigger priority is `verification_failure` > `consecutive_failures` > `lag`.
The watcher keeps per-org episode state in memory: one alert is sent on
none -> active or when the trigger changes (the payload carries all current
flags/counters), repeats are suppressed while the same active state persists,
and the episode resets only after a clean evaluation; a later breach alerts
again. A failed delivery (non-2xx, redirect, timeout or transport error) does
not mark the episode delivered: it retries with bounded exponential backoff
from 30 s to 5 minutes using the same delivery id and exact payload until a
2xx response. A process restart has empty in-memory state and may resend one
alert for an active episode (at-least-once, never a tight loop). All watcher
and delivery errors are logged sanitized and never returned to serve or gate
paths; failing to evaluate or deliver cannot fail serve, appends, decisions,
holds, releases or GitHub settlement.

### Signed mirror.lag webhook

The interim `internal/alerts` sender is enabled by two optional flat encrypted
values in the existing `secrets/app.sops.yaml`: `alert_webhook_url` and
`alert_webhook_secret`. Both present (non-empty) enables delivery; both absent
keeps log-only mode with sanitized warnings; a partial, empty or invalid pair
logs a warning and disables delivery without failing serve. There is no new
secret file, environment value, CLI flag, database table, API, UI or MCP
surface; M6 may later move endpoint configuration into the database/UI without
changing the wire payload.

Request headers are exactly `Content-Type: application/json`, `User-Agent: mc
alerts/1`, `X-MC-Event: mirror.lag`, `X-MC-Delivery: <32 lowercase hex
delivery id>`, and `X-MC-Signature-256: sha256=<lowercase hex
HMAC-SHA256(secret, exact body)>`. The body is one bounded JSON object v1 with
exact fields:

```json
{"v":1,"type":"mirror.lag","alert_id":"<32 hex>","org":"acme","occurred_at":"2026-12-22T12:00:00.000000Z","trigger":"verification_failure|consecutive_failures|lag","verification_failure":false,"head_seq":5,"mirrored_seq":3,"behind_by":2,"lag_seconds":400,"consecutive_failures":3,"last_success_at":null,"verify_reason":"hash_mismatch","message":"Mirror lag — the off-host event-log mirror is behind, unreachable, or failed verification."}
```

`occurred_at` and a non-null `last_success_at` are UTC timestamps with exactly
six fractional digits. `verify_reason`, present only for a verification
failure, is one of the fixed closed reason codes (the event verification
reasons or `mirror_state_inconsistent`). The payload never contains event
bodies, hashes of bodies, credentials, raw `last_error` text or payload fields.

The sender validates the URL before use: HTTPS only (plain HTTP only for
localhost/loopback tests), no userinfo, query or fragment, metadata hostnames
and link-local (`169.254.0.0/16`, `fe80::/10`) addresses refused, and resolved
addresses checked again at dial time (no DNS rebinding). It follows no
redirects, reads no environment proxy, requires TLS 1.2+, uses a 10-second
timeout, caps the request body and drains at most 4 KiB of a response, and
zeroes its secret copy on close. Send errors are sanitized and never include
the webhook URL, secret, response body or provider text.

## Verification: `mc audit verify --mirror`

The accepted CLI UX extends the host-only read-only `mc audit verify`:

```
mc audit verify --mirror [--org ORG] [--dsn CONNINFO] [--secrets-dir DIR] [--age-identity-file FILE]
```

Without `--mirror` behavior is unchanged. With `--mirror`, `--secrets-dir`
and `--age-identity-file` are required (both-or-neither, like `mc eval real` /
`mc models probe`); it loads `mirror-read.sops.yaml` from the secrets directory
through the SOPS+age path, never plaintext/env credentials. Non-secret S3
endpoint/region/bucket/prefix/path-style come from the same `MC_MIRROR_S3_*`
deployment settings read by the mirror role; read credentials are never
mounted into the mirror service. Existing DSN/password refusal rules and
read-only `REPEATABLE READ` snapshot behavior are unchanged.

Before the per-org checks, verify the bucket prerequisites with the read
identity: `GetBucketVersioning` must report versioning enabled and
`GetBucketObjectLockConfiguration` must report object lock enabled with default
retention in **Compliance** mode (not missing or Governance). Any missing or
weaker prerequisite reports `mirror_bucket_prerequisite` and exits 2 before
verification proceeds.

Checks, in this order per org:

1. Existing Postgres chain/head verification (all existing reasons and rules
   in [`event-log.md`](event-log.md)). If Postgres fails, report its existing
   `FAIL` and exit 1 without trusting the mirror as a reference.
2. List the mirror org prefix (`segments/`, `manifests/` and `anchors/`;
   segments are listed so unreferenced data objects are reported as orphan
   warnings, while data objects are validated from manifests), strict-decode
   every manifest and anchor (JCS canonical byte-for-byte after
   re-canonicalization, exact fields/no unknown or duplicate keys, field
   types/ranges, key under the configured prefix and exact layout,
   `org`/`org_sha256`, `segment_id`, `count == last_seq-first_seq+1`, hashes,
   matching manifest/anchor, and matching footer metadata).
3. Stream each data object: check byte size and SHA-256 against the manifest,
   decode the Parquet schema exactly (`mc-event-mirror-v1`, 10 REQUIRED flat
   columns, zstd, exact footer key/value set and version), rows in strictly
   increasing `seq` order, contiguous sequence from the chain/genesis,
   `prev_hash` chain, `hash == sha256(prev_hash || body)`, strict canonical
   JCS body and copied columns (same rules as `events.Verify`; never print
   bodies or payload fields). Segment boundaries must chain
   (`next.first_prev_hash == prev.last_hash`), the first segment must start at
   `seq 1` with the all-zero genesis hash, and a segment's rows must match its
   manifest `first_seq`/`last_seq`/`count`/`first_prev_hash`/`last_hash` and
   anchor.
4. Compare the mirror head `(seq, hash)` to the Postgres head: equal is OK;
   mirror valid and behind reports `mirror_behind` with `behind_by`; mirror
   valid and newer reports `mirror_ahead`; a common seq with a different hash
   or chain reports `head_diverged` (Postgres truncated/rewritten or mirror
   forked).

Reason codes (closed set added by `--mirror`; existing Postgres reasons stay
unchanged):

| Reason | Meaning | `first_bad_seq` |
| --- | --- | --- |
| `mirror_behind` | Verified mirror chain is valid and ends before the Postgres head; `behind_by = postgres_head_seq - mirror_last_seq` is printed | `mirror_last_seq + 1` |
| `mirror_ahead` | Verified mirror chain is valid and extends past the Postgres head (Postgres truncated/restored behind or extra events) | `postgres_head_seq + 1` |
| `head_diverged` | Mirror and Postgres exist at a common sequence with different hash/chain (Postgres rewritten or mirror forked) | First divergent seq |
| `mirror_gap` | Verified consecutive segments leave a sequence hole (`next.first_seq > prev.last_seq + 1`), or an anchor/manifest is missing for a sequence range with later verified manifests present | First missing seq |
| `mirror_truncated` | Mirror chain does not start at seq 1/genesis (head segment missing), or an anchor/listing proves a newer tail segment whose manifest is missing when no later manifest exists | First missing seq |
| `mirror_reordered` | Segments overlap or are out of order with differing content/endpoints, rows are not strictly increasing by 1, or a seq is duplicated across conflicting segments | First bad seq |
| `mirror_missing_object` | Manifest references a data object that returns `NoSuchKey`/404 | That segment's `first_seq` |
| `mirror_bucket_prerequisite` | Bucket versioning is disabled, object lock is not enabled, or default object-lock retention is missing or not Compliance mode (for example Governance); reported before per-org checks with exit 2 | not applicable (no seq) |
| `mirror_manifest_invalid` | Manifest is non-canonical JCS, malformed, has unknown/missing/duplicate fields, wrong types/ranges, wrong key layout/prefix, or is not at its expected manifest key | That segment's `first_seq` or offending seq |
| `mirror_anchor_missing` | A committed manifest has no matching anchor object | That segment's `first_seq` |
| `mirror_anchor_invalid` | Anchor exists but fails strict JCS/schema/key layout/field checks, or disagrees with its manifest (`org`, `seq`, `hash`, `manifest_key`, `sealed_at`) | That segment's `first_seq` |
| `mirror_object_hash_mismatch` | Data object byte size differs from `object_bytes` or SHA-256 differs from `object_sha256` (edited/swapped/truncated object) | That segment's `first_seq` |
| `mirror_object_invalid` | Data object is not valid Parquet, schema/column types/repetition/compression/footer metadata mismatch the manifest or v1, or row count/bounds mismatch | That segment's `first_seq` |
| `mirror_body_invalid` | Row body fails strict canonical decode/re-canonicalization or copied columns/writer/type/time rules | Bad row `seq` |
| `mirror_chain_mismatch` | Row `seq`/`prev_hash`/`hash` chain mismatch, genesis not zero, segment boundary chain mismatch (`next.first_prev_hash != prev.last_hash`), or manifest/anchor chain endpoint mismatch | First bad seq |

Exact duplicate segments (same org, seq range and endpoint hashes, for example
from a crash retry after a checkpoint regression, with identical verified rows)
are reported as warnings and skipped as redundant chain links; they are never
counted as extra events. Overlapping segments with different content or
endpoints are `mirror_reordered`/`mirror_chain_mismatch`. Similarly, missing
anchors are an error until repaired by the exporter reconcile.

Output extends the existing `ok`/`FAIL` format (never prints body contents or
secrets). Warnings for orphan data objects or exact duplicate segments do not
change the exit code:

```
ok org="acme" events=4 head=<64 hex> mirror_head=4:<64 hex>
FAIL org="acme" first_bad_seq=3 reason=mirror_behind behind_by=1
FAIL org="acme" first_bad_seq=1 reason=mirror_chain_mismatch
WARN org="acme" mirror_orphan_object_key="v1/orgs/.../segments/date=.../seg-...parquet"
WARN org="acme" mirror_duplicate_segment_key="v1/orgs/.../manifests/date=.../seg-...json"
```

Exit codes: `0` only when Postgres and mirror verify and agree on the verified
head; `1` on any verification failure or mismatch (including behind, ahead,
diverged, gap, truncated, reordered, tamper, missing anchor/manifest/object);
`2` on usage, invalid/missing settings or secrets/identity, database
connection/auth, S3 connection/auth/list failure, or missing bucket
prerequisites (versioning, object lock, Compliance default retention —
`mirror_bucket_prerequisite`) before verification can complete. `--org ORG`
selects one org; with one org, one output line as above.

### Verification implementation details and limits

Per org the verifier lists `segments/`, `manifests/` and `anchors/` under the
org's exact prefix with strict path-segment-boundary pagination (page size
1,000, no delimiter, continuation tokens required and never repeated or
cyclic). Listing bounds per org are 10,000 manifests, 10,000 anchors and
20,000 segment objects; exceeding a bound, a duplicate listed key, an invalid
listing key or any list/auth/protocol/transport failure exits 2 without a
false OK. Every listed key is checked with a strict key parser for the exact
layout, prefix, date partition, zero-padded sequence range and extension.
Manifests and anchors are fetched with bounded reads (never trusting object
metadata) and strict-decoded/validated; a listed manifest returning 404 is
`mirror_gap` when a later listed manifest exists or `mirror_truncated` as the
tail. Manifest/segment chain pre-checks run before any data-object fetch, and
every manifest and exact duplicate's object and anchor are still verified.
Orphan data objects are reported sorted by key, and exact duplicate segments
are reported sorted by manifest key; warnings never change exit.

Data objects stream into an anonymous unlinked mode-0600 temporary spool file
under the standard temporary directory (`TMPDIR`) bounded by the manifest's
`object_bytes` and the 256 MiB object limit, computing byte length and SHA-256
on the stream. The spool is removed on success, failure or crash; transport,
auth, 5xx and timeout failures that prevent completion exit 2, while a clean
short/oversize object or hash/size mismatch is
`mirror_object_hash_mismatch`. Per-request S3 timeout is 2 minutes. A manifest
declaring `object_bytes` above the limit is `mirror_object_invalid` before any
object allocation. No bodies, payload fields, credentials, provider text or
raw `last_error` text are printed.

Bucket prerequisites are checked with the read identity before per-org checks:
`GetBucketVersioning` must report `Enabled`, object lock must report
`Enabled`, and default retention must be present with mode exactly
`COMPLIANCE` and positive `Days` xor `Years`. A missing/weaker prerequisite
prints one line `FAIL reason=mirror_bucket_prerequisite` (no org or
`first_bad_seq`) and exits 2 before verification proceeds; S3 auth, transport
or protocol errors during the prerequisite check go to stderr sanitized and
exit 2. `first_bad_seq=0` is printed only when no sequence can be derived from
a listed key or manifest.

## Host doctor: `mc doctor --host`

```
mc doctor --host [--secrets-dir DIR --age-identity-file FILE]
```

The host doctor prints one versioned JSON report to stdout:

```json
{"schema":"mc-doctor-host-v1","findings":[{"id":"BUCKET|CONFIG|EGRESS|REACHABLE","scope":"host","status":"ok|error","evidence":"...","expected":"...","fix":"..."}]}
```

Findings are sorted by id (`BUCKET`, `CONFIG`, `EGRESS`, `REACHABLE`), all
with `scope:"host"`, and contain sanitized evidence/expected/fix text only
(never credentials, provider messages, URLs with userinfo or event bodies).
Exit codes are 0 when all findings are ok (including mirror not configured), 1
when any finding is error, and 2 for usage (including `--secrets-dir` and
`--age-identity-file` not passed together). No-argument `mc doctor` prints the
core-report usage and exits 2; the org/repo doctor report is
`mc doctor --org ORG [--repo OWNER/REPO] [--branch B]... [--format markdown|json|agent]`
(`mc-doctor-report-v1`, #128).

- **CONFIG:** all-empty `MC_MIRROR_S3_*` settings returns ok with evidence
  `not configured (optional)` and requires no credentials or network; partial
  or invalid settings, missing credential paths, or missing/invalid
  `mirror-read.sops.yaml` credentials are an error.
- **EGRESS:** validates the configured endpoint and resolved addresses with
  the same safe dialer policy as the mirror client (HTTPS/loopback tests, no
  userinfo/query/fragment, metadata/link-local refused, explicitly configured
  RFC1918 permitted), without dialing a refused address.
- **REACHABLE:** reads bucket configuration read-only with the
  `mirror-read` identity via `GetBucketVersioning` and, on success,
  `GetBucketObjectLockConfiguration`; S3 errors are reported with sanitized
  typed op/kind/status/code/request id only.
- **BUCKET:** reports versioning Enabled, object lock Enabled and default
  retention Compliance with positive Days xor Years, naming each missing or
  weaker item.

The host doctor never writes to S3 (no PUT, delete, retention or legal-hold
calls).

### Tamper, gap, behind and ahead detection

| Event | Detection and reason |
| --- | --- |
| Data object edited or truncated/replaced | Size/SHA-256 vs manifest `mirror_object_hash_mismatch`; Parquet/footer/rows `mirror_object_invalid`; row hash/body `mirror_chain_mismatch`/`mirror_body_invalid` |
| Manifest or anchor edited/swapped | Strict JCS/schema/field/key/layout check `mirror_manifest_invalid` (manifest itself) or `mirror_anchor_invalid` (anchor itself or anchor disagreeing with its manifest); manifest object SHA-256 mismatch against recorded/verified metadata or object row data `mirror_object_hash_mismatch`/`mirror_chain_mismatch` |
| Segment/row reordered or duplicated | `mirror_reordered` (row order, overlap) or `mirror_chain_mismatch` (seq/prev_hash) |
| Segment or manifest deleted inside the chain | `mirror_gap`; missing data object `mirror_missing_object`; missing anchor `mirror_anchor_missing`; chain start/tail missing `mirror_truncated` |
| Mirror merely behind Postgres | Valid chain ends earlier -> `mirror_behind` with `behind_by` (still exit 1; strict) |
| Postgres truncated/rewritten or mirror ahead | Mirror head/seq newer or different at common seq -> `mirror_ahead`/`head_diverged` |
| Orphan data object from crashed upload | Ignored as a warning, never counted as a valid segment |
| Bucket versioning/object lock misuse | Verify checks bucket prerequisites via `GetBucketVersioning`/`GetBucketObjectLockConfiguration` and reports `mirror_bucket_prerequisite` (exit 2) when versioning is off, object lock is absent, or default retention is not Compliance; WORM prevents overwrite/delete during retention |

Verification never trusts S3 object metadata alone; object bytes, Parquet
footer metadata, manifests/anchors and the Postgres chain are all checked.
No flag or environment variable bypasses chain verification, object-lock
headers/retention configuration, encryption or verification on export; tests
use the loopback fake S3 or real MinIO with ephemeral credentials, never a
bypass branch.

## Retention residual risk and threat statement

Object lock in Compliance mode at a default 365-day retention (operator
configurable) prevents overwriting or deleting retained objects even for a
compromised host/root or bucket-admin credentials until each object's
retention expires. Bucket versioning keeps prior versions and the bucket policy
denies public access and non-TLS access. The mirror identity is prefix-scoped
read+write (no delete/retention-change permission; no access outside its
prefix), so a compromised mirror process can at worst read and create
junk/duplicate objects inside its own org prefix or cause lag/DoS and alerts,
not alter or delete verified history during retention; it has no GitHub App
key or model keys. Event bodies are governed by the event-log rule
that no secrets belong in them, and the mirror bucket is still restricted as
sensitive audit data.

Residual risk, stated plainly:

- **After retention expires**, objects can be deleted or replaced by a
  principal with bucket access. `mc audit verify --mirror` then reports missing
  objects/manifests/anchors, truncated chains or hashes/head mismatch against
  Postgres; if both the expired mirror and the Postgres host are rewritten
  consistently, the off-host heartbeat anchor (separate from the mirror) is
  the remaining independent check. Retention length is an operational choice,
  not a permanent guarantee.
- **During retention**, the mirror gives integrity and availability of a
  second copy, not confidentiality beyond the operator's SSE/bucket IAM and
  not restoration of the gate. Postgres remains primary and the source for
  `mc backup`/restore; the mirror is not a restore source of record.
- **Bucket administration/configuration** (creating the bucket, setting
  Compliance defaults, rotating credentials, changing retention before writes)
  is trusted operator setup; misconfiguration is reported by `mc doctor
  --host` and verification, never silently accepted. Governance mode or
  disabling object lock is a weaker operator deviation and not supported by
  the default setup.
- **Client-side encryption is intentionally absent in v0.1** so ClickHouse and
  other data warehouses can load objects directly; rely on TLS and operator
  server-side encryption. Revisit if confidentiality requirements change.

## Loading into data warehouses

Mirrored Parquet files are standard Parquet with an embedded flat schema and
zstd compression; readers map columns by name. Use `body` as the exact
canonical JCS bytes (valid UTF-8) for payload JSON functions; `prev_hash` and
`hash` are hex strings of the raw 32-byte values, so recomputing a chain hash
requires decoding hex before concatenating `prev_hash || body`. `at` is
`TIMESTAMP(MICROS, UTC)`. For strict loads, discover segment object keys from
`manifests/` (or verify with `mc audit verify --mirror` first); if globbing
`segments/**/*.parquet`, tolerate duplicate/orphan objects by deduping on
`(org, seq)` in the warehouse. Event fields match the [`event-log.md`](event-log.md)
envelope; no duplicate payload column exists.

### ClickHouse

ClickHouse reads Parquet natively. Put credentials in a named collection (or
ClickHouse role/secret managed configuration), never literal SQL history.
Example named collection (`<endpoint>`, `<bucket>`, `<access_key_id>` and
`<secret_access_key>` are placeholders; no real endpoints or keys belong in
this repository):

```xml
<named_collections>
  <mc_mirror_read>
    <url>https://&lt;s3-endpoint&gt;/&lt;bucket&gt;/v1/orgs/&lt;org_sha256&gt;/segments/date=*/*.parquet</url>
    <access_key_id>&lt;read-access-key-id&gt;</access_key_id>
    <secret_access_key>&lt;read-secret-access-key&gt;</secret_access_key>
  </mc_mirror_read>
</named_collections>
```

ClickHouse 25.8 named collections accept `url`, `access_key_id` and
`secret_access_key` (region is not a named-collection key on the pinned
server; use the provider's default SigV4 region for path-style MinIO/Silo).
Use an explicit wildcard/glob (for example `segments/date=*/*.parquet` or
`segments/**/*.parquet`), not a trailing `segments/` prefix: ClickHouse `s3()`
reads multiple objects via glob matching. When the glob contains Hive-style
`date=.../` path components but the Parquet schema has no `date` column, add
`SETTINGS use_hive_partitioning = 0` to the load query (or `SET
use_hive_partitioning = 0` in the same session); the pinned ClickHouse +
MinIO-compatible e2e pipeline below validates this named-collection/glob form
against real object-lock storage.

Exact table DDL (MergeTree partitioned by month, ordered by `(org, seq)`):

```sql
CREATE TABLE mc_events (
    org String,
    seq Int64,
    at DateTime64(6, 'UTC'),
    type LowCardinality(String),
    actor String,
    subject String,
    writer LowCardinality(String),
    prev_hash String,
    hash String,
    body String CODEC(ZSTD(3))
) ENGINE = MergeTree
PARTITION BY toYYYYMM(at)
ORDER BY (org, seq);
```

Load with `s3()` using the named collection (credentials never appear in SQL):

```sql
INSERT INTO mc_events
SELECT org, seq, at, type, actor, subject, writer, prev_hash, hash, body
FROM s3(mc_mirror_read, format = 'Parquet')
SETTINGS use_hive_partitioning = 0;
```

If loading a glob that may include orphan/duplicate segments, use a
`ReplacingMergeTree` keyed by `(org, seq)` and query with `FINAL` or dedupe
after loading:

```sql
CREATE TABLE mc_events_dedup AS mc_events
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(at)
ORDER BY (org, seq);

INSERT INTO mc_events_dedup
SELECT org, seq, at, type, actor, subject, writer, prev_hash, hash, body
FROM s3(mc_mirror_read, format = 'Parquet')
SETTINGS use_hive_partitioning = 0;
```

Exact verification/query examples:

```sql
-- Count and sequence range per org.
SELECT org, count() AS events, min(seq) AS first_seq, max(seq) AS last_seq
FROM mc_events GROUP BY org ORDER BY org;

-- Per-event-type counts.
SELECT type, count() AS n FROM mc_events WHERE org = 'acme'
GROUP BY type ORDER BY n DESC, type;

-- Chain verification directly in ClickHouse: zero bad rows expected.
SELECT countIf(lower(hex(SHA256(concat(unhex(prev_hash), body)))) != hash) AS bad
FROM mc_events;

-- Payload JSON from the exact canonical body bytes.
SELECT seq, type, JSONExtractString(body, 'payload', 'kind') AS kind
FROM mc_events WHERE org = 'acme' ORDER BY seq LIMIT 5;
```

Athena/DuckDB/BigQuery read the same Parquet columns and `body` bytes; no
bespoke wrapper parser is required.

### DuckDB

```sql
CREATE SECRET mc_mirror_read (
    TYPE S3,
    PROVIDER CONFIG,
    KEY_ID '<read-access-key-id>',
    SECRET '<read-secret-access-key>',
    REGION '<region>',
    ENDPOINT '<s3-endpoint>',
    URL_STYLE 'path'
);
SELECT org, seq, at, type, actor, subject, writer, prev_hash, hash, body
FROM read_parquet('s3://<bucket>/v1/orgs/<org_sha256>/segments/**/*.parquet');
SELECT type, count(*) AS n
FROM read_parquet('s3://<bucket>/v1/orgs/<org_sha256>/segments/**/*.parquet')
GROUP BY type ORDER BY n DESC, type;
```

Fill secret values from the operator's secret store at execution time, never
commit them; `body` is BLOB and `at` is a UTC timestamp with microsecond
precision.

### BigQuery

BigQuery cannot read the S3-compatible mirror bucket directly as `gs://`. The
`gs://` URIs below are placeholders for the same key layout copied or made
visible in Google Cloud Storage (for example GCS transfer/copy, a GCS bucket,
or BigLake/Omni external access to S3-compatible storage where available); the
mirror bucket itself needs one of those GCS/transfer/copy paths first.

```sql
-- External or load pattern over a GCS copy/exposure of the mirror key layout:
CREATE EXTERNAL TABLE `project.dataset.mc_events`
OPTIONS (
  format = 'PARQUET',
  uris = ['gs://<gcs-or-transfer-bucket>/v1/orgs/<org_sha256>/segments/date=*/*.parquet']
);

LOAD DATA INTO `project.dataset.mc_events`
FROM FILES (
  format = 'PARQUET',
  uris = ['gs://<gcs-or-transfer-bucket>/v1/orgs/<org_sha256>/segments/date=*/*.parquet']
);
```

`body` is `BYTES` (cast to JSON/string functions as needed), `at` is
`TIMESTAMP` (UTC, microsecond), and hashes are `STRING` hex.

### Athena

The object layout is `segments/date=YYYY-MM-DD/seg-...parquet`, so the
partition key is `date`; use `PARTITIONED BY (\`date\` string)` with
`projection.date.*` and a matching `storage.location.template`:

```sql
CREATE EXTERNAL TABLE mc_events (
    org string,
    seq bigint,
    `at` timestamp,
    type string,
    actor string,
    subject string,
    writer string,
    prev_hash string,
    hash string,
    body binary
)
PARTITIONED BY (`date` string)
STORED AS PARQUET
LOCATION 's3://<bucket>/v1/orgs/<org_sha256>/segments/'
TBLPROPERTIES (
    'projection.enabled' = 'true',
    'projection.date.type' = 'date',
    'projection.date.format' = 'yyyy-MM-dd',
    'projection.date.range' = '2026-01-01,NOW',
    'storage.location.template' = 's3://<bucket>/v1/orgs/<org_sha256>/segments/date=${date}/'
);
```

Athena maps the Parquet `TIMESTAMP(MICROS)` `at` to its timestamp type (check
the engine's microsecond support); preserve `body` as `binary`/bytes and
recompute chain hashes by decoding hex. For engines whose Parquet timestamp
precision is coarser, the envelope `at` inside `body` remains exact canonical
microseconds and should be used when exact fractional time matters.

## MinIO + ClickHouse full end-to-end pipeline (optional, M4)

**Required full pipeline** (accepted by Abdul on #72, implemented in the M4
deployment slice; usable locally and by others): a MinIO-compatible
object-lock/versioning replica with one-shot bucket init (object lock/versioning
enabled, bucket default retention Compliance 365 days, prefix-scoped
mirror/read identities), the mirror writes real Parquet
segments/manifests/anchors to it, `mc audit verify --mirror` verifies them, and
a real ClickHouse instance loads and queries the mirrored Parquet through
`s3()`. This pipeline is optional to run and is **not** part of the no-Docker
`mc dev` default: `mc dev` keeps its existing Postgres/ghfake/roles stack,
`make check` stays Docker-free (in-process fake S3), and the full e2e runs
locally via `make e2e-mirror` and through an optional manual-dispatch Actions
workflow (nightly scheduling/budget is an open M4 decision).

Deployment shape (built in the M4 deployment slice; operator runbook:
[`docs/runbooks/event-log-mirror.md`](../runbooks/event-log-mirror.md), compose
overlay `deploy/compose/compose.mirror.yaml`, checked-in policies under
`deploy/mirror/policies/`):

- An optional standalone compose overlay with profiles `mirror-e2e` (local
  e2e: object store + ClickHouse, separate from default compose/`mc dev`) and
  `mirror` (optional production wiring example for a pinned `mc` image). The
  approved pinned images are `pgsty/silo:RELEASE.2026-12-16T00-00-00Z` (a
  maintained community fork of the archived MinIO Community Edition with the
  same S3 API/object-lock/versioning compatibility; AGPL-3.0-or-later;
  independent project not affiliated with or endorsed by MinIO, Inc.;
  “MinIO” identifies compatibility lineage), `pgsty/mc` for bucket-init
  client commands, and `clickhouse/clickhouse-server:25.8.33.6` (LTS,
  Apache-2.0), each pinned by exact tag and OCI index digest (digests,
  re-verification command, license/trademark/SBOM notes in the runbook). The
  `mirror-e2e` profile uses one `internal: true` network, memory/capability/
  no-new-privileges limits, no published ports and only a loopback-only host
  test edge opened by the test process (Docker does not publish ports from an
  internal-only network); the production `mirror` profile has no published
  ports or inbound listener, non-root/read-only/cap_drop/no-new-privileges,
  memory limits, only non-secret env, and mounts only
  `secrets/mirror.sops.yaml` + its 0600 age identity + optional CA bundle.
- The bucket-init runbook (checked-in `mcli` commands) creates the bucket
  with object lock enabled (versioning enabled), sets the bucket default
  retention to **Compliance 365 days** (operator-configurable), and applies
  the prefix-scoped read+write (`mirror`: `GetObject` + required `ListBucket`
  scoped by prefix condition + `PutObject`/`AbortMultipartUpload`/
  `ListMultipartUploadParts`, no delete/retention changes) and separate read
  (`mirror-read`/ClickHouse: `GetObject` + `ListBucket` scoped to prefix +
  `GetBucketVersioning`/`GetBucketObjectLockConfiguration`, no writes/
  deletes/retention) identities and bucket policy hardening. Per-run
  generated credentials live only in mode-0600 SOPS files under the test
  state directory (`mirror.sops.yaml`, `mirror-read.sops.yaml`), mode-0600
  ClickHouse named-collection configuration and an ephemeral mode-0600 test
  store-admin env file; they are never committed, in argv, logs or artifacts.
  The pinned store uses HTTPS with a per-run test CA in the client trust
  bundle and ClickHouse strict CA verification (no disabled TLS verification).
- The mirror role backfills and follows the local gate stack writing
  Parquet segments/manifests/anchors into the object store (host-side `mc
  mirror` in the local e2e; optional compose `mirror` service with a pinned
  `MC_IMAGE` in production). ClickHouse has a named collection for the
  read-only identity and the `mc_events` table DDL above.

Verification flow (implemented by the optional full e2e; local
`make e2e-mirror`, run as one heavy job at a time, and optional
manual-dispatch Actions run; not the required `make check`):

1. Start the local gate stack and the optional `mirror-e2e` compose profile;
   generate a real held workflow PR and clean merged PR and let `mc mirror`
   backfill from `seq 1` and catch up.
2. Assert the bucket and objects: segments under `segments/date=.../*.parquet`,
   manifests under `manifests/...`, anchors under `anchors/...`; versioning
   enabled and bucket object-lock default retention Compliance 365 days;
   overwrite, delete and retention-change attempts with the mirror identity are
   refused, prefix `GetObject`/`ListBucket` work, outside-prefix and
   bucket-admin access is refused, and retained-version deletes are refused
   with bytes/hash unchanged; object metadata and footer metadata match the
   manifests.
3. Run `mc audit verify --mirror` with `mirror-read.sops.yaml`; expect exit 0
   and `ok` output with matching `mirror_head`; `mc doctor --host` reports all
   findings ok and rejects disallowed egress endpoints. Tampering/delete tests
   use the in-process fake S3/unit suite or a separate unretained test bucket
   because Compliance lock correctly blocks deletes on retained objects.
4. Run ClickHouse load/query: `INSERT INTO mc_events SELECT ... FROM
   s3(mc_mirror_read, format='Parquet') SETTINGS use_hive_partitioning = 0`;
   check row count/seq range/type counts match Postgres/event log, exact
   columns/body bytes, the ClickHouse chain-hash and prev_hash queries return
   zero bad rows, and a `JSONExtractString(body, ...)` query sees payload
   fields.
5. Stop/restart the object store during another real gate flow: the gate
   succeeds and Postgres advances, the mirror records sanitized failures,
   restart catches up with a new segment, `mc audit verify --mirror` exits 0
   with both heads equal, and an incremental `ReplacingMergeTree` load queried
   with `FINAL` dedupes `(org, seq)` and matches Postgres including the outage
   events.

Test layers and scope:

- `make check` (Docker-free): unit tests for the SigV4 client and in-process
  loopback fake S3 (SigV4 verification, multipart assembly/abort, object-lock
  and versioning enforcement, injected failures), Parquet/manifest/anchor
  format tests and test vectors, exporter/idempotency/state tests with
  `pgtest` + fake S3, and verify/alerts tests with tampered/missing/gapped/
  truncated/reordered/behind/ahead fake-S3 scenarios. `sopsagetest` supplies
  fresh age identities/SOPS files; no external network or real keys.
- Optional local full e2e: the `mirror-e2e` compose profile and
  `make e2e-mirror` target (`scripts/mirror-e2e.sh`, test behind the
  `mirrore2e` build tag with unique pinned Silo/mcli/ClickHouse images and
  allowlisted secret-scanned evidence) drive real object lock/versioning and
  real ClickHouse `s3()` loading/querying end to end. It requires Docker and
  is not part of `make check`, `make e2e` or `mc dev`.
- M4 Actions/nightly: an optional workflow_dispatch-only workflow runs the
  optional MinIO-compatible + ClickHouse e2e pipeline with pinned images and
  redacted, allowlisted artifacts; enabling a nightly schedule/budget is an
  open M4 decision. `mc dev` and the required `make check` remain Docker-free.

## Test vectors

The event chain rows below reuse the exact canonical bodies and hashes from
[`event-log.md`](event-log.md) (`genesis-unicode` and `second-event-nested`).
This small two-event segment is the authoritative schema/chain/footer and
canonical-manifest/anchor vector. The binary Parquet fixture for these two rows
and the exact eight-key footer is committed at
`internal/mirror/format/testdata/small-v1.parquet` (canonical writer output:
`DATA_PAGE_V2` + `PLAIN`, 2,442 bytes, SHA-256
`5a8fb6654347ee0e9bb000e3e895d6e21ca86c577c489eba23487dbef3004737`); the
writer reproduces it
byte-for-byte, and the spec vector hashes below (including the synthetic
21-byte placeholder object hash `ddcfa651...`) are unchanged.

### Small segment `mc-event-mirror-v1`

Org `acme`; `org_sha256 = sha256("acme") =
822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757`;
`segment_id = 0123456789abcdef0123456789abcdef`; `first_seq=1`, `last_seq=2`,
`count=2`; `date=2026-12-19` (UTC date of first event).

| Column | Row 1 (`seq=1`) | Row 2 (`seq=2`) |
| --- | --- | --- |
| `org` | `acme` | `acme` |
| `seq` | `1` | `2` |
| `at` (INT64 micros) | `1797681600000000` (`2026-12-19T12:00:00.000000Z`) | `1797681600000001` (`2026-12-19T12:00:00.000001Z`) |
| `type` | `fixture.added` | `signer.fact` |
| `actor` | `alice` | `signer` |
| `subject` | `s1` | `sf-1` |
| `writer` | `mc_app` | `mc_signer` |
| `prev_hash` | `0000000000000000000000000000000000000000000000000000000000000000` | `dfd5743cc2613651a6a3ff480fc319dde0b3f52fb03cf4443873f1d499ea8ef6` |
| `hash` | `dfd5743cc2613651a6a3ff480fc319dde0b3f52fb03cf4443873f1d499ea8ef6` | `c123a72fb268f992b08a85c1e7cd1fa73cf9d2050e7c8100a8eb670fc2b7f6a6` |
| `body` | exact bytes of `genesis-unicode` `body_hex` in `event-log.md` | exact bytes of `second-event-nested` `body_hex` in `event-log.md` |

Parquet footer key-value metadata for this vector (exact eight keys):

```
mc_format=mc-event-mirror-parquet
mc_schema_version=1
mc_org=acme
mc_first_seq=1
mc_last_seq=2
mc_first_prev_hash=0000000000000000000000000000000000000000000000000000000000000000
mc_last_hash=c123a72fb268f992b08a85c1e7cd1fa73cf9d2050e7c8100a8eb670fc2b7f6a6
mc_segment_id=0123456789abcdef0123456789abcdef
```

Object keys for this vector (empty prefix):

```
v1/orgs/822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757/segments/date=2026-12-19/seg-00000000000000000001-00000000000000000002-0123456789abcdef0123456789abcdef.parquet
v1/orgs/822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757/manifests/date=2026-12-19/seg-00000000000000000001-00000000000000000002-0123456789abcdef0123456789abcdef.json
v1/orgs/822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757/anchors/date=2026-12-19/seg-00000000000000000001-00000000000000000002-0123456789abcdef0123456789abcdef.json
```

### Manifest JCS hash

For this vector `object_bytes=21` and `object_sha256 =
ddcfa65199891d2b420b2f90fa1e3602c38bf025020a2357c3b2dd2e7f9aae3a`
(the SHA-256 of the synthetic 21-byte placeholder `fixture-parquet-bytes`,
standing in for the Parquet writer output until the binary fixture lands);
`writer_version="mc 0.1.0"`, `sealed_at="2026-12-19T12:00:01.000000Z"`.
Canonical JCS manifest bytes (UTF-8, one line, sorted keys):

```json
{"codec":"zstd","count":2,"first_prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","first_seq":1,"format":"parquet","last_hash":"c123a72fb268f992b08a85c1e7cd1fa73cf9d2050e7c8100a8eb670fc2b7f6a6","last_seq":2,"object_bytes":21,"object_key":"v1/orgs/822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757/segments/date=2026-12-19/seg-00000000000000000001-00000000000000000002-0123456789abcdef0123456789abcdef.parquet","object_sha256":"ddcfa65199891d2b420b2f90fa1e3602c38bf025020a2357c3b2dd2e7f9aae3a","org":"acme","org_sha256":"822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757","schema":"mc-event-mirror-v1","sealed_at":"2026-12-19T12:00:01.000000Z","segment_id":"0123456789abcdef0123456789abcdef","v":1,"writer_version":"mc 0.1.0"}
```

Manifest SHA-256: `12afc19ae8a8ab96a857344628f6b196b2521ce75e0c2827b44755857d497126`.

### Anchor JCS hash

Canonical JCS anchor bytes for the same segment / manifest key above:

```json
{"hash":"c123a72fb268f992b08a85c1e7cd1fa73cf9d2050e7c8100a8eb670fc2b7f6a6","manifest_key":"v1/orgs/822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757/manifests/date=2026-12-19/seg-00000000000000000001-00000000000000000002-0123456789abcdef0123456789abcdef.json","org":"acme","sealed_at":"2026-12-19T12:00:01.000000Z","seq":2,"v":1}
```

Anchor SHA-256: `855de7a32d21cde0164777658e92d96499021548155857fa8ad0a95dcf4df22e`.

JCS sorts object keys by UTF-16 code units (all keys in these vectors are
ASCII lowercase, so the examples are in ascending key order); no whitespace is
emitted, duplicate keys are refused, integers are exact (no floats/exponents),
and manifests/anchors must decode strictly and re-encode byte-for-byte to the
stored bytes. Any changed byte changes the object hash and fails verification.
