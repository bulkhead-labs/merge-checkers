# Event-log mirror deployment and operations runbook

This runbook covers the optional off-host event-log mirror (`mc mirror`) from
the approved design in
[`docs/spec/event-log-mirror.md`](../spec/event-log-mirror.md): pinned
MinIO-compatible object-lock storage, bucket initialization (versioning,
object lock, Compliance default 365 days), prefix-scoped mirror and mirror-read
identities, sealed SOPS+age credentials, non-secret settings, egress/network
rules, data-warehouse loading (ClickHouse, DuckDB, BigQuery, Athena),
retention/rotation/restore, and the optional local full e2e pipeline
(`make e2e-mirror`).

The mirror is **optional and off by default**. Postgres remains primary and
the source of record; the mirror is a best-effort secondary copy and off-host
anchor. A missing, misconfigured, disabled or failing mirror never changes the
event log, decisions, holds, releases or GitHub settlement, and the gate keeps
working while the object store is down. `mc dev` default roles, `make check`
and `make e2e` do not run the mirror or require Docker.

## 1. Prerequisites and pinned images

- **Images approved by Abdul on 2026-12-22 (issue #115)** — every image is
  pinned by exact tag **and** OCI index digest; never use `latest` or a
  tag-only reference. The same pins are in
  [`deploy/compose/compose.mirror.yaml`](../../deploy/compose/compose.mirror.yaml).
  Digests were re-verified with `docker manifest inspect` on 2026-12-22.

  | Role | Pinned image reference | License | Notes |
  | --- | --- | --- | --- |
  | S3-compatible object store (`object-store`) | `pgsty/silo:RELEASE.2026-12-16T00-00-00Z@sha256:e4c99e238f95c277084ff4ea3d1767cda5cd53739d1405d86f5bb6cfa5022d8f` | AGPL-3.0-or-later | Maintained community fork of the archived MinIO Community Edition, protocol/object-lock/`.minio.sys` compatible; binaries renamed `silo`/`mcli`. Image labels record source `https://github.com/pgsty/silo`, revision `863e1f307ed264f79dbb4a54f49e31d99c9c9e2e`; index includes a linux/amd64 manifest plus attestation (SBOM/provenance) manifest. |
  | Bucket-init client (`mcli`) | `pgsty/mc:RELEASE.2026-12-16T00-00-00Z@sha256:6dbd022bd3c11bad8242646240b8fcd28f6facc1121b3616f6d0a49771f05080` | AGPL-3.0-or-later | Fork of the MinIO Client (`mcli`), based on MinIO technology; source `https://github.com/pgsty/mc`, revision `7b509c194670952f3635c6a5985f3d2368388a0b`; attestation manifest present. |
  | ClickHouse (`clickhouse`) | `clickhouse/clickhouse-server:25.8.33.6@sha256:0152dd511befe6a2c2ef53e930726179669b08116da78500b37c51c96ff5ee77` | Apache-2.0 | ClickHouse 25.8 LTS; linux/amd64 manifest `sha256:4ff0d6c199a9ebb906af75ae406496e8a96edd0187afdc16d51c0fb77ffca588`; attestation manifest present. |

- **Why the fork:** upstream `minio/minio` and `minio/mc` are no longer
  anonymously pullable (MinIO Community Edition was archived on 2026-04-25;
  Docker Hub images were removed in 2026-09); `quay.io/minio/minio` requires
  registry credentials. The maintained drop-in forks keep the S3 API,
  `MINIO_*` env names, versioning/object-lock behavior and `.minio.sys`
  format, and publish SBOM/provenance/security fixes. All three options
  (MinIO/Silo/ClickHouse) are AGPL/Apache open source; this decision is image
  trust/source, not a license change.
- **Trademark note:** Silo is an independent community project by PGSTY. It is
  not affiliated with, endorsed by, or sponsored by MinIO, Inc.; “MinIO” is
  used only to identify upstream compatibility lineage. The repository does
  not vendor, redistribute or link any of these images or binaries; local
  runs pull the pinned public images by digest.
- **SBOM/provenance:** the pinned images include attestation manifests
  (`docker buildx imagetools inspect <ref>`), and the Silo/mcli upstream
  GitHub releases publish `.sbom.json`, `.sha256sum`, and Sigstore
  provenance files. Re-check the digest and attestation before changing a pin;
  record the new index digest and license notes in the change. The e2e
  explicitly pulls any missing pinned image (including the bucket-init `mcli`
  image, which is not a compose service) by exact tag and digest on a fresh
  host, then validates that the pulled image's `RepoDigests` contains the
  pinned digest.
- **Tools:** Go as in `go.mod` (local/host CLI and e2e), Docker 26+ with
  Compose v2 (`docker compose`), `openssl` (script prerequisite check), system
  `git` 2.40+ and `mc dev`-compatible host for the local e2e.
- **Storage prerequisites:** an HTTPS S3-compatible endpoint with TLS 1.2+
  and an operator CA/trust bundle; a dedicated bucket; separate bucket-admin,
  mirror write and mirror-read identities; a bucket initialized as in §2
  before the mirror's first write. A private CA must be trusted by the mirror
  container/CLI via a non-secret CA bundle (compose: `MC_MIRROR_CA_BUNDLE`
  mounted read-only and passed as `SSL_CERT_FILE`); never disable TLS
  verification. Plain HTTP is permitted only for localhost/loopback tests.
- **Optional compose overlay:** `deploy/compose/compose.mirror.yaml` is a
  standalone overlay with profiles `mirror-e2e` (local/e2e test stack:
  object-store + ClickHouse only, internal network, no published ports) and
  `mirror` (optional production wiring example: pinned `mc` image running
  `mc mirror`). It is not part of default compose, `mc dev`, `make check` or
  `make e2e`.

## 2. Bucket initialization (one-shot, bucket-admin identity)

Use **separate bucket-admin credentials** for this step, never the mirror or
mirror-read keys, and never put the admin secret in shell history, command
arguments, environment variables or the repository. For a one-shot admin
session, create a private mode-0700 work directory holding an mcli config
directory and a rendered-policy directory, disable history, and remove it
afterwards. Run the pinned `mcli` image through a wrapper that mounts the
config at `/cfg` and rendered policies read-only at `/policies` and passes
`--config-dir /cfg` on every call, so host and container paths always match;
run as the current uid/gid so created files stay removable by the operator:

```sh
set +o history
MCLI_IMAGE='pgsty/mc:RELEASE.2026-12-16T00-00-00Z@sha256:6dbd022bd3c11bad8242646240b8fcd28f6facc1121b3616f6d0a49771f05080'
ADMIN_WORK="$(mktemp -d)" && chmod 700 "$ADMIN_WORK"
ADMIN_CFG="$ADMIN_WORK/cfg"; ADMIN_POLICIES="$ADMIN_WORK/policies"
mkdir -m 700 "$ADMIN_CFG" "$ADMIN_POLICIES"
mcli() {
  docker run --rm -it --user "$(id -u):$(id -g)" \
    --entrypoint /usr/bin/mc \
    -v "$ADMIN_CFG:/cfg" \
    -v "$ADMIN_POLICIES:/policies:ro" \
    "$MCLI_IMAGE" --config-dir /cfg "$@"
}
mcli alias set silo https://s3.example.com --api S3v4 --path on
# Hidden prompts: Enter Access Key / Enter Secret Key (no-echo; never argv,
# env vars or piped stdin)
```

Create the bucket with object lock enabled (which also enables versioning),
confirm versioning, and set the bucket default retention to **Compliance
365 days** (operator-configurable; documented default 365d):

```sh
BUCKET=mc-mirror
mcli mb --with-lock --region us-east-1 "silo/$BUCKET"
mcli version enable "silo/$BUCKET"
mcli retention set --default compliance 365d "silo/$BUCKET"

# Verify the bucket prerequisites through the API as the mirror-read identity
# (and/or with mcli admin):
mcli version info "silo/$BUCKET"
mcli retention info --default "silo/$BUCKET"
```

The API verification (`mc audit verify --mirror` and `mc doctor --host` use
the read-only identity) requires:

- `GetBucketVersioning` → `Enabled`;
- `GetBucketObjectLockConfiguration` → `ObjectLockEnabled: Enabled` and a
  default retention rule with `Mode: COMPLIANCE` and positive `Days` xor
  `Years` (365 by default). Any missing/weaker prerequisite fails closed with
  `FAIL reason=mirror_bucket_prerequisite` and exit 2.

If you do not set object lock at bucket creation, it cannot be enabled later
on an existing bucket; start with `--with-lock` (or the equivalent API
`CreateBucket` with `x-amz-bucket-object-lock-enabled: true`). Object-lock
**Compliance** retention is irreversible: retained object versions cannot be
overwritten, shortened, deleted or legal-hold-cleared before expiry, even by
root/bucket-admin credentials. An object-lock bucket with data cannot be
deleted; use a fresh bucket/project for tests.

Harden the bucket policy to deny non-TLS access and keep anonymous access
private. Render [`deploy/mirror/policies/bucket-policy.json`](../../deploy/mirror/policies/bucket-policy.json)
with `<bucket>` into the private `/policies` directory and apply it after
setting anonymous access private:

```sh
sed -e "s|<bucket>|$BUCKET|g" deploy/mirror/policies/bucket-policy.json \
  > "$ADMIN_POLICIES/bucket-policy.rendered.json"
mcli anonymous set private "silo/$BUCKET"
mcli anonymous set-json /policies/bucket-policy.rendered.json "silo/$BUCKET"
```

The template contains only explicit `Deny` statements and no `Allow`
statements: `DenyInsecureTransport` denies `s3:*` on the bucket and its
objects when `aws:SecureTransport` is false. Anonymous/public access is denied
because the bucket is private (no anonymous Allow policy; `anonymous set
private` clears any public policy): anonymous requests are not identified by
`s3:authType` (`REST-QUERY-STRING` selects signed presigned-URL requests, not
anonymous ones). The e2e applies this same template with `PutBucketPolicy`,
asserts `GetBucketPolicy` round-trips the SecureTransport deny, asserts
anonymous `GetObject`/`PutObject`/`ListObjectsV2` return 403 `AccessDenied`,
and verifies plaintext HTTP is refused by the HTTPS-only test store.
Server-side encryption at rest is operator-configured (SSE-S3/KMS or
Silo/MinIO SSE) and is not a substitute for TLS; there is no client-side
encryption in v0.1 because Parquet objects must be loadable directly by
warehouses. The bucket is still sensitive audit data: restrict IAM, enable
provider audit logging, and do not treat the bucket as a restore source of
record.

## 3. IAM policies for the two mirror identities

Checked-in policy templates (replace `<bucket>` and `<prefix>`; the example
documents the recommended **non-empty** prefix such as `mirror-e2e` or
`prod/acme-mirror`):

- [`deploy/mirror/policies/mirror-policy.json`](../../deploy/mirror/policies/mirror-policy.json)
  — prefix-scoped read+write for the mirror role.
- [`deploy/mirror/policies/mirror-read-policy.json`](../../deploy/mirror/policies/mirror-read-policy.json)
  — read-only for `mc audit verify --mirror`, `mc doctor --host` and
  ClickHouse loading; never mounted into the mirror service.

An empty `MC_MIRROR_S3_PREFIX` means bucket root and is a weaker scope
(bucket-wide objects); prefer a non-empty prefix and keep the condition
values scoped to that prefix. The optional production `mirror` compose
profile requires an explicit non-empty prefix (compose interpolation fails if
it is unset or empty). The ListBucket condition uses
`StringLike` `s3:prefix` values `["<prefix>", "<prefix>/", "<prefix>/*"]`
(verified against the pinned Silo store in the e2e). If a provider requires
a different condition form for ListObjectsV2, scope it so only the configured
prefix and its descendants are listable and re-run the e2e.

| Action | `mirror` | `mirror-read` |
| --- | --- | --- |
| `s3:GetObject` (GetObject/HeadObject) on `<bucket>/<prefix>/*` | Allow (retry/412 fetch-and-compare, crash repair, reconcile) | Allow (verify/doctor/ClickHouse reads) |
| `s3:PutObject` (PutObject/UploadPart/CompleteMultipartUpload) on prefix | Allow | Deny |
| `s3:AbortMultipartUpload`, `s3:ListMultipartUploadParts` on prefix | Allow | Deny |
| `s3:ListBucket` on `<bucket>` with `s3:prefix` scoped to prefix | Allow (required for reconciliation/anchor repair) | Allow (listing) |
| `s3:GetBucketVersioning`, `s3:GetBucketObjectLockConfiguration` | Deny (not needed by the mirror) | Allow (host-side prerequisites) |
| `s3:DeleteObject`, `s3:DeleteObjectVersion` | Deny | Deny |
| `s3:PutObjectRetention`, `s3:PutObjectLegalHold`, `s3:BypassGovernanceRetention` | Deny | Deny |
| bucket administration (`PutBucketVersioning`, `PutBucketObjectLockConfiguration`, `DeleteBucket`, `ListBucketMultipartUploads`, policies/lifecycle, public access) | Deny | Deny |
| Get/List outside the configured prefix | Deny | Deny |

Create the canned policies, create the two users in the store, and attach the
policies (use the isolated `mcli` wrapper and admin session from §2). Generate
each user's key pair with your secret-generation tool, seal it into the
matching SOPS file (§4), and enter the key pair only at the hidden
interactive prompts; never pass the secret key as a positional command
argument, environment variable, or piped/redirected stdin:

```sh
PREFIX=prod/acme
sed -e "s|<bucket>|$BUCKET|g" -e "s|<prefix>|$PREFIX|g" \
  deploy/mirror/policies/mirror-policy.json \
  > "$ADMIN_POLICIES/mirror-policy.rendered.json"
sed -e "s|<bucket>|$BUCKET|g" -e "s|<prefix>|$PREFIX|g" \
  deploy/mirror/policies/mirror-read-policy.json \
  > "$ADMIN_POLICIES/mirror-read-policy.rendered.json"
mcli admin policy create silo mc-mirror-policy /policies/mirror-policy.rendered.json
mcli admin policy create silo mc-mirror-read-policy /policies/mirror-read-policy.rendered.json
set +o history
# Pinned mcli interactive prompt (verified: echoes the access key id only;
# the secret key prompt is no-echo). Do not add positional key arguments.
mcli admin user add silo
# Enter Access Key: <mirror-access-key-id>
# Enter Secret Key: <mirror-secret-access-key; hidden input>
mcli admin user add silo
# Enter Access Key: <mirror-read-access-key-id>
# Enter Secret Key: <mirror-read-secret-access-key; hidden input>
mcli admin policy attach silo mc-mirror-policy --user <mirror-access-key-id>
mcli admin policy attach silo mc-mirror-read-policy --user <mirror-read-access-key-id>
mcli admin policy entities silo
```

The comments after `mcli admin user add silo` describe the prompts, not
arguments; the pinned `pgsty/mc` client reads the access key id and secret key
from the terminal itself. Clean up the temporary admin work directory
(`rm -rf "$ADMIN_WORK"`) once the users are attached and the key pairs are
sealed; never reuse the admin credential for the mirror role. The admin
`config.json` lives only inside that mode-0700 ephemeral directory and is
removed with it.

## 4. SOPS + age credentials

Credentials are static SigV4 keys sealed only in SOPS+age YAML files with
every leaf encrypted and age X25519 keyslots. Each role/operator gets a fresh
age identity; `mc` ignores `SOPS_AGE_KEY` and every other SOPS environment or
default path.

- **`secrets/mirror.sops.yaml`** (`secrets.Mirror`): flat string keys
  `s3_access_key_id`, `s3_secret_access_key`, optional `s3_session_token` for
  the prefix-scoped mirror user. Mounted/loaded only by the mirror service.
- **`secrets/mirror-read.sops.yaml`** (`secrets.MirrorRead`): the same flat
  keys for the separate read-only user. Used only host-side by
  `mc audit verify --mirror`, `mc doctor --host` and ClickHouse named
  collection setup; never mounted into the mirror service and never read by
  `mc mirror`.

Procedure:

1. Generate two fresh X25519 age identities (for example
   `age-keygen -o keys/mirror.agekey` and `age-keygen -o
   keys/mirror-read.agekey`, or `secrets.GenerateIdentityFile` in Go test
   harnesses). Parent directory mode 0700, file mode **0600**, owned by the
   service/operator user. Store the public recipient only in the SOPS
   metadata; keep the private identity offline/separate from the deployment
   mount (`keys/` never in git, logs, env or argv).
2. Create/update the two SOPS files with an age editor workflow (`sops
   secrets/mirror.sops.yaml` with the identity available only through the age
   key file/editor workflow, or `sopsage.Sealer`/`mc secrets` tooling in
   trusted automation). Every value is a flat string; do not add nested
   structures or non-age keyslots. Never write a plaintext credentials file
   next to the deployment, never pass credentials via environment, argv,
   piped/redirected stdin, shell history or `SOPS_AGE_KEY`, and never commit
   any SOPS file or age identity to this repository.
3. Validate locally with the read-only file and identity (paths only):

   ```sh
   MC_MIRROR_S3_ENDPOINT=https://s3.example.com \
   MC_MIRROR_S3_REGION=us-east-1 \
   MC_MIRROR_S3_BUCKET=mc-mirror \
   MC_MIRROR_S3_PREFIX=prod/acme \
   MC_MIRROR_S3_PATH_STYLE=true \
   SSL_CERT_FILE=/path/to/ca-bundle.pem \
   mc doctor --host \
     --secrets-dir /run/mc/secrets \
     --age-identity-file /run/mc/keys/mirror-read.agekey
   ```

   `mc doctor --host` must exit 0 with all four findings
   `BUCKET`/`CONFIG`/`EGRESS`/`REACHABLE` status `ok`. Then run
   `mc audit verify --mirror` (§8) after the mirror has written objects.
4. **Mirror container mounts:** only `mirror.sops.yaml` and its mode-0600 age
   identity read-only (`MC_SECRETS_DIR=/run/mc/secrets`,
   `MC_AGE_IDENTITY_FILE=/run/mc/keys/mirror.agekey`). Never mount
   `mirror-read.sops.yaml`, model keys or GitHub App keys into the mirror
   service. The sealed file's directory path may be `/run/mc/secrets` while
   only the single file is bind-mounted (see compose `mirror` profile).
5. **Rotation:** create a new store user with the same policy (or a fresh
   policy version), obtain new keys, seal them into the matching SOPS file
   atomically (write temp in same 0700 dir, fsync, rename), restart the
   `mirror` service (or re-run `mc audit verify --mirror`/doctor with the new
   read identity), confirm `mirror_state` continues (`last_seq` advances,
   `consecutive_failures` clears) and `mc audit verify --mirror` exits 0,
   then disable/remove the old user after objects continue to commit. Never
   rotate by editing a plaintext credential. To rotate an age identity,
   re-seal the SOPS file to the new recipient (e.g. `sops updatekeys`/`add-keyslot`
   workflow or `sopsage.Sealer`), verify the service decrypts, then retire the
   old identity file. Rotating the mirror identity does not change object
   ownership or retention.
6. **Restore/expiry/limits:** Postgres remains the restore source of record
   (`mc backup`/restore); the mirror is not a restore source and restoring
   Postgres backwards only creates duplicate segments (loaders dedupe by
   `(org, seq)` or read manifests). Compliance retention protects versions
   until each object's expiry (default 365 days, operator-configurable);
   after expiry, a principal with bucket access could delete or replace
   objects, and `mc audit verify --mirror` will report gaps/truncation/hash or
   head mismatches (the heartbeat chain head is a separate anchor). Document
   your retention length per deployment; re-enabling the mirror after a
   restore continues from `mirror_state` and never overwrites history.
   Static keys in SOPS are v0.1 scope; AWS IAM roles/workload identity are a
   later follow-up.

## 5. Non-secret settings and role matrix

All `MC_MIRROR_*` values are non-secret deployment settings validated by
`internal/settings` (defaults/bounds in
[`event-log-mirror.md`](../spec/event-log-mirror.md) §Settings). Secrets never
appear in env, argv, stdin or plaintext files.

| Variable | Default | Rule / purpose | Read by |
| --- | --- | --- | --- |
| `MC_DATABASE_URL` | required | libpq DSN as `mc_mirror` (internal Postgres, **no password**; password/service env/DSN keys refused) | `mc mirror` |
| `MC_MIRROR_S3_ENDPOINT` | required | HTTPS endpoint (plain HTTP only loopback tests); metadata/link-local refused; only explicitly configured RFC1918 allowed; TLS 1.2+; no redirects/env proxy | mirror, verify, doctor |
| `MC_MIRROR_S3_REGION` | required | non-empty SigV4 region | mirror, verify, doctor |
| `MC_MIRROR_S3_BUCKET` | required | bucket name | mirror, verify, doctor |
| `MC_MIRROR_S3_PREFIX` | empty | optional prefix, no leading/trailing `/`, no empty/traversal segments; non-empty recommended for IAM scoping, and required non-empty by the production `mirror` compose profile | mirror, verify, doctor |
| `MC_MIRROR_S3_PATH_STYLE` | `false` | `true` for MinIO/Silo; `false` for virtual-host AWS | mirror, verify, doctor |
| `MC_MIRROR_POLL_INTERVAL` | `2s` | 1 s to 60 s | mirror |
| `MC_MIRROR_SEGMENT_MAX_EVENTS` | `10000` | positive integer | mirror |
| `MC_MIRROR_SEGMENT_MAX_BYTES` | `67108864` (64 MiB) | raw `body` bytes bound; positive | mirror |
| `MC_MIRROR_SEGMENT_MAX_OPEN` | `5m` | positive duration | mirror |
| `MC_MIRROR_ROW_GROUP_MAX_ROWS` | `2000` | positive integer | mirror |
| `MC_MIRROR_ROW_GROUP_MAX_BYTES` | `4194304` (4 MiB) | positive uncompressed bound | mirror |
| `MC_MIRROR_PART_BYTES` | `8388608` (8 MiB) | 1 to 64 MiB multipart part buffer | mirror |
| `MC_MIRROR_ALERT_FAILURES` | `3` | 1 to 1000 consecutive failures before serve watcher alerts | serve watcher |
| `MC_MIRROR_ALERT_LAG` | `5m` | 1 s to 24 h lag threshold | serve watcher |
| `MC_SECRETS_DIR` | required with identity | directory holding `mirror.sops.yaml` (mirror) or `mirror-read.sops.yaml` (verify/doctor) | boundary loader |
| `MC_AGE_IDENTITY_FILE` | required with dir | mode-0600 age identity path; must pair with `MC_SECRETS_DIR` | boundary loader |
| `SSL_CERT_FILE` | system | non-secret trust-bundle path for a private CA; container `mirror` profile mounts `MC_MIRROR_CA_BUNDLE` read-only at `/run/mc/ca/ca-bundle.pem` | mirror/verify/doctor Go TLS roots |

Hints: for MinIO/Silo use `MC_MIRROR_S3_PATH_STYLE=true` and an HTTPS
endpoint; the local e2e uses `https://127.0.0.1:<port>` with a per-run test CA
in `SSL_CERT_FILE`. The mirror role never reads `mirror-read.sops.yaml`;
verify/doctor never read `mirror.sops.yaml`. Serve's DB-only watcher reads
only Postgres as `mc_app` and needs no S3 credentials.

## 6. Egress and network rules

The compose overlay comments map directly to the
[mirror Network and containers](../design/mirror.md#network-and-containers):

| Network / service | Rule |
| --- | --- |
| `mirror-e2e-internal` | `internal: true`; only `object-store` (Silo) and `clickhouse`; no published ports, no host edge; the e2e test process opens a loopback-only host forwarder `127.0.0.1:<port>` to the store container's internal IP for host `mc mirror`/verify/doctor because Docker does not publish ports from internal-only networks. |
| `mirror-internal` | `internal: true`; production Postgres backend network for the optional `mirror` service; no published ports/inbound listener. |
| `mirror-egress` | external operator egress-proxy network (example `mc-egress`); mirror attaches here only for the configured S3 endpoint host:443 through the egress proxy. |
| mirror service (profile `mirror`) | `${MC_IMAGE:?pinned mc image@sha256:...}` (one signed `mc` image; no image built in this task), `command: ["mirror"]`, non-root `65532:65532`, read-only rootfs + tmpfs `/tmp`, `cap_drop: [ALL]`, `no-new-privileges`, memory limit 512 MiB, pids limit, no ports, only non-secret env, mounts only `mirror.sops.yaml` + age identity + optional CA bundle. Never run the production profile in local e2e. |
| e2e resource limits | Silo: 512 MiB, cap_drop ALL, no-new-privileges, no browser console (`MINIO_BROWSER=off`), only internal network; ClickHouse: 1 GiB limit + `max_server_memory_usage` 768 MiB in config.d, cap_drop ALL with only the minimal entrypoint capabilities (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID`), no-new-privileges, pids limit 4096 (low pids caps crash ClickHouse background pools), read-only per-run config.d files mode 0600 owned by the container clickhouse uid 101. Test-only profile difference: the Silo image's default user writes only its named data volume (no host data bind) so `object-store` does not force non-root/read-only rootfs, and the official ClickHouse entrypoint starts as root with the minimal caps above to chown its named volume and drop to uid 101; both still run internal-only with no published ports and the limits above, while the production `mirror` service is non-root and read-only. |

Egress allowlist and checks:

- Only the configured S3 endpoint host on **443** through the egress proxy;
  no wildcards; no other outbound hosts; Postgres is reachable only on the
  internal backend network; there is no inbound listener on the mirror.
- Metadata/link-local `169.254.0.0/16` (and `fe80::/10` for alert URLs) are
  always refused; only an explicitly configured RFC1918 private address may be
  named by the S3 endpoint; TLS 1.2+; no redirects; no environment proxy.
- The **egress proxy enforcement and its must-not-connect self-test are pending
  the separate M4 egress task**. What exists today: compose network rules
  (internal-only networks, no published ports, mirror on egress network only),
  `internal/s3` endpoint policy/refusal of metadata/link-local/redirects/env
  proxy, and `mc doctor --host` EGRESS validation of the endpoint and resolved
  addresses without dialing refused addresses. The e2e asserts internal-only
  network attachment, zero published ports, and that doctor rejects
  `http://169.254.169.254` and `http://example.com` quickly with EGRESS error.
- `mc doctor --host` findings: `CONFIG` (settings + readable mirror-read
  secrets; all-empty settings is ok `not configured (optional)`), `EGRESS`,
  `REACHABLE` (read-only versioning/object-lock reads via mirror-read) and
  `BUCKET` (versioning Enabled, object lock Enabled, Compliance default with
  positive Days xor Years). Exit 0 only when all findings are ok; it never
  writes to S3.

## 7. Loading mirrored Parquet into data warehouses

Mirrored objects use the flat 10-column `mc-event-mirror-v1` Parquet schema
(`org, seq, at, type, actor, subject, writer, prev_hash, hash, body`; `body`
is exact canonical JCS bytes, `prev_hash`/`hash` are lowercase hex strings of
raw 32-byte hashes, `at` is UTC microseconds). See
[`docs/spec/event-log-mirror.md`](../spec/event-log-mirror.md#loading-into-data-warehouses)
for the full ClickHouse, DuckDB, BigQuery and Athena mapping, DDL and queries.
Loaders should discover segments from manifests or dedupe on `(org, seq)`
(ReplacingMergeTree); verify first with `mc audit verify --mirror`.

### ClickHouse

The e2e exercises the pinned ClickHouse 25.8 server against the pinned Silo
store using the runbook flow (no published ClickHouse ports; queries run
inside the container/exec). Put **mirror-read** credentials in a named
collection (never literal SQL, never mirror write credentials), use an
explicit glob for segment keys and strict TLS against the operator/test CA:

```xml
<named_collections>
  <mc_mirror_read>
    <url>https://silo:9000/mc-mirror/mirror-e2e/v1/orgs/&lt;org_sha256&gt;/segments/date=*/*.parquet</url>
    <access_key_id>&lt;mirror-read-access-key-id&gt;</access_key_id>
    <secret_access_key>&lt;mirror-read-secret-access-key&gt;</secret_access_key>
  </mc_mirror_read>
</named_collections>
```

ClickHouse 25.8 named collections accept `url`, `access_key_id`,
`secret_access_key` (and the other S3 optional keys); the e2e's pinned build
rejects `region` in a named collection, so omit it and rely on the default
SigV4 region (the test endpoint uses `us-east-1`). TLS verification uses
`<openSSL><client><caConfig>/certs/ca.crt</caConfig><loadDefaultCAFile>false</loadDefaultCAFile><verificationMode>strict</verificationMode>...</client></openSSL>`;
never use `verificationMode=none` or skip verification.

Because the key path contains Hive-style `date=YYYY-MM-DD/` directories but
the Parquet schema has no `date` column, ClickHouse 25.8 requires disabling
read-time Hive partition schema synthesis for this glob. Add
`SETTINGS use_hive_partitioning = 0` to the load query (or `SET
use_hive_partitioning = 0` in the same session before the exact spec query):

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

INSERT INTO mc_events
SELECT org, seq, at, type, actor, subject, writer, prev_hash, hash, body
FROM s3(mc_mirror_read, format = 'Parquet')
SETTINGS use_hive_partitioning = 0;
```

For a glob that may include orphan/duplicate segments use ReplacingMergeTree
keyed `(org, seq)` and query with `FINAL`:

```sql
CREATE TABLE mc_events_dedup AS mc_events
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(at)
ORDER BY (org, seq);

INSERT INTO mc_events_dedup
SELECT org, seq, at, type, actor, subject, writer, prev_hash, hash, body
FROM s3(mc_mirror_read, format = 'Parquet')
SETTINGS use_hive_partitioning = 0;

SELECT org, count() AS events, min(seq) AS first_seq, max(seq) AS last_seq
FROM mc_events_dedup FINAL GROUP BY org ORDER BY org;

SELECT type, count() AS n FROM mc_events_dedup FINAL WHERE org = 'acme'
GROUP BY type ORDER BY n DESC, type;

SELECT countIf(lower(hex(SHA256(concat(unhex(prev_hash), body)))) != hash) AS bad
FROM mc_events_dedup FINAL;

SELECT seq, type, JSONExtractString(body, 'payload', 'outcome') AS outcome
FROM mc_events_dedup FINAL WHERE org = 'acme' ORDER BY seq LIMIT 5;
```

The e2e validates exact column types/values/body bytes, per-org counts,
min/max seq, per-type counts, chain recompute (0 bad), prev_hash chain (0
bad), head hash matches Postgres, a JSONExtract payload sample, outage
catch-up, and a real incremental ReplacingMergeTree load: it loads the
pre-outage snapshot, stops background merges, appends the current all-segment
glob again (re-inserting the old rows as duplicates), checks the raw table
deterministically holds both copies, and asserts `FINAL` dedupes on `(org,
seq)` to exactly Postgres including outage events. DuckDB/BigQuery/Athena use
the same Parquet columns and `body` bytes;
see the spec for secret setup (`CREATE SECRET`/operator secret store,
GCS copy/exposure for BigQuery, date partition projection for Athena) and
never commit endpoints or credentials.

## 8. Running `mc audit verify --mirror` and local verification

Host-side verification uses only the separate read-only credentials:

```sh
MC_MIRROR_S3_ENDPOINT=https://s3.example.com \
MC_MIRROR_S3_REGION=us-east-1 \
MC_MIRROR_S3_BUCKET=mc-mirror \
MC_MIRROR_S3_PREFIX=prod/acme \
MC_MIRROR_S3_PATH_STYLE=true \
SSL_CERT_FILE=/path/to/ca-bundle.pem \
mc audit verify --mirror --org acme \
  --dsn "host=/run/postgres ... user=mc_owner dbname=mc" \
  --secrets-dir /run/mc/secrets \
  --age-identity-file /run/mc/keys/mirror-read.agekey
```

Exit 0 prints `ok org="acme" events=N head=<hex> mirror_head=<seq>:<hex>`
with Postgres and mirror heads equal; exit 1 reports a closed failure reason
(behind/ahead/diverged/gap/truncated/reordered/missing object/tamper/etc);
exit 2 is usage/settings/secrets/connection/auth/list/bucket-prerequisite.
The DSN must not contain a password/service key and no `PGPASSWORD`-like env
may be set. Without `--mirror`, `mc audit verify` behaves as before and works
while the object store is down. `mc doctor --host` checks prerequisites
read-only as in §4/§6. Output never contains event bodies or secrets.

**`mc_worker` events (M2, #209):** the Parquet format version is unchanged,
but the accepted writer roles now include `mc_worker` (worker
`run.recorded`/`verdict.recorded` events). Upgrade the host's `mc` binary (and
`mc audit verify --mirror`/`mc doctor --host` tooling) before deploying a
worker that writes as `mc_worker`; an older verifier rejects a segment that
contains an `mc_worker` row with `mirror_body_invalid`.

## 9. Local full e2e (`make e2e-mirror`)

The required full MinIO-compatible + ClickHouse pipeline runs on demand
locally (Docker required; optional and **never** part of `make check`, `make
e2e` or `mc dev`). It pulls/caches the pinned images (about 350 MB compressed
downloads on first pull; ~1 GB disk) and caps containers at ~1.5 GiB total
(512 MiB Silo + 1 GiB ClickHouse). Run one heavy job at a time under the
shared lock and keep `MemAvailable >= 2 GiB`:

```sh
mc-heavy make e2e-mirror
# equivalent: flock ~/.local/state/mc-heavy.lock -c 'make e2e-mirror'
```

`scripts/mirror-e2e.sh` checks Docker, Docker Compose v2, Go, `openssl`,
`free`, `awk` and `sed` (`MemAvailable >= 2048 MiB`, refusing otherwise),
exports `TMPDIR=/var/tmp` (disk-backed; never `/tmp`), prints the `mc-heavy`
reminder, creates a unique per-run state directory `.mc/mirror-e2e/<run>/`
(mode 0700) with subdirectories for certs/ClickHouse config (mode 0755 so the
container users can traverse them), two fresh mode-0600 age identities
`keys/mirror.agekey`/`keys/mirror-read.agekey`, sealed
`mirror.sops.yaml`/`mirror-read.sops.yaml` via `sopsage.Sealer`, mode-0600 ClickHouse
`config.d` named collection/strict CA/memory files (named collection holds
the mirror-read credentials), a mode-0600 ephemeral admin env file for
the test store, and a per-run CA/server certificate set (SANs `silo`,
`localhost`, `127.0.0.1`, `::1`; `certs/private.key` mode 0600; the CA private
key is never written to disk). It runs the Go test behind the `mirrore2e`
build tag in its own process group with a 30-minute timeout and bounded output.
Its `trap` (EXIT/INT/TERM/HUP) stops the test/mirror child process tree, stops
the dev-stack supervisor/children from their pidfiles, brings the compose
project down with a valid per-run cleanup env and `--volumes --remove-orphans`
(recording/reporting any error or leftover containers/volumes/networks), and
removes the run directory and temp work dir. The test therefore writes only
ephemeral per-run mode-0600 files under the mode-0700 run directory: the
sealed SOPS files, age identities, server private key, ClickHouse named
collection XML with mirror-read credentials, and the test store's admin env
file; all are removed at cleanup and none are committed, passed in argv/env
(except the compose env file bind for the test store) or copied to evidence.

What it proves (scenario ids in the test):

- **S-115-1:** optional compose profile/default exclusion, pinned tag+digest
  images (missing pinned images including `mcli` are pulled by exact
  tag@digest on a fresh host before the RepoDigests check), production
  `mirror` profile config validation (not launched; prefix required
  non-empty), internal-only network/zero published ports, loopback-only host
  test edge, image repository digests, resource/security limits.
- **S-115-2:** real bucket init with object lock/versioning/Compliance 365d,
  checked-in bucket policy applied and round-tripped (SecureTransport deny;
  anonymous Get/Put/List denied; plaintext HTTP refused), separate
  mirror/mirror-read users from the checked-in policy templates, prefix
  List/Get/Put/multipart allowed, Delete/DeleteVersion/PutRetention/
  LegalHold/Bypass/outside-prefix/bucket-admin denied for mirror, mirror-read
  read-only (Put/Delete/Retention denied), conditional overwrite refused with
  bytes unchanged, retained object version delete refused by Compliance WORM
  with SHA-256/bytes unchanged.
- **S-115-3:** real `mc dev` stack (ghfake + serve/worker/signer) produces a
  held workflow PR and an approved/merged clean PR; `mc mirror` backfills
  from seq 1 with allowlisted env (SOPS/age paths + `SSL_CERT_FILE`, no
  secrets in env) and writes Parquet segments/manifests/anchors; manifests,
  anchors, object size/SHA-256, key layout and `mirror_state` checkpoint match
  Postgres; `mc audit verify --mirror` exits 0 with matching heads and no
  bodies/secrets; `mc doctor --host` reports BUCKET/CONFIG/EGRESS/REACHABLE
  all ok; ClickHouse creates `mc_events`, loads via `s3(mc_mirror_read,
  format='Parquet')`, and exact DDL/columns/rows/body/chain/head type counts
  match Postgres; JSONExtract sees payload outcomes.
- **S-115-4:** stop `object-store` during a real gate PR flow/merge — Postgres
  head advances and gate/API succeed, mirror records
  `consecutive_failures > 0` with a sanitized `last_error`, no-flag
  `mc audit verify` still exits 0; restart the store, same mirror process
  catches up with a new segment within the bounded wait, failure state
  clears, `mc audit verify --mirror` exits 0 with equal heads;
  ReplacingMergeTree `mc_events_dedup` receives a second incremental append
  that re-inserts duplicate pre-outage rows (background merges stopped to
  keep duplicates visible in the raw table), and `FINAL` dedupes on
  `(org, seq)` to match Postgres including outage events.
- **S-115-5:** cleanup removes compose project/containers/volumes/networks,
  run dir and dev stack (compose down errors propagate and the down result is
  recorded); only allowlisted secret-scanned evidence under
  `.mc/e2e-artifacts/mirror-<run>/evidence.json` is kept. The evidence scan
  checks raw bytes, JSON-decoded strings and JSON-escaped forms for generated
  secrets/keys/admin creds/event bodies/canary and checks generic secret
  patterns in all of them; a negative unit test injects a secret, canary,
  quoted event body and `secretKey` JSON and asserts withholding (no file
  written). SOPS/keys/CA private/compose env/ClickHouse config/raw env are
  never copied.
- **S-115-6:** doctor EGRESS rejects `http://169.254.169.254` and
  `http://example.com` quickly without dialing, while compose network checks
  prove internal-only attachment; egress proxy enforcement/self-test remains
  pending the M4 egress task.

CI/workflow: `.github/workflows/mirror-e2e.yml` is **workflow_dispatch-only**
(zero cost; no `pull_request`/`push`/`schedule` triggers), read-only
`contents: read`, pinned action SHAs, 30-minute timeout, concurrency group,
and uploads only the allowlisted evidence directory. Enabling a nightly
schedule and its budget is an open M4 decision (awaiting Abdul); no minutes
are spent until manually dispatched. `ci.yml`, `make check` and `make e2e`
are unchanged and remain Docker-free.

Manual compose validation (no containers started):

```sh
MC_IMAGE=example.invalid/mc@sha256:000... \
MC_DATABASE_URL='host=127.0.0.1 user=mc_mirror dbname=mc' \
MC_MIRROR_S3_ENDPOINT=https://example.invalid \
MC_MIRROR_S3_REGION=us-east-1 MC_MIRROR_S3_BUCKET=example \
MC_MIRROR_S3_PREFIX=prod/acme \
MC_MIRROR_SECRETS_DIR=/abs/dir MC_MIRROR_AGE_IDENTITY_FILE=/abs/mirror.agekey \
MC_MIRROR_CA_BUNDLE=/abs/ca-bundle.pem \
docker compose -f deploy/compose/compose.mirror.yaml --profile mirror config

# mirror-e2e profile (object-store + clickhouse only; admin.env is a valid
# ephemeral env file created/removed per run by the script/test):
MC_MIRROR_E2E_RUN_DIR=/abs/run MC_MIRROR_E2E_ADMIN_ENV_FILE=/abs/admin.env \
MC_MIRROR_E2E_STORE_PORT=19000 MC_MIRROR_S3_PREFIX=mirror-e2e \
docker compose -f deploy/compose/compose.mirror.yaml --profile mirror-e2e config
```

Troubleshooting:

- **Refuses to start (MemAvailable < 2 GiB):** wait/clean per shared-VM rules;
  check `free -m`; stop stale stacks/compose projects.
- **Image pull/manifest error:** network/registry issue or changed digest;
  confirm `docker manifest inspect <tag>@sha256:<approved digest>` and do not
  substitute a tag-only image. First pull downloads ~350 MB.
- **ClickHouse not ready/unhealthy:** check `docker compose ... logs
  clickhouse` and the container error log; common causes are a too-low pids
  cap (keep 4096), invalid/missing CA file (strict `caConfig`), or a malformed
  config.d XML (files must be mode 0600 owned by uid 101 after the test's
  chown helper). `use_hive_partitioning` error on `date=*` globs: add
  `SETTINGS use_hive_partitioning = 0`.
- **Store TLS/readiness:** certs directory must contain `public.crt` and
  mode-0600 `private.key` readable by the store user; host trust uses
  `SSL_CERT_FILE`; server cert SANs include `silo` (Alias on the internal
  network), `localhost`, `127.0.0.1`, `::1`; never disable verification.
- **Bucket prerequisite failure:** bucket must be created with object lock,
  versioning Enabled, default retention Compliance 365d; cannot be added to
  an existing plain bucket — use a fresh bucket.
- **Cleanup after an interrupted run:** the script trap (and test cleanup)
  stop the test/mirror process tree and dev-stack pidfile process groups,
  run `docker compose -f deploy/compose/compose.mirror.yaml --profile
  mirror-e2e -p mc-mirror-e2e-<run> down --volumes --remove-orphans` with a
  valid per-run env file, report nonzero down results or leftover project
  containers/volumes/networks, and remove `.mc/mirror-e2e/<run>` plus the
  temp work dir. Check `docker ps -a`, `docker volume ls`, `docker network
  ls` and `.mc/e2e-artifacts/` for leftovers; remove only your run's
  resources. Never leave keys, SOPS files, compose env or ClickHouse config in
  `/tmp` or `.mc/e2e-artifacts/`.
- **Evidence withheld:** a secret/body canary or generic pattern matched in
  raw, JSON-decoded or JSON-escaped evidence; remove the leaking field, never
  copy raw logs/SOPS/keys/configs into evidence. Re-run to regenerate a clean
  evidence file.
