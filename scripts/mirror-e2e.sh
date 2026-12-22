#!/usr/bin/env bash
# Optional local mirror e2e: pinned Silo (MinIO-compatible) object store with
# object lock/versioning/WORM + pinned ClickHouse loading Parquet via s3().
#
# Not part of `make check` or `make e2e`; Docker is required. Run one heavy
# job at a time, preferably under the shared lock:
#
#   mc-heavy make e2e-mirror   # or:
#   flock ~/.local/state/mc-heavy.lock -c 'make e2e-mirror'
#
# Temp data uses /var/tmp (never /tmp); per-run state and the compose project
# are removed on exit; only allowlisted secret-scanned evidence stays under
# .mc/e2e-artifacts/mirror-<run>/.
set -euo pipefail
cd "$(dirname "$0")/.."

missing=0
for cmd in docker go openssl free awk; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "mirror-e2e: required command not found: $cmd" >&2
    missing=1
  fi
done
if ! docker compose version >/dev/null 2>&1; then
  echo "mirror-e2e: docker compose v2 is required" >&2
  missing=1
fi
if [ "$missing" -ne 0 ]; then
  exit 1
fi

avail="$(free -m | awk '/^Mem:/ {print $7}')"
if [ "${avail:-0}" -lt 2048 ]; then
  echo "mirror-e2e: refusing to start: MemAvailable ${avail:-0} MiB < 2048 MiB; clean up or wait per shared-VM rules" >&2
  exit 1
fi

# The script does not take the heavy lock itself so it does not deadlock when
# started through mc-heavy/flock. Remind the caller of the shared-VM rule.
echo "mirror-e2e: heavy job; run under 'mc-heavy make e2e-mirror' (one heavy job at a time, TMPDIR=/var/tmp)"
export TMPDIR=/var/tmp
mkdir -p "$TMPDIR" .mc/e2e-artifacts .mc/mirror-e2e

RUN_ID="${MC_MIRROR_E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%S | tr 'A-Z' 'a-z')-$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n')}"
export MC_MIRROR_E2E_RUN_ID="$RUN_ID"

work="$(mktemp -d /var/tmp/mc-mirror-e2e.XXXXXX)"

compose_down_env=(
  "MC_MIRROR_E2E_RUN_DIR=$PWD/.mc/mirror-e2e/run"
  "MC_MIRROR_E2E_STORE_PORT=19000"
  "MC_MIRROR_E2E_ADMIN_ENV_FILE=$PWD/deploy/compose/compose.mirror.yaml"
  "MC_IMAGE=example.invalid/mc@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  "MC_DATABASE_URL=host=127.0.0.1 user=mc_mirror dbname=mc"
  "MC_MIRROR_S3_ENDPOINT=https://example.invalid"
  "MC_MIRROR_S3_REGION=us-east-1"
  "MC_MIRROR_S3_BUCKET=example"
  "MC_MIRROR_SECRETS_DIR=$PWD/deploy/compose"
  "MC_MIRROR_AGE_IDENTITY_FILE=$PWD/deploy/compose/compose.mirror.yaml"
  "MC_MIRROR_CA_BUNDLE=$PWD/deploy/compose/compose.mirror.yaml"
)

# Override the trap with the interpolation-safe compose cleanup env.
trap 'rc=$?; env "${compose_down_env[@]}" docker compose -f deploy/compose/compose.mirror.yaml --profile mirror-e2e -p "mc-mirror-e2e-$RUN_ID" down --volumes --remove-orphans >/dev/null 2>&1 || true; rm -rf ".mc/mirror-e2e/$RUN_ID" "$work"; exit "$rc"' EXIT

log="$work/go-test.log"
set +e
go test -tags mirrore2e -count=1 -timeout 30m -v ./e2e/mirror/... >"$log" 2>&1
rc=$?
set -e
tail -n 200 "$log"
echo "mirror-e2e: exit=$rc run=$RUN_ID"
exit "$rc"
