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
# are removed on exit (including on forced interruption/timeout); only
# allowlisted secret-scanned evidence stays under
# .mc/e2e-artifacts/mirror-<run>/.
set -euo pipefail
cd "$(dirname "$0")/.."

missing=0
for cmd in docker go openssl free awk sed; do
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

project="mc-mirror-e2e-$RUN_ID"
run_dir="$PWD/.mc/mirror-e2e/$RUN_ID"
stack_dir="$PWD/.mc/mirror-$RUN_ID"
work="$(mktemp -d /var/tmp/mc-mirror-e2e.XXXXXX)"

# Valid ephemeral env file for compose interpolation during the cleanup trap
# (the Go test creates its own per-run admin env; this one only needs to be a
# syntactically valid, empty file).
cleanup_env="$work/cleanup.env"
: > "$cleanup_env"
chmod 600 "$cleanup_env"

compose_down_env=(
  "MC_MIRROR_E2E_RUN_DIR=$run_dir"
  "MC_MIRROR_E2E_STORE_PORT=19000"
  "MC_MIRROR_E2E_ADMIN_ENV_FILE=$cleanup_env"
  "MC_IMAGE=example.invalid/mc@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  "MC_DATABASE_URL=host=127.0.0.1 user=mc_mirror dbname=mc"
  "MC_MIRROR_S3_ENDPOINT=https://example.invalid"
  "MC_MIRROR_S3_REGION=us-east-1"
  "MC_MIRROR_S3_BUCKET=example"
  "MC_MIRROR_S3_PREFIX=mirror-e2e"
  "MC_MIRROR_SECRETS_DIR=$PWD/deploy/compose"
  "MC_MIRROR_AGE_IDENTITY_FILE=$PWD/deploy/compose/compose.mirror.yaml"
  "MC_MIRROR_CA_BUNDLE=$PWD/deploy/compose/compose.mirror.yaml"
)

test_pid=""
cleanup_errors=0

note_cleanup_error() {
  echo "mirror-e2e: cleanup: $*" >&2
  cleanup_errors=1
}

kill_process_group() {
  pgid="$1"
  grace="${2:-5}"
  case "$pgid" in
    ''|*[!0-9]*) return 0 ;;
  esac
  if ! kill -0 -- "-$pgid" 2>/dev/null; then
    return 0
  fi
  kill -TERM -- "-$pgid" 2>/dev/null || true
  i=0
  limit=$((grace * 5))
  while [ "$i" -lt "$limit" ]; do
    if ! kill -0 -- "-$pgid" 2>/dev/null; then
      return 0
    fi
    sleep 0.2
    i=$((i + 1))
  done
  kill -KILL -- "-$pgid" 2>/dev/null || true
}

stop_devstack() {
  [ -d "$stack_dir" ] || return 0
  for f in "$stack_dir/supervisor.pid" "$stack_dir"/run/*.pid; do
    [ -f "$f" ] || continue
    pgid="$(sed -n 's/.*"pgid"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$f" | head -n 1)"
    kill_process_group "$pgid" 4
  done
  if ! rm -rf "$stack_dir"; then
    note_cleanup_error "could not remove dev stack directory $stack_dir"
  fi
}

cleanup() {
  rc=$?
  trap - EXIT INT TERM HUP
  set +e

  # Stop the go test process group (go test plus its test binary, mc mirror
  # and mc dev supervisor), then clean up any dev-stack child process groups
  # recorded in the stack's own pidfiles.
  if [ -n "$test_pid" ]; then
    kill_process_group "$test_pid" 8
    wait "$test_pid" 2>/dev/null || true
  fi
  stop_devstack

  if [ -f "$cleanup_env" ]; then
    down_out="$(env "${compose_down_env[@]}" docker compose -f deploy/compose/compose.mirror.yaml --profile mirror-e2e -p "$project" down --volumes --remove-orphans 2>&1)"
    down_rc=$?
    if [ "$down_rc" -ne 0 ]; then
      note_cleanup_error "docker compose down failed (exit $down_rc): $down_out"
    fi
  else
    note_cleanup_error "cleanup env file missing: $cleanup_env"
  fi

  # Verify the compose project left no containers, volumes or networks.
  for kind in "ps -a -q" "volume ls -q" "network ls -q"; do
    # shellcheck disable=SC2086
    left="$(env "${compose_down_env[@]}" docker $kind --filter "label=com.docker.compose.project=$project" 2>&1)"
    left_rc=$?
    if [ "$left_rc" -ne 0 ]; then
      note_cleanup_error "docker $kind check failed (exit $left_rc): $left"
    elif [ -n "$left" ]; then
      note_cleanup_error "compose project $project left resources after down (docker $kind): $left"
    fi
  done

  if [ -d "$run_dir" ]; then
    if ! rm -rf "$run_dir"; then
      note_cleanup_error "could not remove run directory $run_dir"
    fi
  fi
  if [ -d "$work" ]; then
    if ! rm -rf "$work"; then
      note_cleanup_error "could not remove work directory $work"
    fi
  fi

  if [ "$cleanup_errors" -ne 0 ]; then
    echo "mirror-e2e: cleanup failed for project $project (run $RUN_ID)" >&2
    if [ "$rc" -eq 0 ]; then
      rc=1
    fi
  fi
  echo "mirror-e2e: cleanup done: project=$project run=$RUN_ID rc=$rc"
  exit "$rc"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

log="$work/go-test.log"
set +e
# Job control puts go test in its own process group (pgid = test_pid), so the
# cleanup trap can terminate the whole test/mirror child tree on interruption.
set -m
go test -tags mirrore2e -count=1 -timeout 30m -v ./e2e/mirror/... >"$log" 2>&1 &
test_pid=$!
set +m
wait "$test_pid"
rc=$?
set -e
tail -n 200 "$log"
echo "mirror-e2e: exit=$rc run=$RUN_ID"
exit "$rc"
