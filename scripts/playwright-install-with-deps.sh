#!/bin/sh
# Install Playwright browsers in CI. The apt dependency install can stall on a
# slow Ubuntu mirror, so run it as root under a per-attempt timeout, retry a
# bounded number of times, and recover dpkg between attempts. Then download the
# browsers as the runner user.
#
# Usage:
#   scripts/playwright-install-with-deps.sh <attempts> <timeout-seconds> <playwright install args...>
#
# playwright install-deps has no --only-shell flag, so option flags are left
# out of its argument list; for the same browsers it resolves the same
# dependency groups as `playwright install --with-deps` (checked against
# Playwright 1.66.1).
set -eu

grace_seconds=20

usage() {
	echo "usage: $0 <attempts> <timeout-seconds> <playwright install args...>" >&2
	exit 2
}

[ "$#" -ge 3 ] || usage
attempts=$1
timeout_seconds=$2
shift 2
case $attempts in ''|*[!0-9]*) usage ;; esac
case $timeout_seconds in ''|*[!0-9]*) usage ;; esac
[ "$attempts" -ge 1 ] || usage
[ "$timeout_seconds" -ge 1 ] || usage

cd "$(dirname "$0")/../e2e/web"

deps_browsers=
for arg in "$@"; do
	case $arg in
	-*) ;;
	*) deps_browsers="$deps_browsers $arg" ;;
	esac
done
[ -n "$deps_browsers" ] || usage

attempt=1
while :; do
	echo "Installing Playwright system dependencies for:${deps_browsers} (attempt ${attempt}/${attempts}, ${timeout_seconds}s timeout, ${grace_seconds}s kill grace)"
	status=0
	# shellcheck disable=SC2086
	sudo -- env "PATH=$PATH" timeout -k "${grace_seconds}s" "${timeout_seconds}s" \
		npx --no-install playwright install-deps $deps_browsers || status=$?
	if [ "$status" -eq 0 ]; then
		break
	fi
	echo "Playwright install-deps attempt ${attempt}/${attempts} failed (exit ${status})" >&2
	if [ "$attempt" -ge "$attempts" ]; then
		echo "Playwright install-deps failed after ${attempts} attempt(s)" >&2
		exit 1
	fi
	# Give the killed process group time to exit and recover a partial dpkg run.
	sleep 1
	sudo -- dpkg --configure -a
	attempt=$((attempt + 1))
done

npx --no-install playwright install "$@"
