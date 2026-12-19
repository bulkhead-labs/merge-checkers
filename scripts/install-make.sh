#!/usr/bin/env bash
set -euo pipefail

have_gnu_make_4() {
  local version
  version="$(make --version 2>/dev/null | head -n 1 || true)"
  [[ "$version" =~ ^GNU\ Make\ ([0-9]+) ]] || return 1
  (( BASH_REMATCH[1] >= 4 ))
}

if command -v make >/dev/null 2>&1 && have_gnu_make_4; then
  exit 0
fi

fail() {
  printf 'install-make.sh: %s\n' "$1" >&2
  printf 'Install GNU Make with your system package manager, or run make check inside the golang Docker image.\n' >&2
  exit 1
}

command -v apt-get >/dev/null 2>&1 || fail "apt-get is not available"
command -v dpkg-deb >/dev/null 2>&1 || fail "dpkg-deb is not available"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

if ! (cd "$tmp" && apt-get download make >/dev/null 2>&1); then
  fail "could not download the make package (try refreshing the package lists, or see below)"
fi

deb="$(find "$tmp" -maxdepth 1 -name 'make_*.deb' -print -quit)"
[[ -n "$deb" ]] || fail "apt-get download did not produce a make package"

install_dir="$HOME/.local/opt/make"
bin_dir="$HOME/.local/bin"
mkdir -p "$install_dir" "$bin_dir"
dpkg-deb -x "$deb" "$install_dir"

make_bin="$install_dir/usr/bin/make"
if [[ ! -x "$make_bin" ]]; then
  make_bin="$(find "$install_dir" -type f -name make -perm -u+x -print -quit)"
fi
[[ -n "$make_bin" && -x "$make_bin" ]] || fail "the downloaded make package did not contain a make binary"

ln -sf "$make_bin" "$bin_dir/make"
"$bin_dir/make" --version | head -n 1

case ":$PATH:" in
  *":$bin_dir:"*) ;;
  *) printf 'note: %s is not on PATH; add it to PATH to use make\n' "$bin_dir" >&2 ;;
esac
