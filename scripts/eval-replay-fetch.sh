#!/usr/bin/env bash
# Operator-run helper for #71 replay mirrors.
#
# Clones bare local mirrors for allowlisted PUBLIC open-source repositories and
# fetches refs/pull/<n>/head for the cases in a replay-set-v1 manifest. It uses
# public https://github.com URLs only, sends no tokens, and is never run by
# `make check` or tests.
#
# Usage:
#   scripts/eval-replay-fetch.sh [--repos evals/replay/repos.json]
#                                 [--set evals/replay/example.json]
#                                 [--mirrors .mc/eval/repos]
set -euo pipefail

repos_file="evals/replay/repos.json"
set_file=""
mirrors_dir=".mc/eval/repos"

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repos) [ "$#" -ge 2 ] || { echo "missing value for --repos" >&2; exit 2; }; repos_file="$2"; shift 2 ;;
    --set) [ "$#" -ge 2 ] || { echo "missing value for --set" >&2; exit 2; }; set_file="$2"; shift 2 ;;
    --mirrors) [ "$#" -ge 2 ] || { echo "missing value for --mirrors" >&2; exit 2; }; mirrors_dir="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

command -v git >/dev/null 2>&1 || { echo "git is required" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }
[ -f "$repos_file" ] || { echo "replay allowlist not found: $repos_file" >&2; exit 2; }

# Validate the allowlist and optional manifest using the Python standard
# library only, and emit one tab-separated record per repo/case.
records="$(python3 - "$repos_file" "$set_file" <<'PY'
import json, re, sys

repos_file, set_file = sys.argv[1], sys.argv[2]
repo_re = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$')
mirror_re = re.compile(r'^[^/\\\x00]+(?:/[^/\\\x00]+)*$')

def fail(msg):
    raise SystemExit("fetch: " + msg)

def load(path, what):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        fail(f"cannot read {what}: {e}")

def valid_rel(p):
    if not isinstance(p, str) or not p or p.startswith("/") or "\\" in p:
        return False
    if not mirror_re.match(p):
        return False
    return all(seg not in ("", ".", "..") for seg in p.split("/"))

allow = load(repos_file, "replay allowlist")
if not isinstance(allow, dict) or allow.get("v") != 1 or not isinstance(allow.get("repos"), list) or not allow["repos"]:
    fail("replay allowlist must be replay-repos-v1 with repos")
by_repo = {}
for i, entry in enumerate(allow["repos"]):
    if not isinstance(entry, dict):
        fail(f"allowlist repos[{i}] must be an object")
    repo, url, lic, mirror = entry.get("repo"), entry.get("url"), entry.get("license"), entry.get("mirror")
    if not isinstance(repo, str) or not repo_re.match(repo) or ".." in repo:
        fail(f"allowlist repos[{i}] has invalid repo")
    if url != "https://github.com/" + repo:
        fail(f"allowlist {repo}: url must be https://github.com/{repo}")
    if not isinstance(lic, str) or not lic.strip():
        fail(f"allowlist {repo}: license is required")
    if not valid_rel(mirror):
        fail(f"allowlist {repo}: mirror must be a relative safe path")
    if repo in by_repo:
        fail(f"allowlist: duplicate repo {repo}")
    by_repo[repo] = (url, mirror)

for repo in sorted(by_repo):
    url, mirror = by_repo[repo]
    print(f"ALLOW\t{repo}\t{url}\t{mirror}")

if set_file:
    manifest = load(set_file, "replay set")
    if not isinstance(manifest, dict) or manifest.get("v") != 1 or not isinstance(manifest.get("name"), str):
        fail("replay set must be replay-set-v1")
    repos, cases = manifest.get("repos"), manifest.get("cases")
    if not isinstance(repos, list) or not repos or not isinstance(cases, list) or not cases:
        fail("replay set needs repos and cases")
    for r in repos:
        if not isinstance(r, str) or r not in by_repo:
            fail(f"replay set repo is not allowlisted: {r!r}")
    seen = set()
    for i, c in enumerate(cases):
        if not isinstance(c, dict):
            fail(f"case[{i}] must be an object")
        repo, pr, base, head = c.get("repo"), c.get("pr"), c.get("base"), c.get("head")
        if repo not in repos or repo not in by_repo:
            fail(f"case[{i}] repo is not listed/allowlisted")
        if not isinstance(pr, int) or isinstance(pr, bool) or pr < 1:
            fail(f"case[{i}] pr is invalid")
        if not isinstance(base, str) or not re.fullmatch(r'[0-9a-f]{40}', base):
            fail(f"case[{i}] base is not 40 lowercase hex")
        if not isinstance(head, str) or not re.fullmatch(r'[0-9a-f]{40}', head):
            fail(f"case[{i}] head is not 40 lowercase hex")
        if base == head:
            fail(f"case[{i}] base equals head")
        if (repo, pr) in seen:
            fail(f"duplicate case {repo}#{pr}")
        seen.add((repo, pr))
    for c in sorted(cases, key=lambda x: (x["repo"], x["pr"])):
        print(f"CASE\t{c['repo']}\t{c['pr']}\t{c['base']}\t{c['head']}")
PY
)"

# Public HTTPS only; never prompts, never reads user/system config or
# credentials. GIT_ALLOW_PROTOCOL prevents ssh/file transports.
export GIT_TERMINAL_PROMPT=0
export GIT_ASKPASS=/bin/false
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_ALLOW_PROTOCOL=https
export GIT_OPTIONAL_LOCKS=0
export LC_ALL=C

mkdir -p "$mirrors_dir"
mirrors_dir="$(cd "$mirrors_dir" && pwd -P)"

declare -A repo_url=()
declare -A repo_mirror=()
repo_list=()
case_lines=()
while IFS=$'\t' read -r kind f1 f2 f3 f4; do
  [ -n "${kind:-}" ] || continue
  case "$kind" in
    ALLOW)
      repo_url["$f1"]="$f2"
      repo_mirror["$f1"]="$f3"
      repo_list+=("$f1")
      ;;
    CASE)
      case_lines+=("$kind"$'\t'"$f1"$'\t'"$f2"$'\t'"$f3"$'\t'"$f4")
      ;;
    *) echo "unexpected record: $kind" >&2; exit 2 ;;
  esac
done <<< "$records"

for repo in "${repo_list[@]}"; do
  url="${repo_url[$repo]}"
  mirror_rel="${repo_mirror[$repo]}"
  mirror_path="$mirrors_dir/$mirror_rel"
  if [ -L "$mirror_path" ]; then
    echo "mirror $repo is a symlink: refusing" >&2
    exit 2
  fi
  if [ ! -e "$mirror_path" ]; then
    mkdir -p "$(dirname "$mirror_path")"
    git clone --bare --no-tags "$url" "$mirror_path" >/dev/null
  fi
  git -C "$mirror_path" remote set-url origin "$url"
  git -C "$mirror_path" fetch --no-tags --prune origin '+refs/heads/*:refs/remotes/origin/*' >/dev/null
  echo "mirrored $repo at $mirror_rel"
done

for line in "${case_lines[@]:-}"; do
  [ -n "$line" ] || continue
  IFS=$'\t' read -r kind repo pr base head <<< "$line"
  mirror_rel="${repo_mirror[$repo]}"
  mirror_path="$mirrors_dir/$mirror_rel"
  if [ -L "$mirror_path" ]; then
    echo "mirror $repo is a symlink: refusing" >&2
    exit 2
  fi
  git -C "$mirror_path" fetch --no-tags origin "refs/pull/$pr/head:refs/eval/pr/$pr/head" >/dev/null
  if ! git -C "$mirror_path" cat-file -e "$base^{commit}" 2>/dev/null; then
    git -C "$mirror_path" fetch --no-tags origin "$base" >/dev/null 2>&1 || true
  fi
  if ! git -C "$mirror_path" cat-file -e "$base^{commit}" 2>/dev/null; then
    echo "repo $repo: base commit $base is not in the mirror" >&2
    exit 1
  fi
  if ! git -C "$mirror_path" cat-file -e "$head^{commit}" 2>/dev/null; then
    echo "repo $repo: head commit $head is not in the mirror" >&2
    exit 1
  fi
  echo "fetched $repo#${pr} base ${base:0:12} head ${head:0:12}"
done
