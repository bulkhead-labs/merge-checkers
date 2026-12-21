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
hex40_re = re.compile(r'^[0-9a-f]{40}$')
# Exact permissive SPDX allowlist, matching internal/eval/replay.go.
allowed_licenses = {
    "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0",
    "CC0-1.0", "ISC", "MIT", "MIT-0", "Unlicense", "Zlib",
}

def fail(msg):
    print("fetch: " + msg, file=sys.stderr)
    raise SystemExit(2)

def load(path, what):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        fail(f"cannot read {what}: {e}")

def check_keys(obj, required, allowed, what):
    if not isinstance(obj, dict):
        fail(f"{what} must be an object")
    keys = set(obj)
    missing = sorted(set(required) - keys)
    extra = sorted(keys - set(allowed))
    if missing:
        fail(f"{what} is missing fields: {', '.join(missing)}")
    if extra:
        fail(f"{what} has unknown fields: {', '.join(extra)}")

def valid_utf8(s):
    try:
        s.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False

def valid_rel(p):
    # Mirrors internal/eval validRepoPath + maxReplayMirrorLen: safe relative
    # path, no absolute/drive prefix, backslash, control char or dot segments.
    if not isinstance(p, str) or not p or len(p) > 255 or not valid_utf8(p):
        return False
    if p.startswith("/") or p.startswith("\\") or "\\" in p:
        return False
    if len(p) >= 2 and p[1] == ":" and (("a" <= p[0] <= "z") or ("A" <= p[0] <= "Z")):
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in p):
        return False
    return all(seg not in ("", ".", "..") for seg in p.split("/"))

allow = load(repos_file, "replay allowlist")
check_keys(allow, ("v", "repos"), ("v", "repos"), "replay allowlist")
if allow["v"] != 1 or not isinstance(allow["repos"], list) or not allow["repos"] or len(allow["repos"]) > 1000:
    fail("replay allowlist must be replay-repos-v1 with repos")
by_repo = {}
by_mirror = {}
for i, entry in enumerate(allow["repos"]):
    what = f"allowlist repos[{i}]"
    check_keys(entry, ("repo", "url", "license", "mirror"), ("repo", "url", "license", "mirror"), what)
    repo, url, lic, mirror = entry["repo"], entry["url"], entry["license"], entry["mirror"]
    if not isinstance(repo, str) or len(repo) > 201 or not repo_re.match(repo) or ".." in repo:
        fail(f"{what} has invalid repo")
    if url != "https://github.com/" + repo:
        fail(f"allowlist {repo}: url must be https://github.com/{repo}")
    if not isinstance(lic, str) or lic not in allowed_licenses:
        fail(f"allowlist {repo}: license must be one of the allowed permissive SPDX identifiers")
    if not valid_rel(mirror):
        fail(f"allowlist {repo}: mirror must be a relative safe path")
    if repo in by_repo:
        fail(f"allowlist: duplicate repo {repo}")
    if mirror in by_mirror:
        fail(f"allowlist: duplicate mirror {mirror}")
    by_repo[repo] = (url, mirror)
    by_mirror[mirror] = repo

for repo in sorted(by_repo):
    url, mirror = by_repo[repo]
    print(f"ALLOW\t{repo}\t{url}\t{mirror}")

if set_file:
    manifest = load(set_file, "replay set")
    check_keys(manifest, ("v", "name", "repos", "cases"), ("v", "name", "repos", "cases"), "replay set")
    if manifest["v"] != 1:
        fail("replay set must be replay-set-v1")
    name = manifest["name"]
    if not isinstance(name, str) or not name or not valid_utf8(name) or len(name.encode("utf-8")) > 128 or name.strip() != name or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in name):
        fail("replay set name is invalid")
    repos, cases = manifest["repos"], manifest["cases"]
    if not isinstance(repos, list) or not repos or len(repos) > 1000 or not isinstance(cases, list) or not cases or len(cases) > 10000:
        fail("replay set needs repos and cases")
    repo_set = set()
    for r in repos:
        if not isinstance(r, str) or r not in by_repo:
            fail(f"replay set repo is not allowlisted: {r!r}")
        if r in repo_set:
            fail(f"replay set duplicate repo {r}")
        repo_set.add(r)
    seen = set()
    for i, c in enumerate(cases):
        what = f"case[{i}]"
        check_keys(c, ("repo", "pr", "base", "head"), ("repo", "pr", "base", "head", "title", "body"), what)
        repo, pr, base, head = c["repo"], c["pr"], c["base"], c["head"]
        if not isinstance(repo, str) or repo not in repo_set or repo not in by_repo:
            fail(f"{what} repo is not listed/allowlisted")
        if not isinstance(pr, int) or isinstance(pr, bool) or pr < 1 or pr > (1 << 53):
            fail(f"{what} pr is invalid")
        if not isinstance(base, str) or not hex40_re.match(base):
            fail(f"{what} base is not 40 lowercase hex")
        if not isinstance(head, str) or not hex40_re.match(head):
            fail(f"{what} head is not 40 lowercase hex")
        if base == head:
            fail(f"{what} base equals head")
        for field, limit in (("title", 4096), ("body", 65536)):
            if field in c:
                val = c[field]
                if not isinstance(val, str) or not valid_utf8(val) or len(val.encode("utf-8")) > limit or "\x00" in val:
                    fail(f"{what} {field} is invalid")
        if (repo, pr) in seen:
            fail(f"duplicate case {repo}#{pr}")
        seen.add((repo, pr))
    for c in sorted(cases, key=lambda x: (x["repo"], x["pr"])):
        print(f"CASE\t{c['repo']}\t{c['pr']}\t{c['base']}\t{c['head']}")
PY
)"

# Clear ambient git configuration/control variables (GIT_CONFIG_COUNT,
# GIT_CONFIG_PARAMETERS, GIT_DIR, GIT_OBJECT_DIRECTORY, ...) before applying
# the allowlisted environment.
for git_var in $(compgen -v GIT_ 2>/dev/null || true); do
  unset "$git_var"
done

# Public HTTPS only; never prompts, never reads user/system config or
# credentials. GIT_ALLOW_PROTOCOL prevents ssh/file transports.
export GIT_TERMINAL_PROMPT=0
export GIT_ASKPASS=/bin/false
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_ALLOW_PROTOCOL=https
export GIT_OPTIONAL_LOCKS=0
export LC_ALL=C
export HOME=/nonexistent

if [ -L "$mirrors_dir" ]; then
  echo "mirrors directory is a symlink: refusing" >&2
  exit 2
fi
mkdir -p "$mirrors_dir"
mirrors_dir="$(cd "$mirrors_dir" && pwd -P)"

# Reject symlink or non-directory components at every level of a mirror path.
check_mirror_components() {
  local repo="$1" rel="$2" cur="$mirrors_dir" seg
  local -a segs
  local IFS='/'
  read -r -a segs <<< "$rel"
  for seg in "${segs[@]}"; do
    cur="$cur/$seg"
    if [ -L "$cur" ]; then
      echo "mirror $repo has a symlink component: refusing" >&2
      exit 2
    fi
    if [ -e "$cur" ] && [ ! -d "$cur" ]; then
      echo "mirror $repo has a non-directory component: refusing" >&2
      exit 2
    fi
  done
}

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
  check_mirror_components "$repo" "$mirror_rel"
  if [ ! -e "$mirror_path" ]; then
    mkdir -p "$(dirname "$mirror_path")"
    git clone --bare --no-tags -- "$url" "$mirror_path" >/dev/null
  fi
  git -C "$mirror_path" remote set-url origin -- "$url"
  git -C "$mirror_path" fetch --no-tags --prune -- origin '+refs/heads/*:refs/remotes/origin/*' >/dev/null
  echo "mirrored $repo at $mirror_rel"
done

for line in "${case_lines[@]:-}"; do
  [ -n "$line" ] || continue
  IFS=$'\t' read -r kind repo pr base head <<< "$line"
  mirror_rel="${repo_mirror[$repo]}"
  mirror_path="$mirrors_dir/$mirror_rel"
  check_mirror_components "$repo" "$mirror_rel"
  git -C "$mirror_path" fetch --no-tags origin -- "refs/pull/$pr/head:refs/eval/pr/$pr/head" >/dev/null
  if ! git -C "$mirror_path" cat-file -e "$base^{commit}" 2>/dev/null; then
    git -C "$mirror_path" fetch --no-tags origin -- "$base" >/dev/null 2>&1 || true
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
