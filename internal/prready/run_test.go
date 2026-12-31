package prready

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const fakeGhScript = `#!/bin/sh
printf '%s\n' "$*" >> "$PRREADY_GH_LOG"
if [ "$1" != "pr" ] || [ "$2" != "view" ]; then
  printf 'unexpected gh command: %s\n' "$*" >&2
  exit 1
fi
mode="${PRREADY_GH_MODE:-full}"
case "$mode" in
  full)
    cat "$PRREADY_GH_JSON"
    ;;
  move)
    count=0
    if [ -f "$PRREADY_GH_COUNT" ]; then count=$(cat "$PRREADY_GH_COUNT"); fi
    count=$((count + 1))
    printf '%s\n' "$count" > "$PRREADY_GH_COUNT"
    if [ "$count" -ge 2 ]; then
      printf '{"headRefOid":"%s"}\n' "$PRREADY_GH_MOVED_SHA"
    else
      cat "$PRREADY_GH_JSON"
    fi
    ;;
  *)
    printf 'unknown mode %s\n' "$mode" >&2
    exit 1
    ;;
esac
`

const fakeMakeScript = `#!/bin/sh
dir="$(dirname "$0")"
printf '%s\n' "$1" >> "$dir/calls.log"
printf '%s\n' "$*" >> "$dir/args.log"
if [ -n "${PRREADY_MAKE_ENV_LOG:-}" ]; then
  printf 'MAKEFLAGS=%s\nMFLAGS=%s\nMAKELEVEL=%s\nMAKEOVERRIDES=%s\nGNUMAKEFLAGS=%s\nMAKEFILES=%s\n' "${MAKEFLAGS-unset}" "${MFLAGS-unset}" "${MAKELEVEL-unset}" "${MAKEOVERRIDES-unset}" "${GNUMAKEFLAGS-unset}" "${MAKEFILES-unset}" >> "$PRREADY_MAKE_ENV_LOG"
fi
target="$1"
if [ "$target" = "random-steps" ]; then
  env > "$dir/walk-env.log"
  seeds=""; report=""
  for arg in "$@"; do
    case "$arg" in
      WALK_SEEDS=*) seeds="${arg#WALK_SEEDS=}" ;;
      WALK_REPORT=*) report="${arg#WALK_REPORT=}" ;;
    esac
  done
  start="${seeds%%-*}"; end="${seeds##*-}"
  mode=pass
  if [ -f "$dir/walk-mode" ]; then mode="$(cat "$dir/walk-mode")"; fi
  if [ "$mode" = "no-report" ]; then exit 0; fi
  if [ "$mode" = "fail" ]; then
    printf '{"testResults":[{"assertionResults":[{"title":"stub random walk: seed %s","status":"failed"}]}]}\n' "$start" > "$report"
    printf 'stub random steps failed at seed %s\n' "$start" >&2
    exit 1
  fi
  json='{"testResults":[{"assertionResults":['
  i="$start"
  first=1
  while [ "$i" -le "$end" ]; do
    status=passed
    if [ "$mode" = "missing" ] && [ "$i" = "$start" ]; then
      i=$((i + 1))
      continue
    fi
    if [ "$mode" = "skipped" ] && [ "$i" = "$start" ]; then
      status=skipped
    fi
    if [ "$first" = 0 ]; then json="$json,"; fi
    first=0
    json="$json{\"title\":\"stub random walk: seed $i\",\"status\":\"$status\"}"
    i=$((i + 1))
  done
  json="$json]}]}"
  printf '%s\n' "$json" > "$report"
  exit 0
fi
if [ "$target" = "check" ] && [ -n "${PRREADY_STRAY_FILE:-}" ]; then
  printf 'stray\n' > "$PRREADY_STRAY_FILE"
fi
if [ "${PRREADY_FAIL_TARGET:-}" = "$target" ]; then
  printf 'stub make %s failed\n' "$target" >&2
  exit 2
fi
case "$target" in
  check)
    if [ -n "${PRREADY_NO_CHECK_SUMMARY:-}" ]; then
      printf '==> test\n'
      exit 0
    fi
    printf 'tests: %s passed, %s skipped\n' "${PRREADY_GO_PASSED:-12}" "${PRREADY_GO_SKIPPED:-0}"
    printf '      Tests  %s passed (%s)\n' "${PRREADY_WEB_PASSED:-3}" "${PRREADY_WEB_PASSED:-3}"
    ;;
  build)
    printf '==> build\n'
    ;;
  e2e)
    if [ -n "${PRREADY_NO_E2E_SUMMARY:-}" ]; then
      printf '==> e2e\n'
      exit 0
    fi
    printf 'tests: %s passed, %s skipped\n' "${PRREADY_E2E_PASSED:-7}" "${PRREADY_E2E_SKIPPED:-0}"
    ;;
  *)
    printf 'unexpected make target: %s\n' "$*" >&2
    exit 2
    ;;
esac
`

type fixture struct {
	t       *testing.T
	dir     string
	origin  string
	binDir  string
	ghLog   string
	makeLog string
	envLog  string
	ghJSON  string
	ghCount string
	pr      int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, pr: 5}
	f.dir = t.TempDir()
	f.binDir = t.TempDir()
	logDir := t.TempDir()
	f.ghLog = filepath.Join(logDir, "gh.log")
	f.makeLog = filepath.Join(f.binDir, "calls.log")
	f.envLog = filepath.Join(logDir, "make-env.log")
	f.ghJSON = filepath.Join(logDir, "gh.json")
	f.ghCount = filepath.Join(logDir, "gh-count")

	writeExecutable(t, filepath.Join(f.binDir, "gh"), fakeGhScript)
	writeExecutable(t, filepath.Join(f.binDir, "make"), fakeMakeScript)

	gitCmd(t, f.dir, "init", "-q", "-b", "main")
	gitCmd(t, f.dir, "config", "user.email", "prready@example.com")
	gitCmd(t, f.dir, "config", "user.name", "pr-ready test")
	gitCmd(t, f.dir, "config", "commit.gpgsign", "false")
	originParent := t.TempDir()
	f.origin = filepath.Join(originParent, "origin.git")
	gitCmd(t, originParent, "init", "--bare", "-q", f.origin)
	f.commitFiles(map[string]string{
		".github/workflows/e2e.yml": testE2EYAML,
		"README.md":                 "# test\n",
		"docs/guide.md":             "guide\n",
		"shared.txt":                "line1\nline2\nline3\n",
		"web/src/App.tsx":           "export default 1;\n",
		"web/src/s419_random_steps.test.tsx": `import { it } from "vitest";
import { withExtraSeeds } from "./testing/randomSteps";
const SEEDS = [1, 2, 3];
it.each(withExtraSeeds(SEEDS))("stub random walk: seed %i", (seed: number) => {
  void seed;
});
`,
		"Makefile": "base:\n\t@true\n",
	}, "base")
	gitCmd(t, f.dir, "remote", "add", "origin", f.origin)
	gitCmd(t, f.dir, "push", "-q", "-u", "origin", "main")
	gitCmd(t, f.dir, "checkout", "-q", "-b", "feature")
	return f
}

func writeExecutable(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func writeFileT(t *testing.T, dir, rel, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", rel, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func gitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s (dir %s): %v\n%s", strings.Join(args, " "), dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (f *fixture) head() string {
	f.t.Helper()
	return gitCmd(f.t, f.dir, "rev-parse", "HEAD")
}

func (f *fixture) commitFiles(files map[string]string, message string) string {
	f.t.Helper()
	for rel, content := range files {
		writeFileT(f.t, f.dir, rel, content)
	}
	gitCmd(f.t, f.dir, "add", "-A")
	gitCmd(f.t, f.dir, "commit", "-q", "-m", message)
	return f.head()
}

func (f *fixture) defaultView(head string) prView {
	return prView{
		HeadRefOid:  head,
		HeadRefName: "feature",
		BaseRefName: "main",
		Title:       "Add make pr-ready",
		Body:        "Refs #278",
		State:       "OPEN",
		IsDraft:     true,
	}
}

func (f *fixture) setGH(v prView) {
	f.t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		f.t.Fatalf("marshal pr view: %v", err)
	}
	if err := os.WriteFile(f.ghJSON, data, 0o600); err != nil {
		f.t.Fatalf("write gh json: %v", err)
	}
}

func (f *fixture) env(extra map[string]string) []string {
	values := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		values[k] = v
	}
	for _, k := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"} {
		delete(values, k)
	}
	values["PATH"] = f.binDir + ":" + values["PATH"]
	values["PRREADY_GH_LOG"] = f.ghLog
	values["PRREADY_GH_JSON"] = f.ghJSON
	values["PRREADY_GH_COUNT"] = f.ghCount
	values["PRREADY_MAKE_LOG"] = f.makeLog
	for k, v := range extra {
		values[k] = v
	}
	out := make([]string, 0, len(values))
	for k, v := range values {
		out = append(out, k+"="+v)
	}
	return out
}

func (f *fixture) run(extra map[string]string) (string, string, error) {
	return f.runPR(f.pr, extra)
}

func (f *fixture) runPR(pr int, extra map[string]string) (string, string, error) {
	f.t.Helper()
	var stdout, stderr bytes.Buffer
	err := Run(context.Background(), Options{
		PR:     pr,
		Dir:    f.dir,
		Stdout: &stdout,
		Stderr: &stderr,
		Env:    f.env(extra),
	})
	return stdout.String(), stderr.String(), err
}

func (f *fixture) makeCalls() []string {
	return readLogLines(f.t, f.makeLog)
}

func (f *fixture) makeArgs() []string {
	return readLogLines(f.t, filepath.Join(f.binDir, "args.log"))
}

func (f *fixture) walkArgs() []string {
	var out []string
	for _, line := range f.makeArgs() {
		if strings.HasPrefix(line, "random-steps ") {
			out = append(out, line)
		}
	}
	return out
}

func (f *fixture) walkEnv() string {
	data, err := os.ReadFile(filepath.Join(f.binDir, "walk-env.log"))
	if err != nil {
		f.t.Fatalf("read walk env log: %v", err)
	}
	return string(data)
}

func (f *fixture) setWalkMode(mode string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.binDir, "walk-mode"), []byte(mode), 0o644); err != nil {
		f.t.Fatalf("write walk mode: %v", err)
	}
}

// fixtureWalkTests is the random-step test in the fixture's base commit.
func fixtureWalkTests() []WalkTest {
	return []WalkTest{{Path: "web/src/s419_random_steps.test.tsx", Count: WalkCount("web/src/s419_random_steps.test.tsx")}}
}

// expectedWalkLine renders the paste block's random steps line for sha.
func expectedWalkLine(t *testing.T, sha string, tests ...WalkTest) string {
	t.Helper()
	var parts []string
	for _, wt := range tests {
		start, end, err := WalkSeeds(sha, wt.Path, wt.Count)
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, fmt.Sprintf("%s %d-%d", wt.Path, start, end))
	}
	return "- random steps: passed (" + strings.Join(parts, ", ") + ")\n"
}

func (f *fixture) ghCalls() []string {
	return readLogLines(f.t, f.ghLog)
}

func readLogLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func requireNoBlock(t *testing.T, stdout string) {
	t.Helper()
	if strings.Contains(stdout, "pr-ready: PR #") || strings.Contains(stdout, "- make check:") {
		t.Errorf("failure printed a paste block:\n%s", stdout)
	}
}

func TestS_278_1_DirtyTreeStopsBeforeChecks(t *testing.T) {
	f := newFixture(t)
	f.setGH(f.defaultView(f.head()))
	writeFileT(t, f.dir, "README.md", "# changed\n")
	writeFileT(t, f.dir, "scratch.txt", "scratch\n")

	stdout, stderr, err := f.run(nil)
	if err == nil {
		t.Fatal("Run succeeded on a dirty tree")
	}
	for _, want := range []string{"README.md", "scratch.txt"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
	if calls := f.makeCalls(); len(calls) != 0 {
		t.Errorf("make calls = %v, want none on a dirty tree", calls)
	}
	requireNoBlock(t, stdout)
}

func TestS_278_1_DirtyTreeNamesUnquotedPaths(t *testing.T) {
	f := newFixture(t)
	f.setGH(f.defaultView(f.head()))
	writeFileT(t, f.dir, "scratch ü.txt", "scratch\n")
	writeFileT(t, f.dir, `scratch "quoted".txt`, "scratch\n")
	writeFileT(t, f.dir, `scratch back\slash.txt`, "scratch\n")

	stdout, stderr, err := f.run(nil)
	if err == nil {
		t.Fatal("Run succeeded on a dirty tree")
	}
	for _, want := range []string{"scratch ü.txt", `scratch "quoted".txt`, `scratch back\slash.txt`} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing unquoted path %q:\n%s", want, stderr)
		}
	}
	if strings.Contains(stderr, `\303`) {
		t.Errorf("stderr contains C-quoted git path:\n%s", stderr)
	}
	if calls := f.makeCalls(); len(calls) != 0 {
		t.Errorf("make calls = %v, want none on a dirty tree", calls)
	}
	requireNoBlock(t, stdout)
}

func TestS_278_1_LocalHeadNotPRHead(t *testing.T) {
	f := newFixture(t)
	localSHA := f.commitFiles(map[string]string{"docs/guide.md": "changed\n"}, "Change guide")
	view := f.defaultView(localSHA)
	prSHA := strings.Repeat("a", 40)
	view.HeadRefOid = prSHA
	view.HeadRefName = "pr-branch"
	f.setGH(view)

	stdout, stderr, err := f.run(nil)
	if err == nil {
		t.Fatal("Run succeeded when local HEAD did not match the PR head")
	}
	for _, want := range []string{localSHA, prSHA, "feature", "pr-branch"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
	if calls := f.makeCalls(); len(calls) != 0 {
		t.Errorf("make calls = %v, want none when HEAD differs", calls)
	}
	requireNoBlock(t, stdout)
}

func TestS_278_1_PRHeadMovesDuringChecks(t *testing.T) {
	f := newFixture(t)
	sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
	view := f.defaultView(sha)
	f.setGH(view)
	moved := strings.Repeat("b", 40)

	stdout, stderr, err := f.run(map[string]string{
		"PRREADY_GH_MODE":      "move",
		"PRREADY_GH_MOVED_SHA": moved,
	})
	if err == nil {
		t.Fatal("Run succeeded after the PR head moved during checks")
	}
	for _, want := range []string{sha, moved} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
	if calls := f.makeCalls(); len(calls) != 2 || calls[0] != "check" || calls[1] != "build" {
		t.Errorf("make calls = %v, want [check build]", calls)
	}
	if got := len(f.ghCalls()); got != 2 {
		t.Errorf("gh calls = %d, want 2", got)
	}
	requireNoBlock(t, stdout)
}

func TestS_278_1_NewFileDuringChecks(t *testing.T) {
	f := newFixture(t)
	sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
	view := f.defaultView(sha)
	f.setGH(view)
	stray := filepath.Join(f.dir, "stray.txt")

	stdout, stderr, err := f.run(map[string]string{"PRREADY_STRAY_FILE": stray})
	if err == nil {
		t.Fatal("Run succeeded after a check left an untracked file")
	}
	if !strings.Contains(stderr, "stray.txt") {
		t.Errorf("stderr missing stray.txt:\n%s", stderr)
	}
	if calls := f.makeCalls(); len(calls) != 2 || calls[0] != "check" || calls[1] != "build" {
		t.Errorf("make calls = %v, want [check build]", calls)
	}
	requireNoBlock(t, stdout)
}

func TestS_278_2_ConflictWithOriginMainStopsBeforeChecks(t *testing.T) {
	f := newFixture(t)
	featureSHA := f.commitFiles(map[string]string{"shared.txt": "line1\nfeature\nline3\n"}, "Change shared line")
	gitCmd(t, f.dir, "checkout", "-q", "main")
	f.commitFiles(map[string]string{"shared.txt": "line1\nmain\nline3\n"}, "Change shared line on main")
	gitCmd(t, f.dir, "push", "-q", "origin", "main")
	gitCmd(t, f.dir, "checkout", "-q", "feature")
	f.setGH(f.defaultView(featureSHA))

	stdout, stderr, err := f.run(nil)
	if err == nil {
		t.Fatal("Run succeeded with a conflict against origin/main")
	}
	if !strings.Contains(stderr, "shared.txt") {
		t.Errorf("stderr missing conflicting file shared.txt:\n%s", stderr)
	}
	if calls := f.makeCalls(); len(calls) != 0 {
		t.Errorf("make calls = %v, want none on a conflict", calls)
	}
	requireNoBlock(t, stdout)
}

func TestS_278_2_ConflictNamesUnquotedPaths(t *testing.T) {
	f := newFixture(t)
	paths := []string{"src/ünï.txt", `src/q"uote.txt`, `src/back\slash.txt`}
	base := map[string]string{}
	for _, p := range paths {
		base[p] = "line1\nbase\nline3\n"
	}
	feature := map[string]string{}
	mainChange := map[string]string{}
	for _, p := range paths {
		feature[p] = "line1\nfeature\nline3\n"
		mainChange[p] = "line1\nmain\nline3\n"
	}
	gitCmd(t, f.dir, "checkout", "-q", "main")
	f.commitFiles(base, "Add conflicting candidates")
	gitCmd(t, f.dir, "push", "-q", "origin", "main")
	gitCmd(t, f.dir, "checkout", "-q", "-B", "feature", "main")
	featureSHA := f.commitFiles(feature, "Change on feature")
	gitCmd(t, f.dir, "checkout", "-q", "main")
	f.commitFiles(mainChange, "Change on main")
	gitCmd(t, f.dir, "push", "-q", "origin", "main")
	gitCmd(t, f.dir, "checkout", "-q", "feature")
	f.setGH(f.defaultView(featureSHA))

	stdout, stderr, err := f.run(nil)
	if err == nil {
		t.Fatal("Run succeeded with a conflict against origin/main")
	}
	for _, want := range paths {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing unquoted conflicting path %q:\n%s", want, stderr)
		}
	}
	if strings.Contains(stderr, `\303`) {
		t.Errorf("stderr contains C-quoted git path:\n%s", stderr)
	}
	if calls := f.makeCalls(); len(calls) != 0 {
		t.Errorf("make calls = %v, want none on a conflict", calls)
	}
	requireNoBlock(t, stdout)
}

func TestS_278_3_ScriptedNegatedClosingKeywords(t *testing.T) {
	t.Run("body", func(t *testing.T) {
		f := newFixture(t)
		head := f.head()
		view := f.defaultView(head)
		view.Body = "This does not close #259."
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with a negated closing keyword in the body")
		}
		for _, want := range []string{"body", "Refs #259"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("soft wrapped body", func(t *testing.T) {
		f := newFixture(t)
		head := f.head()
		view := f.defaultView(head)
		view.Body = "This does not\nclose #201"
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with a wrapped negated closing keyword")
		}
		if !strings.Contains(stderr, "Refs #201") {
			t.Errorf("stderr missing Refs #201:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("title", func(t *testing.T) {
		f := newFixture(t)
		head := f.head()
		view := f.defaultView(head)
		view.Title = "Do not fix #201"
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with a negated closing keyword in the title")
		}
		for _, want := range []string{"title", "Refs #201"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("commit message", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Add widget\n\nThis does not resolve #77")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with a negated closing keyword in a commit message")
		}
		for _, want := range []string{"commit " + sha, "Refs #77"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("sentence end is not a negation", func(t *testing.T) {
		f := newFixture(t)
		head := f.head()
		view := f.defaultView(head)
		view.Body = "No behaviour change. Fixes #5"
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed on a sentence break before a normal closing keyword: %v\n%s", err, stderr)
		}
		if !strings.Contains(stdout, "pr-ready: PR #5 at "+head) {
			t.Errorf("stdout missing paste block:\n%s", stdout)
		}
	})
}

func TestS_278_4_ScriptedE2EDecision(t *testing.T) {
	t.Run("matched path runs e2e", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"web/src/App.tsx": "export default 2;\n"}, "Change app")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed: %v\n%s", err, stderr)
		}
		wantCalls := []string{"check", "random-steps", "build", "e2e"}
		if calls := f.makeCalls(); !equalStrings(calls, wantCalls) {
			t.Errorf("make calls = %v, want %v", calls, wantCalls)
		}
		for _, want := range []string{"web/src/App.tsx", "web/**"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		wantBlock := "pr-ready: PR #5 at " + sha + "\n" +
			"- make check: passed (15 passed, 0 skipped)\n" +
			expectedWalkLine(t, sha, fixtureWalkTests()...) +
			"- make build: passed (0 passed, 0 skipped)\n" +
			"- make e2e: passed (7 passed, 0 skipped)\n"
		if !strings.Contains(stdout, wantBlock) {
			t.Errorf("stdout missing paste block:\n%s", stdout)
		}
	})

	t.Run("unmatched path skips only e2e", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		view := f.defaultView(sha)
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed: %v\n%s", err, stderr)
		}
		wantCalls := []string{"check", "build"}
		if calls := f.makeCalls(); !equalStrings(calls, wantCalls) {
			t.Errorf("make calls = %v, want %v", calls, wantCalls)
		}
		if !strings.Contains(stderr, "pr-ready: skipping make e2e: no changed path matches .github/workflows/e2e.yml paths") {
			t.Errorf("stderr missing skip reason:\n%s", stderr)
		}
		if !strings.Contains(stdout, "- make e2e: skipped — no changed path matches .github/workflows/e2e.yml paths (0 passed, 0 skipped)\n") {
			t.Errorf("stdout missing skipped e2e line:\n%s", stdout)
		}
	})

	t.Run("non-ASCII path runs e2e", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"web/src/ünï/f.ts": "export default 3;\n"}, "Change unicode path")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "random-steps", "build", "e2e"}) {
			t.Errorf("make calls = %v, want [check random-steps build e2e]", calls)
		}
		for _, want := range []string{"web/src/ünï/f.ts", "web/**"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		if strings.Contains(stderr, `\303`) {
			t.Errorf("stderr contains C-quoted git path:\n%s", stderr)
		}
		if !strings.Contains(stdout, "- make e2e: passed (7 passed, 0 skipped)\n") {
			t.Errorf("stdout missing passed e2e line:\n%s", stdout)
		}
	})

	t.Run("quoted path runs e2e", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{
			`web/src/q"uote.ts`:     "export default 4;\n",
			`web/src/back\slash.ts`: "export default 5;\n",
		}, "Change quoted paths")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "random-steps", "build", "e2e"}) {
			t.Errorf("make calls = %v, want [check random-steps build e2e]", calls)
		}
		for _, want := range []string{`web/src/q"uote.ts`, `web/src/back\slash.ts`, "web/**"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		if !strings.Contains(stdout, "- make e2e: passed (7 passed, 0 skipped)\n") {
			t.Errorf("stdout missing passed e2e line:\n%s", stdout)
		}
	})

	t.Run("rename away from matched path still runs e2e", func(t *testing.T) {
		f := newFixture(t)
		gitCmd(t, f.dir, "mv", "web/src/App.tsx", "docs/App.tsx")
		gitCmd(t, f.dir, "commit", "-q", "-m", "Move app")
		sha := f.head()
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed: %v\n%s", err, stderr)
		}
		wantCalls := []string{"check", "random-steps", "build", "e2e"}
		if calls := f.makeCalls(); !equalStrings(calls, wantCalls) {
			t.Errorf("make calls = %v, want %v", calls, wantCalls)
		}
		if !strings.Contains(stderr, "web/src/App.tsx") {
			t.Errorf("stderr does not name the renamed old path:\n%s", stderr)
		}
		if !strings.Contains(stdout, "- make e2e: passed (7 passed, 0 skipped)") {
			t.Errorf("stdout missing passed e2e line:\n%s", stdout)
		}
	})

	t.Run("unsupported pattern fails before checks", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{
			".github/workflows/e2e.yml": "name: e2e\non:\n  push:\n    paths:\n      - 'web/[ab].tsx'\n",
		}, "Break pattern")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded with an unsupported path pattern")
		}
		for _, want := range []string{"web/[ab].tsx", ".github/workflows/e2e.yml"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("missing workflow fails before checks", func(t *testing.T) {
		f := newFixture(t)
		gitCmd(t, f.dir, "rm", "-q", ".github/workflows/e2e.yml")
		gitCmd(t, f.dir, "commit", "-q", "-m", "Remove workflow")
		sha := f.head()
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded without the e2e workflow")
		}
		if !strings.Contains(stderr, ".github/workflows/e2e.yml") {
			t.Errorf("stderr missing workflow path:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none", calls)
		}
		requireNoBlock(t, stdout)
	})
}

func TestS_278_5_FullPassAndFailures(t *testing.T) {
	t.Run("full pass prints block and gh only reads", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"web/src/App.tsx": "export default 8;\n"}, "Change app")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed: %v\n%s", err, stderr)
		}
		wantBlock := "pr-ready: PR #5 at " + f.head() + "\n" +
			"- make check: passed (15 passed, 0 skipped)\n" +
			expectedWalkLine(t, f.head(), fixtureWalkTests()...) +
			"- make build: passed (0 passed, 0 skipped)\n" +
			"- make e2e: passed (7 passed, 0 skipped)\n"
		if !strings.HasSuffix(stdout, wantBlock) {
			t.Errorf("stdout does not end with expected block:\n%s", stdout)
		}
		ghCalls := f.ghCalls()
		if len(ghCalls) != 2 {
			t.Errorf("gh calls = %d, want 2: %v", len(ghCalls), ghCalls)
		}
		for _, call := range ghCalls {
			if !strings.HasPrefix(call, "pr view ") {
				t.Errorf("gh call %q is not pr view (GitHub access must stay read-only)", call)
			}
		}
	})

	t.Run("skipped e2e block", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		view := f.defaultView(sha)
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed: %v\n%s", err, stderr)
		}
		wantBlock := "pr-ready: PR #5 at " + f.head() + "\n" +
			"- make check: passed (15 passed, 0 skipped)\n" +
			"- random steps: skipped — no changed path under web/ (0 passed, 0 skipped)\n" +
			"- make build: passed (0 passed, 0 skipped)\n" +
			"- make e2e: skipped — no changed path matches .github/workflows/e2e.yml paths (0 passed, 0 skipped)\n"
		if !strings.HasSuffix(stdout, wantBlock) {
			t.Errorf("stdout does not end with expected skipped block:\n%s", stdout)
		}
	})

	for _, tc := range []struct {
		target string
		calls  []string
	}{
		{"check", []string{"check"}},
		{"build", []string{"check", "random-steps", "build"}},
		{"e2e", []string{"check", "random-steps", "build", "e2e"}},
	} {
		t.Run("failure in "+tc.target, func(t *testing.T) {
			f := newFixture(t)
			sha := f.commitFiles(map[string]string{"web/src/App.tsx": "export default 9;\n"}, "Change app")
			f.setGH(f.defaultView(sha))
			stdout, stderr, err := f.run(map[string]string{"PRREADY_FAIL_TARGET": tc.target})
			if err == nil {
				t.Fatalf("Run succeeded when make %s failed", tc.target)
			}
			if calls := f.makeCalls(); !equalStrings(calls, tc.calls) {
				t.Errorf("make calls = %v, want %v", calls, tc.calls)
			}
			if !strings.Contains(stderr, "make "+tc.target+" failed") {
				t.Errorf("stderr missing failure reason:\n%s", stderr)
			}
			requireNoBlock(t, stdout)
		})
	}

	t.Run("missing check counts summary fails", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"web/src/App.tsx": "export default 10;\n"}, "Change app")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(map[string]string{"PRREADY_NO_CHECK_SUMMARY": "1"})
		if err == nil {
			t.Fatal("Run succeeded without a check counts summary")
		}
		if !strings.Contains(stderr, "make check: missing") {
			t.Errorf("stderr missing missing-summary reason:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 1 || calls[0] != "check" {
			t.Errorf("make calls = %v, want [check]", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("missing e2e counts summary fails", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"web/src/App.tsx": "export default 11;\n"}, "Change app")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(map[string]string{"PRREADY_NO_E2E_SUMMARY": "1"})
		if err == nil {
			t.Fatal("Run succeeded without an e2e counts summary")
		}
		if !strings.Contains(stderr, "make e2e: missing") {
			t.Errorf("stderr missing missing-summary reason:\n%s", stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "random-steps", "build", "e2e"}) {
			t.Errorf("make calls = %v, want [check random-steps build e2e]", calls)
		}
		requireNoBlock(t, stdout)
	})
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
