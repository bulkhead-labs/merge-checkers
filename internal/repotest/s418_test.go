package repotest

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// S-418: a slow Ubuntu mirror must not turn e2e on main red at random. The
// browser installs retry the root apt dependency step in bounded attempts
// under timeout, recover dpkg between attempts, and then download browsers as
// the runner user. Coverage, caps and the required e2e check stay unchanged.

func TestS_418_1_WorkflowInstallRetriesWithinCaps(t *testing.T) {
	doc, text := e2eWorkflow(t)
	jobs := stringMap(t, doc["jobs"], "e2e.jobs")
	job := stringMap(t, jobs["e2e"], "e2e.jobs.e2e")
	if timeout, ok := job["timeout-minutes"].(int); !ok || timeout != 45 {
		t.Errorf("e2e job timeout-minutes = %v, want the 45-minute cap kept", job["timeout-minutes"])
	}
	perms := stringMap(t, doc["permissions"], "e2e.permissions")
	if len(perms) != 1 || perms["contents"] != "read" {
		t.Errorf("permissions = %v, want exactly {contents: read}", perms)
	}
	triggers := stringMap(t, doc["on"], "e2e.on")
	if len(triggers) != 3 {
		t.Errorf("triggers = %v, want pull_request, push and workflow_dispatch", mapKeys(triggers))
	}
	for _, name := range []string{"pull_request", "push", "workflow_dispatch"} {
		if _, ok := triggers[name]; !ok {
			t.Errorf("workflow missing trigger %q", name)
		}
	}
	push := stringMap(t, triggers["push"], "e2e.on.push")
	requireStringSet(t, stringList(t, push["paths"], "e2e.on.push.paths"), e2eWorkflowPaths, "e2e.on.push.paths")
	pr := stringMap(t, triggers["pull_request"], "e2e.on.pull_request")
	for _, forbidden := range []string{"paths", "paths-ignore"} {
		if _, ok := pr[forbidden]; ok {
			t.Errorf("on.pull_request must not set %s", forbidden)
		}
	}
	if strings.Contains(strings.ToLower(text), "secrets.") {
		t.Error("e2e workflow must not reference repository secrets")
	}
	if strings.Contains(text, "--with-deps") {
		t.Error("e2e workflow must not use --with-deps: install-deps and install are split")
	}

	scriptRel := filepath.Join("scripts", "playwright-install-with-deps.sh")
	script := readRepoFile(t, scriptRel)
	info, err := os.Stat(filepath.Join(repoRoot(t), scriptRel))
	if err != nil {
		t.Fatalf("stat %s: %v", scriptRel, err)
	}
	if info.Mode()&0o111 == 0 {
		t.Errorf("%s is not executable", scriptRel)
	}
	for _, want := range []string{
		"grace_seconds=20",
		`sudo -- env "PATH=$PATH" timeout -k "${grace_seconds}s" "${timeout_seconds}s"`,
		"playwright install-deps",
		"sudo -- dpkg --configure -a",
		`npx --no-install playwright install "$@"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("%s missing %q", scriptRel, want)
		}
	}

	caps := map[string]int{
		"scripts/playwright-install-with-deps.sh 3 150 --only-shell chromium": 10,
		"make e2e": 30,
		"scripts/playwright-install-with-deps.sh 3 450 firefox webkit": 25,
		"make e2e-browser MC_E2E_BROWSER=firefox":                      15,
		"make e2e-browser MC_E2E_BROWSER=webkit":                       15,
	}
	pinned := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	seen := map[string]int{}
	stepsRaw, _ := job["steps"].([]any)
	for i, raw := range stepsRaw {
		step := stringMap(t, raw, fmt.Sprintf("step %d", i))
		if uses, ok := step["uses"].(string); ok && !pinned.MatchString(uses) {
			t.Errorf("step %d uses %q, want a 40-character commit SHA pin", i, uses)
		}
		run, _ := step["run"].(string)
		run = strings.TrimSpace(run)
		if _, ok := step["continue-on-error"]; ok && !strings.Contains(stepUses(step), "actions/cache/save@") {
			t.Errorf("step %d (%q) sets continue-on-error; only the Go cache save may", i, run)
		}
		capMinutes, ok := caps[run]
		if !ok {
			continue
		}
		seen[run]++
		if timeout, _ := step["timeout-minutes"].(int); timeout != capMinutes {
			t.Errorf("%q timeout-minutes = %v, want %d", run, step["timeout-minutes"], capMinutes)
		}
		switch run {
		case "make e2e":
			if ifExpr, _ := step["if"].(string); ifExpr != "steps.scope.outputs.verdict != 'skip'" {
				t.Errorf("make e2e if = %q, want only the verdict guard", ifExpr)
			}
		case "scripts/playwright-install-with-deps.sh 3 150 --only-shell chromium":
			fields := strings.Fields(run)
			attempts, _ := strconv.Atoi(fields[1])
			seconds, _ := strconv.Atoi(fields[2])
			if budget := attempts * (seconds + 20); budget >= capMinutes*60 {
				t.Errorf("%q: %d attempts x (%d s + 20 s grace) = %d s leaves no room in the %d-minute step", run, attempts, seconds, budget, capMinutes)
			}
		case "scripts/playwright-install-with-deps.sh 3 450 firefox webkit":
			requireNonPRStepIf(t, step, "Firefox/WebKit install")
			fields := strings.Fields(run)
			attempts, _ := strconv.Atoi(fields[1])
			seconds, _ := strconv.Atoi(fields[2])
			if budget := attempts * (seconds + 20); budget >= capMinutes*60 {
				t.Errorf("%q: %d attempts x (%d s + 20 s grace) = %d s leaves no room in the %d-minute step", run, attempts, seconds, budget, capMinutes)
			}
		default:
			requireNonPRStepIf(t, step, run)
		}
	}
	for run := range caps {
		if seen[run] != 1 {
			t.Errorf("run step %q appears %d times, want once", run, seen[run])
		}
	}
}

func stepUses(step map[string]any) string {
	uses, _ := step["uses"].(string)
	return uses
}

func installFixture(t *testing.T, npxScript string) (root, binDir, logPath string) {
	t.Helper()
	root = t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "e2e", "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := readRepoFile(t, filepath.Join("scripts", "playwright-install-with-deps.sh"))
	if err := os.WriteFile(filepath.Join(root, "scripts", "playwright-install-with-deps.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	binDir = filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sudoScript := `#!/bin/sh
printf 'sudo %s\n' "$*" >> "$FAKE_LOG"
if [ "${1:-}" = "--" ]; then shift; fi
if [ "${1:-}" = "dpkg" ]; then exit 0; fi
exec "$@"
`
	if err := os.WriteFile(filepath.Join(binDir, "sudo"), []byte(sudoScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "npx"), []byte(npxScript), 0o755); err != nil {
		t.Fatal(err)
	}
	logPath = filepath.Join(root, "log")
	return root, binDir, logPath
}

const countingNpx = `#!/bin/sh
printf 'npx %s\n' "$*" >> "$FAKE_LOG"
case "$*" in
  *"playwright install-deps"*)
    n=0
    [ -f "$FAKE_COUNT" ] && n=$(cat "$FAKE_COUNT")
    n=$((n + 1))
    echo "$n" > "$FAKE_COUNT"
    case " ${FAKE_DEP_FAILURES:-} " in
      *" $n "*) echo "simulated install-deps failure" >&2; exit 1 ;;
    esac
    ;;
esac
exit 0
`

func runInstallScript(t *testing.T, root, binDir, logPath string, extra map[string]string, args ...string) (int, string) {
	t.Helper()
	overrides := map[string]string{
		"PATH":              binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE_LOG":          logPath,
		"FAKE_COUNT":        filepath.Join(filepath.Dir(logPath), "count"),
		"FAKE_DEP_FAILURES": "",
	}
	for k, v := range extra {
		overrides[k] = v
	}
	env := []string{}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if _, replace := overrides[name]; replace {
			continue
		}
		env = append(env, kv)
	}
	for k, v := range overrides {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	cmd := exec.Command(filepath.Join(root, "scripts", "playwright-install-with-deps.sh"), args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run install script: %v\n%s", err, out)
		}
		code = exitErr.ExitCode()
	}
	return code, string(out)
}

func readLog(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read log: %v", err)
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func TestS_418_2_InstallScriptRetriesSplitsAptAndFailsHard(t *testing.T) {
	t.Run("retries after a failed root install-deps then downloads browsers as the runner user", func(t *testing.T) {
		root, binDir, logPath := installFixture(t, countingNpx)
		code, out := runInstallScript(t, root, binDir, logPath, map[string]string{"FAKE_DEP_FAILURES": "1"}, "3", "5", "--only-shell", "chromium")
		if code != 0 {
			t.Fatalf("exit = %d, want 0\n%s", code, out)
		}
		lines := readLog(t, logPath)
		if len(lines) != 6 {
			t.Fatalf("calls = %q, want 6 (sudo+npx install-deps, dpkg, sudo+npx install-deps, install)", lines)
		}
		for _, want := range []string{"sudo -- env PATH=", "timeout -k 20s 5s npx --no-install playwright install-deps chromium"} {
			if !strings.Contains(lines[0], want) {
				t.Errorf("first call = %q, missing %q", lines[0], want)
			}
		}
		if strings.Contains(lines[0], "--only-shell") {
			t.Errorf("install-deps call carries --only-shell: %q", lines[0])
		}
		if lines[1] != "npx --no-install playwright install-deps chromium" {
			t.Errorf("second call = %q, want the first install-deps attempt", lines[1])
		}
		if !strings.Contains(lines[2], "sudo -- dpkg --configure -a") {
			t.Errorf("third call = %q, want dpkg --configure -a between attempts", lines[2])
		}
		if !strings.Contains(lines[3], "timeout -k 20s 5s npx --no-install playwright install-deps chromium") {
			t.Errorf("fourth call = %q, want the second install-deps attempt", lines[3])
		}
		if lines[5] != "npx --no-install playwright install --only-shell chromium" {
			t.Errorf("last call = %q, want the browser download as the runner user", lines[5])
		}
		for _, line := range lines {
			if strings.Contains(line, "--with-deps") {
				t.Errorf("call uses --with-deps: %q", line)
			}
		}
	})

	t.Run("timeout kills the process group and the next attempt succeeds", func(t *testing.T) {
		npx := `#!/bin/sh
printf 'npx %s\n' "$*" >> "$FAKE_LOG"
case "$*" in
  *"playwright install-deps"*)
    n=0
    [ -f "$FAKE_COUNT" ] && n=$(cat "$FAKE_COUNT")
    n=$((n + 1))
    echo "$n" > "$FAKE_COUNT"
    if [ "$n" -eq 1 ]; then
      sleep 30 &
      echo $! > "$FAKE_CHILD_PID"
      wait
    fi
    ;;
esac
exit 0
`
		root, binDir, logPath := installFixture(t, npx)
		childPidFile := filepath.Join(root, "child.pid")
		start := time.Now()
		code, out := runInstallScript(t, root, binDir, logPath, map[string]string{"FAKE_CHILD_PID": childPidFile}, "2", "1", "firefox", "webkit")
		if code != 0 {
			t.Fatalf("exit = %d, want 0\n%s", code, out)
		}
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Errorf("script took %v with a 1 s timeout, want the attempt killed promptly", elapsed)
		}
		pidData, err := os.ReadFile(childPidFile)
		if err != nil {
			t.Fatalf("read child pid: %v", err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(pidData)))
		if err != nil {
			t.Fatalf("parse child pid %q: %v", pidData, err)
		}
		if !processGone(pid) {
			t.Errorf("child sleep %d survived the killed attempt", pid)
		}
		lines := readLog(t, logPath)
		if len(lines) != 6 {
			t.Fatalf("calls = %q, want 6", lines)
		}
		if lines[5] != "npx --no-install playwright install firefox webkit" {
			t.Errorf("last call = %q, want browser install after the retry", lines[5])
		}
	})

	t.Run("all attempts failing exits non-zero without downloading browsers", func(t *testing.T) {
		root, binDir, logPath := installFixture(t, countingNpx)
		code, out := runInstallScript(t, root, binDir, logPath, map[string]string{"FAKE_DEP_FAILURES": "1 2 3"}, "3", "5", "firefox", "webkit")
		if code != 1 {
			t.Fatalf("exit = %d, want 1\n%s", code, out)
		}
		if !strings.Contains(out, "failed after 3 attempt(s)") {
			t.Errorf("output = %q, want a hard failure after 3 attempts", out)
		}
		lines := readLog(t, logPath)
		attempts, dpkg := 0, 0
		for _, line := range lines {
			if strings.HasPrefix(line, "sudo ") && strings.Contains(line, "playwright install-deps") {
				attempts++
			}
			if strings.Contains(line, "dpkg --configure -a") {
				dpkg++
			}
			if strings.Contains(line, "playwright install firefox webkit") {
				t.Errorf("downloaded browsers after install-deps failed: %q", line)
			}
		}
		if attempts != 3 || dpkg != 2 {
			t.Errorf("install-deps attempts = %d, dpkg calls = %d, want 3 and 2; log: %q", attempts, dpkg, lines)
		}
	})

	t.Run("invalid arguments exit before running anything", func(t *testing.T) {
		cases := [][]string{
			{},
			{"abc", "5", "chromium"},
			{"3", "0", "chromium"},
			{"3", "5", "--only-shell"},
		}
		for _, args := range cases {
			root, binDir, logPath := installFixture(t, countingNpx)
			code, out := runInstallScript(t, root, binDir, logPath, nil, args...)
			if code == 0 {
				t.Errorf("args %v exited 0, want usage error\n%s", args, out)
			}
			if lines := readLog(t, logPath); len(lines) != 0 {
				t.Errorf("args %v ran commands: %v", args, lines)
			}
		}
	})
}

// processGone reports whether a process has exited (a zombie is not running).
func processGone(pid int) bool {
	deadline := time.Now().Add(3 * time.Second)
	for {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			return true
		}
		stat := string(data)
		if closeParen := strings.LastIndex(stat, ")"); closeParen >= 0 {
			rest := strings.TrimSpace(stat[closeParen+1:])
			if strings.HasPrefix(rest, "Z ") {
				return true
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}
