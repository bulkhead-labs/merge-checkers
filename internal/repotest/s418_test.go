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

const (
	installKillGraceSeconds = 20
	// One recovery runs under `timeout -k 5s 25s`: pkill + sleep 1 + dpkg --configure -a.
	installRecoveryBoundSeconds = 30
	// Cold-cache browser downloads; warm/cached installs take a few seconds.
	browserDownloadSecondsPerBrowser = 45
	// At least three minutes of margin over the measured incident.
	installMarginSeconds = 180
	// Run 52777700096 (job 163358321868): the Chromium install took 3m48s on
	// the slow mirror.
	chromiumSlowMirrorSeconds = 228
	// Same run: Firefox/WebKit fetched 179 packages (118 MB); 105 packages
	// (80.83 MB) took 894 s (90.4 kB/s), so the download alone is ~1320 s
	// (22 min). Each attempt also pays apt-get update (~5 s) and startup
	// (~2 s); the proof run 52797998646 took ~17 s for dpkg.
	firefoxWebkitIncidentDownloadSeconds = 1320
	installAptUpdateSeconds              = 5
	installStartupSeconds                = 2
	installDpkgSeconds                   = 17
)

func TestS_418_1_WorkflowInstallRetriesWithinCaps(t *testing.T) {
	doc, text := e2eWorkflow(t)
	jobs := stringMap(t, doc["jobs"], "e2e.jobs")
	job := stringMap(t, jobs["e2e"], "e2e.jobs.e2e")
	if timeout, ok := job["timeout-minutes"].(int); !ok || timeout != 45 {
		t.Errorf("e2e job timeout-minutes = %v, want the 45-minute cap kept", job["timeout-minutes"])
	}
	webkitJob := stringMap(t, jobs["e2e-webkit"], "e2e.jobs.e2e-webkit")
	if timeout, ok := webkitJob["timeout-minutes"].(int); !ok || timeout != 45 {
		t.Errorf("e2e-webkit job timeout-minutes = %v, want the 45-minute cap", webkitJob["timeout-minutes"])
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
		`sudo -- env "PATH=$PATH" timeout -k "${grace_seconds}s" "${timeout_seconds}s"`,
		"playwright install-deps",
		"pkill -KILL -x",
		"dpkg --configure -a",
		`sudo -- timeout -k "${recovery_grace_seconds}s" "${recovery_timeout_seconds}s" sh -c`,
		`npx --no-install playwright install "$@"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("%s missing %q", scriptRel, want)
		}
	}
	scriptInt := func(pattern, name string) int {
		t.Helper()
		m := regexp.MustCompile(pattern).FindStringSubmatch(script)
		if m == nil {
			t.Fatalf("%s missing %s", scriptRel, name)
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("%s %s: %v", scriptRel, name, err)
		}
		return n
	}
	if got := scriptInt(`(?m)^grace_seconds=([0-9]+)$`, "grace_seconds"); got != installKillGraceSeconds {
		t.Errorf("%s grace_seconds = %d, test budget assumes %d", scriptRel, got, installKillGraceSeconds)
	}
	recoveryTimeout := scriptInt(`(?m)^recovery_timeout_seconds=([0-9]+)$`, "recovery_timeout_seconds")
	recoveryGrace := scriptInt(`(?m)^recovery_grace_seconds=([0-9]+)$`, "recovery_grace_seconds")
	if recoveryTimeout+recoveryGrace != installRecoveryBoundSeconds {
		t.Errorf("%s recovery timeout + grace = %d + %d s, test budget assumes %d s", scriptRel, recoveryTimeout, recoveryGrace, installRecoveryBoundSeconds)
	}

	caps := map[string]int{
		"scripts/playwright-install-with-deps.sh 3 140 --only-shell chromium": 10,
		"make e2e": 30,
		"scripts/playwright-install-with-deps.sh 3 520 firefox": 30,
		"make e2e-browser MC_E2E_BROWSER=firefox":               15,
		"scripts/playwright-install-with-deps.sh 3 520 webkit":  30,
		"make e2e-browser MC_E2E_BROWSER=webkit":                10,
	}
	pinned := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	seen := map[string]int{}
	for _, tc := range []struct {
		id   string
		job  map[string]any
		path string
	}{
		{id: "e2e", job: job, path: "e2e.jobs.e2e"},
		{id: "e2e-webkit", job: webkitJob, path: "e2e.jobs.e2e-webkit"},
	} {
		stepsRaw, _ := tc.job["steps"].([]any)
		for i, raw := range stepsRaw {
			step := stringMap(t, raw, fmt.Sprintf("%s step %d", tc.id, i))
			if uses, ok := step["uses"].(string); ok && !pinned.MatchString(uses) {
				t.Errorf("%s step %d uses %q, want a 40-character commit SHA pin", tc.id, i, uses)
			}
			run, _ := step["run"].(string)
			run = strings.TrimSpace(run)
			if _, ok := step["continue-on-error"]; ok && !strings.Contains(stepUses(step), "actions/cache/save@") {
				t.Errorf("%s step %d (%q) sets continue-on-error; only the Go cache save may", tc.id, i, run)
			}
			capMinutes, ok := caps[run]
			if !ok {
				continue
			}
			seen[run]++
			if timeout, _ := step["timeout-minutes"].(int); timeout != capMinutes {
				t.Errorf("%s %q timeout-minutes = %v, want %d", tc.id, run, step["timeout-minutes"], capMinutes)
			}
			switch run {
			case "make e2e":
				if ifExpr, _ := step["if"].(string); ifExpr != "steps.scope.outputs.verdict != 'skip'" {
					t.Errorf("make e2e if = %q, want only the verdict guard", ifExpr)
				}
			case "scripts/playwright-install-with-deps.sh 3 140 --only-shell chromium":
				fields := strings.Fields(run)
				attempts, _ := strconv.Atoi(fields[1])
				seconds, _ := strconv.Atoi(fields[2])
				checkInstallBudget(t, run, attempts, seconds, capMinutes, 1, chromiumSlowMirrorSeconds)
			case "scripts/playwright-install-with-deps.sh 3 520 firefox":
				requireNonPRStepIf(t, step, "Firefox install")
				fields := strings.Fields(run)
				attempts, _ := strconv.Atoi(fields[1])
				seconds, _ := strconv.Atoi(fields[2])
				incident := firefoxWebkitIncidentDownloadSeconds + attempts*(installAptUpdateSeconds+installStartupSeconds) + installDpkgSeconds
				checkInstallBudget(t, run, attempts, seconds, capMinutes, 1, incident)
				// Worst observed slow-mirror e2e job total with the Firefox install at its cap.
				worstJob := (2*60 + 16) + (3*60 + 48) + (6*60 + 44) + capMinutes*60 + 42 + 3
				if worstJob >= 45*60 {
					t.Errorf("worst observed e2e job total = %d s, want under the 45-minute (2700 s) job cap", worstJob)
				}
			case "scripts/playwright-install-with-deps.sh 3 520 webkit":
				if ifExpr, _ := step["if"].(string); ifExpr != "steps.scope.outputs.verdict != 'skip'" {
					t.Errorf("WebKit install if = %q, want only the verdict guard (runs on pull requests too)", ifExpr)
				}
				fields := strings.Fields(run)
				attempts, _ := strconv.Atoi(fields[1])
				seconds, _ := strconv.Atoi(fields[2])
				incident := firefoxWebkitIncidentDownloadSeconds + attempts*(installAptUpdateSeconds+installStartupSeconds) + installDpkgSeconds
				checkInstallBudget(t, run, attempts, seconds, capMinutes, 1, incident)
				// Worst case e2e-webkit job with install and run both at their caps:
				// setup 136, install 1800, run 600, upload 3.
				worstJob := (2*60 + 16) + capMinutes*60 + 10*60 + 3
				if worstJob >= 45*60 {
					t.Errorf("worst case e2e-webkit job total = %d s, want under the 45-minute (2700 s) job cap", worstJob)
				}
			case "make e2e-browser MC_E2E_BROWSER=webkit":
				if ifExpr, _ := step["if"].(string); ifExpr != "steps.scope.outputs.verdict != 'skip'" {
					t.Errorf("WebKit e2e if = %q, want only the verdict guard (runs on pull requests too)", ifExpr)
				}
			default:
				requireNonPRStepIf(t, step, run)
			}
		}
	}
	for run := range caps {
		if seen[run] != 1 {
			t.Errorf("run step %q appears %d times, want once", run, seen[run])
		}
	}
}

// checkInstallBudget checks the attempt time against the measured incident
// (with margin) and the whole step against attempts x (timeout + kill grace),
// recovery and the browser download inside the step cap.
func checkInstallBudget(t *testing.T, run string, attempts, seconds, capMinutes, browsers, incidentSeconds int) {
	t.Helper()
	if budget := attempts * seconds; budget < incidentSeconds+installMarginSeconds {
		t.Errorf("%q: %d attempts x %d s = %d s, want at least %d s incident + %d s margin = %d s",
			run, attempts, seconds, budget, incidentSeconds, installMarginSeconds, incidentSeconds+installMarginSeconds)
	}
	stepBudget := attempts*(seconds+installKillGraceSeconds) +
		(attempts-1)*installRecoveryBoundSeconds +
		browsers*browserDownloadSecondsPerBrowser
	if stepBudget > capMinutes*60 {
		t.Errorf("%q: %d attempts x (%d s + %d s grace) + %d recoveries x %d s + %d browser(s) x %d s = %d s, want within the %d-minute step cap (%d s)",
			run, attempts, seconds, installKillGraceSeconds, attempts-1, installRecoveryBoundSeconds, browsers, browserDownloadSecondsPerBrowser, stepBudget, capMinutes, capMinutes*60)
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
	scripts := map[string]string{
		"sudo": `#!/bin/sh
printf 'sudo %s\n' "$*" >> "$FAKE_LOG"
if [ "${1:-}" = "--" ]; then shift; fi
exec "$@"
`,
		"pkill": `#!/bin/sh
printf 'pkill %s\n' "$*" >> "$FAKE_LOG"
if [ -n "${FAKE_LEFTOVER_PID:-}" ] && [ -f "$FAKE_LEFTOVER_PID" ] && kill -KILL "$(cat "$FAKE_LEFTOVER_PID")" 2>/dev/null; then
  exit 0
fi
exit 1
`,
		"dpkg": `#!/bin/sh
printf 'dpkg %s\n' "$*" >> "$FAKE_LOG"
exit "${FAKE_DPKG_EXIT:-0}"
`,
	}
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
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
		"FAKE_DPKG_EXIT":    "",
		"FAKE_LEFTOVER_PID": "",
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
		if len(lines) != 8 {
			t.Fatalf("calls = %q, want 8 (sudo+npx install-deps, sudo timeout recovery, pkill, dpkg, sudo+npx install-deps, install)", lines)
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
		if !strings.Contains(lines[2], "sudo -- timeout -k 5s 25s sh -c") {
			t.Errorf("third call = %q, want the bounded pkill + dpkg recovery", lines[2])
		}
		if lines[3] != "pkill -KILL -x apt-get|apt|dpkg|dpkg-deb|dpkg-query" {
			t.Errorf("fourth call = %q, want leftover apt/dpkg processes stopped", lines[3])
		}
		if lines[4] != "dpkg --configure -a" {
			t.Errorf("fifth call = %q, want dpkg --configure -a recovery", lines[4])
		}
		if !strings.Contains(lines[5], "timeout -k 20s 5s npx --no-install playwright install-deps chromium") {
			t.Errorf("sixth call = %q, want the second install-deps attempt", lines[5])
		}
		if lines[7] != "npx --no-install playwright install --only-shell chromium" {
			t.Errorf("last call = %q, want the browser download as the runner user", lines[7])
		}
		for _, want := range []string{"no leftover apt/dpkg process", "dpkg recovery exited 0"} {
			if !strings.Contains(out, want) {
				t.Errorf("output = %q, missing %q", out, want)
			}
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
		if len(lines) == 0 {
			t.Fatal("no calls logged")
		}
		if last := lines[len(lines)-1]; last != "npx --no-install playwright install firefox webkit" {
			t.Errorf("last call = %q, want browser install after the retry", last)
		}
	})

	t.Run("a failing dpkg recovery is logged and the loop continues", func(t *testing.T) {
		root, binDir, logPath := installFixture(t, countingNpx)
		code, out := runInstallScript(t, root, binDir, logPath, map[string]string{"FAKE_DEP_FAILURES": "1", "FAKE_DPKG_EXIT": "1"}, "2", "5", "firefox", "webkit")
		if code != 0 {
			t.Fatalf("exit = %d, want 0 after the retry\n%s", code, out)
		}
		if !strings.Contains(out, "dpkg recovery exited 1 (continuing)") {
			t.Errorf("output = %q, want the failed recovery logged as continuing", out)
		}
		lines := readLog(t, logPath)
		if len(lines) == 0 {
			t.Fatal("no calls logged")
		}
		if last := lines[len(lines)-1]; last != "npx --no-install playwright install firefox webkit" {
			t.Errorf("last call = %q, want browser install after the retry", last)
		}
		// Every attempt failing still fails hard even when recovery fails.
		root, binDir, logPath = installFixture(t, countingNpx)
		code, out = runInstallScript(t, root, binDir, logPath, map[string]string{"FAKE_DEP_FAILURES": "1 2", "FAKE_DPKG_EXIT": "1"}, "2", "5", "firefox", "webkit")
		if code != 1 || !strings.Contains(out, "failed after 2 attempt(s)") {
			t.Errorf("exit = %d, out = %q, want hard failure after 2 attempts", code, out)
		}
	})

	t.Run("a process that escaped the killed attempt's group is stopped before the next attempt", func(t *testing.T) {
		npx := `#!/bin/sh
printf 'npx %s\n' "$*" >> "$FAKE_LOG"
case "$*" in
  *"playwright install-deps"*)
    n=0
    [ -f "$FAKE_COUNT" ] && n=$(cat "$FAKE_COUNT")
    n=$((n + 1))
    echo "$n" > "$FAKE_COUNT"
    if [ "$n" -eq 1 ]; then
      setsid sleep 30 &
      echo $! > "$FAKE_LEFTOVER_PID"
      sleep 30
    fi
    ;;
esac
exit 0
`
		root, binDir, logPath := installFixture(t, npx)
		leftoverPidFile := filepath.Join(root, "leftover.pid")
		code, out := runInstallScript(t, root, binDir, logPath, map[string]string{"FAKE_LEFTOVER_PID": leftoverPidFile}, "2", "1", "firefox", "webkit")
		if code != 0 {
			t.Fatalf("exit = %d, want 0 after recovery stopped the leftover\n%s", code, out)
		}
		pidData, err := os.ReadFile(leftoverPidFile)
		if err != nil {
			t.Fatalf("read leftover pid: %v", err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(pidData)))
		if err != nil {
			t.Fatalf("parse leftover pid %q: %v", pidData, err)
		}
		if !processGone(pid) {
			t.Errorf("leftover process %d survived recovery", pid)
		}
		if !strings.Contains(out, "stopped leftover apt/dpkg process") {
			t.Errorf("output = %q, want the stopped leftover logged", out)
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
		attempts, recoveries := 0, 0
		for _, line := range lines {
			if line == "npx --no-install playwright install-deps firefox webkit" {
				attempts++
			}
			if line == "dpkg --configure -a" {
				recoveries++
			}
			if strings.Contains(line, "playwright install firefox webkit") {
				t.Errorf("downloaded browsers after install-deps failed: %q", line)
			}
		}
		if attempts != 3 || recoveries != 2 {
			t.Errorf("install-deps attempts = %d, recoveries = %d, want 3 and 2; log: %q", attempts, recoveries, lines)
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
