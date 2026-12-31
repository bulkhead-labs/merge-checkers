package prready

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestS_278_5_RunsUnderMakeTarget drives the real CLI through a nested `make
// pr-ready PR=<n>` target: output streams, the child make does not inherit the
// outer make's MAKEFLAGS or MAKELEVEL, and failures exit non-zero without a
// paste block.
func TestS_278_5_RunsUnderMakeTarget(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Join(filepath.Dir(file), "..", "..")
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go is not on PATH: %v", err)
	}
	makeBin, err := exec.LookPath("make")
	if err != nil {
		t.Fatalf("make is not on PATH: %v", err)
	}
	bin := filepath.Join(t.TempDir(), "prready")
	build := exec.Command(goBin, "build", "-o", bin, "./internal/tools/prready")
	build.Dir = repoRoot
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ./internal/tools/prready: %v\n%s", err, out)
	}

	f := newFixture(t)
	makefile := ".NOTPARALLEL:\n\npr-ready:\n\t@" + bin + " --pr \"$(PR)\"\n"
	sha := f.commitFiles(map[string]string{"Makefile": makefile}, "Add pr-ready target")
	f.setGH(f.defaultView(sha))

	runMake := func(extra map[string]string) (string, error) {
		cmd := exec.Command(makeBin, "pr-ready", "PR=5")
		cmd.Dir = f.dir
		cmd.Env = f.env(extra)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	extra := map[string]string{
		"MAKEFLAGS":            "w",
		"PRREADY_MAKE_ENV_LOG": f.envLog,
	}
	out, err := runMake(extra)
	if err != nil {
		t.Fatalf("make pr-ready failed: %v\n%s", err, out)
	}
	wantBlock := "pr-ready: PR #5 at " + sha + "\n" +
		"- make check: passed (15 passed, 0 skipped)\n" +
		"- random steps: skipped — no changed path under web/ (0 passed, 0 skipped)\n" +
		"- make build: passed (0 passed, 0 skipped)\n" +
		"- make e2e: passed (7 passed, 0 skipped)\n"
	if !strings.Contains(out, wantBlock) {
		t.Errorf("make pr-ready output missing block:\n%s", out)
	}
	if !strings.Contains(out, "tests: 12 passed, 0 skipped") {
		t.Errorf("child output was not streamed through make pr-ready:\n%s", out)
	}
	if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build", "e2e"}) {
		t.Errorf("make calls = %v, want [check build e2e]", calls)
	}
	envLog, err := os.ReadFile(f.envLog)
	if err != nil {
		t.Fatalf("read make env log: %v", err)
	}
	if !strings.Contains(string(envLog), "MAKEFLAGS=unset\nMFLAGS=unset\nMAKELEVEL=unset\nMAKEOVERRIDES=unset\nGNUMAKEFLAGS=unset\nMAKEFILES=unset\n") {
		t.Errorf("child make inherited outer make variables:\n%s", envLog)
	}

	extra["PRREADY_FAIL_TARGET"] = "build"
	out, err = runMake(extra)
	if err == nil {
		t.Fatalf("make pr-ready succeeded when make build failed:\n%s", out)
	}
	if strings.Contains(out, "pr-ready: PR #5 at ") {
		t.Errorf("failed make pr-ready printed a paste block:\n%s", out)
	}
	if !strings.Contains(out, "stub make build failed") {
		t.Errorf("failed make pr-ready output missing child failure:\n%s", out)
	}
}
