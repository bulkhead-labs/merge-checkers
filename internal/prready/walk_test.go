package prready

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestS_453_2_WalkSeedsComeFromHeadAndPath(t *testing.T) {
	// #442's first head, 216308d, the scenario 1 run recorded in the PR body.
	const head442 = "216308d5d70d4f6aad3207f9f18cedf5cb2c0524"
	const path419 = "web/src/s419_random_steps.test.tsx"

	start, end, err := WalkSeeds(head442, path419, 2000)
	if err != nil {
		t.Fatalf("WalkSeeds: %v", err)
	}
	if start != 1349856248 || end != 1349858247 {
		t.Errorf("WalkSeeds(216308d, s419, 2000) = %d-%d, want 1349856248-1349858247", start, end)
	}
	againStart, againEnd, err := WalkSeeds(head442, path419, 2000)
	if err != nil {
		t.Fatalf("WalkSeeds again: %v", err)
	}
	if againStart != start || againEnd != end {
		t.Errorf("same head gave %d-%d then %d-%d, want the same range", start, end, againStart, againEnd)
	}
	otherHeadStart, otherHeadEnd, err := WalkSeeds("d4ddb346d82f5ff7a1f80dcd1a3f34e5ab9dc34f", path419, 2000)
	if err != nil {
		t.Fatalf("WalkSeeds other head: %v", err)
	}
	if otherHeadStart == start || otherHeadEnd == end {
		t.Errorf("another head gave the same range %d-%d", otherHeadStart, otherHeadEnd)
	}
	otherPathStart, _, err := WalkSeeds(head442, "web/src/s369_random_steps.test.tsx", 2000)
	if err != nil {
		t.Fatalf("WalkSeeds other path: %v", err)
	}
	if otherPathStart == start {
		t.Errorf("another test path gave the same start seed %d", otherPathStart)
	}
	if start < 10000 {
		t.Errorf("start seed %d is below 10000", start)
	}
	if end-start+1 != 2000 {
		t.Errorf("range %d-%d holds %d seeds, want 2000", start, end, end-start+1)
	}

	for path, want := range map[string]int{
		"web/src/s419_random_steps.test.tsx": 2000,
		"web/src/s369_random_steps.test.tsx": 300,
		"web/src/s366_random_steps.test.tsx": 300,
		"web/src/s999_random_steps.test.tsx": DefaultWalkCount,
	} {
		if got := WalkCount(path); got != want {
			t.Errorf("WalkCount(%s) = %d, want %d", path, got, want)
		}
	}
}

func TestS_453_3_RandomStepsRunOnlyWhenWebChanges(t *testing.T) {
	t.Run("no changed path under web does no extra work", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"README.md": "changed\n"}, "Update readme")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "build"}) {
			t.Errorf("make calls = %v, want [check build]", calls)
		}
		if args := f.walkArgs(); len(args) != 0 {
			t.Errorf("random-steps make calls = %v, want none", args)
		}
		if !strings.Contains(stderr, "pr-ready: skipping random steps: no changed path under web/") {
			t.Errorf("stderr missing random steps skip reason:\n%s", stderr)
		}
		if !strings.Contains(stdout, "- random steps: skipped — no changed path under web/ (0 passed, 0 skipped)\n") {
			t.Errorf("stdout missing skipped random steps line:\n%s", stdout)
		}
	})

	t.Run("a web change walks each discovered test in its derived range", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{
			"web/src/App.tsx": "export default 2;\n",
			"web/src/s369_random_steps.test.tsx": `import { it } from "vitest";
import { withExtraSeeds } from "./testing/randomSteps";
const SEEDS = [1, 2, 3];
it.each(withExtraSeeds(SEEDS))("stub random walk: seed %i", (seed: number) => {
  void seed;
});
`,
		}, "Change app and add a walk test")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "random-steps", "random-steps", "build", "e2e"}) {
			t.Errorf("make calls = %v, want [check random-steps random-steps build e2e]", calls)
		}
		tests := []WalkTest{
			{Path: "web/src/s369_random_steps.test.tsx", Count: WalkCount("web/src/s369_random_steps.test.tsx")},
			fixtureWalkTests()[0],
		}
		args := f.walkArgs()
		if len(args) != len(tests) {
			t.Fatalf("random-steps make calls = %d, want %d: %v", len(args), len(tests), args)
		}
		for i, wt := range tests {
			start, end, err := WalkSeeds(sha, wt.Path, wt.Count)
			if err != nil {
				t.Fatal(err)
			}
			testArg := strings.TrimPrefix(wt.Path, "web/")
			for _, want := range []string{
				"WALK_TEST=" + testArg,
				fmt.Sprintf("WALK_SEEDS=%d-%d", start, end),
				"WALK_REPORT=",
			} {
				if !strings.Contains(args[i], want) {
					t.Errorf("random-steps call %d = %q, missing %q", i, args[i], want)
				}
			}
		}
		wantLine := expectedWalkLine(t, sha, tests...)
		if !strings.Contains(stdout, wantLine) {
			t.Errorf("stdout missing walk line %q:\n%s", wantLine, stdout)
		}
	})
}

func TestS_453_4_RandomStepsFailuresAndNoBypass(t *testing.T) {
	t.Run("a failing walk stops before build and names the rerun", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"web/src/App.tsx": "export default 3;\n"}, "Change app")
		f.setGH(f.defaultView(sha))
		f.setWalkMode("fail")
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded when the random steps failed")
		}
		start, _, err := WalkSeeds(sha, "web/src/s419_random_steps.test.tsx", 2000)
		if err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("pr-ready: random steps failed in web/src/s419_random_steps.test.tsx: rerun: cd web && MC_WALK_SEEDS=%d-%d npx vitest run src/s419_random_steps.test.tsx -t \"seed %d$\"", start, start, start)
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing rerun line %q:\n%s", want, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "random-steps"}) {
			t.Errorf("make calls = %v, want [check random-steps]", calls)
		}
		requireNoBlock(t, stdout)
	})

	for _, tc := range []struct {
		mode string
		want string
	}{
		{"missing", "is missing from the report"},
		{"skipped", `has status "skipped", want passed`},
		{"no-report", "read report"},
	} {
		t.Run("a narrowed run fails: "+tc.mode, func(t *testing.T) {
			f := newFixture(t)
			sha := f.commitFiles(map[string]string{"web/src/App.tsx": "export default 4;\n"}, "Change app")
			f.setGH(f.defaultView(sha))
			f.setWalkMode(tc.mode)
			stdout, stderr, err := f.run(nil)
			if err == nil {
				t.Fatal("Run succeeded on a narrowed random-step report")
			}
			if !strings.Contains(stderr, tc.want) {
				t.Errorf("stderr missing %q:\n%s", tc.want, stderr)
			}
			if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "random-steps"}) {
				t.Errorf("make calls = %v, want [check random-steps]", calls)
			}
			requireNoBlock(t, stdout)
		})
	}

	t.Run("inherited environment cannot skip or narrow the walk", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"web/src/App.tsx": "export default 5;\n"}, "Change app")
		f.setGH(f.defaultView(sha))
		_, stderr, err := f.run(map[string]string{
			"MC_WALK_SEEDS":   "1-1",
			"VITEST_SKIP":     "1",
			"VITEST_POOL":     "forks",
			"NODE_OPTIONS":    "--max-old-space-size=64",
			"MAKEFLAGS":       "WALK_SEEDS=1-2",
			"MAKEOVERRIDES":   "WALK_SEEDS=1-2",
			"GNUMAKEFLAGS":    "WALK_SEEDS=1-2",
			"MAKEFILES":       "elsewhere.mk",
			"PRREADY_WALK":    "skip",
			"MC_PRREADY_SKIP": "1",
		})
		if err != nil {
			t.Fatalf("Run failed: %v\n%s", err, stderr)
		}
		start, end, err := WalkSeeds(sha, "web/src/s419_random_steps.test.tsx", 2000)
		if err != nil {
			t.Fatal(err)
		}
		args := f.walkArgs()
		if len(args) != 1 {
			t.Fatalf("random-steps make calls = %v, want 1", args)
		}
		if !strings.Contains(args[0], fmt.Sprintf("WALK_SEEDS=%d-%d", start, end)) {
			t.Errorf("random-steps args = %q, want WALK_SEEDS=%d-%d", args[0], start, end)
		}
		if strings.Contains(args[0], "WALK_SEEDS=1-") {
			t.Errorf("inherited WALK_SEEDS reached make: %q", args[0])
		}
		// The shell adds PWD itself; prready passes only these four.
		allowed := map[string]bool{"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true, "PWD": true}
		for _, line := range strings.Split(strings.TrimSpace(f.walkEnv()), "\n") {
			name, _, ok := strings.Cut(line, "=")
			if !ok {
				t.Errorf("walk env line %q is not NAME=value", line)
				continue
			}
			if !allowed[name] {
				t.Errorf("walk child inherited %q; env was:\n%s", name, f.walkEnv())
			}
		}
	})

	t.Run("the CLI accepts only --pr", func(t *testing.T) {
		_, file, _, ok := runtime.Caller(0)
		if !ok {
			t.Fatal("runtime.Caller failed")
		}
		repoRoot := filepath.Join(filepath.Dir(file), "..", "..")
		goBin, err := exec.LookPath("go")
		if err != nil {
			t.Fatalf("go is not on PATH: %v", err)
		}
		bin := filepath.Join(t.TempDir(), "prready")
		build := exec.Command(goBin, "build", "-o", bin, "./internal/tools/prready")
		build.Dir = repoRoot
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("go build ./internal/tools/prready: %v\n%s", err, out)
		}
		for _, tc := range []struct {
			name string
			args []string
			want string
		}{
			{"no walk flag", []string{"--pr", "5", "--skip-walk"}, "flag provided but not defined"},
			{"no walk env flag", []string{"--pr", "5", "--no-walk"}, "flag provided but not defined"},
			{"no positional argument", []string{"--pr", "5", "extra"}, "PR must be a positive number"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cmd := exec.Command(bin, tc.args...)
				out, err := cmd.CombinedOutput()
				if err == nil {
					t.Fatalf("prready %v succeeded, want an error", tc.args)
				}
				if !strings.Contains(string(out), tc.want) {
					t.Errorf("prready %v output missing %q:\n%s", tc.args, tc.want, out)
				}
			})
		}
	})

	if _, err := os.Stat(filepath.Join("..", "..", "web", "src", "testing", "randomSteps.ts")); err != nil {
		t.Errorf("web/src/testing/randomSteps.ts: %v", err)
	}
}
