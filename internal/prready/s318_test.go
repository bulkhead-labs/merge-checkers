package prready

import (
	"strings"
	"testing"
)

func TestS_318_1_DocOrScreenChangeWithoutClaimsSectionRunsLongChecks(t *testing.T) {
	for _, tc := range []struct {
		name   string
		path   string
		body   string
		calls  []string
		hasE2E bool
	}{
		{"readme", "README.md", "# changed\n", []string{"check", "build"}, false},
		{"design doc", "docs/design/foo.md", "# foo\n", []string{"check", "build"}, false},
		{"screen", "web/src/screens/Holds.tsx", "export default 1;\n", []string{"check", "random-steps", "build", "e2e"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			sha := f.commitFiles(map[string]string{tc.path: tc.body}, "Change "+tc.path)
			f.setGH(f.defaultView(sha))
			stdout, stderr, err := f.run(nil)
			if err != nil {
				t.Fatalf("Run failed on %s without a rows section: %v\n%s", tc.path, err, stderr)
			}
			if calls := f.makeCalls(); !equalStrings(calls, tc.calls) {
				t.Errorf("make calls = %v, want %v", calls, tc.calls)
			}
			if !strings.Contains(stdout, "pr-ready: PR #5 at "+sha+"\n") {
				t.Errorf("stdout missing paste block header:\n%s", stdout)
			}
			if !strings.Contains(stdout, "- make check: passed (15 passed, 0 skipped)\n") {
				t.Errorf("stdout missing check counts:\n%s", stdout)
			}
			if !strings.Contains(stdout, "- make build: passed (0 passed, 0 skipped)\n") {
				t.Errorf("stdout missing build counts:\n%s", stdout)
			}
			if tc.hasE2E {
				if !strings.Contains(stdout, "- make e2e: passed (7 passed, 0 skipped)\n") {
					t.Errorf("stdout missing e2e counts:\n%s", stdout)
				}
			} else if !strings.Contains(stderr, "pr-ready: skipping make e2e: no changed path matches .github/workflows/e2e.yml paths") {
				t.Errorf("stderr missing e2e skip reason:\n%s", stderr)
			}
		})
	}
}

func TestS_318_2_OtherPRReadyChecksUnchanged(t *testing.T) {
	t.Run("dirty tree stops before make", func(t *testing.T) {
		f := newFixture(t)
		f.setGH(f.defaultView(f.head()))
		writeFileT(t, f.dir, "scratch.txt", "scratch\n")
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded on a dirty tree")
		}
		if !strings.Contains(stderr, "scratch.txt") {
			t.Errorf("stderr missing scratch.txt:\n%s", stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none on a dirty tree", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("local head not PR head stops before make", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"docs/guide.md": "changed\n"}, "Change guide")
		view := f.defaultView(sha)
		view.HeadRefOid = strings.Repeat("a", 40)
		f.setGH(view)
		stdout, stderr, err := f.run(nil)
		if err == nil {
			t.Fatal("Run succeeded when local HEAD did not match the PR head")
		}
		if !strings.Contains(stderr, sha) {
			t.Errorf("stderr missing local head %s:\n%s", sha, stderr)
		}
		if calls := f.makeCalls(); len(calls) != 0 {
			t.Errorf("make calls = %v, want none when HEAD differs", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("negated closing keyword in body stops before make", func(t *testing.T) {
		f := newFixture(t)
		view := f.defaultView(f.head())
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

	t.Run("conflict with origin main stops before make", func(t *testing.T) {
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
	})

	t.Run("failed make check fails without a paste block", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"web/src/App.tsx": "export default 2;\n"}, "Change app")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(map[string]string{"PRREADY_FAIL_TARGET": "check"})
		if err == nil {
			t.Fatal("Run succeeded when make check failed")
		}
		if !strings.Contains(stderr, "make check failed") {
			t.Errorf("stderr missing failure reason:\n%s", stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check"}) {
			t.Errorf("make calls = %v, want [check]", calls)
		}
		requireNoBlock(t, stdout)
	})

	t.Run("readme change runs check and build and skips only e2e", func(t *testing.T) {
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
		wantBlock := "pr-ready: PR #5 at " + sha + "\n" +
			"- make check: passed (15 passed, 0 skipped)\n" +
			"- random steps: skipped — no changed path under web/ (0 passed, 0 skipped)\n" +
			"- make build: passed (0 passed, 0 skipped)\n" +
			"- make e2e: skipped — no changed path matches .github/workflows/e2e.yml paths (0 passed, 0 skipped)\n"
		if !strings.HasSuffix(stdout, wantBlock) {
			t.Errorf("stdout does not end with expected block:\n%s", stdout)
		}
	})

	t.Run("app change runs check build and e2e", func(t *testing.T) {
		f := newFixture(t)
		sha := f.commitFiles(map[string]string{"web/src/App.tsx": "export default 2;\n"}, "Change app")
		f.setGH(f.defaultView(sha))
		stdout, stderr, err := f.run(nil)
		if err != nil {
			t.Fatalf("Run failed: %v\n%s", err, stderr)
		}
		if calls := f.makeCalls(); !equalStrings(calls, []string{"check", "random-steps", "build", "e2e"}) {
			t.Errorf("make calls = %v, want [check random-steps build e2e]", calls)
		}
		wantBlock := "pr-ready: PR #5 at " + sha + "\n" +
			"- make check: passed (15 passed, 0 skipped)\n" +
			expectedWalkLine(t, sha, fixtureWalkTests()...) +
			"- make build: passed (0 passed, 0 skipped)\n" +
			"- make e2e: passed (7 passed, 0 skipped)\n"
		if !strings.HasSuffix(stdout, wantBlock) {
			t.Errorf("stdout does not end with expected block:\n%s", stdout)
		}
	})
}
