package repotest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/prready"
)

// S-336: the e2e path list covers every package that mc or the e2e tests
// import, the scope step isolates its Go caches from the restored ones, the
// e2e workflow restores the shared Go cache without saving it, and browser
// specs use page.unrouteAll instead of page.unroute.

const (
	s336ModulePath        = "github.com/bulkhead-labs/merge-checkers"
	s336E2EWorkflow       = ".github/workflows/e2e.yml"
	s336GoListMinPackages = 50
	s336GoListTimeout     = 90 * time.Second
)

var s336GoListRequiredPackages = []string{
	"e2e/stack",
	"cmd/mc",
	"internal/tools/noskip",
	"internal/webauthn",
	"internal/secrets",
	"internal/store",
	"internal/checks",
	"internal/devstack",
	"internal/ghfake",
}

var s336UnrouteRe = regexp.MustCompile(`\.unroute\(`)

func s336GoListEnv() []string {
	drop := map[string]bool{
		"GOFLAGS":     true,
		"GOOS":        true,
		"GOARCH":      true,
		"CGO_ENABLED": true,
		"GOWORK":      true,
		"GO111MODULE": true,
	}
	env := make([]string, 0, len(os.Environ())+6)
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if drop[name] {
			continue
		}
		env = append(env, kv)
	}
	// Pin the target the workflow's ubuntu-latest runner uses so build
	// constraints (for example linux-only files) give the same set everywhere,
	// and clear GOFLAGS/GOWORK so an ambient flag cannot hide an error.
	return append(env,
		"GOFLAGS=",
		"GOOS=linux",
		"GOARCH=amd64",
		"CGO_ENABLED=0",
		"GOWORK=off",
		"GO111MODULE=on",
	)
}

func s336GoListPackageDirs(root string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s336GoListTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-tags", "e2e", "-deps", "-test",
		"./e2e/...", "./cmd/mc", "./internal/tools/noskip")
	cmd.Dir = root
	cmd.Env = s336GoListEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("go list timed out after %s: %v; stderr: %s", s336GoListTimeout, ctx.Err(), strings.TrimSpace(stderr.String()))
		}
		return nil, fmt.Errorf("go list failed: %v; stderr: %s", err, strings.TrimSpace(stderr.String()))
	}
	dirs, err := s336ParseGoListPackageDirs(stdout.String())
	if err != nil {
		return nil, fmt.Errorf("%w; stderr: %s", err, strings.TrimSpace(stderr.String()))
	}
	return dirs, nil
}

// s336ParseGoListPackageDirs turns `go list -deps -test` output into the sorted
// module package directories, dropping synthetic test variants (`pkg [pkg.test]`)
// and test mains (`pkg.test`). Unexpected output is an error so the guard cannot
// pass silently.
func s336ParseGoListPackageDirs(stdout string) ([]string, error) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return nil, errors.New("go list returned no output")
	}
	seen := map[string]bool{}
	var dirs []string
	for _, raw := range strings.Split(trimmed, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.HasPrefix(fields[1], "[") && strings.HasSuffix(fields[1], ".test]") {
			continue
		}
		if len(fields) != 1 {
			return nil, fmt.Errorf("unexpected go list line %q", line)
		}
		imp := fields[0]
		if strings.HasSuffix(imp, ".test") {
			continue
		}
		if !strings.HasPrefix(imp, s336ModulePath+"/") {
			continue
		}
		dir := strings.TrimPrefix(imp, s336ModulePath+"/")
		if dir == "" || strings.HasPrefix(dir, "/") || strings.Contains(dir, "..") {
			return nil, fmt.Errorf("unexpected module package path %q", imp)
		}
		if !seen[dir] {
			seen[dir] = true
			dirs = append(dirs, dir)
		}
	}
	if len(dirs) == 0 {
		return nil, errors.New("go list returned no module packages")
	}
	sort.Strings(dirs)
	return dirs, nil
}

func s336ValidatePackageDirs(dirs []string) error {
	if len(dirs) < s336GoListMinPackages {
		return fmt.Errorf("go list returned %d module packages, want at least %d; refusing to pass", len(dirs), s336GoListMinPackages)
	}
	have := make(map[string]bool, len(dirs))
	for _, dir := range dirs {
		have[dir] = true
	}
	for _, want := range s336GoListRequiredPackages {
		if !have[want] {
			return fmt.Errorf("go list did not return required package %s; refusing to pass", want)
		}
	}
	return nil
}

// s336PathListMissing requires every .go file of each package directory to
// match the e2e path list through prready's parser and matcher, the same
// definition e2escope and make pr-ready use.
func s336PathListMissing(root string, patterns []string, dirs []string) ([]string, error) {
	var missing []string
	for _, dir := range dirs {
		entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
		if err != nil {
			return nil, fmt.Errorf("read package dir %s: %w", dir, err)
		}
		goFiles := 0
		miss := false
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
				continue
			}
			goFiles++
			rel := dir + "/" + entry.Name()
			if _, ok := prready.FirstMatch(patterns, rel); !ok {
				miss = true
			}
		}
		if goFiles == 0 {
			return nil, fmt.Errorf("package dir %s has no .go files; refusing to pass", dir)
		}
		if miss {
			missing = append(missing, dir)
		}
	}
	sort.Strings(missing)
	return missing, nil
}

func s336PathListMissMessage(dir string) string {
	return fmt.Sprintf("%s misses package %s; add %q to on.push.paths", s336E2EWorkflow, dir, dir+"/**")
}

func TestS_336_E2EPathListCoversImportedPackages(t *testing.T) {
	root := repoRoot(t)
	patterns, err := prready.ParsePathFilter([]byte(readRepoFile(t, s336E2EWorkflow)))
	if err != nil {
		t.Fatalf("parse %s: %v", s336E2EWorkflow, err)
	}
	dirs, err := s336GoListPackageDirs(root)
	if err != nil {
		t.Fatalf("derive e2e package set: %v", err)
	}
	if err := s336ValidatePackageDirs(dirs); err != nil {
		t.Fatal(err)
	}
	missing, err := s336PathListMissing(root, patterns, dirs)
	if err != nil {
		t.Fatalf("check e2e path list: %v", err)
	}
	for _, dir := range missing {
		t.Error(s336PathListMissMessage(dir))
	}
	if len(missing) > 0 {
		t.Fatalf("e2e path list misses %d of %d imported package(s)", len(missing), len(dirs))
	}

	t.Run("removing a pattern names the package", func(t *testing.T) {
		const removedPattern = "internal/webauthn/**"
		parity := make([]string, 0, len(patterns)-1)
		removed := false
		for _, pattern := range patterns {
			if pattern == removedPattern {
				removed = true
				continue
			}
			parity = append(parity, pattern)
		}
		if !removed {
			t.Fatalf("%s has no %q pattern to remove", s336E2EWorkflow, removedPattern)
		}
		got, err := s336PathListMissing(root, parity, dirs)
		if err != nil {
			t.Fatalf("check e2e path list without %s: %v", removedPattern, err)
		}
		found := false
		for _, dir := range got {
			if dir != "internal/webauthn" && !strings.HasPrefix(dir, "internal/webauthn/") {
				t.Errorf("removing %s also reported %s", removedPattern, dir)
			}
			if dir == "internal/webauthn" {
				found = true
			}
		}
		if !found {
			t.Fatalf("removing %s reported missing %v, want internal/webauthn", removedPattern, got)
		}
		msg := s336PathListMissMessage("internal/webauthn")
		for _, want := range []string{"internal/webauthn", `"internal/webauthn/**"`} {
			if !strings.Contains(msg, want) {
				t.Errorf("missing-package message %q does not name %q", msg, want)
			}
		}
	})
}

func TestS_336_E2EPathListGuardFailsClosed(t *testing.T) {
	t.Run("parser rejects empty output", func(t *testing.T) {
		if _, err := s336ParseGoListPackageDirs(" \n"); err == nil {
			t.Fatal("parser accepted empty go list output")
		}
	})

	t.Run("parser rejects output without module packages", func(t *testing.T) {
		if _, err := s336ParseGoListPackageDirs("fmt\nunsafe\n"); err == nil {
			t.Fatal("parser accepted go list output with no module packages")
		}
	})

	t.Run("parser rejects malformed lines", func(t *testing.T) {
		for _, bad := range []string{
			s336ModulePath + "/internal/a extra",
			s336ModulePath + "/internal/a [not-a-test]",
			s336ModulePath + "/../outside",
		} {
			if _, err := s336ParseGoListPackageDirs(bad + "\n"); err == nil {
				t.Errorf("parser accepted malformed go list line %q", bad)
			}
		}
	})

	t.Run("parser keeps module packages and drops synthetic test lines", func(t *testing.T) {
		out := strings.Join([]string{
			"fmt",
			"unsafe",
			s336ModulePath + "/internal/b",
			s336ModulePath + "/internal/a",
			s336ModulePath + "/internal/a [" + s336ModulePath + "/internal/a.test]",
			s336ModulePath + "/internal/a.test",
			s336ModulePath + "/internal/a",
		}, "\n")
		got, err := s336ParseGoListPackageDirs(out)
		if err != nil {
			t.Fatalf("parser: %v", err)
		}
		want := []string{"internal/a", "internal/b"}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("parser dirs = %v, want %v", got, want)
		}
	})

	t.Run("validation rejects an implausibly small set", func(t *testing.T) {
		err := s336ValidatePackageDirs([]string{"e2e/stack"})
		if err == nil || !strings.Contains(err.Error(), "refusing to pass") {
			t.Fatalf("validation error = %v, want a refusal", err)
		}
	})

	t.Run("validation rejects a missing required package", func(t *testing.T) {
		dirs := make([]string, 0, s336GoListMinPackages+len(s336GoListRequiredPackages))
		for _, want := range s336GoListRequiredPackages {
			if want == "internal/store" {
				continue
			}
			dirs = append(dirs, want)
		}
		for len(dirs) < s336GoListMinPackages {
			dirs = append(dirs, fmt.Sprintf("internal/filler%02d", len(dirs)))
		}
		err := s336ValidatePackageDirs(dirs)
		if err == nil || !strings.Contains(err.Error(), "internal/store") {
			t.Fatalf("validation error = %v, want it to name internal/store", err)
		}
	})

	t.Run("missing package path", func(t *testing.T) {
		root := t.TempDir()
		s336WriteFile(t, root, "internal/newpkg/x.go", "package newpkg\n")
		missing, err := s336PathListMissing(root, []string{"internal/other/**"}, []string{"internal/newpkg"})
		if err != nil {
			t.Fatalf("check: %v", err)
		}
		if strings.Join(missing, ",") != "internal/newpkg" {
			t.Errorf("missing = %v, want [internal/newpkg]", missing)
		}
		missing, err = s336PathListMissing(root, []string{"internal/newpkg/**"}, []string{"internal/newpkg"})
		if err != nil {
			t.Fatalf("check with pattern: %v", err)
		}
		if len(missing) != 0 {
			t.Errorf("missing = %v, want none with internal/newpkg/**", missing)
		}
	})

	t.Run("package dir with no .go files or absent dir is an error", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "internal", "empty"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := s336PathListMissing(root, []string{"internal/empty/**"}, []string{"internal/empty"}); err == nil {
			t.Error("check accepted a package dir with no .go files")
		}
		if _, err := s336PathListMissing(root, []string{"internal/**"}, []string{"internal/missing"}); err == nil {
			t.Error("check accepted an absent package dir")
		}
	})
}

func s336WriteFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func s336FindUnrouteCalls(root string) ([]string, error) {
	dir := filepath.Join(root, "e2e", "web", "tests")
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	var problems []string
	files := 0
	err = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		for i, line := range strings.Split(string(data), "\n") {
			if s336UnrouteRe.MatchString(line) {
				problems = append(problems, fmt.Sprintf("%s:%d: use page.unrouteAll({ behavior: \"wait\" }) instead of page.unroute(...)", rel, i+1))
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if files == 0 {
		return nil, fmt.Errorf("no files under e2e/web/tests; refusing to pass")
	}
	return problems, nil
}

func TestS_336_NoUnrouteInBrowserSpecs(t *testing.T) {
	root := repoRoot(t)
	problems, err := s336FindUnrouteCalls(root)
	if err != nil {
		t.Fatalf("scan e2e/web/tests: %v", err)
	}
	for _, problem := range problems {
		t.Error(problem)
	}

	t.Run("fixture finds the call and ignores unrouteAll", func(t *testing.T) {
		dir := t.TempDir()
		s336WriteFile(t, dir, "e2e/web/tests/s999_fixture.spec.ts",
			"// first line\nawait page.unroute('**/api/**', handler);\nawait page.unrouteAll({ behavior: \"wait\" });\n")
		got, err := s336FindUnrouteCalls(dir)
		if err != nil {
			t.Fatalf("scan fixture: %v", err)
		}
		if len(got) != 1 {
			t.Fatalf("fixture findings = %v, want one", got)
		}
		for _, want := range []string{
			"e2e/web/tests/s999_fixture.spec.ts:2:",
			`use page.unrouteAll({ behavior: "wait" }) instead of page.unroute(...)`,
		} {
			if !strings.Contains(got[0], want) {
				t.Errorf("finding %q missing %q", got[0], want)
			}
		}
		if strings.Contains(got[0], ":3:") {
			t.Errorf("unrouteAll was flagged: %s", got[0])
		}
	})

	t.Run("missing or empty tests dir fails closed", func(t *testing.T) {
		if _, err := s336FindUnrouteCalls(t.TempDir()); err == nil {
			t.Error("scan accepted a tree without e2e/web/tests")
		}
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "e2e", "web", "tests"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := s336FindUnrouteCalls(dir); err == nil {
			t.Error("scan accepted an empty e2e/web/tests")
		}
	})
}

func TestS_336_ScopeStepIsolatesGoCaches(t *testing.T) {
	_, step, _ := scopeStep(t)
	script, ok := step["run"].(string)
	if !ok || strings.TrimSpace(script) == "" {
		t.Fatal("scope step has no run script")
	}
	want := `GOMODCACHE="$RUNNER_TEMP/gomod" GOCACHE="$RUNNER_TEMP/gocache" timeout 180 go run ./internal/tools/e2escope --repo "$GITHUB_WORKSPACE" --head "$PR_HEAD_SHA"`
	if !strings.Contains(script, want) {
		t.Errorf("scope script must isolate Go caches under $RUNNER_TEMP so the restored caches stay untouched; missing %q in:\n%s", want, script)
	}
	scopeEnv, ok := step["env"].(map[string]any)
	if !ok || len(scopeEnv) != 1 || scopeEnv["PR_HEAD_SHA"] != "${{ github.event.pull_request.head.sha }}" {
		t.Errorf("scope env = %v, want only PR_HEAD_SHA=${{ github.event.pull_request.head.sha }}", step["env"])
	}
}

func TestS_336_E2EWorkflowRestoresGoCacheOnly(t *testing.T) {
	doc, _ := e2eWorkflow(t)
	jobs := stringMap(t, doc["jobs"], "e2e.jobs")
	job := stringMap(t, jobs["e2e"], "e2e.jobs.e2e")
	stepsRaw, ok := job["steps"].([]any)
	if !ok || len(stepsRaw) == 0 {
		t.Fatalf("jobs.e2e.steps = %T, want a non-empty list", job["steps"])
	}
	restoreKey := ""
	for i, raw := range stepsRaw {
		step := stringMap(t, raw, fmt.Sprintf("jobs.e2e.steps[%d]", i))
		uses, _ := step["uses"].(string)
		action, _, _ := strings.Cut(uses, "@")
		if action == "actions/cache/save" {
			t.Errorf("e2e workflow step %d uses %s; e2e must restore the shared Go cache only because ci.yml saves it (#188)", i, uses)
			continue
		}
		if action != "actions/cache/restore" {
			continue
		}
		with := stringMap(t, step["with"], fmt.Sprintf("jobs.e2e.steps[%d].with", i))
		path, _ := with["path"].(string)
		if !strings.Contains(path, "go/pkg/mod") {
			continue
		}
		id, _ := step["id"].(string)
		if id != "go-cache" {
			t.Errorf("Go cache restore step id = %q, want go-cache", id)
		}
		restoreKey, _ = with["key"].(string)
	}
	if restoreKey == "" {
		t.Fatal("e2e workflow has no Go module and build cache restore")
	}

	_, ciSteps := ciCheckJob(t)
	saves := 0
	for i, step := range ciSteps {
		uses, _ := step["uses"].(string)
		if !strings.HasPrefix(uses, "actions/cache/save@") {
			continue
		}
		with := stringMap(t, step["with"], fmt.Sprintf("jobs.check.steps[%d].with", i))
		path, _ := with["path"].(string)
		if !strings.Contains(path, "go/pkg/mod") {
			continue
		}
		saves++
		if key, _ := with["key"].(string); key != restoreKey {
			t.Errorf("ci.yml Go cache save key = %q, want the e2e restore key %q", key, restoreKey)
		}
	}
	if saves != 1 {
		t.Errorf("ci.yml Go cache save steps = %d, want exactly one saving the shared key", saves)
	}
}
