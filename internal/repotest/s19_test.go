package repotest

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func readPath(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func readDirNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	return names, nil
}

func TestS_19_1_PinsAndNoDaemonizingPostgresLibrary(t *testing.T) {
	pins := readRepoFile(t, "internal/pgcluster/pins.go")
	hashes := regexp.MustCompile(`[0-9a-f]{64}`).FindAllString(pins, -1)
	if len(hashes) < 2 {
		t.Errorf("pins.go has %d sha256 pins, want at least one for each supported arch", len(hashes))
	}
	for _, want := range []string{`"18.7.0"`, `"amd64"`, `"arm64"`, `arm64v8`} {
		if !strings.Contains(pins, want) {
			t.Errorf("internal/pgcluster/pins.go missing %q", want)
		}
	}
	gomod := readRepoFile(t, "go.mod")
	for _, forbidden := range []string{"embedded-postgres", "zonky"} {
		if strings.Contains(gomod, forbidden) {
			t.Errorf("go.mod depends on %q; the harness extracts pinned binaries itself", forbidden)
		}
	}
	cluster := readRepoFile(t, "internal/pgcluster/cluster.go")
	if strings.Contains(cluster, "pg_ctl") {
		t.Error("internal/pgcluster/cluster.go runs pg_ctl; the runner launches postgres directly")
	}
}

func TestS_19_2_PackagesUsingPgtestHaveMainAndNoSkips(t *testing.T) {
	root := repoRoot(t)
	const importPath = "github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	packages := map[string]bool{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			name := entry.Name()
			if name == ".git" || name == ".mc" || name == "bin" || name == "testdata" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err == nil && imported == importPath {
				packages[filepath.Dir(path)] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	if len(packages) == 0 {
		t.Fatal("no package imports pgtest; the contract check would be vacuous")
	}
	testMain := regexp.MustCompile(`func\s+TestMain\s*\(\s*m\s+\*testing\.M\s*\)`)
	skipCall := regexp.MustCompile(`\.Skipf?\s*\(`)
	for dir := range packages {
		entries, err := readDirNames(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		foundMain := false
		for _, name := range entries {
			if !strings.HasSuffix(name, "_test.go") {
				continue
			}
			data, err := readPath(filepath.Join(dir, name))
			if err != nil {
				t.Fatalf("read %s: %v", filepath.Join(dir, name), err)
			}
			text := string(data)
			if testMain.MatchString(text) && strings.Contains(text, "pgtest.Main(") {
				foundMain = true
			}
			if skipCall.MatchString(text) {
				t.Errorf("%s calls Skip; pgtest tests must not skip for a missing database", filepath.Join(dir, name))
			}
		}
		if !foundMain {
			t.Errorf("package %s imports pgtest but has no TestMain calling pgtest.Main", dir)
		}
	}
}

func TestS_19_3_GitignoreHasTaskState(t *testing.T) {
	var found bool
	for _, line := range strings.Split(readRepoFile(t, ".gitignore"), "\n") {
		if strings.TrimSpace(line) == "/.mc/" {
			found = true
		}
	}
	if !found {
		t.Error(".gitignore does not ignore /.mc/")
	}
}

func TestS_19_5_RaceIsCIOnlyAndWired(t *testing.T) {
	makefile := readRepoFile(t, "Makefile")
	race := targetRecipe(t, makefile, "race")
	if !strings.Contains(race, "CGO_ENABLED=1") {
		t.Error("Makefile race target does not set CGO_ENABLED=1")
	}
	if !strings.Contains(race, "go test -race") {
		t.Error("Makefile race target does not run go test -race")
	}
	if !strings.Contains(strings.ToLower(race), "ci-only") {
		t.Error("Makefile race target does not explain that race is CI-only without a C compiler")
	}

	var workflow any
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github/workflows/ci.yml")), &workflow); err != nil {
		t.Fatalf("parse ci.yml: %v", err)
	}
	doc := stringMap(t, workflow, "workflow")
	job := stringMap(t, stringMap(t, doc["jobs"], "jobs")["check"], "jobs.check")
	steps, ok := job["steps"].([]any)
	if !ok {
		t.Fatal("jobs.check.steps is not a list")
	}
	foundRace := false
	for _, raw := range steps {
		step := stringMap(t, raw, "jobs.check.steps")
		if run, ok := step["run"].(string); ok && strings.TrimSpace(run) == "make race" {
			foundRace = true
		}
	}
	if !foundRace {
		t.Error("ci.yml has no step running make race")
	}
	agents := readRepoFile(t, "AGENTS.md")
	lowerAgents := strings.ToLower(agents)
	if !strings.Contains(agents, "make race") || !strings.Contains(lowerAgents, "ci-only") {
		t.Error("AGENTS.md does not say make race is CI-only")
	}
}

func TestS_19_6_DocsAndCICache(t *testing.T) {
	var workflow any
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github/workflows/ci.yml")), &workflow); err != nil {
		t.Fatalf("parse ci.yml: %v", err)
	}
	doc := stringMap(t, workflow, "workflow")
	job := stringMap(t, stringMap(t, doc["jobs"], "jobs")["check"], "jobs.check")
	steps, ok := job["steps"].([]any)
	if !ok {
		t.Fatal("jobs.check.steps is not a list")
	}
	pinnedCache := regexp.MustCompile(`^actions/cache@[0-9a-f]{40}$`)
	foundCache := false
	cacheIndex, checkIndex := -1, -1
	for i, raw := range steps {
		step := stringMap(t, raw, "jobs.check.steps")
		if uses, ok := step["uses"].(string); ok && strings.HasPrefix(uses, "actions/cache") {
			if !pinnedCache.MatchString(uses) {
				t.Errorf("actions/cache uses %q, want a 40-hex SHA pin", uses)
			}
			with := stringMap(t, step["with"], "jobs.check.steps.with")
			if path, _ := with["path"].(string); path != "~/.cache/mc/postgres" {
				t.Errorf("actions/cache path = %v, want ~/.cache/mc/postgres", with["path"])
			}
			wantKey := "mc-pg-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('internal/pgcluster/pins.go') }}"
			if key, _ := with["key"].(string); key != wantKey {
				t.Errorf("actions/cache key = %v, want %s", with["key"], wantKey)
			}
			foundCache = true
			cacheIndex = i
		}
		if run, ok := step["run"].(string); ok && strings.TrimSpace(run) == "make check" {
			checkIndex = i
		}
	}
	if !foundCache {
		t.Error("ci.yml has no actions/cache step for the Postgres download cache")
	}
	if cacheIndex >= 0 && checkIndex >= 0 && cacheIndex > checkIndex {
		t.Errorf("actions/cache step (%d) must come before make check (%d)", cacheIndex, checkIndex)
	}

	for _, doc := range []struct {
		name string
		want []string
	}{
		{"AGENTS.md", []string{"pgtest", ".mc/", "~/.cache/mc/postgres"}},
		{"README.md", []string{"pgtest", ".mc/", "~/.cache/mc/postgres"}},
		{"docs/technical-design.md", []string{"pgtest", ".mc/", "### Test Postgres", "~/.cache/mc/postgres"}},
	} {
		text := readRepoFile(t, doc.name)
		for _, want := range doc.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s does not mention %q", doc.name, want)
			}
		}
	}
}

func targetRecipe(t *testing.T, makefile, target string) string {
	t.Helper()
	lines := strings.Split(makefile, "\n")
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(line, target+":") {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("Makefile has no %s target", target)
	}
	var b strings.Builder
	for i := start + 1; i < len(lines); i++ {
		line := lines[i]
		if line == "" || strings.HasPrefix(line, "\t") {
			b.WriteString(line)
			b.WriteString("\n")
			continue
		}
		break
	}
	return b.String()
}
