package repotest

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestS_15_6_GoGithubBoundaryAndScenarios(t *testing.T) {
	root := repoRoot(t)

	// The ingest and blob packages must not import go-github.
	for _, rel := range []string{"internal/ingest", "internal/blob"} {
		dir := filepath.Join(root, rel)
		err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, spec := range file.Imports {
				imported, err := strconv.Unquote(spec.Path.Value)
				if err == nil && strings.HasPrefix(imported, "github.com/google/go-github") {
					t.Errorf("%s imports go-github", path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", rel, err)
		}
	}

	// go-github clients are created only by internal/github (and test/ghfake
	// helpers).
	newClientRe := regexp.MustCompile(`\b(?:gogithub|github)\.NewClient\(`)
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			name := info.Name()
			if name == ".git" || name == ".mc" || name == "bin" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !newClientRe.Match(data) {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		slash := filepath.ToSlash(rel)
		if strings.HasPrefix(slash, "internal/github/") ||
			strings.HasPrefix(slash, "internal/ghfake/ghfaketest/") ||
			strings.HasSuffix(slash, "_test.go") {
			return nil
		}
		t.Errorf("go-github NewClient appears in %s, outside internal/github and test helpers", slash)
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}

	// Every S-15-n acceptance scenario has a test with its id.
	scenarioRe := regexp.MustCompile(`func (TestS_15_([1-6])_)`)
	seen := map[string]bool{}
	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			name := info.Name()
			if name == ".git" || name == ".mc" || name == "bin" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range scenarioRe.FindAllStringSubmatch(string(data), -1) {
			seen[m[2]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk tests: %v", err)
	}
	for _, n := range []string{"1", "2", "3", "4", "5", "6"} {
		if !seen[n] {
			t.Errorf("no test carries scenario id S-15-%s", n)
		}
	}

	// make check still runs tests through noskip.
	makefile := readRepoFile(t, "Makefile")
	testRecipe := targetRecipe(t, makefile, "test")
	if !strings.Contains(testRecipe, "./internal/tools/noskip") {
		t.Error("make test does not fail on skipped tests")
	}
}
