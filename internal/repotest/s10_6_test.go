package repotest

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestS_10_6_DatabasePackagesUsePgtest(t *testing.T) {
	const pgtestImport = "github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	for _, rel := range []string{
		filepath.Join("internal", "events"),
		filepath.Join("internal", "store"),
		filepath.Join("internal", "audit"),
	} {
		dir := filepath.Join(repoRoot(t), rel)
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		found := false
		fset := token.NewFileSet()
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
				continue
			}
			file, err := parser.ParseFile(fset, filepath.Join(dir, entry.Name()), nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s/%s: %v", rel, entry.Name(), err)
			}
			for _, spec := range file.Imports {
				imported, err := strconv.Unquote(spec.Path.Value)
				if err == nil && imported == pgtestImport {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("package %s does not import pgtest", rel)
		}
	}
}

func TestS_10_6_CheckFailsOnSkips(t *testing.T) {
	makefile := readRepoFile(t, "Makefile")
	testRecipe := targetRecipe(t, makefile, "test")
	if !strings.Contains(testRecipe, "go test -json") {
		t.Error("Makefile test target does not run go test -json")
	}
	if !strings.Contains(testRecipe, "./internal/tools/noskip") {
		t.Error("Makefile test target does not pipe through internal/tools/noskip")
	}
	var checkLine string
	for _, line := range strings.Split(makefile, "\n") {
		if strings.HasPrefix(line, "check:") {
			checkLine = line
			break
		}
	}
	if checkLine == "" {
		t.Fatal("Makefile has no check target")
	}
	for _, want := range []string{"fmt-check", "vet", "openapi", "sqlc-check", "test"} {
		if !strings.Contains(checkLine, want) {
			t.Errorf("Makefile check prerequisites %q missing %q", checkLine, want)
		}
	}
	sqlcRecipe := targetRecipe(t, makefile, "sqlc-check")
	if !strings.Contains(sqlcRecipe, "sqlc@v1.31.1") || !strings.Contains(sqlcRecipe, "diff") {
		t.Errorf("Makefile sqlc-check recipe = %q, want pinned sqlc diff", sqlcRecipe)
	}
}
