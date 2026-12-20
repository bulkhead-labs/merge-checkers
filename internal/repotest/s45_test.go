package repotest

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestS_45_5_DemoProductPathsOnly(t *testing.T) {
	const module = "github.com/bulkhead-labs/merge-checkers/"
	root := repoRoot(t)

	// cmd/mc still never links test helpers or e2e.
	deps := strings.Fields(goList(t, "list", "-deps", "-f", "{{.ImportPath}}", "./cmd/mc"))
	for _, dep := range deps {
		switch {
		case dep == module+"internal/api/apitest":
			t.Errorf("./cmd/mc links apitest")
		case dep == module+"internal/devstack/devstacktest":
			t.Errorf("./cmd/mc links devstacktest")
		case dep == module+"e2e" || strings.HasPrefix(dep, module+"e2e/"):
			t.Errorf("./cmd/mc links %s", dep)
		}
	}

	// internal/demo's non-test imports exclude test helpers, SOPS and ghfake.
	raw := goList(t, "list", "-json", "./internal/demo")
	var pkg listedPackage
	if err := json.Unmarshal([]byte(raw), &pkg); err != nil {
		t.Fatalf("decode go list ./internal/demo: %v", err)
	}
	forbidden := map[string]bool{
		module + "internal/api/apitest":           true,
		module + "internal/devstack/devstacktest": true,
		module + "testing":                        true,
		module + "internal/secrets/sopsage":       true,
		module + "internal/ghfake":                true,
		module + "internal/ghfake/ghfaketest":     true,
		module + "internal/tokenadmin":            true,
		module + "internal/devstack":              true,
	}
	for _, imp := range pkg.Imports {
		if forbidden[imp] {
			t.Errorf("internal/demo non-test import %s is not allowed", imp)
		}
	}

	// The mc demo flag set is exactly {keep, name}: no skip/fast/insecure flag.
	demoSrc := readRepoFile(t, "cmd/mc/demo.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filepath.Join(root, "cmd/mc/demo.go"), demoSrc, 0)
	if err != nil {
		t.Fatalf("parse cmd/mc/demo.go: %v", err)
	}
	flags := map[string]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "Bool", "String", "BoolVar", "StringVar", "Int", "IntVar", "Int64", "Int64Var", "Uint", "UintVar", "Float64", "Float64Var", "Duration", "DurationVar":
			if len(call.Args) == 0 {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			name, err := strconv.Unquote(lit.Value)
			if err == nil {
				flags[name] = true
			}
		}
		return true
	})
	if len(flags) != 2 || !flags["keep"] || !flags["name"] {
		t.Errorf("mc demo flags = %v, want exactly keep and name", flags)
	}

	// Every S-45-n acceptance scenario has a test with its id.
	wanted := []string{"S_45_1", "S_45_2", "S_45_3", "S_45_4", "S_45_5"}
	found := map[string]bool{}
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".mc", "bin", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(data)
		for _, id := range wanted {
			re := regexp.MustCompile(`func Test` + id + `_`)
			if re.MatchString(text) {
				found[id] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	for _, id := range wanted {
		if !found[id] {
			t.Errorf("no test named Test%s_* exists", id)
		}
	}
}
