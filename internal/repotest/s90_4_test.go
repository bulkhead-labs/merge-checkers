package repotest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestS_90_4_SecretsAndGraphIsolation(t *testing.T) {
	root := repoRoot(t)
	module := "github.com/bulkhead-labs/merge-checkers/"
	fset := token.NewFileSet()

	// checkrun must not link SOPS, GitHub, signer or ingest code and must not
	// read environment variables.
	checkrunForbidden := []string{
		module + "internal/secrets",
		module + "internal/github",
		module + "internal/signer",
		module + "internal/ingest",
		"github.com/getsops/",
	}
	err := filepath.WalkDir(filepath.Join(root, "internal", "flow", "checkrun"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			for _, bad := range checkrunForbidden {
				if imp == bad || strings.HasPrefix(imp, bad) {
					t.Errorf("%s imports forbidden package %s", path, imp)
				}
			}
			if imp == "net/http" {
				t.Errorf("%s imports net/http; checkrun must not call providers directly", path)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok || ident.Name != "os" {
				return true
			}
			switch sel.Sel.Name {
			case "Getenv", "LookupEnv", "Environ", "ExpandEnv":
				t.Errorf("%s calls os.%s", path, sel.Sel.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk checkrun: %v", err)
	}

	// internal/llmcheck is pure: no DB, HTTP, secrets, engine or models.
	llmForbidden := []string{
		module + "internal/store",
		module + "internal/events",
		module + "internal/flow",
		module + "internal/secrets",
		module + "internal/models",
		module + "internal/engine",
		module + "internal/github",
		"net/http",
		"net/url",
	}
	err = filepath.WalkDir(filepath.Join(root, "internal", "llmcheck"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			for _, bad := range llmForbidden {
				if imp == bad || strings.HasPrefix(imp, bad+"/") {
					t.Errorf("%s imports forbidden package %s", path, imp)
				}
			}
			if imp == "os" {
				t.Errorf("%s imports os; llmcheck must be pure", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk llmcheck: %v", err)
	}

	// Signer, serve, engine and ingest production files must never import
	// internal/models or internal/checks/modelcheck.
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ".mc" || name == "bin" || name == "node_modules" || name == "testdata" || name == "web" || name == "e2e" || name == "evals" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		forbidden := strings.HasPrefix(rel, "internal/engine/") ||
			strings.HasPrefix(rel, "internal/signer/") ||
			strings.HasPrefix(rel, "internal/ingest/") ||
			strings.HasPrefix(rel, "cmd/mc/serve")
		if !forbidden {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if imp == module+"internal/models" || strings.HasPrefix(imp, module+"internal/models/") ||
				imp == module+"internal/checks/modelcheck" || imp == module+"internal/llmcheck" {
				t.Errorf("%s imports %s; signer/serve/engine/ingest must never link model check code", rel, imp)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk isolation: %v", err)
	}
}
