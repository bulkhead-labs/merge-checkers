package engine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

var purityImports = map[string]bool{
	"crypto/sha256": true,
	"encoding/hex":  true,
	"encoding/json": true,
	"errors":        true,
	"fmt":           true,
	"regexp":        true,
	"slices":        true,
	"sort":          true,
	"strconv":       true,
	"strings":       true,
	"unicode/utf8":  true,
	"github.com/bulkhead-labs/merge-checkers/internal/jcs": true,
}

func TestS_11_5_NoIO(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatalf("parse package: %v", err)
	}
	files, ok := pkgs["engine"]
	if !ok {
		t.Fatalf("package engine not found; packages: %v", pkgs)
	}
	parsed := 0
	for filename, file := range files.Files {
		if strings.HasSuffix(filename, "_test.go") {
			continue
		}
		parsed++
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Errorf("%s: bad import path %s", filename, imp.Path.Value)
				continue
			}
			if !purityImports[path] {
				t.Errorf("%s: forbidden import %q", filename, path)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if _, isGo := n.(*ast.GoStmt); isGo {
				t.Errorf("%s: go statement is forbidden in the engine", filename)
			}
			return true
		})
		for _, decl := range file.Decls {
			fn, isFunc := decl.(*ast.FuncDecl)
			if isFunc && fn.Name.Name == "init" {
				t.Errorf("%s: init function is forbidden in the engine", filename)
			}
			gen, isGen := decl.(*ast.GenDecl)
			if !isGen || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				vs, isVS := spec.(*ast.ValueSpec)
				if !isVS {
					continue
				}
				if len(vs.Values) != len(vs.Names) {
					t.Errorf("%s: package-level var %v has no allowed initializer", filename, vs.Names)
					continue
				}
				for _, val := range vs.Values {
					if !allowedVarValue(val) {
						t.Errorf("%s: package-level var must be a compiled regexp or error sentinel", filename)
					}
				}
			}
		}
	}
	if parsed == 0 {
		t.Fatal("no non-test Go files parsed")
	}
}

func allowedVarValue(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return (ident.Name == "regexp" && sel.Sel.Name == "MustCompile") ||
		(ident.Name == "errors" && sel.Sel.Name == "New")
}
