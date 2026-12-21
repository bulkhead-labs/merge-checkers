package repotest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestS_71_5_EvalDocsAndIsolation(t *testing.T) {
	root := repoRoot(t)

	// Docs and status/changelog updates required by #71 PR 1.
	spec := readRepoFile(t, filepath.Join("docs", "spec", "eval-report.md"))
	for _, want := range []string{
		"case.json", "eval-config-v1", "verdict-v1", "eval-report-v1",
		"fixture", "exit", "seeded", "replay-repos-v1", "replay-set-v1",
		"eval-baseline-v1", "baseline", "comparison", "budgets",
		"scripts/eval-replay-fetch.sh",
	} {
		if !strings.Contains(spec, want) {
			t.Errorf("docs/spec/eval-report.md missing %q", want)
		}
	}
	evalsReadme := readRepoFile(t, filepath.Join("evals", "README.md"))
	for _, want := range []string{
		"Add a seeded case", "fixtures", "Data and privacy rules",
		"no real secrets", "public open-source", "without its consent",
		"Replay: public open-source repos", "eval-replay-fetch.sh",
		"Baselines, budgets and tuning",
	} {
		if !strings.Contains(evalsReadme, want) {
			t.Errorf("evals/README.md missing %q", want)
		}
	}
	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"## Evals", "| [Evals](#evals) | In progress |", "#71",
		"M3 foundation from #71", "Live eval scheduling and artifacts",
		"Fixture refresh workflow", "internal/eval/",
		"Replay, baselines and regressions (PR 2)",
		"eval-replay-fetch.sh", "eval-baseline-v1",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	if !strings.Contains(readRepoFile(t, "README.md"), "mc eval --set seeded") {
		t.Error("README.md does not mention mc eval --set seeded")
	}

	// internal/eval must be read-only and offline: no runtime packages, no
	// network/exec, no environment/secret lookups.
	const module = "github.com/bulkhead-labs/merge-checkers/"
	forbiddenModuleImports := []string{
		module + "internal/api",
		module + "internal/store",
		module + "internal/events",
		module + "internal/flow",
		module + "internal/queue",
		module + "internal/ingest",
		module + "internal/signer",
		module + "internal/demo",
		module + "internal/devstack",
		module + "internal/enroll",
		module + "internal/keys",
		module + "internal/secrets",
		module + "internal/github",
		module + "internal/ghfake",
		module + "internal/tokenadmin",
		module + "internal/webui",
		module + "cmd/mc",
	}
	forbiddenStdImports := map[string]bool{
		"net": true, "net/http": true, "net/url": true, "net/rpc": true,
		"database/sql": true, "plugin": true,
	}
	evalDir := filepath.Join(root, "internal", "eval")
	evalFiles := 0
	fset := token.NewFileSet()
	err := filepath.WalkDir(evalDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		evalFiles++
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			for _, bad := range forbiddenModuleImports {
				if imp == bad || strings.HasPrefix(imp, bad+"/") {
					t.Errorf("%s imports runtime package %s", path, imp)
				}
			}
			if forbiddenStdImports[imp] {
				t.Errorf("%s imports forbidden package %s", path, imp)
			}
			// The local git-mirror replay reader is the only subprocess seam
			// in eval; all other eval files stay pure local file/code.
			if imp == "os/exec" && filepath.Base(path) != "gitmirror.go" {
				t.Errorf("%s imports os/exec; only gitmirror.go may run local git", path)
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
				t.Errorf("%s calls os.%s; eval must not read environment/secrets", path, sel.Sel.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/eval: %v", err)
	}
	if evalFiles == 0 {
		t.Fatal("no non-test Go files in internal/eval")
	}

	// No production package or role file imports internal/eval except the
	// mc eval CLI file itself.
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
		if strings.HasPrefix(rel, "internal/eval/") {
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
			if imp == module+"internal/eval" {
				if rel != "cmd/mc/eval.go" {
					t.Errorf("%s imports internal/eval; only cmd/mc/eval.go may link the eval core", rel)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo imports: %v", err)
	}

	// Role files specifically must not call or import eval.
	for _, rel := range []string{
		filepath.Join("cmd", "mc", "serve.go"),
		filepath.Join("cmd", "mc", "serve_ingest.go"),
		filepath.Join("cmd", "mc", "worker.go"),
		filepath.Join("cmd", "mc", "signer.go"),
	} {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		text := string(data)
		if strings.Contains(text, "internal/eval") || strings.Contains(text, "runEval") {
			t.Errorf("%s references eval", rel)
		}
	}
}
