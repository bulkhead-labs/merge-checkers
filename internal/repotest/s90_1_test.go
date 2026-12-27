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

func TestS_90_1_ModelsDocsAndIsolation(t *testing.T) {
	root := repoRoot(t)

	spec := readRepoFile(t, filepath.Join("docs", "spec", "model-checks.md"))
	for _, want := range []string{
		"model-profile-v1", "fakemodel-script-v1", "mc models probe",
		"openai-compatible", "anthropic", "output_config.format",
		"server-side-fallback-2026-07-01", "KeySource", "Secret",
		"link-local", "metadata", "TLS 1.2", "no redirects", "Proxy: nil",
		"1 MiB", "auth_failed", "provider_fault", "model_timeout",
		"usage_missing", "response_too_large", "input_too_large",
		"model_key_unavailable", "model_config_invalid", "refusal",
		"invalid_output", "x-api-key", "Authorization", "1.61.0",
	} {
		if !strings.Contains(spec, want) {
			t.Errorf("docs/spec/model-checks.md missing %q", want)
		}
	}
	index := readDesign(t, "README.md")
	for _, want := range []string{"| [Model providers](models.md) | Done |"} {
		if !strings.Contains(index, want) {
			t.Errorf("docs/design/README.md missing %q", want)
		}
	}
	modelsDoc := readDesign(t, "models.md")
	for _, want := range []string{
		"fakemodel-script-v1",
		"Anthropic",
	} {
		if !strings.Contains(modelsDoc, want) {
			t.Errorf("docs/design/models.md missing %q", want)
		}
	}
	if !strings.Contains(modelsDoc, "`Complete`") && !strings.Contains(modelsDoc, "Adapter.Complete") {
		t.Error("docs/design/models.md missing Complete adapter description")
	}
	if !strings.Contains(readDesign(t, "flow.md"), "docs/spec/model-checks.md") {
		t.Error("docs/design/flow.md missing the model-checks spec pointer")
	}
	evalsReadme := readRepoFile(t, filepath.Join("evals", "README.md"))
	for _, want := range []string{
		"Capability probe: `mc models probe`", "docs/spec/model-checks.md",
		"model-profile-v1", "--secrets-dir", "--age-identity-file",
		"no `--api-key`", "exits 2", "exits 1", "atomically",
	} {
		if !strings.Contains(evalsReadme, want) {
			t.Errorf("evals/README.md missing %q", want)
		}
	}
	evalReport := readRepoFile(t, filepath.Join("docs", "spec", "eval-report.md"))
	if !strings.Contains(evalReport, "Model findings and messages are included unmodified") {
		t.Error("docs/spec/eval-report.md delimiter-tag wording was not qualified (#94)")
	}
	stale, err := os.ReadFile(filepath.Join(root, "internal", "eval", "s71_3_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stale), "openai-compatible not implemented") {
		t.Error("internal/eval/s71_3_test.go still has the stale openai-compatible not implemented label (#94)")
	}
	goMod := readRepoFile(t, "go.mod")
	if !strings.Contains(goMod, "github.com/anthropics/anthropic-sdk-go v1.61.0") {
		t.Error("go.mod does not pin github.com/anthropics/anthropic-sdk-go v1.61.0")
	}
	if !strings.Contains(readRepoFile(t, "README.md"), "mc models probe") {
		t.Error("README.md does not mention mc models probe")
	}

	module := "github.com/bulkhead-labs/merge-checkers/"
	fset := token.NewFileSet()
	// Production roles that must never link the model seam.
	forbiddenRoleFiles := map[string]bool{
		"cmd/mc/serve.go":        true,
		"cmd/mc/serve_ingest.go": true,
		"cmd/mc/signer.go":       true,
	}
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
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		isEngine := strings.HasPrefix(rel, "internal/engine/") || strings.HasPrefix(rel, "internal/signer/") || strings.HasPrefix(rel, "internal/ingest/")
		if forbiddenRoleFiles[rel] || isEngine {
			for _, spec := range file.Imports {
				imp, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return err
				}
				if imp == module+"internal/models" || strings.HasPrefix(imp, module+"internal/models/") {
					t.Errorf("%s imports %s; signer/serve/engine/ingest must never link models", rel, imp)
				}
			}
		}
		// internal/models non-test files must not read environment variables
		// (s71_5 covers imports; this also covers the fakemodel/strictjson subtrees).
		if strings.HasPrefix(rel, "internal/models/") {
			full, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(full, func(n ast.Node) bool {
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
					t.Errorf("%s calls os.%s; internal/models must not read environment", rel, sel.Sel.Name)
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo imports: %v", err)
	}
}
