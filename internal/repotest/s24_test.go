package repotest

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestS_24_4_DevstackOnlyFromCmdMcAndSettingsHasNoSecrets(t *testing.T) {
	const module = "github.com/bulkhead-labs/merge-checkers/"
	const devstackPkg = module + "internal/devstack"

	raw := goList(t, "list", "-json", "./...")
	dec := json.NewDecoder(strings.NewReader(raw))
	var packages []listedPackage
	for dec.More() {
		var p listedPackage
		if err := dec.Decode(&p); err != nil {
			t.Fatalf("decode go list: %v", err)
		}
		packages = append(packages, p)
	}
	if len(packages) == 0 {
		t.Fatal("go list returned no packages")
	}
	cmdImportsDevstack := false
	for _, p := range packages {
		for _, imp := range p.Imports {
			if imp != devstackPkg {
				continue
			}
			if p.ImportPath == module+"cmd/mc" {
				cmdImportsDevstack = true
				continue
			}
			if strings.HasPrefix(p.ImportPath, devstackPkg+"/") {
				continue
			}
			t.Errorf("%s imports internal/devstack; only cmd/mc and devstack subpackages may", p.ImportPath)
		}
	}
	if !cmdImportsDevstack {
		t.Error("cmd/mc does not import internal/devstack")
	}

	// No source file reads an MC_DEV* variable or branches on a dev-mode
	// switch.
	root := repoRoot(t)
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			name := entry.Name()
			if name == ".git" || name == ".mc" || name == "bin" || name == "node_modules" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		data, err := readPath(path)
		if err != nil {
			return err
		}
		text := string(data)
		for _, forbidden := range []string{"MC_DEV", "MC_DEV_"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("%s mentions %q; roles use settings, not dev-mode switches", path, forbidden)
			}
		}
		file, err := parser.ParseFile(fset, path, data, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if ident, ok := n.(*ast.Ident); ok {
				switch ident.Name {
				case "devMode", "isDevMode", "DevMode":
					t.Errorf("%s uses dev-mode identifier %q", path, ident.Name)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}

	// internal/settings has only non-secret string fields.
	settingsPath := filepath.Join(root, "internal", "settings", "settings.go")
	file, err := parser.ParseFile(fset, settingsPath, nil, 0)
	if err != nil {
		t.Fatalf("parse settings.go: %v", err)
	}
	wantFields := map[string]bool{
		"DatabaseURL":     true,
		"ListenAddr":      true,
		"GitHubAPIURL":    true,
		"GitHubWebURL":    true,
		"SignerURL":       true,
		"SecretsDir":      true,
		"AgeIdentityFile": true,
		"GitHubAppID":     true,
		"MDS3Metadata":    true,
	}
	foundStruct := false
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name.Name != "Settings" {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				continue
			}
			foundStruct = true
			if len(st.Fields.List) != len(wantFields) {
				t.Errorf("Settings has %d fields, want %d", len(st.Fields.List), len(wantFields))
			}
			for _, field := range st.Fields.List {
				if len(field.Names) == 0 {
					t.Errorf("Settings has an embedded field")
					continue
				}
				ident, ok := field.Type.(*ast.Ident)
				if !ok || ident.Name != "string" {
					t.Errorf("Settings field %s type is not string", field.Names[0].Name)
				}
				if !wantFields[field.Names[0].Name] {
					t.Errorf("Settings has unexpected field %q", field.Names[0].Name)
				}
				lower := strings.ToLower(field.Names[0].Name)
				for _, bad := range []string{"token", "password", "privatekey", "private_key", "secretkey"} {
					if strings.Contains(lower, bad) {
						t.Errorf("Settings field %q looks secret-valued", field.Names[0].Name)
					}
				}
			}
		}
	}
	if !foundStruct {
		t.Fatal("did not find Settings struct in internal/settings/settings.go")
	}
}

func TestS_24_6_DocsDescribeDevStack(t *testing.T) {
	agents := readRepoFile(t, "AGENTS.md")
	readme := readRepoFile(t, "README.md")
	design := readDesign(t, "local-stack.md")

	for _, doc := range []struct {
		name string
		text string
		want []string
	}{
		{"AGENTS.md", agents, []string{"mc dev", "stack.json", "mc dev stop", "never assume a port"}},
		{"README.md", readme, []string{"mc dev", "stack.json", "mc dev stop"}},
		{"docs/design/local-stack.md", design, []string{"### `mc dev`", "stack.json", "stack.lock", "PSS"}},
	} {
		for _, want := range doc.want {
			if !strings.Contains(doc.text, want) {
				t.Errorf("%s does not mention %q", doc.name, want)
			}
		}
	}
	if strings.Contains(allDesign(t), "The parallel-stack check:") {
		t.Error("docs/design/local-stack.md still lists the parallel-stack check as an open item")
	}
}
