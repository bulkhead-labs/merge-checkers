package repotest

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestS_275_5_ScriptedModelIsDevOnly(t *testing.T) {
	const module = "github.com/bulkhead-labs/merge-checkers/"
	fakemodelImport := module + "internal/models/fakemodel"
	root := repoRoot(t)

	fset := token.NewFileSet()
	var importers []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".mc", "bin", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/models/fakemodel/") {
			return nil
		}
		file, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if perr != nil {
			t.Fatalf("parse %s: %v", rel, perr)
		}
		for _, spec := range file.Imports {
			if strings.Trim(spec.Path.Value, `"`) == fakemodelImport {
				importers = append(importers, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	if len(importers) != 1 || importers[0] != "cmd/mc/dev_model.go" {
		t.Errorf("non-test importers of internal/models/fakemodel = %v, want only cmd/mc/dev_model.go", importers)
	}

	// The dev fake model config stays off every other command: internal/play
	// and internal/demo non-test code never import it, and the scripted match
	// is not selected by any environment variable.
	for _, rel := range []string{"internal/play", "internal/demo", "cmd/mc/play.go"} {
		full := filepath.Join(root, rel)
		info, err := os.Stat(full)
		if err != nil {
			t.Fatalf("stat %s: %v", rel, err)
		}
		if !info.IsDir() {
			data, err := os.ReadFile(full)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "internal/models/fakemodel") {
				t.Errorf("%s imports fakemodel", rel)
			}
			continue
		}
		entries, err := os.ReadDir(full)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, filepath.Join(full, entry.Name()), nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, spec := range file.Imports {
				if strings.Trim(spec.Path.Value, `"`) == fakemodelImport {
					t.Errorf("%s/%s imports fakemodel", rel, entry.Name())
				}
			}
		}
	}

	// The match option exists in the fake model script only; the production
	// signer, engine and worker non-test code do not gain a scripted model.
	for _, rel := range []string{"internal/signer", "internal/engine", "internal/checks/modelcheck", "internal/flow"} {
		full := filepath.Join(root, rel)
		entries, err := os.ReadDir(full)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		for _, entry := range entries {
			if entry.Name() == "checkrun" && entry.IsDir() {
				sub, err := os.ReadDir(filepath.Join(full, entry.Name()))
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range sub {
					if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
						continue
					}
					data, err := os.ReadFile(filepath.Join(full, entry.Name(), e.Name()))
					if err != nil {
						t.Fatal(err)
					}
					if strings.Contains(string(data), "fakemodel") {
						t.Errorf("%s/%s/%s references fakemodel", rel, entry.Name(), e.Name())
					}
				}
				continue
			}
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(full, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "fakemodel") {
				t.Errorf("%s/%s references fakemodel", rel, entry.Name())
			}
		}
	}
}
