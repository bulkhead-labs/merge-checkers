package repotest

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

type listedPackage struct {
	ImportPath   string
	Imports      []string
	TestImports  []string
	XTestImports []string
}

func goList(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Dir = repoRoot(t)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go %v: %v\n%s", args, err, stderr.String())
	}
	return stdout.String()
}

func TestS_20_4_SopsIsolated(t *testing.T) {
	const module = "github.com/bulkhead-labs/merge-checkers/"
	const sopsPrefix = "github.com/getsops/"
	const sopsagePkg = module + "internal/secrets/sopsage"
	const sopsagetestPkg = module + "internal/secrets/sopsage/sopsagetest"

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

	var roots []string
	cmdImportsSopsage := false
	sopsagetestImportedByTest := false
	for _, p := range packages {
		roots = append(roots, p.ImportPath)
		directSops := false
		for _, imp := range p.Imports {
			if strings.HasPrefix(imp, sopsPrefix) {
				directSops = true
			}
		}
		if p.ImportPath == sopsagePkg {
			if !directSops {
				t.Error("sopsage does not directly import getsops")
			}
		} else if directSops {
			t.Errorf("%s directly imports getsops; sopsage must be the only importer", p.ImportPath)
		}

		for _, imp := range p.Imports {
			if imp == sopsagePkg {
				if p.ImportPath == module+"cmd/mc" {
					cmdImportsSopsage = true
				}
				if p.ImportPath != module+"cmd/mc" && p.ImportPath != sopsagetestPkg {
					t.Errorf("%s imports sopsage in non-test imports", p.ImportPath)
				}
			}
			if imp == sopsagetestPkg {
				t.Errorf("%s imports sopsagetest in non-test imports", p.ImportPath)
			}
		}
		testImports := append(append([]string(nil), p.TestImports...), p.XTestImports...)
		for _, imp := range testImports {
			if imp == sopsagetestPkg {
				sopsagetestImportedByTest = true
			}
		}
	}
	if !cmdImportsSopsage {
		t.Error("cmd/mc does not import sopsage in non-test imports")
	}
	if !sopsagetestImportedByTest {
		t.Error("no test imports sopsagetest")
	}
	allowedGetsopsRoots := map[string]bool{
		sopsagePkg:        true,
		sopsagetestPkg:    true,
		module + "cmd/mc": true,
	}
	for _, root := range roots {
		if allowedGetsopsRoots[root] {
			continue
		}
		deps := strings.Fields(goList(t, "list", "-deps", "-f", "{{.ImportPath}}", root))
		for _, dep := range deps {
			if strings.HasPrefix(dep, sopsPrefix) {
				t.Errorf("%s transitively depends on %s; only cmd/mc and sopsage may link SOPS", root, dep)
				break
			}
		}
	}
}
