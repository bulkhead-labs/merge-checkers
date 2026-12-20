package repotest

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestS_23_ApitestIsTestOnlyAndNotLinkedByCmd(t *testing.T) {
	const module = "github.com/bulkhead-labs/merge-checkers/"
	const apitestPkg = module + "internal/api/apitest"

	raw := goList(t, "list", "-json", "./...")
	dec := json.NewDecoder(strings.NewReader(raw))
	usedByTest := false
	for dec.More() {
		var p listedPackage
		if err := dec.Decode(&p); err != nil {
			t.Fatalf("decode go list: %v", err)
		}
		for _, imp := range p.Imports {
			if imp == apitestPkg {
				t.Errorf("%s imports apitest in non-test imports", p.ImportPath)
			}
		}
		for _, imp := range append(append([]string(nil), p.TestImports...), p.XTestImports...) {
			if imp == apitestPkg {
				usedByTest = true
			}
		}
	}
	if !usedByTest {
		t.Error("no test imports apitest")
	}

	deps := strings.Fields(goList(t, "list", "-deps", "-f", "{{.ImportPath}}", "./cmd/mc"))
	for _, dep := range deps {
		if dep == apitestPkg {
			t.Errorf("./cmd/mc links apitest; it is test-only")
		}
		if dep == module+"e2e" || strings.HasPrefix(dep, module+"e2e/") {
			t.Errorf("./cmd/mc links %s; e2e is test-only behind //go:build e2e", dep)
		}
	}
}

func TestS_23_CodegenPinnedAndCheckedInMakeCheck(t *testing.T) {
	generated := readRepoFile(t, "internal/api/apigen/apigen.gen.go")
	if !strings.Contains(generated, "oapi-codegen/v2 version v2.9.0") {
		t.Error("generated API file does not name pinned oapi-codegen v2.9.0")
	}
	makefile := readRepoFile(t, "Makefile")
	if !strings.Contains(makefile, "github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0") {
		t.Error("Makefile does not pin oapi-codegen v2.9.0 through go run")
	}
	if !strings.Contains(makefile, "check: fmt-check vet openapi sqlc-check api-check web-check web-e2e-check test") {
		t.Error("make check does not include api-check, web-check and web-e2e-check")
	}
	if !strings.Contains(makefile, "api-check:") || !strings.Contains(makefile, "cmp -s") {
		t.Error("make api-check does not compare generated output")
	}
	cfg := readRepoFile(t, "api/oapi-codegen.yaml")
	for _, want := range []string{"std-http-server: true", "skip-prune: true", "output: internal/api/apigen/apigen.gen.go"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("api/oapi-codegen.yaml missing %q", want)
		}
	}
}
