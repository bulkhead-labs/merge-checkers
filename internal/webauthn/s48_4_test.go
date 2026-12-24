package webauthn_test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const modulePath = "github.com/bulkhead-labs/merge-checkers"

func goList(t *testing.T, args ...string) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", append([]string{"list"}, args...)...)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestS_48_4_ImportGraph(t *testing.T) {
	webauthnPkg := modulePath + "/internal/webauthn"
	testPkg := modulePath + "/internal/webauthn/webauthntest"

	// 1. internal/webauthn and webauthntest depend only on the standard library.
	for _, target := range []string{webauthnPkg, testPkg} {
		deps := strings.Fields(goList(t, "-deps", target))
		for _, dep := range deps {
			if dep == target {
				continue
			}
			first := dep
			if i := strings.IndexByte(dep, '/'); i >= 0 {
				first = dep[:i]
			}
			if strings.Contains(first, ".") {
				t.Errorf("%s depends on non-std package %s", target, dep)
			}
		}
	}
	// 2. internal/signer links no go-webauthn, CBOR library or webauthntest.
	for _, dep := range strings.Fields(goList(t, "-deps", modulePath+"/internal/signer")) {
		if strings.Contains(dep, "go-webauthn") ||
			strings.Contains(dep, "fxamacker/cbor") ||
			strings.HasPrefix(dep, testPkg) {
			t.Errorf("internal/signer depends on forbidden package %s", dep)
		}
	}
	// 3. cmd/mc does not link webauthntest.
	for _, dep := range strings.Fields(goList(t, "-deps", modulePath+"/cmd/mc")) {
		if strings.HasPrefix(dep, testPkg) {
			t.Errorf("cmd/mc links test-only package %s", dep)
		}
	}
	// 4. No non-test package in ./... imports webauthntest; *test helper packages are exempt.
	lines := strings.Split(strings.TrimSpace(goList(t, "-f", `{{.ImportPath}} {{join .Imports " "}}`, "./...")), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatal("go list ./... returned no packages")
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		importPath := fields[0]
		base := importPath
		if i := strings.LastIndexByte(importPath, '/'); i >= 0 {
			base = importPath[i+1:]
		}
		for _, imp := range fields[1:] {
			if strings.HasPrefix(imp, testPkg) && !strings.HasSuffix(base, "test") {
				t.Errorf("non-test package %s imports %s", importPath, imp)
			}
		}
	}
}
