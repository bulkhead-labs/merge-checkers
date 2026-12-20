package webauthn_test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const modulePath = "github.com/bulkhead-labs/merge-checkers/"

func runGoList(t *testing.T, args ...string) []string {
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
	var lines []string
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func isTestHelperPackage(path string) bool {
	switch strings.TrimPrefix(path, modulePath) {
	case
		"internal/api/apitest",
		"internal/devstack/devstacktest",
		"internal/ghfake/ghfaketest",
		"internal/pgtest",
		"internal/repotest",
		"internal/secrets/sopsage/sopsagetest",
		"internal/store/storetest",
		"internal/webauthn/webauthntest":
		return true
	default:
		return false
	}
}

func TestS_48_4_ImportGraph(t *testing.T) {
	// The verifier and the software authenticator depend only on the
	// standard library. webauthntest is test-only and its non-test package
	// does not import the verifier.
	for _, pkg := range []string{
		modulePath + "internal/webauthn",
		modulePath + "internal/webauthn/webauthntest",
	} {
		foundSelf := false
		for _, dep := range runGoList(t, "-deps", pkg) {
			if dep == pkg {
				foundSelf = true
				continue
			}
			first := strings.SplitN(dep, "/", 2)[0]
			if strings.Contains(first, ".") {
				t.Errorf("%s depends on non-standard-library package %s", pkg, dep)
			}
		}
		if !foundSelf {
			t.Errorf("go list -deps %s did not include the package itself", pkg)
		}
	}

	// The signer links no go-webauthn, no CBOR implementation and not
	// webauthntest. internal/webauthn is on its allowed internal list in
	// internal/signer/s14_4_test.go, ready for #57.
	for _, dep := range runGoList(t, "-deps", modulePath+"internal/signer") {
		for _, forbidden := range []string{
			"github.com/go-webauthn/",
			"github.com/fxamacker/cbor",
			modulePath + "internal/webauthn/webauthntest",
		} {
			if strings.HasPrefix(dep, forbidden) || strings.Contains(dep, forbidden) {
				t.Errorf("internal/signer depends on forbidden package %s", dep)
			}
		}
	}

	// The single binary never links the test-only authenticator.
	for _, dep := range runGoList(t, "-deps", modulePath+"cmd/mc") {
		if dep == modulePath+"internal/webauthn/webauthntest" {
			t.Errorf("cmd/mc links %s", dep)
		}
	}

	// The helper exemption is an explicit allowlist, not any path ending in
	// "test": a real package such as internal/latest or internal/attest is
	// not a test helper.
	for _, pkg := range []string{
		modulePath + "internal/latest",
		modulePath + "internal/attest",
		modulePath + "internal/latest/helper",
	} {
		if isTestHelperPackage(pkg) {
			t.Errorf("isTestHelperPackage(%q) = true, want false", pkg)
		}
	}
	for _, pkg := range []string{
		modulePath + "internal/api/apitest",
		modulePath + "internal/devstack/devstacktest",
		modulePath + "internal/pgtest",
		modulePath + "internal/store/storetest",
		modulePath + "internal/webauthn/webauthntest",
	} {
		if !isTestHelperPackage(pkg) {
			t.Errorf("isTestHelperPackage(%q) = false, want true", pkg)
		}
	}

	// No non-test package imports webauthntest; *test helper packages are
	// exempt. Test imports (TestImports/XTestImports) are not listed by
	// {{.Imports}}, so tests everywhere are free to use it.
	lines := runGoList(t, "-f", `{{.ImportPath}}|{{join .Imports " "}}`, "./...")
	if len(lines) == 0 {
		t.Fatal("go list ./... returned no packages")
	}
	sawWebauthnTest := false
	for _, line := range lines {
		parts := strings.SplitN(line, "|", 2)
		pkg := parts[0]
		if pkg == modulePath+"internal/webauthn/webauthntest" {
			sawWebauthnTest = true
		}
		if len(parts) < 2 {
			continue
		}
		for _, imp := range strings.Fields(parts[1]) {
			if imp != modulePath+"internal/webauthn/webauthntest" {
				continue
			}
			if pkg == modulePath+"internal/webauthn/webauthntest" || isTestHelperPackage(pkg) {
				continue
			}
			t.Errorf("non-test package %s imports %s", pkg, imp)
		}
	}
	if !sawWebauthnTest {
		t.Fatal("go list ./... did not include internal/webauthn/webauthntest")
	}
}
