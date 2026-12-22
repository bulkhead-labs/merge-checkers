package repotest

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func buildTagsBeforePackage(text string) []string {
	var tags []string
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "package ") || strings.HasPrefix(trimmed, "package\t") {
			break
		}
		if strings.HasPrefix(trimmed, "//go:build ") || strings.HasPrefix(trimmed, "// +build ") {
			tags = append(tags, trimmed)
		}
	}
	return tags
}

func TestS_16_5_CheckDoesNotRunE2E(t *testing.T) {
	root := repoRoot(t)
	e2eDir := filepath.Join(root, "e2e")
	if _, err := os.Stat(e2eDir); err != nil {
		t.Fatalf("e2e directory missing: %v", err)
	}

	e2eTagOnly := regexp.MustCompile(`(?m)^//go:build e2e$`)
	e2eFiles := 0
	err := filepath.WalkDir(e2eDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}
		e2eFiles++
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		slash := filepath.ToSlash(rel)
		if strings.HasPrefix(slash, "e2e/mirror/") {
			if slash == "e2e/mirror/doc.go" {
				if strings.Contains(string(data), "//go:build") {
					t.Errorf("%s must stay untagged so go test ./... sees an empty package", path)
				}
			} else if !regexp.MustCompile(`(?m)^//go:build mirrore2e$`).Match(data) {
				t.Errorf("%s does not carry //go:build mirrore2e", path)
			}
			return nil
		}
		if !e2eTagOnly.Match(data) {
			t.Errorf("%s does not carry //go:build e2e", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk e2e: %v", err)
	}
	if e2eFiles == 0 {
		t.Fatal("e2e contains no Go files")
	}

	// No file outside e2e/ uses the e2e build tag, so the tag can never gate
	// product code.
	tagWord := regexp.MustCompile(`\be2e\b`)
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".mc", "bin", "node_modules", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		slash := filepath.ToSlash(rel)
		if slash == "e2e" || strings.HasPrefix(slash, "e2e/") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, tag := range buildTagsBeforePackage(string(data)) {
			if tagWord.MatchString(tag) {
				t.Errorf("%s uses the e2e build tag outside e2e/: %s", slash, tag)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}

	// make check vets e2e code but runs no e2e test.
	checkCmd := exec.Command("make", "-n", "check")
	checkCmd.Dir = root
	checkOut, err := checkCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n check: %v\n%s", err, checkOut)
	}
	checkText := string(checkOut)
	if !strings.Contains(checkText, "go vet -tags e2e ./e2e/...") {
		t.Errorf("make -n check does not vet e2e code with -tags e2e:\n%s", checkText)
	}
	if regexp.MustCompile(`(?m)go test[^\n]*-tags e2e`).MatchString(checkText) {
		t.Errorf("make -n check runs go test -tags e2e:\n%s", checkText)
	}

	// make e2e runs the stack tests through noskip under pipefail.
	e2eCmd := exec.Command("make", "-n", "e2e")
	e2eCmd.Dir = root
	e2eOut, err := e2eCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n e2e: %v\n%s", err, e2eOut)
	}
	e2eWant := "go test -tags e2e -count=1 -timeout 20m -json ./e2e/... | go run ./internal/tools/noskip"
	if !strings.Contains(string(e2eOut), e2eWant) {
		t.Errorf("make -n e2e does not run %q:\n%s", e2eWant, e2eOut)
	}
	makefile := readRepoFile(t, "Makefile")
	if !strings.Contains(makefile, ".SHELLFLAGS := -eu -o pipefail -c") {
		t.Error("Makefile does not enable pipefail for e2e/test pipelines")
	}

	// cmd/mc links neither e2e nor apitest.
	const module = "github.com/bulkhead-labs/merge-checkers/"
	const apitestPkg = module + "internal/api/apitest"
	e2ePkg := module + "e2e"
	deps := strings.Fields(goList(t, "list", "-deps", "-f", "{{.ImportPath}}", "./cmd/mc"))
	for _, dep := range deps {
		if dep == apitestPkg {
			t.Errorf("./cmd/mc links apitest; it is test-only")
		}
		if dep == e2ePkg || strings.HasPrefix(dep, e2ePkg+"/") {
			t.Errorf("./cmd/mc links %s; e2e is test-only behind //go:build e2e", dep)
		}
	}
}
