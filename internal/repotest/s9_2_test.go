package repotest

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type makeCheckResult struct {
	output string
	err    error
}

func runMakeCheck(t *testing.T, dir string) makeCheckResult {
	t.Helper()
	cmd := exec.Command("make", "check")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("running make check in %s: %v\n%s", dir, err, out)
		}
	}
	return makeCheckResult{output: string(out), err: err}
}

func writeFixtureFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	path := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", rel, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func newFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	makefile := readRepoFile(t, "Makefile")
	files := map[string]string{
		"Makefile": makefile,
		"go.mod":   "module fixture\n\ngo 1.27.5\n",
		"root.go": `package fixture

import "fmt"

func Answer() string {
	return fmt.Sprintf("%d", 42)
}
`,
		"root_test.go": `package fixture

import "testing"

func TestFixture(t *testing.T) {
	if Answer() != "42" {
		t.Fatalf("Answer() = %q", Answer())
	}
}
`,
		"api/api.go": `package api
`,
		"api/api_test.go": `package api

import "testing"

func TestS_9_3_Fixture(t *testing.T) {
}
`,
	}
	for rel, content := range files {
		writeFixtureFile(t, dir, rel, content)
	}
	return dir
}

func TestS_9_2_CheckOrderAndStopOnFirstError(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Fatal("make is not on PATH; run scripts/install-make.sh first (see AGENTS.md Working)")
	}

	t.Run("clean", func(t *testing.T) {
		dir := newFixture(t)
		result := runMakeCheck(t, dir)
		if result.err != nil {
			t.Fatalf("make check failed on clean fixture: %v\n%s", result.err, result.output)
		}
		markers := []string{"==> fmt", "==> vet", "==> openapi", "==> test"}
		last := -1
		for _, marker := range markers {
			idx := strings.Index(result.output, marker)
			if idx < 0 {
				t.Fatalf("output missing %q:\n%s", marker, result.output)
			}
			if idx <= last {
				t.Fatalf("marker %q out of order in output:\n%s", marker, result.output)
			}
			last = idx
		}
	})

	t.Run("unformatted file stops before vet", func(t *testing.T) {
		dir := newFixture(t)
		writeFixtureFile(t, dir, "root.go", `package fixture

import "fmt"

func   Answer() string {
return fmt.Sprintf("%d", 42)
}
`)
		result := runMakeCheck(t, dir)
		if result.err == nil {
			t.Fatalf("make check passed on an unformatted file:\n%s", result.output)
		}
		if !strings.Contains(result.output, "==> fmt") {
			t.Errorf("output missing ==> fmt:\n%s", result.output)
		}
		if strings.Contains(result.output, "==> vet") {
			t.Errorf("make check continued to vet after fmt failed:\n%s", result.output)
		}
	})

	t.Run("vet failure stops before openapi", func(t *testing.T) {
		dir := newFixture(t)
		writeFixtureFile(t, dir, "root.go", `package fixture

import "fmt"

func Answer() string {
	return fmt.Sprintf("%d", "not a number")
}
`)
		result := runMakeCheck(t, dir)
		if result.err == nil {
			t.Fatalf("make check passed with a Printf argument mismatch:\n%s", result.output)
		}
		if !strings.Contains(result.output, "==> vet") {
			t.Errorf("output missing ==> vet:\n%s", result.output)
		}
		if strings.Contains(result.output, "==> openapi") {
			t.Errorf("make check continued to openapi after vet failed:\n%s", result.output)
		}
	})

	t.Run("failing api test stops before test target", func(t *testing.T) {
		dir := newFixture(t)
		writeFixtureFile(t, dir, "api/api_test.go", `package api

import "testing"

func TestS_9_3_Fixture(t *testing.T) {
	t.Fatal("failing api fixture")
}
`)
		result := runMakeCheck(t, dir)
		if result.err == nil {
			t.Fatalf("make check passed with a failing api test:\n%s", result.output)
		}
		if !strings.Contains(result.output, "==> openapi") {
			t.Errorf("output missing ==> openapi:\n%s", result.output)
		}
		if strings.Contains(result.output, "==> test") {
			t.Errorf("make check continued to the test target after openapi failed:\n%s", result.output)
		}
	})

	t.Run("failing root test", func(t *testing.T) {
		dir := newFixture(t)
		writeFixtureFile(t, dir, "root_test.go", `package fixture

import "testing"

func TestFixture(t *testing.T) {
	t.Fatal("failing root fixture")
}
`)
		result := runMakeCheck(t, dir)
		if result.err == nil {
			t.Fatalf("make check passed with a failing root test:\n%s", result.output)
		}
		if !strings.Contains(result.output, "==> test") {
			t.Errorf("output missing ==> test:\n%s", result.output)
		}
	})
}
