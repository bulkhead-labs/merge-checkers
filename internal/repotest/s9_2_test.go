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
	makefile := strings.ReplaceAll(
		readRepoFile(t, "Makefile"),
		"internal/api/apigen/apigen.gen.go",
		"_api_out/apigen.gen.go")
	// The fixture has no web/ or e2e/web tree or Node modules; web-check and
	// web-e2e-check are covered by the real repo's tests, so this fixture
	// exercises the Go check pipeline.
	makefile = strings.Replace(makefile, " api-check web-check web-e2e-check test", " api-check test", 1)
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
		"e2e/stack/smoke_test.go": `//go:build e2e

package e2e

import "testing"

func TestE2EFixture(t *testing.T) {}
`,
		"e2e/mirror/doc.go": "// Package mirror is empty without the mirrore2e tag.\npackage mirror\n",
		// make check runs sqlc-check, api-check and pipes tests through
		// noskip, so the fixture carries those inputs too. Generated code
		// lives in hidden directories so `go test ./...` in the fixture
		// module does not try to compile it without pgx or the oapi runtime
		// in go.mod.
		"internal/tools/noskip/main.go":                readRepoFile(t, "internal/tools/noskip/main.go"),
		"db/queries/events.sql":                        readRepoFile(t, "db/queries/events.sql"),
		"db/queries/api_tokens.sql":                    readRepoFile(t, "db/queries/api_tokens.sql"),
		"db/queries/blobs.sql":                         readRepoFile(t, "db/queries/blobs.sql"),
		"db/queries/flow.sql":                          readRepoFile(t, "db/queries/flow.sql"),
		"db/queries/keys.sql":                          readRepoFile(t, "db/queries/keys.sql"),
		"db/queries/enroll.sql":                        readRepoFile(t, "db/queries/enroll.sql"),
		"db/queries/releases.sql":                      readRepoFile(t, "db/queries/releases.sql"),
		"db/queries/proposals.sql":                     readRepoFile(t, "db/queries/proposals.sql"),
		"db/queries/mirror.sql":                        readRepoFile(t, "db/queries/mirror.sql"),
		"db/migrations/00001_event_log.sql":            readRepoFile(t, "db/migrations/00001_event_log.sql"),
		"db/migrations/00002_events_subject_index.sql": readRepoFile(t, "db/migrations/00002_events_subject_index.sql"),
		"db/migrations/00003_api_tokens.sql":           readRepoFile(t, "db/migrations/00003_api_tokens.sql"),
		"db/migrations/00004_blobs.sql":                readRepoFile(t, "db/migrations/00004_blobs.sql"),
		"db/migrations/00005_flow_projections.sql":     readRepoFile(t, "db/migrations/00005_flow_projections.sql"),
		"db/migrations/00006_river_001.sql":            readRepoFile(t, "db/migrations/00006_river_001.sql"),
		"db/migrations/00007_river_002.sql":            readRepoFile(t, "db/migrations/00007_river_002.sql"),
		"db/migrations/00008_river_003.sql":            readRepoFile(t, "db/migrations/00008_river_003.sql"),
		"db/migrations/00009_river_004.sql":            readRepoFile(t, "db/migrations/00009_river_004.sql"),
		"db/migrations/00010_river_005.sql":            readRepoFile(t, "db/migrations/00010_river_005.sql"),
		"db/migrations/00011_river_006.sql":            readRepoFile(t, "db/migrations/00011_river_006.sql"),
		"db/migrations/00012_river_007.sql":            readRepoFile(t, "db/migrations/00012_river_007.sql"),
		"db/migrations/00013_river_008.sql":            readRepoFile(t, "db/migrations/00013_river_008.sql"),
		"db/migrations/00014_decisions_pr_index.sql":   readRepoFile(t, "db/migrations/00014_decisions_pr_index.sql"),
		"db/migrations/00015_keys_projections.sql":     readRepoFile(t, "db/migrations/00015_keys_projections.sql"),
		"db/migrations/00016_enrollment.sql":           readRepoFile(t, "db/migrations/00016_enrollment.sql"),
		"db/migrations/00017_release_requests.sql":     readRepoFile(t, "db/migrations/00017_release_requests.sql"),
		"db/migrations/00018_proposals.sql":            readRepoFile(t, "db/migrations/00018_proposals.sql"),
		"db/migrations/00019_event_mirror.sql":         readRepoFile(t, "db/migrations/00019_event_mirror.sql"),
		"api/openapi.yaml":                             readRepoFile(t, "api/openapi.yaml"),
		"api/oapi-codegen.yaml":                        readRepoFile(t, "api/oapi-codegen.yaml"),
		"_api_out/apigen.gen.go":                       readRepoFile(t, "internal/api/apigen/apigen.gen.go"),
		"sqlc.yaml": strings.Replace(
			readRepoFile(t, "sqlc.yaml"),
			`out: "internal/store/queries"`,
			`out: "_sqlc_out"`, 1),
	}
	files["db/migrations/00020_enroll_invite_proposal.sql"] = readRepoFile(t, "db/migrations/00020_enroll_invite_proposal.sql")
	files["db/migrations/00021_policy_versions_seq.sql"] = readRepoFile(t, "db/migrations/00021_policy_versions_seq.sql")
	files["db/migrations/00022_mc_worker.sql"] = readRepoFile(t, "db/migrations/00022_mc_worker.sql")
	files["db/migrations/00023_roster_repo_ids.sql"] = readRepoFile(t, "db/migrations/00023_roster_repo_ids.sql")
	files["db/migrations/00024_base_ref.sql"] = readRepoFile(t, "db/migrations/00024_base_ref.sql")
	files["db/migrations/00025_deny_purpose.sql"] = readRepoFile(t, "db/migrations/00025_deny_purpose.sql")
	files["db/migrations/00026_proposal_rejected.sql"] = readRepoFile(t, "db/migrations/00026_proposal_rejected.sql")
	for rel, content := range files {
		writeFixtureFile(t, dir, rel, content)
	}
	genDir := filepath.Join(repoRoot(t), "internal", "store", "queries")
	entries, err := os.ReadDir(genDir)
	if err != nil {
		t.Fatalf("read generated queries: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(genDir, entry.Name()))
		if err != nil {
			t.Fatalf("read generated %s: %v", entry.Name(), err)
		}
		writeFixtureFile(t, dir, filepath.Join("_sqlc_out", entry.Name()), string(data))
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
		markers := []string{"==> fmt", "==> vet", "==> openapi", "==> sqlc-check", "==> api-check", "==> test"}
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
