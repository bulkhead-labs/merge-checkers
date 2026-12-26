package repotest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// S-235-8: A2 separation tests docs, status, newest-first change log, known
// gaps and test files.
func TestS_235_8_SeparationDocsStatusChangeLogAndFiles(t *testing.T) {
	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"Tenant isolation (v0.1, #235)",
		"v0.1 runs one org per install",
		"Another org's ids return",
		"same not-found problem as unknown ids",
		"Postgres row-level\n  security (RLS) is not implemented yet",
		"database roles have no per-service passwords until #152",
		"repo-level\n  visibility scoping",
		"#231\n  A3/A4/A6",
		"Backtest hosts/results tables\n  do not exist yet",
		"`internal/webauthn/webauthntest`\n  `Options.CredentialID`",
		"e2e/stack/s235_test.go",
		"tenant separation tests (#235)",
		"separation tests (#235) prove all 26 operations",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	changelog := sectionText(tech, "## Change log")
	row := "A2 separation tests for orgs and installs (#235, closes #235; refs #231, Access step A2)"
	if !strings.Contains(changelog, row) {
		t.Error("change log missing #235 A2 separation row")
	}
	if strings.Contains(changelog, "TESTCOUNT") {
		t.Error("change log still has the test-count placeholder")
	}
	if strings.Index(changelog, row) > strings.Index(changelog, "M2 PR 3: `mc_worker` DB role restricted to run/verdict events (#209") {
		t.Error("change log #235 row is not newest-first")
	}
	for _, stale := range []string{
		"RLS is implemented",
		"row-level security is enabled",
	} {
		if strings.Contains(tech, stale) {
			t.Errorf("docs/technical-design.md contains stale %q", stale)
		}
	}

	root := repoRoot(t)
	for _, rel := range []string{
		filepath.Join("internal", "store", "s235_test.go"),
		filepath.Join("internal", "blob", "pgblob", "s235_test.go"),
		filepath.Join("internal", "tokenadmin", "s235_test.go"),
		filepath.Join("internal", "enroll", "s235_test.go"),
		filepath.Join("internal", "doctor", "s235_test.go"),
		filepath.Join("internal", "mcp", "s235_test.go"),
		filepath.Join("internal", "api", "httpapi", "s235_test.go"),
		filepath.Join("e2e", "stack", "s235_test.go"),
		filepath.Join("internal", "repotest", "s235_test.go"),
	} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}
}
