package repotest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// S-235-8: A2 separation docs, status, newest-first change log, required
// separation test functions and known gaps.
func TestS_235_8_SeparationDocsStatusChangeLogAndFiles(t *testing.T) {
	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"Tenant isolation (v0.1, #235)",
		"v0.1 runs one org per install",
		"Another org's ids return",
		"same not-found problem as unknown ids",
		"Postgres row-level security (RLS) is not implemented yet",
		"database roles have no per-service passwords\n  until #152",
		"repo-level visibility scoping",
		"lands with #231 A3/A4/A6",
		"Backtest hosts/results tables do not exist yet",
		"`internal/webauthn/webauthntest` `Options.CredentialID`",
		"concurrent cross-org\n  enrollments serialize on a transaction advisory lock",
		"duplicate-credential refusal is `409 conflict`",
		"hand-written recovery SQL in `internal/flow/sweep.go`",
		"`internal/flow/s235_test.go`",
		"`internal/signer/s235_test.go`",
		"e2e/stack/s235_test.go",
		"tenant separation tests (#235) exercise every `db/queries` statement",
		"separation tests (#235) prove all 26 operations",
		"including same org name and RP ID",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	for _, stale := range []string{
		"cover every sqlc query/store path",
		"RLS is implemented",
		"row-level security is enabled",
	} {
		if strings.Contains(tech, stale) {
			t.Errorf("docs/technical-design.md contains stale %q", stale)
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
	lines := strings.Split(changelog, "\n")
	var rows []string
	seenTable := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "| --- | --- | --- |") {
			seenTable = true
			continue
		}
		if seenTable && strings.HasPrefix(trimmed, "| ") {
			rows = append(rows, trimmed)
		}
	}
	if len(rows) == 0 {
		t.Fatal("change log table has no rows")
	}
	rowIndex := -1
	matches := 0
	for i, r := range rows {
		if strings.Contains(r, row) {
			matches++
			rowIndex = i
		}
	}
	if matches != 1 || rowIndex < 0 {
		t.Fatalf("change log #235 row occurrences = %d, want exactly 1", matches)
	}
	// Newest-first: every row above #235 must be same-day (no older row before
	// it), and #235 must precede the older same-day rows (#202 and #209).
	for i := 0; i < rowIndex; i++ {
		if !strings.HasPrefix(rows[i], "| 2026-12-26 |") {
			t.Errorf("change log row %d above #235 is not same-day newest-first: %.120s", i, rows[i])
		}
	}
	if !strings.HasPrefix(rows[rowIndex], "| 2026-12-26 |") {
		t.Errorf("change log #235 row has wrong date: %.120s", rows[rowIndex])
	}
	if idx209 := indexOfRowContaining(rows, "M2 PR 3: `mc_worker` DB role restricted to run/verdict events (#209"); idx209 >= 0 && rowIndex > idx209 {
		t.Errorf("change log #235 row appears below #209 row")
	}
	if idx202 := indexOfRowContaining(rows, "Proposal starter counts towards admin quorum (#202"); idx202 >= 0 && idx202 < rowIndex {
		t.Errorf("change log #202 row appears above #235 row")
	}

	root := repoRoot(t)
	required := map[string][]string{
		filepath.Join("internal", "store", "s235_test.go"): {
			"func TestS_235_1_StoreEventsAndTokensOrgScoped(",
			"func TestS_235_2_StoreKeysAndEnrollOrgScoped(",
			"func TestS_235_3_StoreProposalsAndReleasesOrgScoped(",
			"func TestS_235_4_StoreFlowDecisionAndRunQueriesOrgScoped(",
			"func TestS_235_5_StoreMirrorStateOrgScoped(",
			"ListPersonsForOrg(",
			"PolicyVersionOrgs(",
		},
		filepath.Join("internal", "blob", "pgblob", "s235_test.go"): {
			"func TestS_235_6_PgblobSeparatesOrgs(",
		},
		filepath.Join("internal", "tokenadmin", "s235_test.go"): {
			"func TestS_235_7_TokenAdminOrgScoped(",
		},
		filepath.Join("internal", "enroll", "s235_test.go"): {
			"func TestS_235_8_EnrollSeparatesOrgsAndRefusesCrossOrgCredential(",
			"func TestS_235_8_ConcurrentCrossOrgEnrollSerializes(",
		},
		filepath.Join("internal", "doctor", "s235_test.go"): {
			"func TestS_235_6_DOCTORReportsAreOrgScoped(",
		},
		filepath.Join("internal", "mcp", "s235_test.go"): {
			"func TestS_235_5_MCPToolsSeparated(",
		},
		filepath.Join("internal", "flow", "s235_test.go"): {
			"func TestS_235_9_SweepHandWrittenSQLOrgScoped(",
		},
		filepath.Join("internal", "signer", "s235_test.go"): {
			"func TestS_235_9_SettledHeadGuardOrgScoped(",
		},
		filepath.Join("internal", "api", "httpapi", "s235_test.go"): {
			"func TestS_235_2_HTTPReadOperationsSeparated(",
			"func TestS_235_3_HTTPWriteOperationsSeparated(",
			"func TestS_235_4_HTTPSignInAndSessionSeparation(",
			"func TestS_235_9_HTTPEnrollmentCrossOrg(",
		},
		filepath.Join("e2e", "stack", "s235_test.go"): {
			"func TestS_235_7_SeparateStacksCannotReachEachOther(",
			"func TestS_235_7_E23_SeparateStacksSessionInviteSignature(",
			"E23",
			"same org name (local)",
			"/v1/enroll/redeem",
			"/v1/auth/sign-in/finish",
			"/approve",
		},
		filepath.Join("internal", "repotest", "s235_test.go"): {
			"func TestS_235_8_SeparationDocsStatusChangeLogAndFiles(",
		},
	}
	for rel, needles := range required {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Errorf("missing %s: %v", rel, err)
			continue
		}
		text := string(data)
		for _, needle := range needles {
			if !strings.Contains(text, needle) {
				t.Errorf("%s missing required %q (removed test or coverage guard)", rel, needle)
			}
		}
	}
}

func indexOfRowContaining(rows []string, want string) int {
	for i, r := range rows {
		if strings.Contains(r, want) {
			return i
		}
	}
	return -1
}
