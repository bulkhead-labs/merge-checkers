package repotest

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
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
		"separation tests (#235) prove all 27 operations",
		"including same org name and RP ID",
		"`GetAPITokenByHash`",
		"`GetEnrollInviteByTokenHash`",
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
	if err := validateChangeLogOrder(changelog, row); err != nil {
		t.Error(err)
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
			"getProposalPolicy",
			"/policy",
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

// validateChangeLogOrder checks that the #235 row occurs once with its date,
// that rows above it (newer) are dated on or after #235's date, that rows
// below it are dated on or before #235's date, and that #235 precedes the
// older same-day rows (#202 and #209). Dates are ISO YYYY-MM-DD, which compare
// correctly as strings.
func validateChangeLogOrder(changelog, marker string) error {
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
		return fmt.Errorf("change log table has no rows")
	}
	rowIndex := -1
	matches := 0
	for i, r := range rows {
		if strings.Contains(r, marker) {
			matches++
			rowIndex = i
		}
	}
	if matches != 1 || rowIndex < 0 {
		return fmt.Errorf("change log #235 row occurrences = %d, want exactly 1", matches)
	}
	rowDate, err := changeLogRowDate(rows[rowIndex])
	if err != nil {
		return fmt.Errorf("change log #235 row has invalid date: %w", err)
	}
	if rowDate != "2026-12-26" {
		return fmt.Errorf("change log #235 row has wrong date %s: %.120s", rowDate, rows[rowIndex])
	}
	for i := 0; i < rowIndex; i++ {
		d, err := changeLogRowDate(rows[i])
		if err != nil {
			return fmt.Errorf("change log row %d above #235 has invalid date: %w", i, err)
		}
		if d < rowDate {
			return fmt.Errorf("change log row %d above #235 is dated %s, older than #235 %s (not newest-first): %.120s", i, d, rowDate, rows[i])
		}
	}
	for i := rowIndex + 1; i < len(rows); i++ {
		d, err := changeLogRowDate(rows[i])
		if err != nil {
			return fmt.Errorf("change log row %d below #235 has invalid date: %w", i, err)
		}
		if d > rowDate {
			return fmt.Errorf("change log row %d below #235 is dated %s, newer than #235 %s (not newest-first): %.120s", i, d, rowDate, rows[i])
		}
	}
	if idx209 := indexOfRowContaining(rows, "M2 PR 3: `mc_worker` DB role restricted to run/verdict events (#209"); idx209 >= 0 && rowIndex > idx209 {
		return fmt.Errorf("change log #235 row appears below #209 row")
	}
	if idx202 := indexOfRowContaining(rows, "Proposal starter counts towards admin quorum (#202"); idx202 >= 0 && idx202 < rowIndex {
		return fmt.Errorf("change log #202 row appears above #235 row")
	}
	return nil
}

func changeLogRowDate(row string) (string, error) {
	parts := strings.SplitN(row, "|", 3)
	if len(parts) < 3 {
		return "", fmt.Errorf("malformed row %.120s", row)
	}
	date := strings.TrimSpace(parts[1])
	if _, err := time.Parse("2006-01-02", date); err != nil {
		return "", fmt.Errorf("malformed date %q in row %.120s", date, row)
	}
	return date, nil
}

func TestS_235_8_ChangeLogOrderGuard(t *testing.T) {
	const marker = "A2 separation tests for orgs and installs (#235, closes #235; refs #231, Access step A2)"
	header := "## Change log\n\n| Date | Change | Why |\n| --- | --- | --- |\n"
	row235 := "| 2026-12-26 | " + marker + " | why |\n"
	row202 := "| 2026-12-26 | Proposal starter counts towards admin quorum (#202 item 1) | why |\n"
	row209 := "| 2026-12-26 | M2 PR 3: `mc_worker` DB role restricted to run/verdict events (#209, closes #209) | why |\n"
	later := "| 2026-12-27 | Some later PR (#999) | reason |\n"
	older := "| 2026-12-25 | Some older PR (#100) | reason |\n"
	cases := []struct {
		name    string
		rows    []string
		wantErr bool
	}{
		{"later-dated row above accepted", []string{later, row235, row202, row209}, false},
		{"multiple later-dated rows above accepted", []string{"| 2026-12-28 | Newest (#1000) | reason |\n", later, row235, row209, row202}, false},
		{"older row above #235 rejected", []string{older, row235, row202, row209}, true},
		{"later-dated row below #235 rejected", []string{row235, later, row202, row209}, true},
		{"#202 row above #235 rejected", []string{row202, row235, row209}, true},
		{"#209 row above #235 rejected", []string{row209, row235, row202}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateChangeLogOrder(header+strings.Join(tc.rows, ""), marker)
			if tc.wantErr && err == nil {
				t.Fatalf("validateChangeLogOrder = nil, want error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("validateChangeLogOrder = %v, want nil", err)
			}
		})
	}
}

// TestS_235_8_AllQueriesExercisedBySeparationTests keeps the Data model
// status claim "tenant separation tests (#235) exercise every db/queries
// statement" honest when a later PR adds a statement: every query in
// db/queries must be called by an S-235 test directly, or listed below with
// the production helper that exercises it in an S-235 test.
func TestS_235_8_AllQueriesExercisedBySeparationTests(t *testing.T) {
	root := repoRoot(t)
	entries, err := os.ReadDir(filepath.Join(root, "db", "queries"))
	if err != nil {
		t.Fatalf("read db/queries: %v", err)
	}
	nameRE := regexp.MustCompile(`(?m)^-- name:\s+([A-Za-z0-9_]+)`)
	statements := map[string]string{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, "db", "queries", entry.Name()))
		if err != nil {
			t.Fatalf("read db/queries/%s: %v", entry.Name(), err)
		}
		for _, m := range nameRE.FindAllStringSubmatch(string(data), -1) {
			statements[m[1]] = entry.Name()
		}
	}
	if len(statements) == 0 {
		t.Fatal("db/queries has no named statements")
	}

	// Indirectly exercised statements and the helper path an S-235 test runs.
	indirect := map[string]string{
		"InsertEvent":               "events.Log.Append (s235Append and all event/HTTP suites)",
		"PutBlob":                   "pgblob.Service.Put in TestS_235_6_PgblobSeparatesOrgs",
		"GetBlob":                   "pgblob.Service.Get/GetTx in TestS_235_6_PgblobSeparatesOrgs",
		"InsertAPIToken":            "tokenadmin.Admin.Issue in TestS_235_7_TokenAdminOrgScoped",
		"OrgHasPeopleOrCredentials": "enroll.Bootstrap in TestS_235_8_EnrollSeparatesOrgsAndRefusesCrossOrgCredential",
	}

	var testSources strings.Builder
	for _, top := range []string{"internal", "e2e"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == ".git" || d.Name() == "test-results" {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Name() != "s235_test.go" {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if rel == filepath.Join("internal", "repotest", "s235_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			testSources.Write(data)
			testSources.WriteString("\n")
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s for s235_test.go: %v", top, err)
		}
	}
	direct := testSources.String()
	for name, file := range statements {
		if strings.Contains(direct, "."+name+"(") {
			continue
		}
		if _, ok := indirect[name]; ok {
			continue
		}
		t.Errorf("db/queries/%s statement %s is not exercised by any S-235 test (add a two-org case or narrow the docs claim)", file, name)
	}
	for name, helper := range indirect {
		if _, ok := statements[name]; !ok {
			t.Errorf("indirect S-235 coverage entry %s (%s) is not a db/queries statement anymore", name, helper)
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
