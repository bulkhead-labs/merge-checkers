package repotest

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// S-129 docs/status/changelog and no-admin/no-bypass/no-new-surface guards for
// the M5-B mc enforce slice.
func TestS_129_DocsAndIsolation(t *testing.T) {
	const module = "github.com/bulkhead-labs/merge-checkers/"
	root := repoRoot(t)

	for _, rel := range []string{
		filepath.Join("internal", "enforce", "doc.go"),
		filepath.Join("internal", "enforce", "plan.go"),
		filepath.Join("internal", "enforce", "s129_test.go"),
		filepath.Join("cmd", "mc", "enforce.go"),
		filepath.Join("cmd", "mc", "s129_test.go"),
		filepath.Join("internal", "repotest", "s129_test.go"),
	} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}

	// Scenario ids are carried by tests.
	enforceTests := readRepoFile(t, filepath.Join("internal", "enforce", "s129_test.go"))
	cliTests := readRepoFile(t, filepath.Join("cmd", "mc", "s129_test.go"))
	for _, id := range []string{"S_127_3", "S_127_4"} {
		if !strings.Contains(enforceTests, id) && !strings.Contains(cliTests, id) {
			t.Errorf("no test carries scenario id %s", id)
		}
	}

	// Pure planner: direct imports are stdlib + internal/github types only.
	allowedEnforceImports := map[string]bool{
		"bytes": true, "encoding/json": true, "errors": true, "fmt": true,
		"io": true, "regexp": true, "sort": true, "strings": true,
		module + "internal/checkname": true,
		module + "internal/github":    true,
	}
	fset := token.NewFileSet()
	entries, err := os.ReadDir(filepath.Join(root, "internal", "enforce"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(root, "internal", "enforce", entry.Name())
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if !allowedEnforceImports[imp] {
				t.Errorf("internal/enforce/%s imports forbidden %s", entry.Name(), imp)
			}
		}
	}

	// cmd/mc/enforce.go reads through internal/github and the signer doctor
	// purpose only: no admin client, App key, HTTP writes or subprocesses.
	enforceCLI := readRepoFile(t, filepath.Join("cmd", "mc", "enforce.go"))
	for _, banned := range []string{
		"AdminClient", "NewAppClient", "CreateInstallationToken", "MintReadToken",
		"net/http", "os/exec", "exec.Command", "http.NewRequest",
		"--admin-token", "--skip", "--no-verify", "--insecure", "InsecureSkipVerify",
	} {
		if strings.Contains(enforceCLI, banned) {
			t.Errorf("cmd/mc/enforce.go contains forbidden %q", banned)
		}
	}
	if !strings.Contains(enforceCLI, "MintDoctorToken") {
		t.Error("cmd/mc/enforce.go must use the existing signer doctor-purpose read token")
	}

	// Planner and CLI never generate Evaluate enforcement or write GitHub.
	for _, rel := range []string{
		filepath.Join("internal", "enforce", "plan.go"),
		filepath.Join("internal", "enforce", "doc.go"),
	} {
		src := readRepoFile(t, rel)
		if strings.Contains(strings.ToLower(src), "evaluate") {
			t.Errorf("%s mentions evaluation enforcement", rel)
		}
	}
	planSrc := readRepoFile(t, filepath.Join("internal", "enforce", "plan.go"))
	for _, want := range []string{
		`RulesetName  = "merge-checkers"`,
		`CheckContext = "merge-checkers"`,
		`Enforcement  = "active"`,
		`"bypass_actors"`,
		`"deletion"`,
		`"non_fast_forward"`,
		`"required_status_checks"`,
		`repository_name`,
		`"ref_name"`,
		`--method `,
		`--input - <<'JSON'`,
		"Upgrade to Team",
		"mc enforce never writes GitHub and holds no admin token",
	} {
		if !strings.Contains(planSrc, want) {
			t.Errorf("internal/enforce/plan.go missing %q", want)
		}
	}

	// main dispatches enforce and no longer treats it as not implemented.
	mainSrc := readRepoFile(t, filepath.Join("cmd", "mc", "main.go"))
	if !strings.Contains(mainSrc, `case "enforce":`) || !strings.Contains(mainSrc, "runEnforce(") {
		t.Error("cmd/mc/main.go does not dispatch enforce")
	}
	mainTest := readRepoFile(t, filepath.Join("cmd", "mc", "main_test.go"))
	if strings.Contains(mainTest, `{"enforce"}`) {
		t.Error("cmd/mc/main_test.go still lists enforce as an unbuilt command")
	}

	// Docs: status/layout/enforce section/M5 note/change-log and no product change.
	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"M5-B `mc enforce` planner built (#129",
		"M5-B built in #129",
		"internal/enforce/",
		"Built in #129 (`mc enforce`)",
		"mc enforce --org ORG",
		"--ruleset-scope org|repo",
		"--hint FILE",
		"MC-E-001",
		"MC-D-011",
		"no admin token",
		"blocking check none",
		"no new dependencies",
		"fresh security review pass",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	changelog := sectionText(tech, "## Change log")
	if !strings.Contains(changelog, "M5-B `mc enforce` planner and `gh api` ruleset commands built (#129") {
		t.Error("change log missing #129 row")
	}
	if strings.Contains(changelog, "TESTCOUNT") {
		t.Error("change log still has the test-count placeholder")
	}
	if !strings.Contains(tech, "`mc init github` manifest/sealing/install") || !strings.Contains(tech, "(#131, blocked on") {
		t.Error("M5 note lost the remaining #130/#131 items")
	}
	product := readRepoFile(t, "docs/product.md")
	for _, want := range []string{
		"**`mc enforce <repo|all>`** writes the exact `gh api` commands",
		"Upgrade to Team",
	} {
		if !strings.Contains(product, want) {
			t.Errorf("docs/product.md changed unexpectedly, missing %q", want)
		}
	}

	// No UI/API/MCP surface imports the CLI planner.
	for _, dir := range []string{filepath.Join("web", "src"), filepath.Join("internal", "mcp"), filepath.Join("internal", "api")} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if strings.HasSuffix(path, ".go") || strings.HasSuffix(path, ".ts") || strings.HasSuffix(path, ".tsx") {
				data, _ := os.ReadFile(path)
				if strings.Contains(string(data), "internal/enforce") {
					t.Errorf("UI/API/MCP imports the enforce planner in %s", path)
				}
			}
			return nil
		})
	}
	goMod := readRepoFile(t, "go.mod")
	for _, banned := range []string{"cobra", "urfave/cli/v2", "go-github/v94"} {
		if strings.Contains(strings.ToLower(goMod), banned) {
			t.Errorf("go.mod added unexpected dependency %q", banned)
		}
	}
}
