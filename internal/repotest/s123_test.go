package repotest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestS_123_4_PlayBoundariesDocsAndMake(t *testing.T) {
	const module = "github.com/bulkhead-labs/merge-checkers/"
	root := repoRoot(t)

	// ---- Files exist ----
	for _, rel := range []string{
		filepath.Join("cmd", "mc", "play.go"),
		filepath.Join("cmd", "mc", "s123_test.go"),
		filepath.Join("internal", "play", "doc.go"),
		filepath.Join("internal", "play", "play.go"),
		filepath.Join("internal", "play", "policy.go"),
		filepath.Join("internal", "play", "state.go"),
		filepath.Join("internal", "play", "narrate.go"),
		filepath.Join("internal", "play", "s123_test.go"),
		filepath.Join("e2e", "stack", "s123_test.go"),
		filepath.Join("e2e", "web", "tests", "s123_play.spec.ts"),
		filepath.Join("internal", "repotest", "s123_test.go"),
	} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}

	// ---- internal/play non-test imports: HTTP/SSE/git only ----
	forbiddenImports := map[string]bool{
		module + "internal/devstack":              true,
		module + "internal/devstack/devstacktest": true,
		module + "internal/tokenadmin":            true,
		module + "internal/secrets/sopsage":       true,
		module + "testing":                        true,
		module + "internal/ghfake":                true,
		module + "internal/ghfake/ghfaketest":     true,
		module + "internal/api/apitest":           true,
		module + "cmd/mc":                         true,
		module + "internal/store":                 true,
		module + "internal/events":                true,
		module + "internal/policystore":           true,
		module + "internal/flow":                  true,
		module + "internal/signer":                true,
		module + "internal/keys":                  true,
		module + "internal/webauthn":              true,
		module + "internal/release":               true,
		"github.com/jackc/pgx/v5":                 true,
	}
	fset := token.NewFileSet()
	playDir := filepath.Join(root, "internal", "play")
	entries, err := os.ReadDir(playDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(playDir, entry.Name())
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, spec := range file.Imports {
			imp := strings.Trim(spec.Path.Value, `"`)
			if forbiddenImports[imp] || strings.HasPrefix(imp, "github.com/jackc/pgx/") ||
				strings.HasPrefix(imp, module+"internal/devstack/") ||
				strings.HasPrefix(imp, module+"internal/store/") ||
				strings.HasPrefix(imp, module+"internal/events/") {
				t.Errorf("internal/play/%s imports forbidden %s", entry.Name(), imp)
			}
		}
	}

	// cmd/mc links no test helpers/e2e; mc play host-only token issuance stays
	// in cmd/mc and never imports keys/webauthn/signer code.
	playMain := readRepoFile(t, filepath.Join("cmd", "mc", "play.go"))
	for _, banned := range []string{"internal/webauthn", "internal/keys", "internal/signer", "internal/release", "InsecureSkipVerify"} {
		if strings.Contains(playMain, banned) {
			t.Errorf("cmd/mc/play.go contains forbidden %q", banned)
		}
	}
	if !strings.Contains(playMain, "tokenadmin.New") || !strings.Contains(playMain, `"play", 24*time.Hour`) {
		t.Error("cmd/mc/play.go must issue host-only in-memory tokens for owner play with 24h TTL")
	}
	if strings.Contains(playMain, "fmt.Print") && strings.Contains(playMain, "Token") {
		// Tokens may only reach play.Options and the redaction set; no token is printed.
		for _, line := range strings.Split(playMain, "\n") {
			if strings.Contains(line, "Token") && strings.Contains(line, "Print") {
				t.Errorf("cmd/mc/play.go may print a token: %s", strings.TrimSpace(line))
			}
		}
	}

	// The mc play flag set is exactly {name, fresh, no-seed}: no skip/insecure
	// or keep flag.
	flags := flagNames(t, filepath.Join("cmd", "mc", "play.go"))
	if len(flags) != 3 || !flags["name"] || !flags["fresh"] || !flags["no-seed"] {
		t.Errorf("mc play flags = %v, want exactly name, fresh and no-seed", flags)
	}
	if flags["keep"] || flags["skip"] || flags["insecure"] {
		t.Errorf("mc play has a forbidden flag: %v", flags)
	}

	// The mc demo flag set stays exactly {keep, name} and its golden output
	// stays present and unchanged in shape.
	demoFlags := flagNames(t, filepath.Join("cmd", "mc", "demo.go"))
	if len(demoFlags) != 2 || !demoFlags["keep"] || !demoFlags["name"] {
		t.Errorf("mc demo flags = %v, want exactly keep and name", demoFlags)
	}
	golden := readRepoFile(t, filepath.Join("internal", "demo", "testdata", "walkthrough.golden"))
	for _, want := range []string{
		"Merge Checkers demo: the M1 gate against ghfake",
		"1. Prepare the ghfake world (control API: org acme, user alice, repo acme/app, dev App install, checks observer)",
		"ok org=\"acme\"",
	} {
		if !strings.Contains(golden, want) {
			t.Errorf("internal/demo testdata golden missing %q", want)
		}
	}
	demoWorld := readRepoFile(t, filepath.Join("internal", "demo", "world.go"))
	for _, want := range []string{`Org  = "acme"`, `Repo = "app"`, `User = "alice"`} {
		if !strings.Contains(demoWorld, want) {
			t.Errorf("internal/demo/world.go lost default %q (demo defaults/golden must stay unchanged)", want)
		}
	}

	// play-state.json and stack.json carry no secret fields.
	stateSrc := readRepoFile(t, filepath.Join("internal", "play", "state.go"))
	for _, m := range regexp.MustCompile(`json:"([^"]+)"`).FindAllStringSubmatch(stateSrc, -1) {
		field := strings.ToLower(m[1])
		for _, banned := range []string{"token", "secret", "invite", "password", "private", "key"} {
			if strings.Contains(field, banned) {
				t.Errorf("play-state.json field %q looks like a secret", m[1])
			}
		}
	}
	stackFileSrc := readRepoFile(t, filepath.Join("internal", "devstack", "stackfile.go"))
	for _, banned := range []string{"invite", "token", "secret"} {
		if strings.Contains(strings.ToLower(stackFileSrc), banned) {
			t.Errorf("internal/devstack/stackfile.go references %q; stack.json stays unchanged", banned)
		}
	}

	// ---- Makefile: check recipe unchanged/browser-free; play target present ----
	makefile := readRepoFile(t, "Makefile")
	foundCheck := false
	for _, line := range strings.Split(makefile, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "check:") {
			foundCheck = true
			if trimmed != "check: fmt-check vet openapi sqlc-check api-check web-check web-e2e-check test" {
				t.Errorf("make check dependencies changed: %q", trimmed)
			}
			for _, banned := range []string{"play", "docker", "browser", "playwright"} {
				if strings.Contains(strings.ToLower(trimmed), banned) {
					t.Errorf("make check must stay unchanged, Docker-free and browser-free: %q", trimmed)
				}
			}
		}
		if strings.HasPrefix(trimmed, "test:") && (strings.Contains(strings.ToLower(trimmed), "docker") || strings.Contains(strings.ToLower(trimmed), "playwright")) {
			t.Errorf("make test must stay Docker-free/browser-free: %q", trimmed)
		}
	}
	if !foundCheck {
		t.Error("Makefile missing check target")
	}
	if !strings.Contains(makefile, "\nplay: build\n") {
		t.Error("Makefile play target must depend on build (which builds the Vite UI into internal/webui/assets and bin/mc)")
	}
	if !strings.Contains(makefile, "./bin/mc play") {
		t.Error("Makefile play target must run ./bin/mc play")
	}
	if !strings.Contains(makefile, "  play   build the UI and bin/mc") && !strings.Contains(makefile, "  play  build") {
		t.Error("Makefile help missing play target")
	}
	for _, banned := range []string{"--skip", "--insecure", "--bypass"} {
		if strings.Contains(makefile, banned) {
			t.Errorf("Makefile contains forbidden bypass flag %q", banned)
		}
	}

	// ---- README Try it: mc play section ----
	readme := readRepoFile(t, "README.md")
	playSection := sectionBetween(readme, "## Try it: `mc play`", "## Try it: `mc demo`")
	if playSection == "" {
		t.Fatal("README.md missing Try it: mc play section")
	}
	playFlat := strings.Join(strings.Fields(playSection), " ")
	for _, want := range []string{
		"make play",
		"Linux", "git` 2.40", "Node 26.15.1",
		"UI is not built; run make play (or make build)",
		"http://localhost:<port>", "127.0.0.1",
		"org `local`", "`alice` (owner)", "`bob` (write)", "`local/app`",
		"ruleset", "bootstrap invite", "15",
		"ci-workflow-edits", "first-check", "production prompt", "fake model",
		"play-model-script.json", "not a real model",
		"approve_url", "PR #1", "PR #2", "release request",
		"My keys", "Holds", "PR detail",
		"normal browser", "virtual authenticator",
		"DevTools", "More tools", "WebAuthn", "Enable virtual authenticator environment",
		"Add", "CTAP2", "internal", "resident keys", "user verification",
		"user verified", "Automatic presence simulation", "backup eligibility", "backup state",
		"Ctrl-C", "mc dev stop --name play",
		"--name NAME", "--fresh", "--no-seed", "--remove",
		"does not launch a browser",
		"memory only", "never written", "No credential or key is seeded",
	} {
		if !strings.Contains(playSection, want) && !strings.Contains(playFlat, want) {
			t.Errorf("README mc play section missing %q", want)
		}
	}
	for _, banned := range []string{"mct_", "ghp_", "ghs_", "AGE-SECRET-KEY-", "-----BEGIN", "SOPS_AGE_KEY="} {
		if strings.Contains(playSection, banned) {
			t.Errorf("README mc play section contains secret marker %q", banned)
		}
	}

	// ---- AGENTS playground bullet ----
	agents := readRepoFile(t, "AGENTS.md")
	agentsFlat := strings.Join(strings.Fields(agents), " ")
	for _, want := range []string{
		"`mc play [--name NAME] [--fresh] [--no-seed]`",
		"make play", "UI is not built; run make play (or make build)",
		"play-state.json",
		"one-time bootstrap invite", "real WebAuthn",
		"approve a setup policy", "PR #1", "PR #2", "release request",
		"Ctrl-C/`mc dev stop`", "`--fresh` requires a stopped stack", "`--no-seed`",
		"Docker-free and browser-free", "no bypass or seeded credentials",
		"Chromium virtual authenticator",
	} {
		if want == "" {
			continue
		}
		if !strings.Contains(agents, want) && !strings.Contains(agentsFlat, want) {
			t.Errorf("AGENTS.md missing playground wording %q", want)
		}
	}

	// ---- technical-design.md: commands/layout, ghfake, subsection, status, change log ----
	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"#123", "one-command local clickable UI playground `mc play` / `make play`",
		"internal/play/", "`token`, `demo`, `dev`, `play`",
		"mc play` seeds a local ghfake world",
		"### `mc play`",
		"`mc play [--name NAME] [--fresh] [--no-seed]`",
		"make play", "UI is not built; run make play (or make build)",
		"play-state.json", "play-model-script.json",
		"mc play` / `make play` one-command local UI playground built (#123)",
		"`mc play` / `make play` one-command local UI playground built (#123)",
		"devstack.Config.ModelScript",
		"no direct gate DB writes",
		"S-123-3", "S-123-4",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	changeLog := sectionText(tech, "## Change log")
	if !strings.Contains(changeLog, "#123 accepted plan") || !strings.Contains(changeLog, "blocking check none") || !strings.Contains(changeLog, "fresh review pending") {
		t.Error("docs/technical-design.md change log missing #123 row details")
	}
	techCurrent := strings.Replace(tech, changeLog, "", 1)
	if strings.Contains(techCurrent, "mc play` planned") || strings.Contains(techCurrent, "mc play planned") {
		t.Error("docs/technical-design.md current sections still say mc play is planned")
	}
	product := readRepoFile(t, filepath.Join("docs", "product.md"))
	if strings.Contains(product, "mc play") {
		t.Error("docs/product.md changed to mention mc play; product decisions were not in scope")
	}
	openapi := readRepoFile(t, filepath.Join("api", "openapi.yaml"))
	if strings.Contains(openapi, "mc play") || strings.Contains(openapi, "play-state") {
		t.Error("api/openapi.yaml changed for mc play; API surface was not in scope")
	}

	// No production role/auth/key/UI code imports internal/play.
	for _, rel := range []string{
		filepath.Join("internal", "signer"),
		filepath.Join("internal", "keys"),
		filepath.Join("internal", "webauthn"),
		filepath.Join("internal", "enroll"),
		filepath.Join("internal", "api"),
		filepath.Join("internal", "webui"),
	} {
		dir := filepath.Join(root, rel)
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil
			}
			text := string(data)
			if strings.Contains(text, "internal/play") || strings.Contains(text, "mc play") {
				t.Errorf("%s references mc play/internal/play; auth/key/API/UI production code must stay unchanged", path)
			}
			return nil
		})
	}

	// ---- Scenario ids exist ----
	wanted := []string{"S_123_1", "S_123_2", "S_123_4"}
	found := map[string]bool{}
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".mc", "bin", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(data)
		for _, id := range wanted {
			if regexp.MustCompile(`func Test` + id + `_`).MatchString(text) {
				found[id] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	for _, id := range wanted {
		if !found[id] {
			t.Errorf("no test named Test%s_* exists", id)
		}
	}
	e2eSrc := readRepoFile(t, filepath.Join("e2e", "stack", "s123_test.go"))
	specSrc := readRepoFile(t, filepath.Join("e2e", "web", "tests", "s123_play.spec.ts"))
	for _, src := range []struct{ name, text string }{{"e2e/stack/s123_test.go", e2eSrc}, {"e2e/web/tests/s123_play.spec.ts", specSrc}} {
		if !strings.Contains(src.text, "S-123-3") {
			t.Errorf("%s missing scenario id S-123-3", src.name)
		}
	}
	for _, src := range []struct{ name, text string }{{"e2e/stack/s123_test.go", e2eSrc}, {"e2e/web/tests/s123_play.spec.ts", specSrc}} {
		for _, banned := range []string{"MC_E2E_INVITE_URL", "insecure", "InsecureSkipVerify", "bypass"} {
			if strings.Contains(src.text, banned) {
				t.Errorf("%s contains forbidden bypass/invite-env surface %q", src.name, banned)
			}
		}
	}
	if strings.Contains(e2eSrc, "//go:build e2e") == false {
		t.Error("e2e/stack/s123_test.go must be behind //go:build e2e (not in make check)")
	}
}

func flagNames(t *testing.T, rel string) map[string]bool {
	t.Helper()
	root := repoRoot(t)
	path := filepath.Join(root, rel)
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	flags := map[string]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		idx := -1
		switch sel.Sel.Name {
		case "Bool", "String", "Int", "Int64", "Uint", "Float64", "Duration":
			idx = 0
		case "BoolVar", "StringVar", "IntVar", "Int64Var", "UintVar", "Float64Var", "DurationVar":
			idx = 1
		default:
			return true
		}
		if len(call.Args) <= idx {
			return true
		}
		lit, ok := call.Args[idx].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		name, err := strconv.Unquote(lit.Value)
		if err == nil {
			flags[name] = true
		}
		return true
	})
	return flags
}

func sectionBetween(doc, startHeading, endHeading string) string {
	start := strings.Index(doc, startHeading)
	if start < 0 {
		return ""
	}
	rest := doc[start+len(startHeading):]
	end := strings.Index(rest, endHeading)
	if end < 0 {
		return rest
	}
	return rest[:end]
}
