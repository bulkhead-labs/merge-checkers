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

// S-130 docs/status/changelog, secret-handling and no-new-surface guards for
// the M5-C mc init github slice.
func TestS_130_DocsAndIsolation(t *testing.T) {
	const module = "github.com/bulkhead-labs/merge-checkers/"
	root := repoRoot(t)

	for _, rel := range []string{
		filepath.Join("internal", "github", "manifest.go"),
		filepath.Join("internal", "github", "s130_test.go"),
		filepath.Join("internal", "ghfake", "manifest.go"),
		filepath.Join("internal", "ghfake", "s130_test.go"),
		filepath.Join("cmd", "mc", "init_github.go"),
		filepath.Join("cmd", "mc", "s130_test.go"),
		filepath.Join("internal", "repotest", "s130_test.go"),
	} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}

	// Scenario ids are carried by tests.
	githubTests := readRepoFile(t, filepath.Join("internal", "github", "s130_test.go"))
	ghfakeTests := readRepoFile(t, filepath.Join("internal", "ghfake", "s130_test.go"))
	cliTests := readRepoFile(t, filepath.Join("cmd", "mc", "s130_test.go"))
	for _, id := range []string{"S_127_5", "S_127_6", "S_127_7"} {
		if !strings.Contains(githubTests, id) && !strings.Contains(ghfakeTests, id) && !strings.Contains(cliTests, id) {
			t.Errorf("no test carries scenario id %s", id)
		}
	}

	// Redacted secret carrier and strict conversion in internal/github.
	manifest := readRepoFile(t, filepath.Join("internal", "github", "manifest.go"))
	for _, want := range []string{
		"type SecretBytes struct",
		"func (s SecretBytes) String() string",
		"func (s SecretBytes) GoString() string",
		"func (s SecretBytes) Format(",
		"func (s SecretBytes) LogValue() slog.Value",
		"func (s SecretBytes) MarshalJSON()",
		"func (s SecretBytes) MarshalText()",
		"func (s *SecretBytes) Clear()",
		"func (c *Client) ConvertAppManifest(",
		"app-manifests/",
		"maxManifestResponseBytes",
		"[redacted]",
		"GateAppPermissions",
		"repository_ruleset",
		"ValidateGateOrigin",
		"real GitHub requires an https origin",
		"real GitHub requires a non-loopback origin",
	} {
		if !strings.Contains(manifest, want) {
			t.Errorf("internal/github/manifest.go missing %q", want)
		}
	}
	if strings.Contains(manifest, "Authorization") {
		t.Error("manifest conversion must not send an Authorization header")
	}
	if strings.Contains(manifest, "getsops") || strings.Contains(manifest, "sopsage") {
		t.Error("internal/github must not import SOPS")
	}

	// CLI: no DB, no shell, no bypass, no secret in argv/env, admin token read once.
	cli := readRepoFile(t, filepath.Join("cmd", "mc", "init_github.go"))
	for _, banned := range []string{
		"pgx", "database/sql", "os/exec", "exec.Command", "InsecureSkipVerify",
		"os.Setenv", "--skip", "--no-verify", "--insecure",
		"SELECT ", "INSERT ", "UPDATE ",
	} {
		if strings.Contains(cli, banned) {
			t.Errorf("cmd/mc/init_github.go contains forbidden %q", banned)
		}
	}
	for _, want := range []string{
		"sealInitSecrets",
		"sopsage.Sealer",
		"secrets.AppPrivateKey",
		"secrets.GitHubWebhookSecret",
		"secrets.GitHubOAuthClientID",
		"secrets.GitHubOAuthClientSecret",
		"refusing to overwrite existing secrets file",
		"mode 0600",
		"subtle.ConstantTimeCompare",
		"127.0.0.1:0",
		"admin.Clear()",
		"clear(adminToken)",
		"checkInitProductPermissions",
		"doctor.Run(",
		"github-app.json",
	} {
		if !strings.Contains(cli, want) {
			t.Errorf("cmd/mc/init_github.go missing %q", want)
		}
	}
	initSrc := readRepoFile(t, filepath.Join("cmd", "mc", "init.go"))
	if !strings.Contains(initSrc, `case "github":`) || !strings.Contains(initSrc, "runInitGithub(") {
		t.Error("cmd/mc/init.go does not dispatch the github stage")
	}
	if !strings.Contains(initSrc, `case "keys":`) || !strings.Contains(initSrc, "runInitKeys(") {
		t.Error("cmd/mc/init.go changed the keys stage dispatch")
	}

	// ghfake manifest registration page + unauthenticated conversion + slice.
	ghfakeManifest := readRepoFile(t, filepath.Join("internal", "ghfake", "manifest.go"))
	for _, want := range []string{
		"handleManifestNew", "handleCreateFromManifest", "handleAppInstallNew",
		"manifestCodeTTL", "manifestPending", "AppBySlug",
		"/settings/apps/new", "StatusFound",
	} {
		if !strings.Contains(ghfakeManifest, want) {
			t.Errorf("internal/ghfake/manifest.go missing %q", want)
		}
	}
	router := readRepoFile(t, filepath.Join("internal", "ghfake", "router.go"))
	if !strings.Contains(router, `OperationID: "apps/create-from-manifest", Auth: authSpecNone`) {
		t.Error("ghfake route table missing unauthenticated apps/create-from-manifest")
	}
	if !strings.Contains(router, `Pattern: "/app-manifests/{code}/conversions"`) {
		t.Error("ghfake route table missing the conversion path")
	}
	slice := readRepoFile(t, filepath.Join("internal", "ghfake", "testdata", "github-openapi", "slice.json"))
	if !strings.Contains(slice, `"apps/create-from-manifest"`) {
		t.Error("pinned OpenAPI slice missing apps/create-from-manifest")
	}
	readme := readRepoFile(t, filepath.Join("internal", "ghfake", "testdata", "github-openapi", "README.md"))
	if !strings.Contains(readme, "apps/create-from-manifest") || !strings.Contains(readme, "146fbdb7b683cf79123a2f78a637bdacf08225f75bdd476928855571ee62fd85") {
		t.Error("slice README not updated for apps/create-from-manifest")
	}

	// .gitignore covers local SOPS secrets and the non-secret hint.
	gitignore := readRepoFile(t, ".gitignore")
	for _, want := range []string{"/secrets/", "/github-app.json"} {
		if !strings.Contains(gitignore, want) {
			t.Errorf(".gitignore missing %q", want)
		}
	}

	// Docs: status/layout/init section/M5 note/change-log; product unchanged.
	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"M5-C `mc init github` built (#130",
		"M5-C built in #130",
		"Built in #130 (`mc init github`)",
		"mc init github --org ORG --origin URL",
		"--signer-age-identity-file",
		"--app-age-identity-file",
		"--admin-token-file FILE",
		"sopsage.Sealer",
		"github-app.json",
		"apps/create-from-manifest",
		"blocking check none",
		"fresh security review pass",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	changelog := sectionText(tech, "## Change log")
	if !strings.Contains(changelog, "M5-C `mc init github` manifest flow, SOPS sealing, install verification and advisory review built (#130") {
		t.Error("change log missing #130 row")
	}
	if strings.Contains(changelog, "TESTCOUNT") {
		t.Error("change log still has the test-count placeholder")
	}
	product := readRepoFile(t, "docs/product.md")
	for _, want := range []string{
		"**`mc init`** checks what the org's plan allows; creates the team's own",
		"App permissions: checks write; pull requests write; contents read; members",
	} {
		if !strings.Contains(product, want) {
			t.Errorf("docs/product.md changed unexpectedly, missing %q", want)
		}
	}

	// No API/UI/MCP/DB/event/signer/engine dependencies on the init CLI.
	for _, dir := range []string{filepath.Join("web", "src"), filepath.Join("internal", "mcp"), filepath.Join("internal", "api")} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if strings.HasSuffix(path, ".go") || strings.HasSuffix(path, ".ts") || strings.HasSuffix(path, ".tsx") {
				data, _ := os.ReadFile(path)
				if strings.Contains(string(data), "internal/secrets/sopsage") || strings.Contains(string(data), "init_github") {
					t.Errorf("UI/API/MCP references init/SOPS implementation in %s", path)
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
	// No new dependencies relative to the accepted baseline modules list check:
	// manifest/init code only imports stdlib and existing internal packages.
	allowedCLIImports := map[string]bool{
		"context": true, "crypto/rand": true, "crypto/subtle": true,
		"encoding/base64": true, "encoding/json": true, "errors": true,
		"flag": true, "fmt": true, "html/template": true, "io": true,
		"net": true, "net/http": true, "net/url": true, "os": true,
		"path/filepath": true, "regexp": true, "sort": true, "strconv": true,
		"strings": true, "sync": true, "syscall": true, "time": true,
		"filippo.io/age":                         true,
		"github.com/google/go-github/v93/github": true,
		module + "internal/doctor":               true,
		module + "internal/github":               true,
		module + "internal/secrets":              true,
		module + "internal/secrets/appkey":       true,
		module + "internal/secrets/sopsage":      true,
		module + "internal/settings":             true,
	}
	src, err := os.ReadFile(filepath.Join(root, "cmd", "mc", "init_github.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filepath.Join(root, "cmd", "mc", "init_github.go"), src, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse init_github.go: %v", err)
	}
	for _, spec := range file.Imports {
		imp, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		if !allowedCLIImports[imp] {
			t.Errorf("cmd/mc/init_github.go imports unexpected %s", imp)
		}
	}
}
