package repotest

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func makeDryRun(t *testing.T, target string) string {
	t.Helper()
	cmd := exec.Command("make", "-n", target)
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n %s: %v\n%s", target, err, out)
	}
	return string(out)
}

func TestS_52_3_BrowserFreeMakeCheckAndE2EWiring(t *testing.T) {
	makefile := readRepoFile(t, "Makefile")

	checkLine := ""
	for _, line := range strings.Split(makefile, "\n") {
		if strings.HasPrefix(line, "check:") {
			checkLine = line
			break
		}
	}
	if checkLine == "" {
		t.Fatal("Makefile has no check target")
	}
	if !strings.Contains(checkLine, "web-e2e-check") {
		t.Errorf("Makefile check prerequisites = %q, missing web-e2e-check", checkLine)
	}
	e2eLine := ""
	for _, line := range strings.Split(makefile, "\n") {
		if strings.HasPrefix(line, "e2e:") {
			e2eLine = line
			break
		}
	}
	if !strings.Contains(e2eLine, "web-e2e-deps") {
		t.Errorf("Makefile e2e target = %q, want dependency on web-e2e-deps", e2eLine)
	}
	if !regexp.MustCompile(`(?m)^\.PHONY:.*\bweb-e2e-deps\b.*\bweb-e2e-check\b`).MatchString(makefile) {
		t.Error("Makefile .PHONY does not list web-e2e-deps and web-e2e-check")
	}
	depsRecipe := targetRecipe(t, makefile, "web-e2e-deps")
	if !strings.Contains(depsRecipe, "cd e2e/web && npm ci --ignore-scripts --no-audit --no-fund") {
		t.Errorf("web-e2e-deps recipe = %q, want npm ci --ignore-scripts in e2e/web", depsRecipe)
	}
	checkRecipe := targetRecipe(t, makefile, "web-e2e-check")
	if !strings.Contains(checkRecipe, "cd e2e/web && ./node_modules/.bin/tsc --noEmit") {
		t.Errorf("web-e2e-check recipe = %q, want only tsc --noEmit in e2e/web", checkRecipe)
	}
	for _, forbidden := range []string{"playwright", "install", "chromium", "chrome"} {
		if strings.Contains(strings.ToLower(checkRecipe), forbidden) {
			t.Errorf("web-e2e-check recipe mentions %q; must only typecheck:\n%s", forbidden, checkRecipe)
		}
	}
	if !strings.Contains(makefile, "web-e2e-deps") || !strings.Contains(makefile, "web-e2e-check") {
		t.Error("Makefile help/targets missing web-e2e entries")
	}

	checkOut := makeDryRun(t, "check")
	for _, want := range []string{
		"cd e2e/web && npm ci --ignore-scripts --no-audit --no-fund",
		"cd e2e/web && ./node_modules/.bin/tsc --noEmit",
		"go vet -tags e2e ./e2e/...",
	} {
		if !strings.Contains(checkOut, want) {
			t.Errorf("make -n check missing %q:\n%s", want, checkOut)
		}
	}
	if regexp.MustCompile(`(?i)playwright\s+(test|install)`).MatchString(checkOut) {
		t.Errorf("make -n check invokes Playwright:\n%s", checkOut)
	}
	if regexp.MustCompile(`(?i)chrom(e|ium)`).MatchString(checkOut) {
		t.Errorf("make -n check mentions a browser binary:\n%s", checkOut)
	}
	if regexp.MustCompile(`(?m)go test[^\n]*-tags e2e`).MatchString(checkOut) {
		t.Errorf("make -n check runs go test -tags e2e:\n%s", checkOut)
	}

	e2eOut := makeDryRun(t, "e2e")
	for _, want := range []string{
		"cd e2e/web && npm ci --ignore-scripts --no-audit --no-fund",
		"go test -tags e2e -count=1 -timeout 20m -json ./e2e/... | go run ./internal/tools/noskip",
	} {
		if !strings.Contains(e2eOut, want) {
			t.Errorf("make -n e2e missing %q:\n%s", want, e2eOut)
		}
	}
	if strings.Contains(e2eOut, "playwright install") {
		t.Errorf("make -n e2e downloads a browser:\n%s", e2eOut)
	}
}

func TestS_52_3_PinnedPlaywrightProjectAndCDPHelper(t *testing.T) {
	root := repoRoot(t)

	var pkg struct {
		Type            string            `json:"type"`
		Engines         map[string]string `json:"engines"`
		Scripts         map[string]string `json:"scripts"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal([]byte(readRepoFile(t, "e2e/web/package.json")), &pkg); err != nil {
		t.Fatalf("parse e2e/web/package.json: %v", err)
	}
	exact := regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	for name, version := range pkg.DevDependencies {
		if !exact.MatchString(version) {
			t.Errorf("e2e/web devDependency %q = %q, want an exact version", name, version)
		}
	}
	if pkg.DevDependencies["playwright"] != "1.66.1" {
		t.Errorf("e2e/web playwright = %q, want 1.66.1", pkg.DevDependencies["playwright"])
	}
	if len(pkg.Dependencies) != 0 {
		t.Errorf("e2e/web runtime dependencies = %v, want none", pkg.Dependencies)
	}
	allowedDev := map[string]bool{"@types/node": true, "playwright": true, "typescript": true}
	for name := range pkg.DevDependencies {
		if !allowedDev[name] {
			t.Errorf("e2e/web has unexpected devDependency %q (no third-party WebAuthn/CBOR library)", name)
		}
	}
	if pkg.Scripts["typecheck"] != "tsc --noEmit" {
		t.Errorf("e2e/web typecheck script = %q, want tsc --noEmit", pkg.Scripts["typecheck"])
	}
	if pkg.Scripts["test"] != "playwright test" {
		t.Errorf("e2e/web test script = %q, want playwright test", pkg.Scripts["test"])
	}
	nvmrc := strings.TrimSpace(readRepoFile(t, ".nvmrc"))
	if pkg.Engines["node"] != nvmrc {
		t.Errorf("e2e/web engines.node = %q, .nvmrc = %q; want matching pinned Node", pkg.Engines["node"], nvmrc)
	}

	var lock struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version         string            `json:"version"`
			DevDependencies map[string]string `json:"devDependencies"`
		} `json:"packages"`
	}
	if err := json.Unmarshal([]byte(readRepoFile(t, "e2e/web/package-lock.json")), &lock); err != nil {
		t.Fatalf("parse e2e/web/package-lock.json: %v", err)
	}
	if lock.LockfileVersion < 2 {
		t.Errorf("e2e/web lockfileVersion = %d, want >= 2", lock.LockfileVersion)
	}
	if lock.Packages[""].DevDependencies["playwright"] != "1.66.1" {
		t.Errorf("e2e/web lockfile root playwright = %q, want 1.66.1", lock.Packages[""].DevDependencies["playwright"])
	}
	if lock.Packages["node_modules/playwright"].Version != "1.66.1" {
		t.Errorf("e2e/web locked playwright = %q, want 1.66.1", lock.Packages["node_modules/playwright"].Version)
	}
	if lock.Packages["node_modules/playwright-core"].Version != "1.66.1" {
		t.Errorf("e2e/web locked playwright-core = %q, want 1.66.1", lock.Packages["node_modules/playwright-core"].Version)
	}
	for name := range lock.Packages {
		lower := strings.ToLower(name)
		for _, forbidden := range []string{"webauthn", "fido", "cbor", "@playwright/test"} {
			if strings.Contains(lower, forbidden) {
				t.Errorf("e2e/web lockfile contains forbidden package %q", name)
			}
		}
	}

	config := readRepoFile(t, "e2e/web/playwright.config.ts")
	for _, want := range []string{
		`browserName: "chromium"`,
		"chromiumLaunchOptions",
		"workers: 1",
		"retries: 0",
		`outputDir: "test-results"`,
		`trace: "off"`,
		`screenshot: "off"`,
		`video: "off"`,
	} {
		if !strings.Contains(config, want) {
			t.Errorf("e2e/web/playwright.config.ts missing %q", want)
		}
	}
	for _, forbidden := range []string{"webServer", "headless: false", "headed"} {
		if strings.Contains(config, forbidden) {
			t.Errorf("e2e/web/playwright.config.ts contains %q", forbidden)
		}
	}

	helper := readRepoFile(t, "e2e/web/tests/support/webauthn.ts")
	for _, want := range []string{
		`PLAYWRIGHT_VERSION = "1.66.1"`,
		`CHROMIUM_REVISION = "1260"`,
		"headless: true",
		"newCDPSession",
		`"WebAuthn.enable"`,
		"enableUI: false",
		`"WebAuthn.addVirtualAuthenticator"`,
		`"WebAuthn.getCredentials"`,
		`"WebAuthn.removeVirtualAuthenticator"`,
		`"WebAuthn.disable"`,
		`ctap2Version: "ctap2_1"`,
		`transport: "internal"`,
		"hasResidentKey: true",
		"hasUserVerification: true",
		"isUserVerified: true",
		"automaticPresenceSimulation: true",
		"defaultBackupEligibility",
		"defaultBackupState",
		"parseAuthenticatorData",
		"decodeCBOR",
	} {
		if !strings.Contains(helper, want) {
			t.Errorf("e2e/web/tests/support/webauthn.ts missing %q", want)
		}
	}

	// No experimental Playwright WebAuthn API, and only non-secret loopback
	// settings (MC_APP_URL, the in-memory invite endpoint URL, and the
	// test-only release click shift in milliseconds) are read from the browser
	// test environment.
	allowedEnv := map[string]bool{
		"MC_APP_URL":              true,
		"MC_E2E_APP_ORIGIN":       true,
		"MC_E2E_INVITE_URL":       true,
		"MC_E2E_RELEASE_SHIFT_MS": true,
		"MC_E2E_BROWSER":          true,
		"MC_E2E_BRAVE_PATH":       true,
		"MC_E2E_CONTROL_URL":      true,
		"MC_E2E_CONTROL_TOKEN":    true,
	}
	type tsSource struct {
		rel  string
		text string
	}
	tsFiles := []tsSource{
		{rel: "e2e/web/playwright.config.ts", text: config},
		{rel: "e2e/web/tests/support/webauthn.ts", text: helper},
	}
	err := filepath.WalkDir(filepath.Join(root, "e2e", "web", "tests"), func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".ts") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		tsFiles = append(tsFiles, tsSource{rel: filepath.ToSlash(rel), text: readRepoFile(t, filepath.ToSlash(rel))})
		return nil
	})
	if err != nil {
		t.Fatalf("read e2e/web/tests: %v", err)
	}
	experimental := regexp.MustCompile(`\.credentials\s*\.\s*(install|add|save|export|import|clear|delete)|context\(\)\.credentials|context\.credentials`)
	envRead := regexp.MustCompile(`process\.env\.([A-Z0-9_]+)`)
	const composeFile = "e2e/web/tests/support/webkit_passkeys.ts"
	composeFound := false
	for _, src := range tsFiles {
		if src.rel == composeFile {
			composeFound = true
			continue
		}
		if experimental.MatchString(src.text) {
			t.Errorf("%s uses Playwright's browserContext.credentials API; only webkit_passkeys.ts may", src.rel)
		}
		for _, match := range envRead.FindAllStringSubmatch(src.text, -1) {
			if !allowedEnv[match[1]] {
				t.Errorf("%s reads process.env.%s; only non-secret loopback settings are allowed", src.rel, match[1])
			}
		}
	}
	if !composeFound {
		t.Errorf("e2e/web/tests/support/webkit_passkeys.ts is missing")
	} else {
		webkit := readRepoFile(t, composeFile)
		for _, want := range []string{"context.credentials.install()", "addInitScript", "PublicKeyCredential"} {
			if !strings.Contains(webkit, want) {
				t.Errorf("%s missing %q", composeFile, want)
			}
		}
		for _, match := range envRead.FindAllStringSubmatch(webkit, -1) {
			if !allowedEnv[match[1]] {
				t.Errorf("%s reads process.env.%s; only non-secret loopback settings are allowed", composeFile, match[1])
			}
		}
	}

	// S-52-1 Go harness boundary: npx subprocess, allowlisted non-secret env,
	// bounded reports, registered artifacts.
	harness := readRepoFile(t, "e2e/stack/s52_test.go")
	for _, want := range []string{
		`exec.CommandContext(ctx, "npx", args...)`,
		`[]string{"--no-install", "playwright", "test"}`,
		`"--reporter=json"`,
		`"MC_APP_URL=" + appURL`,
		"playwrightTimeout",
		"boundedBuffer",
		`RegisterArtifact("playwright-report.json"`,
		`RegisterArtifact("playwright-stderr.txt"`,
	} {
		if !strings.Contains(harness, want) {
			t.Errorf("e2e/stack/s52_test.go missing %q", want)
		}
	}
	mcEnv := regexp.MustCompile(`"MC_[A-Z0-9_]+`)
	for _, match := range mcEnv.FindAllString(harness, -1) {
		name := strings.Trim(match, `"`)
		if !allowedEnv[name] {
			t.Errorf("e2e/stack/s52_test.go passes %s; only non-secret loopback settings are allowed", match)
		}
	}
	// The S-54 browser harness uses only the same allowlisted non-secret
	// loopback environment for its Playwright subprocess.
	s54Harness := readRepoFile(t, "e2e/stack/s54_test.go")
	for _, match := range mcEnv.FindAllString(s54Harness, -1) {
		name := strings.Trim(match, `"`)
		if !allowedEnv[name] {
			t.Errorf("e2e/stack/s54_test.go passes %s; only non-secret loopback settings are allowed", match)
		}
	}
	for _, forbidden := range []string{"DatabaseURL", "readToken", "controlTok", "userToken", "checkToken", "DATABASE_URL", "SECRET"} {
		if strings.Contains(harness, forbidden) {
			t.Errorf("e2e/stack/s52_test.go mentions %q; Playwright must not receive secrets", forbidden)
		}
	}
}

func TestS_52_3_DocsCIAndScenarioIds(t *testing.T) {
	root := repoRoot(t)

	// CI remains one check job; setup-node caches both lockfiles; no browser
	// install and no e2e run.
	doc := ciWorkflow(t)
	jobs := stringMap(t, doc["jobs"], "jobs")
	if len(jobs) != 1 || jobs["check"] == nil {
		t.Fatalf("ci jobs = %v, want exactly one job check", mapKeys(jobs))
	}
	_, steps := ciCheckJob(t)
	sha := regexp.MustCompile(`^[0-9a-f]{40}$`)
	foundNode := false
	for _, step := range steps {
		uses, _ := step["uses"].(string)
		if !strings.HasPrefix(uses, "actions/setup-node@") {
			continue
		}
		foundNode = true
		if !sha.MatchString(strings.TrimPrefix(uses, "actions/setup-node@")) {
			t.Errorf("setup-node ref %q is not a pinned SHA", uses)
		}
		with, _ := step["with"].(map[string]any)
		if with["cache"] != "npm" {
			t.Errorf("setup-node cache = %v, want npm", with["cache"])
		}
		cachePaths, _ := with["cache-dependency-path"].(string)
		for _, want := range []string{"web/package-lock.json", "e2e/web/package-lock.json"} {
			if !strings.Contains(cachePaths, want) {
				t.Errorf("setup-node cache-dependency-path = %q, missing %q", cachePaths, want)
			}
		}
	}
	if !foundNode {
		t.Error("check job has no actions/setup-node step")
	}
	ciText := readRepoFile(t, ".github/workflows/ci.yml")
	for _, forbidden := range []string{"playwright install", "chromium", "make e2e"} {
		if strings.Contains(strings.ToLower(ciText), forbidden) {
			t.Errorf("ci.yml mentions %q; browser e2e lives in e2e.yml and ci.yml stays browser-free", forbidden)
		}
	}

	gitignore := readRepoFile(t, ".gitignore")
	for _, want := range []string{
		"e2e/test-results/",
		"e2e/playwright-report/",
		"e2e/web/test-results/",
		"e2e/web/playwright-report/",
	} {
		if !strings.Contains(gitignore, want) {
			t.Errorf(".gitignore missing %q", want)
		}
	}

	buildDoc := readDesign(t, "build-and-ci.md")
	for _, want := range []string{"e2e/web/", "Playwright 1.66.1", "1260", "web-e2e-check", "MC_APP_URL", "WebAuthn.addVirtualAuthenticator"} {
		if !strings.Contains(buildDoc, want) {
			t.Errorf("docs/design/build-and-ci.md missing %q", want)
		}
	}
	keysDoc := readDesign(t, "keys.md")
	for _, want := range []string{
		"1.66.1", "1260", "WebAuthn", "01020304-0506-0708-0102-030405060708",
		"isResidentCredential", "NotAllowedError", "defaultBackupEligibility",
		"defaultBackupState", "ctap2_1", "37-byte", "none", "ES256/P-256",
	} {
		if !strings.Contains(keysDoc, want) {
			t.Errorf("docs/design/keys.md missing spike finding %q", want)
		}
	}
	build := sectionText(buildDoc, "### Where the work runs") + "\n" + sectionText(buildDoc, "### The loop")
	for _, want := range []string{"e2e/web", "web-e2e-check", "MC_APP_URL", "Playwright"} {
		if !strings.Contains(build, want) {
			t.Errorf("docs/design/build-and-ci.md Build pipeline missing %q", want)
		}
	}
	keysNotBuilt := sectionText(keysDoc, "## Not built yet")
	for _, want := range []string{"extension data"} {
		if !strings.Contains(keysNotBuilt, want) {
			t.Errorf("docs/design/keys.md Not built yet missing %q", want)
		}
	}

	readme := readRepoFile(t, "README.md")
	for _, want := range []string{"e2e/web/", "playwright@1.66.1", "1260", "make web-e2e-check", "make e2e", "MC_APP_URL"} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md missing %q", want)
		}
	}
	agents := readRepoFile(t, "AGENTS.md")
	for _, want := range []string{"e2e/web/", "playwright@1.66.1", "1260", "web-e2e-check", "MC_APP_URL", "CDP WebAuthn"} {
		if !strings.Contains(agents, want) {
			t.Errorf("AGENTS.md missing %q", want)
		}
	}

	// Scenario ids: S-52-1 in Go and Playwright, S-52-2 in Playwright, S-52-3
	// here in repotest.
	goWalkWanted := []string{"S_52_1", "S_52_3"}
	foundGo := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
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
		for _, id := range goWalkWanted {
			if regexp.MustCompile(`func Test` + id + `_`).MatchString(text) {
				foundGo[id] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk Go tests: %v", err)
	}
	for _, id := range goWalkWanted {
		if !foundGo[id] {
			t.Errorf("no Go test named Test%s_* exists", id)
		}
	}
	for _, spec := range []struct {
		file string
		id   string
	}{
		{"e2e/web/tests/s52_1_harness.spec.ts", "S-52-1"},
		{"e2e/web/tests/s52_2_virtual_authenticator.spec.ts", "S-52-2"},
	} {
		content := readRepoFile(t, spec.file)
		if !strings.Contains(content, `test("`+spec.id) {
			t.Errorf("%s has no test title carrying %s", spec.file, spec.id)
		}
	}
}
