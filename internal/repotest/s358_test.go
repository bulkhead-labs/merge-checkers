package repotest

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v3"

	"github.com/bulkhead-labs/merge-checkers/internal/e2eweb"
)

func loadBrowserMatrix(t *testing.T) *e2eweb.Matrix {
	t.Helper()
	m, err := e2eweb.Load(repoRoot(t))
	if err != nil {
		t.Fatalf("load browser matrix: %v", err)
	}
	return m
}

var specTestTitleRe = regexp.MustCompile(`(?m)\btest\("([^"]+)"`)

// specTestIDs returns the leading scenario id of each test("...") title in a
// spec file, in file order.
func specTestIDs(t *testing.T, specFile string) []string {
	t.Helper()
	text := readRepoFile(t, filepath.Join("e2e", "web", "tests", specFile))
	matches := specTestTitleRe.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		t.Errorf("%s has no test(\"...\") titles", specFile)
	}
	idRe := regexp.MustCompile(`^S-[0-9]+[A-Za-z0-9-]*$`)
	var ids []string
	for _, m := range matches {
		fields := strings.Fields(m[1])
		if len(fields) == 0 || !idRe.MatchString(fields[0]) {
			t.Errorf("%s test title %q does not start with an S- id", specFile, m[1])
			continue
		}
		ids = append(ids, fields[0])
	}
	return ids
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// goStackTests returns every func Test... in e2e/stack/*_test.go except
// TestMain, mapped to its body.
func goStackTests(t *testing.T) map[string]string {
	t.Helper()
	dir := filepath.Join(repoRoot(t), "e2e", "stack")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read e2e/stack: %v", err)
	}
	re := regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]+)\(`)
	out := map[string]string{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		text := readRepoFile(t, filepath.Join("e2e", "stack", entry.Name()))
		locs := re.FindAllStringSubmatchIndex(text, -1)
		for i, loc := range locs {
			name := text[loc[2]:loc[3]]
			if name == "TestMain" {
				continue
			}
			start := loc[0]
			end := len(text)
			if i+1 < len(locs) {
				end = locs[i+1][0]
			}
			if _, dup := out[name]; dup {
				t.Errorf("duplicate Go e2e test %s", name)
			}
			out[name] = text[start:end]
		}
	}
	return out
}

func stripGoComments(body string) string {
	reLine := regexp.MustCompile(`(?m)//.*$`)
	reBlock := regexp.MustCompile(`(?s)/\*.*?\*/`)
	return reLine.ReplaceAllString(reBlock.ReplaceAllString(body, ""), "")
}

var specLiteralRe = regexp.MustCompile(`"([a-z0-9_]+\.spec\.ts)"`)

func TestS_358_6_BrowserMatrixGuard(t *testing.T) {
	m := loadBrowserMatrix(t)
	root := repoRoot(t)
	chromium := m.Browsers[e2eweb.BrowserChromium]

	// (a)/(c): every spec file in e2e/web/tests is in the Chromium list and
	// every Chromium entry names an existing spec file.
	entries, err := os.ReadDir(filepath.Join(root, "e2e", "web", "tests"))
	if err != nil {
		t.Fatalf("read e2e/web/tests: %v", err)
	}
	specFiles := map[string]bool{}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".spec.ts") {
			specFiles[entry.Name()] = true
			if _, ok := chromium[entry.Name()]; !ok {
				t.Errorf("chromium browser matrix is missing spec file %s", entry.Name())
			}
		}
	}
	for specFile := range chromium {
		if !specFiles[specFile] {
			t.Errorf("chromium browser matrix names missing spec file %s", specFile)
		}
	}

	// (b)/(c): each Chromium entry lists exactly the leading ids of the spec's
	// test titles, and every id exists in that spec.
	for specFile, ids := range chromium {
		if !specFiles[specFile] {
			continue
		}
		titleIDs := specTestIDs(t, specFile)
		if len(ids) != len(titleIDs) {
			t.Errorf("chromium ids for %s = %v, want the %d test title ids %v", specFile, ids, len(titleIDs), titleIDs)
		}
		if !reflect.DeepEqual(sortedCopy(ids), sortedCopy(titleIDs)) {
			t.Errorf("chromium ids for %s = %v, want %v", specFile, ids, titleIDs)
		}
	}

	// (d) every other browser's files and ids are a subset of Chromium's.
	for browser, files := range m.Browsers {
		if browser == e2eweb.BrowserChromium {
			continue
		}
		for specFile, ids := range files {
			chromiumIDs, ok := chromium[specFile]
			if !ok {
				t.Errorf("%s browser matrix lists %s, which is not in the chromium list", browser, specFile)
				continue
			}
			allowed := map[string]bool{}
			for _, id := range chromiumIDs {
				allowed[id] = true
			}
			for _, id := range ids {
				if !allowed[id] {
					t.Errorf("%s browser matrix lists id %s for %s, which is not in the chromium list", browser, id, specFile)
				}
			}
		}
	}

	// (e) the files listed for Firefox and WebKit contain no passkey/CDP
	// helpers: no CDP virtual authenticator can run in those browsers.
	passkeyHelpers := []string{
		"CdpWebAuthn", "newHuman", "enrollKey", "signIn", "createCredential", "getAssertion", "newCDPSession",
	}
	for _, browser := range []string{e2eweb.BrowserFirefox, e2eweb.BrowserWebKit} {
		for specFile := range m.Browsers[browser] {
			text := readRepoFile(t, filepath.Join("e2e", "web", "tests", specFile))
			for _, helper := range passkeyHelpers {
				if strings.Contains(text, helper) {
					t.Errorf("%s browser lists %s, which uses passkey/CDP helper %s in a browser without CDP virtual authentication", browser, specFile, helper)
				}
			}
		}
	}

	// (f) every func Test... in e2e/stack is classified exactly once, and a
	// browser-free test does not mention Playwright, runM2Playwright or a spec
	// file.
	stackTests := goStackTests(t)
	browserFree := map[string]bool{}
	for _, name := range m.GoTests.BrowserFree {
		if browserFree[name] {
			t.Errorf("goTests.browserFree lists %s twice", name)
		}
		browserFree[name] = true
		if _, ok := stackTests[name]; !ok {
			t.Errorf("goTests.browserFree lists %s, which is not a Test function in e2e/stack", name)
		}
	}
	for name, specs := range m.GoTests.Specs {
		if _, ok := stackTests[name]; !ok {
			t.Errorf("goTests.specs lists %s, which is not a Test function in e2e/stack", name)
		}
		if browserFree[name] {
			t.Errorf("%s is listed as both browserFree and specs", name)
		}
		if len(specs) == 0 {
			t.Errorf("goTests.specs[%s] is empty", name)
		}
		for _, specFile := range specs {
			if _, ok := chromium[specFile]; !ok {
				t.Errorf("goTests.specs[%s] names %s, which is not in the chromium browser matrix", name, specFile)
			}
		}
		body := stripGoComments(stackTests[name])
		var bodySpecs []string
		for _, match := range specLiteralRe.FindAllStringSubmatch(body, -1) {
			bodySpecs = append(bodySpecs, match[1])
			found := false
			for _, listed := range specs {
				if listed == match[1] {
					found = true
				}
			}
			if !found {
				t.Errorf("%s passes spec %s, which goTests.specs[%s] does not list", name, match[1], name)
			}
		}
		_ = bodySpecs
	}
	for name, body := range stackTests {
		inFree := browserFree[name]
		_, inSpecs := m.GoTests.Specs[name]
		if !inFree && !inSpecs {
			t.Errorf("Go e2e test %s is not classified in goTests.browserFree or goTests.specs", name)
		}
		if inFree {
			cleaned := stripGoComments(body)
			for _, forbidden := range []string{".spec.ts", "Playwright", "runM2Playwright"} {
				if strings.Contains(cleaned, forbidden) {
					t.Errorf("%s is marked browserFree but mentions %q", name, forbidden)
				}
			}
		}
	}

	// (g) every spec file passed by the s52/s54/s123/m2 runners is in the
	// Chromium matrix.
	stackDir := filepath.Join(root, "e2e", "stack")
	stackEntries, err := os.ReadDir(stackDir)
	if err != nil {
		t.Fatalf("read e2e/stack: %v", err)
	}
	for _, entry := range stackEntries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		text := readRepoFile(t, filepath.Join("e2e", "stack", entry.Name()))
		for _, match := range specLiteralRe.FindAllStringSubmatch(text, -1) {
			if _, ok := chromium[match[1]]; !ok {
				t.Errorf("e2e/stack/%s names spec %s, which is not in the chromium browser matrix", entry.Name(), match[1])
			}
		}
	}
}

func TestS_358_3_MakefileRejectsUnknownBrowser(t *testing.T) {
	root := repoRoot(t)
	makefile := readRepoFile(t, "Makefile")
	for _, target := range []string{"e2e:", "e2e-browser:"} {
		line := ""
		for _, candidate := range strings.Split(makefile, "\n") {
			if strings.HasPrefix(candidate, target) {
				line = candidate
				break
			}
		}
		if line == "" {
			t.Fatalf("Makefile has no %s target", target)
		}
		if !strings.Contains(line, "e2e-browser-check") {
			t.Errorf("Makefile %s prerequisites = %q, want e2e-browser-check before web steps", target, line)
		}
	}
	if !regexp.MustCompile(`(?m)^\.PHONY:.*\be2e-browser\b.*\be2e-browser-check\b`).MatchString(makefile) {
		t.Error("Makefile .PHONY does not list e2e-browser and e2e-browser-check")
	}
	cmd := exec.Command("make", "e2e-browser-check", "MC_E2E_BROWSER=safari")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("make e2e-browser-check MC_E2E_BROWSER=safari succeeded, want a rejection:\n%s", out)
	}
	text := string(out)
	for _, want := range []string{"safari", "chromium", "firefox", "webkit", "brave"} {
		if !strings.Contains(text, want) {
			t.Errorf("make rejection = %q, missing %q", text, want)
		}
	}
	for _, browser := range []string{"chromium", "firefox", "webkit", "brave"} {
		ok := exec.Command("make", "e2e-browser-check", "MC_E2E_BROWSER="+browser)
		ok.Dir = root
		if out, err := ok.CombinedOutput(); err != nil {
			t.Errorf("make e2e-browser-check MC_E2E_BROWSER=%s failed: %v\n%s", browser, err, out)
		}
	}

	// make passes MC_E2E_BROWSER to the Go harness with chromium default for
	// e2e, and e2e-browser selects only the browser tests.
	dryDefault := makeDryRun(t, "e2e")
	if !strings.Contains(dryDefault, `MC_E2E_BROWSER="chromium" go test -tags e2e`) {
		t.Errorf("make -n e2e does not default MC_E2E_BROWSER=chromium:\n%s", dryDefault)
	}
	firefoxCmd := exec.Command("make", "-n", "e2e", "MC_E2E_BROWSER=firefox")
	firefoxCmd.Dir = root
	firefoxOut, err := firefoxCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n e2e MC_E2E_BROWSER=firefox: %v\n%s", err, firefoxOut)
	}
	if !strings.Contains(string(firefoxOut), `MC_E2E_BROWSER="firefox" go test -tags e2e`) {
		t.Errorf("make -n e2e MC_E2E_BROWSER=firefox does not pass firefox:\n%s", firefoxOut)
	}
	browserCmd := exec.Command("make", "-n", "e2e-browser", "MC_E2E_BROWSER=webkit")
	browserCmd.Dir = root
	browserOut, err := browserCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n e2e-browser MC_E2E_BROWSER=webkit: %v\n%s", err, browserOut)
	}
	if !strings.Contains(string(browserOut), `MC_E2E_BROWSER="webkit" MC_E2E_ONLY_BROWSER=1 go test -tags e2e`) {
		t.Errorf("make -n e2e-browser does not run only the browser tests:\n%s", browserOut)
	}
}

func TestS_358_5_PlaywrightConfigBrave(t *testing.T) {
	config := readRepoFile(t, "e2e/web/playwright.config.ts")
	for _, want := range []string{
		`process.env.MC_E2E_BROWSER`,
		`process.env.MC_E2E_BRAVE_PATH`,
		"browser-matrix.json",
		`browserName: "chromium"`,
		`launchOptions: { executablePath: bravePath }`,
		`browser as "firefox" | "webkit"`,
		"chromiumLaunchOptions",
	} {
		if !strings.Contains(config, want) {
			t.Errorf("e2e/web/playwright.config.ts missing %q", want)
		}
	}
	if strings.Count(config, "launchOptions") != 1 || strings.Count(config, "executablePath") != 1 {
		t.Errorf("playwright.config.ts must set launchOptions.executablePath only for brave")
	}
	// The Firefox/WebKit branch must not spread chromiumLaunchOptions
	// (headless Chromium-only launch options) into those browsers.
	firefoxBranch := regexp.MustCompile(`browser === "firefox" \|\| browser === "webkit"[\s\S]{0,200}?browserName`)
	match := firefoxBranch.FindString(config)
	if match == "" {
		t.Fatal("playwright.config.ts has no Firefox/WebKit branch")
	}
	if strings.Contains(match, "chromiumLaunchOptions") {
		t.Errorf("Firefox/WebKit config spreads chromiumLaunchOptions: %s", match)
	}

	// The Go subprocess env passes only allowlisted non-secret MC_ variables;
	// the browser selection adds only MC_E2E_BROWSER and (for brave)
	// MC_E2E_BRAVE_PATH.
	allowed := map[string]bool{
		"MC_APP_URL":              true,
		"MC_E2E_INVITE_URL":       true,
		"MC_E2E_RELEASE_SHIFT_MS": true,
		"MC_E2E_CONTROL_URL":      true,
		"MC_E2E_CONTROL_TOKEN":    true,
		"MC_E2E_BROWSER":          true,
		"MC_E2E_BRAVE_PATH":       true,
		// MC_INVITE_URL is only named by the s123 boundary check that rejects
		// it; it is never passed to the browser process.
		"MC_INVITE_URL": true,
	}
	mcEnv := regexp.MustCompile(`"MC_[A-Z0-9_]+`)
	entries, err := os.ReadDir(filepath.Join(repoRoot(t), "e2e", "stack"))
	if err != nil {
		t.Fatalf("read e2e/stack: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		text := readRepoFile(t, filepath.Join("e2e", "stack", entry.Name()))
		for _, match := range mcEnv.FindAllString(text, -1) {
			name := strings.Trim(match, `"`)
			if !allowed[name] {
				t.Errorf("e2e/stack/%s passes %s; only allowlisted non-secret settings are allowed", entry.Name(), match)
			}
		}
	}
	matrixGo := readRepoFile(t, filepath.Join("internal", "e2eweb", "matrix.go"))
	for _, want := range []string{`"MC_E2E_BROWSER=" + browser`, `"MC_E2E_BRAVE_PATH="+bravePath`} {
		if !strings.Contains(matrixGo, want) {
			t.Errorf("internal/e2eweb/matrix.go missing %q", want)
		}
	}
}

func TestS_358_7_WorkflowAndDocs(t *testing.T) {
	text := readRepoFile(t, filepath.Join(".github", "workflows", "e2e.yml"))
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("parse e2e.yml: %v", err)
	}
	jobs := stringMap(t, doc["jobs"], "e2e.jobs")
	job := stringMap(t, jobs["e2e"], "e2e.jobs.e2e")
	if timeout, ok := job["timeout-minutes"].(int); !ok || timeout != 45 {
		t.Errorf("e2e job timeout-minutes = %v, want the 45-minute cap kept", job["timeout-minutes"])
	}
	stepsRaw, _ := job["steps"].([]any)
	foundInstall, foundFirefox, foundWebKit := false, false, false
	for _, raw := range stepsRaw {
		step := stringMap(t, raw, "step")
		run, _ := step["run"].(string)
		switch strings.TrimSpace(run) {
		case "cd e2e/web && npx --no-install playwright install --with-deps firefox webkit":
			foundInstall = true
			requireNonPRStepIf(t, step, "Firefox/WebKit install")
		case "make e2e-browser MC_E2E_BROWSER=firefox":
			foundFirefox = true
			requireNonPRStepIf(t, step, "Firefox e2e")
		case "make e2e-browser MC_E2E_BROWSER=webkit":
			foundWebKit = true
			requireNonPRStepIf(t, step, "WebKit e2e")
		case "make e2e":
			if ifExpr, _ := step["if"].(string); strings.Contains(ifExpr, "pull_request") {
				t.Errorf("default chromium make e2e step must run on pull requests too: if = %q", ifExpr)
			}
		}
	}
	if !foundInstall || !foundFirefox || !foundWebKit {
		t.Errorf("e2e.yml extra browser steps missing: install=%v firefox=%v webkit=%v", foundInstall, foundFirefox, foundWebKit)
	}
	// The PR scope step and path filter stay untouched; extra browsers must
	// never be installed or run on pull requests.
	for _, want := range []string{
		"workflow_dispatch:",
		"github.event_name != 'pull_request'",
		"contents: read",
		"paths:",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("e2e.yml missing %q", want)
		}
	}

	buildDoc := readDesign(t, "build-and-ci.md")
	for _, want := range []string{
		"MC_E2E_BROWSER",
		"MC_E2E_BRAVE_PATH",
		"browser-matrix.json",
		"make e2e-browser",
		"firefox",
		"webkit",
		"brave",
		"S-52-1",
		"S-259-11",
		"S-54-4",
		"CDP",
	} {
		if !strings.Contains(buildDoc, want) {
			t.Errorf("docs/design/build-and-ci.md missing %q", want)
		}
	}
	keysDoc := readDesign(t, "keys.md")
	for _, want := range []string{"Firefox", "WebKit", "CDP"} {
		if !strings.Contains(keysDoc, want) {
			t.Errorf("docs/design/keys.md missing %q", want)
		}
	}
	agents := readRepoFile(t, "AGENTS.md")
	for _, want := range []string{"MC_E2E_BROWSER", "MC_E2E_BRAVE_PATH", "browser-matrix.json", "e2e-browser"} {
		if !strings.Contains(agents, want) {
			t.Errorf("AGENTS.md missing %q", want)
		}
	}
	readme := readRepoFile(t, "README.md")
	for _, want := range []string{"MC_E2E_BROWSER", "MC_E2E_BRAVE_PATH", "e2e-browser", "Firefox", "WebKit", "Brave"} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md missing %q", want)
		}
	}
}
