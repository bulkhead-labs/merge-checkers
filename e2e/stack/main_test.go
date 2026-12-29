//go:build e2e

package stack

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/e2eweb"
)

var (
	mcBin           string
	repoRootDir     string
	browserMatrix   *e2eweb.Matrix
	activeBrowser   = e2eweb.DefaultBrowser
	activeBravePath string
)

// selectBrowser validates MC_E2E_BROWSER and MC_E2E_BRAVE_PATH and, for a
// non-default browser or MC_E2E_ONLY_BROWSER=1, restricts the Go tests to the
// ones the browser matrix selects. It runs before mc is built or any stack
// starts; there is no skip and no Chromium fallback.
func selectBrowser() error {
	m, err := e2eweb.Load(repoRootDir)
	if err != nil {
		return err
	}
	browser, err := e2eweb.ResolveBrowser(os.Getenv("MC_E2E_BROWSER"))
	if err != nil {
		return err
	}
	bravePath := ""
	if browser == e2eweb.BrowserBrave {
		bravePath = os.Getenv("MC_E2E_BRAVE_PATH")
		if err := e2eweb.ValidateBravePath(bravePath); err != nil {
			return err
		}
	}
	explicitRun := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "test.run" {
			explicitRun = true
		}
	})
	if explicitRun && browser != e2eweb.BrowserChromium {
		return fmt.Errorf("an explicit -run with MC_E2E_BROWSER=%s is not supported; select tests through e2e/web/browser-matrix.json", browser)
	}
	onlyBrowser := os.Getenv(e2eweb.OnlyBrowserEnv) == "1"
	if browser != e2eweb.BrowserChromium || onlyBrowser {
		names, err := m.SelectedGoTests(browser, onlyBrowser)
		if err != nil {
			return err
		}
		pattern := "^$"
		if len(names) > 0 {
			pattern = "^(" + strings.Join(names, "|") + ")$"
		}
		run := flag.Lookup("test.run")
		if run == nil {
			return fmt.Errorf("test.run flag is missing")
		}
		if err := run.Value.Set(pattern); err != nil {
			return fmt.Errorf("set test.run: %w", err)
		}
	}
	browserMatrix = m
	activeBrowser = browser
	activeBravePath = bravePath
	return nil
}

func browserInstallHint() string {
	switch activeBrowser {
	case e2eweb.BrowserFirefox, e2eweb.BrowserWebKit:
		return fmt.Sprintf("\nMC_E2E_BROWSER=%s needs the Playwright %s binary; install it with: (cd e2e/web && npx --no-install playwright install %s). There is no Chromium fallback.",
			activeBrowser, activeBrowser, activeBrowser)
	case e2eweb.BrowserBrave:
		return fmt.Sprintf("\nMC_E2E_BROWSER=brave could not start the Brave executable at MC_E2E_BRAVE_PATH=%s. There is no Chromium fallback.", activeBravePath)
	default:
		return ""
	}
}

func specTitleID(title string) string {
	fields := strings.Fields(title)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// assertPlaywrightReport checks a bounded JSON report against the exact
// expected test-title ids for the selected browser and spec files: expected
// count matches, nothing skipped/unexpected/flaky, no top-level errors, and
// every spec title is exactly one expected id with expected/passed results.
func assertPlaywrightReport(t *testing.T, report playwrightReport, wantIDs []string) []playwrightSpec {
	t.Helper()
	if len(report.Errors) != 0 {
		t.Errorf("Playwright report has %d top-level errors", len(report.Errors))
	}
	if report.Stats.Expected != len(wantIDs) || report.Stats.Skipped != 0 || report.Stats.Unexpected != 0 || report.Stats.Flaky != 0 {
		t.Errorf("Playwright stats = %+v, want expected=%d skipped=0 unexpected=0 flaky=0", report.Stats, len(wantIDs))
	}
	var specs []playwrightSpec
	collectPlaywrightSpecs(report.Suites, &specs)
	if len(specs) != len(wantIDs) {
		t.Errorf("Playwright report has %d specs (%v), want %v", len(specs), specTitles(specs), wantIDs)
	}
	byID := map[string]playwrightSpec{}
	want := map[string]bool{}
	for _, id := range wantIDs {
		want[id] = true
	}
	for _, spec := range specs {
		id := specTitleID(spec.Title)
		if !want[id] {
			t.Errorf("unexpected Playwright test %q", spec.Title)
			continue
		}
		if _, dup := byID[id]; dup {
			t.Errorf("Playwright report has more than one test for %s", id)
			continue
		}
		byID[id] = spec
		if !spec.Ok {
			t.Errorf("Playwright test %q is not ok", spec.Title)
		}
		if len(spec.Tests) == 0 {
			t.Errorf("Playwright test %q has no test results", spec.Title)
		}
		for _, test := range spec.Tests {
			if test.Status != "expected" || test.ExpectedStatus != "passed" {
				t.Errorf("Playwright test %q status = %q expectedStatus = %q", spec.Title, test.Status, test.ExpectedStatus)
			}
			if len(test.Results) == 0 {
				t.Errorf("Playwright test %q has no results", spec.Title)
			}
			for _, result := range test.Results {
				if result.Status != "passed" {
					t.Errorf("Playwright test %q result status = %q, want passed", spec.Title, result.Status)
				}
			}
		}
	}
	for _, id := range wantIDs {
		if _, ok := byID[id]; !ok {
			t.Errorf("Playwright report has no passing test carrying %s", id)
		}
	}
	return specs
}

func TestMain(m *testing.M) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		fmt.Fprintln(os.Stderr, "e2e: runtime.Caller failed")
		os.Exit(1)
	}
	repoRootDir = filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	flag.Parse()
	if err := selectBrowser(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: %v\n", err)
		os.Exit(1)
	}
	dir, err := os.MkdirTemp("", "mc-e2e-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: make temp dir: %v\n", err)
		os.Exit(1)
	}
	mcBin = filepath.Join(dir, "mc")
	build := exec.Command("go", "build", "-trimpath", "-o", mcBin, "./cmd/mc")
	build.Dir = repoRootDir
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: build mc: %v\n%s", err, out)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
