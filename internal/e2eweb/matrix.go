// Package e2eweb is the single Go source for the browser matrix that selects
// what the real-stack Playwright run exercises in each browser (#358). The
// matrix file e2e/web/browser-matrix.json lists, per browser, the spec files
// and the test-title ids expected in them, plus the classification of every
// Go e2e test as browser-free or mapped to spec files.
package e2eweb

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	BrowserChromium = "chromium"
	BrowserFirefox  = "firefox"
	BrowserWebKit   = "webkit"
	BrowserBrave    = "brave"

	DefaultBrowser = BrowserChromium
	OnlyBrowserEnv = "MC_E2E_ONLY_BROWSER"
	MatrixRelPath  = "e2e/web/browser-matrix.json"
)

// AllowedBrowsers is the exact set accepted by MC_E2E_BROWSER.
var AllowedBrowsers = []string{BrowserChromium, BrowserFirefox, BrowserWebKit, BrowserBrave}

// Matrix mirrors e2e/web/browser-matrix.json. Browsers maps a browser name to
// spec file -> expected test-title ids. GoTests classifies every Test function
// in e2e/stack as browser-free or mapped to the spec file(s) it drives.
type Matrix struct {
	Browsers map[string]map[string][]string `json:"browsers"`
	GoTests  struct {
		BrowserFree []string            `json:"browserFree"`
		Specs       map[string][]string `json:"specs"`
	} `json:"goTests"`
}

// Load reads the matrix for repoRoot.
func Load(repoRoot string) (*Matrix, error) {
	path := filepath.Join(repoRoot, filepath.FromSlash(MatrixRelPath))
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", MatrixRelPath, err)
	}
	var m Matrix
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", MatrixRelPath, err)
	}
	if len(m.Browsers) == 0 {
		return nil, fmt.Errorf("%s has no browsers", MatrixRelPath)
	}
	for _, browser := range AllowedBrowsers {
		if _, ok := m.Browsers[browser]; !ok {
			return nil, fmt.Errorf("%s is missing browser %q", MatrixRelPath, browser)
		}
	}
	for browser := range m.Browsers {
		if !isAllowedBrowser(browser) {
			return nil, fmt.Errorf("%s has unknown browser %q; allowed values: %s", MatrixRelPath, browser, strings.Join(AllowedBrowsers, ", "))
		}
	}
	return &m, nil
}

func isAllowedBrowser(name string) bool {
	for _, allowed := range AllowedBrowsers {
		if name == allowed {
			return true
		}
	}
	return false
}

// ResolveBrowser validates MC_E2E_BROWSER; empty means the default chromium.
func ResolveBrowser(raw string) (string, error) {
	if raw == "" {
		return DefaultBrowser, nil
	}
	if isAllowedBrowser(raw) {
		return raw, nil
	}
	return "", fmt.Errorf("MC_E2E_BROWSER=%q is not supported; allowed values: %s", raw, strings.Join(AllowedBrowsers, ", "))
}

// ValidateBravePath requires MC_E2E_BRAVE_PATH to be an absolute path to an
// existing executable regular file.
func ValidateBravePath(path string) error {
	if path == "" {
		return fmt.Errorf("MC_E2E_BRAVE_PATH is required when MC_E2E_BROWSER=%s", BrowserBrave)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("MC_E2E_BRAVE_PATH=%q must be an absolute path to the Brave executable", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("MC_E2E_BRAVE_PATH=%q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("MC_E2E_BRAVE_PATH=%q is not a regular file", path)
	}
	if info.Mode()&0o111 == 0 {
		return fmt.Errorf("MC_E2E_BRAVE_PATH=%q is not executable", path)
	}
	return nil
}

// PlaywrightEnv returns the new non-secret child env entries for browser:
// always MC_E2E_BROWSER, and MC_E2E_BRAVE_PATH only for brave (ignored for
// every other browser).
func PlaywrightEnv(browser, bravePath string) []string {
	env := []string{"MC_E2E_BROWSER=" + browser}
	if browser == BrowserBrave {
		env = append(env, "MC_E2E_BRAVE_PATH="+bravePath)
	}
	return env
}

// HasSpec reports whether browser lists specFile.
func (m *Matrix) HasSpec(browser, specFile string) bool {
	specs, ok := m.Browsers[browser]
	if !ok {
		return false
	}
	_, ok = specs[specFile]
	return ok
}

// SelectSpecFiles returns the candidates the browser lists, in candidate
// order. A candidate absent from the chromium matrix is an error: the helper
// is for spec files the Go runner knows how to drive.
func (m *Matrix) SelectSpecFiles(browser string, candidates []string) ([]string, error) {
	if _, ok := m.Browsers[browser]; !ok {
		return nil, fmt.Errorf("unknown browser %q; allowed values: %s", browser, strings.Join(AllowedBrowsers, ", "))
	}
	var out []string
	for _, candidate := range candidates {
		if !m.HasSpec(BrowserChromium, candidate) {
			return nil, fmt.Errorf("spec %s is not in the %s browser matrix", candidate, BrowserChromium)
		}
		if m.HasSpec(browser, candidate) {
			out = append(out, candidate)
		}
	}
	return out, nil
}

// ExpectedIDs returns the expected test-title ids for one browser and spec
// file.
func (m *Matrix) ExpectedIDs(browser, specFile string) ([]string, error) {
	specs, ok := m.Browsers[browser]
	if !ok {
		return nil, fmt.Errorf("unknown browser %q; allowed values: %s", browser, strings.Join(AllowedBrowsers, ", "))
	}
	ids, ok := specs[specFile]
	if !ok {
		return nil, fmt.Errorf("spec %s is not listed for browser %s", specFile, browser)
	}
	return append([]string(nil), ids...), nil
}

// ExpectedIDsFor returns the expected ids for the selected files in order.
func (m *Matrix) ExpectedIDsFor(browser string, files []string) ([]string, error) {
	var out []string
	for _, file := range files {
		ids, err := m.ExpectedIDs(browser, file)
		if err != nil {
			return nil, err
		}
		out = append(out, ids...)
	}
	return out, nil
}

// SelectedGoTests returns the sorted Go test names to run for browser: its
// browser-free tests plus every test mapped to a spec the browser lists, or
// only the browser tests when onlyBrowser is true.
func (m *Matrix) SelectedGoTests(browser string, onlyBrowser bool) ([]string, error) {
	browserSpecs, ok := m.Browsers[browser]
	if !ok {
		return nil, fmt.Errorf("unknown browser %q; allowed values: %s", browser, strings.Join(AllowedBrowsers, ", "))
	}
	var out []string
	seen := map[string]bool{}
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	if !onlyBrowser {
		for _, name := range m.GoTests.BrowserFree {
			add(name)
		}
	}
	for name, specs := range m.GoTests.Specs {
		for _, spec := range specs {
			if _, ok := browserSpecs[spec]; ok {
				add(name)
				break
			}
		}
	}
	sort.Strings(out)
	return out, nil
}
