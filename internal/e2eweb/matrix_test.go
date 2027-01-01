package e2eweb

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func loadRepoMatrix(t *testing.T) *Matrix {
	t.Helper()
	m, err := Load(repoRoot(t))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return m
}

func TestS_358_1_BrowserMatrixCoversChromium(t *testing.T) {
	m := loadRepoMatrix(t)
	if got, err := ResolveBrowser(""); err != nil || got != BrowserChromium {
		t.Fatalf("ResolveBrowser(\"\") = %q, %v; want the default chromium", got, err)
	}
	entries, err := os.ReadDir(filepath.Join(repoRoot(t), "e2e", "web", "tests"))
	if err != nil {
		t.Fatalf("read e2e/web/tests: %v", err)
	}
	specs := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".spec.ts") {
			continue
		}
		specs++
		ids, ok := m.Browsers[BrowserChromium][entry.Name()]
		if !ok {
			t.Errorf("chromium matrix is missing spec %s", entry.Name())
			continue
		}
		if len(ids) == 0 {
			t.Errorf("chromium matrix lists no expected ids for %s", entry.Name())
		}
	}
	if specs == 0 {
		t.Fatal("no spec files found in e2e/web/tests")
	}
	if len(m.Browsers[BrowserChromium]) != specs {
		t.Errorf("chromium matrix has %d spec files, want %d", len(m.Browsers[BrowserChromium]), specs)
	}
	if env := PlaywrightEnv(BrowserChromium, "/should/be/ignored"); !reflect.DeepEqual(env, []string{"MC_E2E_BROWSER=chromium"}) {
		t.Errorf("PlaywrightEnv(chromium) = %v, want only MC_E2E_BROWSER=chromium (brave path ignored)", env)
	}
}

func TestS_358_2_BrowserMatrixSelectsListedTests(t *testing.T) {
	m := loadRepoMatrix(t)
	cases := []struct {
		browser  string
		files    []string
		selected []string
		ids      []string
		goTests  []string
	}{
		{
			browser: BrowserFirefox,
			files: []string{
				"s259_11_setup_status_unknown.spec.ts",
				"s364_dialog.spec.ts",
				"s369_states.spec.ts",
				"s52_1_harness.spec.ts",
				"s54_enroll.spec.ts",
			},
			selected: []string{"s52_1_harness.spec.ts", "s54_enroll.spec.ts"},
			ids:      []string{"S-52-1", "S-54-4"},
			goTests: []string{
				"TestS_259_11_UnknownSetupStatusAndStoredInvites",
				"TestS_364_KeyConfirmationDialog",
				"TestS_369_2_AddKeyStates",
				"TestS_52_1_PlaywrightHarnessRealStack",
				"TestS_54_4_BrowserEnrollmentAndDevStack",
			},
		},
		{
			browser: BrowserWebKit,
			// WebKit runs the passkey-free screens, the main passkey path
			// (S-201-9), adding a key (S-369-1), denying (S-436-1) and
			// rejecting a change (S-379-1) through Playwright's test
			// passkeys over the HTTPS gate. The S-54-4 enrollment contract stays out because it
			// checks the http://localhost origin itself.
			files: []string{
				"s201_9_people.spec.ts",
				"s259_11_setup_status_unknown.spec.ts",
				"s364_dialog.spec.ts",
				"s366_list.spec.ts",
				"s367_states.spec.ts",
				"s369_add_key.spec.ts",
				"s369_states.spec.ts",
				"s379_reject.spec.ts",
				"s436_deny.spec.ts",
				"s52_1_harness.spec.ts",
			},
			selected: []string{"s52_1_harness.spec.ts", "s201_9_people.spec.ts"},
			ids:      []string{"S-52-1", "S-201-9"},
			goTests: []string{
				"TestS_201_9_AddTeammateWhoReleases",
				"TestS_259_11_UnknownSetupStatusAndStoredInvites",
				"TestS_364_KeyConfirmationDialog",
				"TestS_366_1_OnePullRequestList",
				"TestS_367_2_ChangeStates",
				"TestS_369_1_AddAnotherKey",
				"TestS_369_2_AddKeyStates",
				"TestS_379_1_RejectFromThePage",
				"TestS_436_1_DenyFromThePage",
				"TestS_52_1_PlaywrightHarnessRealStack",
			},
		},
	}
	for _, tc := range cases {
		browser := tc.browser
		var files []string
		for file := range m.Browsers[browser] {
			files = append(files, file)
		}
		if len(files) != len(tc.files) {
			t.Errorf("%s matrix has %v, want only the listed passkey-free specs %v", browser, files, tc.files)
		}
		for _, file := range tc.files {
			if !m.HasSpec(browser, file) {
				t.Errorf("%s matrix is missing passkey-free spec %s", browser, file)
			}
		}
		if m.HasSpec(browser, "s52_2_virtual_authenticator.spec.ts") || m.HasSpec(browser, "s54_enroll_register.spec.ts") {
			t.Errorf("%s matrix includes a passkey/CDP spec", browser)
		}
		only, err := m.SelectedGoTests(browser, true)
		if err != nil {
			t.Fatalf("SelectedGoTests(%s, only): %v", browser, err)
		}
		if !reflect.DeepEqual(only, tc.goTests) {
			t.Errorf("SelectedGoTests(%s, only) = %v, want %v", browser, only, tc.goTests)
		}
		withFree, err := m.SelectedGoTests(browser, false)
		if err != nil {
			t.Fatalf("SelectedGoTests(%s): %v", browser, err)
		}
		if len(withFree) != len(only)+len(m.GoTests.BrowserFree) {
			t.Errorf("SelectedGoTests(%s) = %v, want the %d browser tests plus %d browser-free tests", browser, withFree, len(only), len(m.GoTests.BrowserFree))
		}
		for _, name := range only {
			found := false
			for _, got := range withFree {
				if got == name {
					found = true
				}
			}
			if !found {
				t.Errorf("SelectedGoTests(%s) = %v, missing %s", browser, withFree, name)
			}
		}
		selected, err := m.SelectSpecFiles(browser, []string{
			"s52_1_harness.spec.ts",
			"s52_2_virtual_authenticator.spec.ts",
			"s54_enroll.spec.ts",
			"s54_enroll_register.spec.ts",
			"s201_9_people.spec.ts",
		})
		if err != nil {
			t.Fatalf("SelectSpecFiles(%s): %v", browser, err)
		}
		if !reflect.DeepEqual(selected, tc.selected) {
			t.Errorf("SelectSpecFiles(%s) = %v, want only the listed files in order", browser, selected)
		}
		ids, err := m.ExpectedIDsFor(browser, selected)
		if err != nil {
			t.Fatalf("ExpectedIDsFor(%s): %v", browser, err)
		}
		if !reflect.DeepEqual(ids, tc.ids) {
			t.Errorf("ExpectedIDsFor(%s) = %v, want %v", browser, ids, tc.ids)
		}
	}

	// Brave runs the full Chromium list, passkey specs included.
	if !reflect.DeepEqual(m.Browsers[BrowserBrave], m.Browsers[BrowserChromium]) {
		t.Error("brave matrix does not match the full chromium list")
	}
}

func TestS_358_3_UnknownBrowserRejected(t *testing.T) {
	for _, browser := range AllowedBrowsers {
		got, err := ResolveBrowser(browser)
		if err != nil || got != browser {
			t.Errorf("ResolveBrowser(%q) = %q, %v; want %q", browser, got, err, browser)
		}
	}
	for _, bad := range []string{"safari", "chrome", "chromium ", "Chromium", "edge"} {
		_, err := ResolveBrowser(bad)
		if err == nil {
			t.Errorf("ResolveBrowser(%q) succeeded, want an error", bad)
			continue
		}
		for _, want := range append([]string{bad}, AllowedBrowsers...) {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("ResolveBrowser(%q) error = %q, missing %q", bad, err, want)
			}
		}
	}
	m := loadRepoMatrix(t)
	if _, err := m.SelectSpecFiles("safari", []string{"s52_1_harness.spec.ts"}); err == nil {
		t.Error("SelectSpecFiles accepted an unknown browser")
	}
	if _, err := m.SelectedGoTests("safari", false); err == nil {
		t.Error("SelectedGoTests accepted an unknown browser")
	}
}

func TestS_358_4_BravePathValidation(t *testing.T) {
	dir := t.TempDir()
	executable := filepath.Join(dir, "brave")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(dir, "not-executable")
	if err := os.WriteFile(plain, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	subdir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBravePath(executable); err != nil {
		t.Errorf("ValidateBravePath(executable) = %v, want nil", err)
	}
	for name, path := range map[string]string{
		"empty":       "",
		"relative":    "brave",
		"missing":     filepath.Join(dir, "missing"),
		"directory":   subdir,
		"not-execute": plain,
	} {
		err := ValidateBravePath(path)
		if err == nil {
			t.Errorf("ValidateBravePath(%s=%q) succeeded, want an error", name, path)
			continue
		}
		if !strings.Contains(err.Error(), "MC_E2E_BRAVE_PATH") {
			t.Errorf("ValidateBravePath(%s) error = %q, want it to name MC_E2E_BRAVE_PATH", name, err)
		}
	}
}

func TestS_358_5_BraveLaunchAndEnv(t *testing.T) {
	m := loadRepoMatrix(t)
	// Brave is Chromium: it gets the full Chromium spec list, including the
	// passkey/CDP specs, and stays local-only.
	chromiumFiles := m.Browsers[BrowserChromium]
	braveFiles := m.Browsers[BrowserBrave]
	if len(braveFiles) != len(chromiumFiles) {
		t.Fatalf("brave has %d spec files, want %d (the full chromium list)", len(braveFiles), len(chromiumFiles))
	}
	for file, ids := range chromiumFiles {
		got, ok := braveFiles[file]
		if !ok {
			t.Errorf("brave matrix is missing chromium spec %s", file)
			continue
		}
		if !reflect.DeepEqual(got, ids) {
			t.Errorf("brave ids for %s = %v, want %v", file, got, ids)
		}
	}
	if got := PlaywrightEnv(BrowserBrave, "/opt/brave/brave"); !reflect.DeepEqual(got, []string{
		"MC_E2E_BROWSER=brave",
		"MC_E2E_BRAVE_PATH=/opt/brave/brave",
	}) {
		t.Errorf("PlaywrightEnv(brave) = %v", got)
	}
	for _, browser := range []string{BrowserChromium, BrowserFirefox, BrowserWebKit} {
		env := PlaywrightEnv(browser, "/opt/brave/brave")
		if len(env) != 1 || env[0] != "MC_E2E_BROWSER="+browser {
			t.Errorf("PlaywrightEnv(%s) = %v, want only MC_E2E_BROWSER", browser, env)
		}
	}
}
