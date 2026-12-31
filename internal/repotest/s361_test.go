package repotest

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// S-361-6: the product source (web/src, cmd, and non-test internal packages
// except internal/e2eweb) never names Playwright's passkey binding,
// navigator.webdriver or an MC_E2E_ setting. Test passkeys stay in test code;
// nothing in the product can detect or allow them.
func TestS_361_6_ProductSourceDoesNotReferenceTestPasskeys(t *testing.T) {
	root := repoRoot(t)
	forbidden := []string{
		"__pwWebAuthn",
		"credentials.install",
		"navigator.webdriver",
		"MC_E2E_",
	}
	scanned := 0
	check := func(rel, text string) {
		scanned++
		for _, needle := range forbidden {
			if idx := strings.Index(text, needle); idx >= 0 {
				line := 1 + strings.Count(text[:idx], "\n")
				t.Errorf("%s:%d names %q; the product must not reference test passkeys or test settings", rel, line, needle)
			}
		}
	}

	webSrc := filepath.Join(root, "web", "src")
	if err := filepath.WalkDir(webSrc, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		check(filepath.ToSlash(rel), string(data))
		return nil
	}); err != nil {
		t.Fatalf("walk web/src: %v", err)
	}

	checkGoTree := func(dir string, skipDirs map[string]bool) {
		t.Helper()
		if err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if skipDirs[entry.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			check(filepath.ToSlash(rel), string(data))
			return nil
		}); err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	checkGoTree("cmd", map[string]bool{})
	checkGoTree("internal", map[string]bool{"e2eweb": true})
	if scanned < 50 {
		t.Fatalf("scanned only %d product files, want the product source tree", scanned)
	}
}
