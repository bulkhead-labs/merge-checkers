package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testSentinel = "999999937"

func writeRepoFiles(t *testing.T, rels ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, rel := range rels {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("// stub\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func writeList(t *testing.T, root string, entries []listedCase) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "list.json")
	for i := range entries {
		if entries[i].File != "" && !filepath.IsAbs(entries[i].File) {
			entries[i].File = filepath.Join(root, filepath.FromSlash(entries[i].File))
		}
	}
	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeRawList(t *testing.T, data string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "list.json")
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func runGuard(t *testing.T, root, listPath string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runMain([]string{"-list", listPath, "-root", root, "-sentinel", testSentinel}, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestEveryRandomStepTestTakesSentinelSeed(t *testing.T) {
	t.Run("all present passes", func(t *testing.T) {
		root := writeRepoFiles(t,
			"web/src/s419_random_steps.test.tsx",
			"web/src/s369_random_steps.test.ts",
			"web/src/nested/s999_random_steps.test.tsx",
		)
		list := writeList(t, root, []listedCase{
			{Name: "suite > walks: seed 1", File: "web/src/s419_random_steps.test.tsx"},
			{Name: "suite > walks: seed 999999937", File: "web/src/s419_random_steps.test.tsx"},
			{Name: "walks: seed 999999937", File: "web/src/s369_random_steps.test.ts"},
			{Name: "nested > seed 999999937", File: "web/src/nested/s999_random_steps.test.tsx"},
			{Name: "some other test", File: "web/src/App.test.tsx"},
		})
		code, stdout, stderr := runGuard(t, root, list)
		if code != 0 {
			t.Fatalf("exit %d, want 0\nstderr: %s", code, stderr)
		}
		if !strings.Contains(stdout, "3 random-step tests take seed "+testSentinel) {
			t.Errorf("stdout = %q, want the test count and sentinel", stdout)
		}
	})

	t.Run("one file missing from the listing is named", func(t *testing.T) {
		root := writeRepoFiles(t,
			"web/src/s419_random_steps.test.tsx",
			"web/src/s369_random_steps.test.tsx",
		)
		list := writeList(t, root, []listedCase{
			{Name: "walks: seed 999999937", File: "web/src/s419_random_steps.test.tsx"},
		})
		code, _, stderr := runGuard(t, root, list)
		if code == 0 {
			t.Fatal("exit 0, want failure for a random-step test with no listed case")
		}
		for _, want := range []string{
			"web/src/s369_random_steps.test.tsx",
			"it.each(withExtraSeeds(SEEDS))",
			"seed %i",
		} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
		if strings.Contains(stderr, "s419_random_steps") {
			t.Errorf("stderr names the passing file too:\n%s", stderr)
		}
	})

	t.Run("skipped or absent case is named", func(t *testing.T) {
		root := writeRepoFiles(t, "web/src/s999_random_steps.test.tsx")
		// vitest list leaves out skipped cases, so a skipped it.skip.each case
		// shows up as only the fixed seeds, as does an it.each(SEEDS).
		list := writeList(t, root, []listedCase{
			{Name: "walks: seed 1", File: "web/src/s999_random_steps.test.tsx"},
			{Name: "walks: seed 2", File: "web/src/s999_random_steps.test.tsx"},
		})
		code, _, stderr := runGuard(t, root, list)
		if code == 0 {
			t.Fatal("exit 0, want failure when no listed case takes the sentinel seed")
		}
		for _, want := range []string{
			"web/src/s999_random_steps.test.tsx",
			"it.each(withExtraSeeds(SEEDS))",
			`seed %i`,
			testSentinel,
		} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr missing %q:\n%s", want, stderr)
			}
		}
	})

	t.Run("similar file names do not satisfy each other", func(t *testing.T) {
		root := writeRepoFiles(t,
			"web/src/s999_random_steps.test.tsx",
			"web/src/nested/s999_random_steps.test.tsx",
		)
		list := writeList(t, root, []listedCase{
			{Name: "walks: seed 999999937", File: "web/src/s999_random_steps.test.tsx"},
			{Name: "walks: seed 999999937", File: "other/web/src/nested/s999_random_steps.test.tsx"},
		})
		code, _, stderr := runGuard(t, root, list)
		if code == 0 {
			t.Fatal("exit 0, want failure for a case listed under another directory")
		}
		if !strings.Contains(stderr, "web/src/nested/s999_random_steps.test.tsx") {
			t.Errorf("stderr missing the nested file:\n%s", stderr)
		}
		if strings.Contains(stderr, "walkguard: web/src/s999_random_steps.test.tsx:") {
			t.Errorf("stderr names the file that has its case:\n%s", stderr)
		}
	})

	t.Run("a sentinel that is only part of another number does not count", func(t *testing.T) {
		for _, title := range []string{
			"walks: seed 9999999370",
			"walks: seed 1999999937",
			"walks: noseed 999999937",
			"walks: seed 0999999937",
		} {
			t.Run(title, func(t *testing.T) {
				root := writeRepoFiles(t, "web/src/s999_random_steps.test.tsx")
				list := writeList(t, root, []listedCase{
					{Name: title, File: "web/src/s999_random_steps.test.tsx"},
				})
				code, _, stderr := runGuard(t, root, list)
				if code == 0 {
					t.Fatalf("exit 0 for title %q, want failure", title)
				}
				if !strings.Contains(stderr, "web/src/s999_random_steps.test.tsx") {
					t.Errorf("stderr missing the file name:\n%s", stderr)
				}
			})
		}
	})

	t.Run("empty, bad or missing listing fails", func(t *testing.T) {
		root := writeRepoFiles(t, "web/src/s999_random_steps.test.tsx")
		for name, list := range map[string]string{
			"empty array":  "[]",
			"empty file":   "",
			"bad JSON":     "{not json",
			"null listing": "null",
		} {
			t.Run(name, func(t *testing.T) {
				code, _, stderr := runGuard(t, root, writeRawList(t, list))
				if code == 0 {
					t.Fatalf("exit 0 for %s, want failure", name)
				}
				if strings.TrimSpace(stderr) == "" {
					t.Error("stderr is empty; want a message saying what failed")
				}
			})
		}
		t.Run("missing file", func(t *testing.T) {
			code, _, stderr := runGuard(t, root, filepath.Join(t.TempDir(), "absent.json"))
			if code == 0 {
				t.Fatal("exit 0 for a missing list file, want failure")
			}
			if !strings.Contains(stderr, "read Vitest list") {
				t.Errorf("stderr = %q, want a read error", stderr)
			}
		})
	})

	t.Run("no discovered random-step test fails", func(t *testing.T) {
		root := writeRepoFiles(t, "web/src/App.test.tsx")
		list := writeRawList(t, `[{"name":"x: seed 999999937","file":"/whatever/web/src/App.test.tsx"}]`)
		code, _, stderr := runGuard(t, root, list)
		if code == 0 {
			t.Fatal("exit 0 with no random-step tests, want failure")
		}
		if !strings.Contains(stderr, "no random-step tests") {
			t.Errorf("stderr = %q, want it to say no random-step tests were found", stderr)
		}
	})
}

func TestSentinelIsPositiveWholeNumber(t *testing.T) {
	if DefaultSentinel != testSentinel {
		t.Fatalf("DefaultSentinel = %q, want %q", DefaultSentinel, testSentinel)
	}
	root := writeRepoFiles(t, "web/src/s999_random_steps.test.tsx")
	list := writeRawList(t, "[]")
	for _, bad := range []string{"0", "007", "-1", "abc", ""} {
		var stdout, stderr bytes.Buffer
		code := runMain([]string{"-list", list, "-root", root, "-sentinel", bad}, &stdout, &stderr)
		if code == 0 {
			t.Errorf("exit 0 for -sentinel %q, want failure", bad)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := runMain([]string{"-root", root}, &stdout, &stderr); code == 0 {
		t.Error("exit 0 without -list, want failure")
	}
	if code := runMain([]string{"-list", list, "extra"}, &stdout, &stderr); code == 0 {
		t.Error("exit 0 with a positional argument, want failure")
	}
}
