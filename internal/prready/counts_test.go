package prready

import (
	"strings"
	"testing"
)

func TestS_278_5_ParseNoskipSummary(t *testing.T) {
	got, err := ParseNoskipSummary("some output\n{\"Action\":\"pass\"}\ntests: 12 passed, 0 skipped\n")
	if err != nil {
		t.Fatalf("ParseNoskipSummary: %v", err)
	}
	if got != (Counts{Passed: 12, Skipped: 0}) {
		t.Errorf("counts = %+v, want 12 passed 0 skipped", got)
	}

	got, err = ParseNoskipSummary("tests: 1 passed, 0 skipped\ntests: 4 passed, 2 skipped\n")
	if err != nil {
		t.Fatalf("ParseNoskipSummary with two summaries: %v", err)
	}
	if got != (Counts{Passed: 4, Skipped: 2}) {
		t.Errorf("counts = %+v, want last summary 4 passed 2 skipped", got)
	}

	for _, bad := range []string{"", "no summary here", "tests: 12 passed"} {
		if _, err := ParseNoskipSummary(bad); err == nil {
			t.Errorf("ParseNoskipSummary(%q) succeeded, want error", bad)
		}
	}
}

func TestS_278_5_ParseVitestSummary(t *testing.T) {
	plain := " Test Files  3 passed (3)\n      Tests  27 passed (27)\n   Start at  12:00\n"
	got, err := ParseVitestSummary(plain)
	if err != nil {
		t.Fatalf("ParseVitestSummary(plain): %v", err)
	}
	if got != (Counts{Passed: 27, Skipped: 0}) {
		t.Errorf("counts = %+v, want 27 passed 0 skipped", got)
	}

	withSkipped := "\x1b[2m      Tests \x1b[22m\x1b[1m\x1b[32m26 passed\x1b[39m\x1b[22m \x1b[90m|\x1b[39m \x1b[33m1 skipped\x1b[39m\x1b[90m (27)\x1b[39m\n"
	got, err = ParseVitestSummary(withSkipped)
	if err != nil {
		t.Fatalf("ParseVitestSummary(color): %v", err)
	}
	if got != (Counts{Passed: 26, Skipped: 1}) {
		t.Errorf("counts = %+v, want 26 passed 1 skipped", got)
	}

	for _, bad := range []struct {
		name string
		text string
	}{
		{"missing", " Test Files  3 passed (3)\n"},
		{"failed", "      Tests  1 failed | 2 passed (3)\n"},
		{"todo", "      Tests  2 passed | 1 todo (3)\n"},
		{"mismatch", "      Tests  2 passed (3)\n"},
		{"garbage token", "      Tests  lots passed (3)\n"},
	} {
		t.Run(bad.name, func(t *testing.T) {
			if _, err := ParseVitestSummary(bad.text); err == nil {
				t.Errorf("ParseVitestSummary(%q) succeeded, want error", bad.text)
			}
		})
	}
}

func TestS_278_5_CountsAdd(t *testing.T) {
	got := (Counts{Passed: 12, Skipped: 0}).Add(Counts{Passed: 3, Skipped: 1})
	if got != (Counts{Passed: 15, Skipped: 1}) {
		t.Errorf("Add = %+v, want 15 passed 1 skipped", got)
	}
}

func TestS_278_5_FormatBlock(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	walks := WalkSummary{Ranges: []WalkRange{{Path: "web/src/s419_random_steps.test.tsx", Start: 10000, End: 11999}}}
	got := FormatBlock(278, sha, Counts{Passed: 15, Skipped: 0}, Counts{}, Counts{Passed: 7, Skipped: 0}, false, walks)
	want := "pr-ready: PR #278 at " + sha + "\n" +
		"- make check: passed (15 passed, 0 skipped)\n" +
		"- random steps: passed (web/src/s419_random_steps.test.tsx 10000-11999)\n" +
		"- make build: passed (0 passed, 0 skipped)\n" +
		"- make e2e: passed (7 passed, 0 skipped)\n"
	if got != want {
		t.Errorf("FormatBlock =\n%s\nwant\n%s", got, want)
	}

	skipped := FormatBlock(278, sha, Counts{Passed: 15, Skipped: 0}, Counts{}, Counts{}, true, WalkSummary{Skipped: true})
	if !strings.HasSuffix(skipped, "- make e2e: skipped — no changed path matches .github/workflows/e2e.yml paths (0 passed, 0 skipped)\n") {
		t.Errorf("FormatBlock skipped e2e line = %q", skipped)
	}
	if !strings.Contains(skipped, "- random steps: skipped — no changed path under web/ (0 passed, 0 skipped)\n") {
		t.Errorf("FormatBlock skipped random steps line = %q", skipped)
	}
}
