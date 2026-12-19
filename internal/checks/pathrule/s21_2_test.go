package pathrule_test

import (
	"math/rand/v2"
	"strconv"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
)

func TestS_21_2_TruncatedListNeverPasses(t *testing.T) {
	rule := pathrule.Workflows()

	t.Run("3000 ordinary entries incomplete", func(t *testing.T) {
		entries := make([]pathrule.Entry, 3000)
		for i := range entries {
			entries[i] = pathrule.Entry{
				Status: "modified",
				Path:   "docs/file-" + strconv.Itoa(i) + ".md",
			}
		}
		res := rule.Evaluate(pathrule.Input{Entries: entries, Complete: false})
		requireError(t, res)
		if !hasFinding(res, pathrule.KindIncompleteFileList, "", "") {
			t.Fatalf("missing incomplete-file-list finding: %+v", res.Findings)
		}
	})

	t.Run("zero value input", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{})
		requireError(t, res)
		if !hasFinding(res, pathrule.KindIncompleteFileList, "", "") {
			t.Fatalf("missing incomplete-file-list finding: %+v", res.Findings)
		}
	})

	t.Run("truncated plus workflow denies", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: ".github/workflows/ci.yml"}},
			Complete: false,
		})
		requireDeny(t, res)
		if !hasFinding(res, pathrule.KindIncompleteFileList, "", "") ||
			!hasFinding(res, pathrule.KindProtectedPath, ".github/workflows/ci.yml", pathrule.SideNew) {
			t.Fatalf("expected both protected-path and incomplete findings, got %+v", res.Findings)
		}
	})
}

func TestS_21_2_PropertyIncompleteNeverPasses(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x21, 0x2226))
	rule := pathrule.Workflows()
	statuses := []string{"added", "modified", "removed", "renamed", "copied", "changed", "unchanged"}
	paths := []string{
		"docs/a.md",
		".github/workflows/ci.yml",
		"sub/.github/workflows/ci.yml",
		".github/CODEOWNERS",
		".github",
		"./docs/a.md",
		".github/workflows/\u200Bci.yml",
		"",
		"bad\x00path",
		"%252egithub/workflows/x.yml",
	}
	for i := 0; i < 1000; i++ {
		n := rng.IntN(5)
		entries := make([]pathrule.Entry, 0, n)
		for j := 0; j < n; j++ {
			status := statuses[rng.IntN(len(statuses))]
			e := pathrule.Entry{
				Status: status,
				Path:   paths[rng.IntN(len(paths))],
			}
			if status == "renamed" || status == "copied" {
				e.PreviousPath = paths[rng.IntN(len(paths))]
			}
			entries = append(entries, e)
		}
		links := []pathrule.Link{}
		if rng.IntN(3) == 0 {
			links = append(links, pathrule.Link{
				Path:   ".github/workflows/x.yml",
				Target: "../../scripts/x.yml",
			})
		}
		res := rule.Evaluate(pathrule.Input{
			Entries:  entries,
			Links:    links,
			Complete: false,
		})
		if res.Outcome == pathrule.Pass || res.Outcome == "" {
			t.Fatalf("case %d: Outcome = %q, input = %+v", i, res.Outcome, entries)
		}
	}
}
