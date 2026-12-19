package pathrule_test

import (
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
)

func FuzzEvaluate(f *testing.F) {
	seeds := []struct {
		path, prev, status, linkPath, linkTarget string
		complete                                 bool
	}{
		{".github/workflows/ci.yml", "", "modified", "", "", true},
		{".GitHub/WORKFLOWS/x.yml", "", "added", "", "", true},
		{".github//workflows/x.yml", "", "modified", "", "", true},
		{"a/../.github/workflows/x.yml", "", "removed", "", "", true},
		{`"\056github/workflows/x.yml"`, "", "modified", "", "", true},
		{"%252egithub%2Fworkflows/x.yml", "", "modified", "", "", true},
		{"docs/readme.md", "", "modified", ".github/workflows/x.yml", "../../scripts/x.yml", true},
		{".github/workflows/x.yml\x00", "", "modified", "", "", true},
		{"bad\x00path", "", "modified", "", "", true},
		{"", "", "renamed", "", "", true},
		{"docs/a.md", ".github/workflows/old.yml", "renamed", "", "", true},
		{"docs/a.md", "", "modified", "", "", false},
		{strings.Repeat("a", pathrule.MaxPathBytes+1), "", "modified", "", "", true},
	}
	for _, s := range seeds {
		f.Add(s.path, s.prev, s.status, s.linkPath, s.linkTarget, s.complete)
	}

	rule := pathrule.Workflows()
	f.Fuzz(func(t *testing.T, path, prev, status, linkPath, linkTarget string, complete bool) {
		entries := []pathrule.Entry{{Status: status, Path: path, PreviousPath: prev}}
		var links []pathrule.Link
		if linkPath != "" || linkTarget != "" {
			links = append(links, pathrule.Link{Path: linkPath, Target: linkTarget})
		}
		res := rule.Evaluate(pathrule.Input{Entries: entries, Links: links, Complete: complete})
		switch res.Outcome {
		case pathrule.Pass, pathrule.Deny, pathrule.Error:
		default:
			t.Fatalf("invalid outcome %q for input path=%q prev=%q", res.Outcome, path, prev)
		}
		if strings.HasPrefix(path, ".github/workflows/") || strings.HasPrefix(prev, ".github/workflows/") {
			if res.Outcome != pathrule.Deny {
				t.Fatalf("raw workflow path gave outcome %q, want deny (path=%q prev=%q)", res.Outcome, path, prev)
			}
		}
	})
}
