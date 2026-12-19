package pathrule_test

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
)

func TestS_21_3_WorkflowDeniesOrdinaryPasses(t *testing.T) {
	rule := pathrule.Workflows()
	for _, status := range []string{"added", "modified", "removed", "renamed"} {
		t.Run(status, func(t *testing.T) {
			e := pathrule.Entry{Status: status, Path: ".github/workflows/ci.yml"}
			if status == "renamed" {
				e.PreviousPath = "docs/ci.yml"
			}
			res := rule.Evaluate(pathrule.Input{Entries: []pathrule.Entry{e}, Complete: true})
			requireDeny(t, res)
		})
	}

	t.Run("ordinary paths pass with no findings", func(t *testing.T) {
		entries := []pathrule.Entry{
			{Status: "modified", Path: "docs/readme.md"},
			{Status: "added", Path: "README.md"},
			{Status: "modified", Path: ".github/CODEOWNERS"},
			{Status: "modified", Path: ".github/dependabot.yml"},
			{Status: "modified", Path: "sub/.github/workflows/x.yml"},
			{Status: "modified", Path: ".github-workflows/x.yml"},
			{Status: "modified", Path: "workflows/.github/x"},
		}
		res := rule.Evaluate(pathrule.Input{Entries: entries, Complete: true})
		requirePass(t, res)
		if len(res.Findings) != 0 {
			t.Fatalf("expected no findings, got %+v", res.Findings)
		}
	})
}

func TestS_21_3_WorkflowsRuleValidates(t *testing.T) {
	if err := pathrule.Workflows().Validate(); err != nil {
		t.Fatalf("Workflows().Validate() = %v, want nil", err)
	}
	bad := []pathrule.Rule{
		{Check: "ci-workflow-edits", Protected: nil},
		{Check: "ci-workflow-edits", Protected: []string{""}},
		{Check: "ci-workflow-edits", Protected: []string{"/x"}},
		{Check: "ci-workflow-edits", Protected: []string{"a//b"}},
		{Check: "ci-workflow-edits", Protected: []string{"../x"}},
		{Check: "ci-workflow-edits", Protected: []string{".GitHub/WORKFLOWS"}},
		{Check: "ci-workflow-edits", Protected: []string{"a/./b"}},
		{Check: "ci-workflow-edits", Protected: []string{"a/."}},
		{Check: "ci-workflow-edits", Protected: []string{"a\x00b"}},
		{Check: "", Protected: []string{".github/workflows"}},
	}
	for i, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("case %d: Validate() = nil for %+v, want error", i, r)
		}
		res := r.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: "docs/readme.md"}},
			Complete: true,
		})
		if res.Outcome != pathrule.Error {
			t.Errorf("case %d: Evaluate Outcome = %q, want error", i, res.Outcome)
		}
		if !hasFinding(res, pathrule.KindInvalidRule, "", "") {
			t.Errorf("case %d: missing invalid-rule finding: %+v", i, res.Findings)
		}
	}
}
