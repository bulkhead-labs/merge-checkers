package repotest

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestS_101_DocsAndStatus(t *testing.T) {
	evalSpec := readRepoFile(t, filepath.Join("docs", "spec", "eval-report.md"))
	for _, want := range []string{
		"EvidenceReference", "SeededEvidenceReference", "ValidateAgainst",
		"EvidenceCaseCount", "mandatory trusted", "invalid_usage",
		"truncated copy of `evals/seeded`",
	} {
		if !strings.Contains(evalSpec, want) {
			t.Errorf("docs/spec/eval-report.md missing %q", want)
		}
	}
	modelSpec := readRepoFile(t, filepath.Join("docs", "spec", "model-checks.md"))
	for _, want := range []string{
		"invalid_usage", "usage_missing", "EvidenceReference",
		"SeededEvidenceReference", "ValidateAgainst", "EvidenceCaseCount",
		"no retry", "zero usage", "M3 is Done",
	} {
		if !strings.Contains(modelSpec, want) {
			t.Errorf("docs/spec/model-checks.md missing %q", want)
		}
	}
	decisionSpec := readRepoFile(t, filepath.Join("docs", "spec", "decision-events.md"))
	for _, want := range []string{"invalid_usage", "usage_missing"} {
		if !strings.Contains(decisionSpec, want) {
			t.Errorf("docs/spec/decision-events.md missing %q", want)
		}
	}
	evalsReadme := readRepoFile(t, filepath.Join("evals", "README.md"))
	for _, want := range []string{
		"invalid_usage", "missing_usage", "SeededEvidenceReference",
		"12-case", "trusted", "EvidenceReference",
	} {
		if !strings.Contains(evalsReadme, want) {
			t.Errorf("evals/README.md missing %q", want)
		}
	}
	reportsReadme := readRepoFile(t, filepath.Join("evals", "reports", "README.md"))
	for _, want := range []string{"EvidenceReference", "SeededEvidenceReference", "12-case", "trusted"} {
		if !strings.Contains(reportsReadme, want) {
			t.Errorf("evals/reports/README.md missing %q", want)
		}
	}
	readme := readRepoFile(t, "README.md")
	for _, want := range []string{"invalid_usage", "missing_usage", "m3-seeded-evidence-v1", "12-case seeded corpus"} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md missing %q", want)
		}
	}
	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"| [Models](#model-providers) | Done |",
		"| [Evals](#evals) | Done |",
		"| M3 | **Model checks:**",
		"evals/reports/m3-seeded-2026-12-22.json",
		"#101", "invalid_usage", "EvidenceReference", "SeededEvidenceReference",
		"EvidenceCaseCount == 12", "M3 is Done and #90 closes",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	foundM3RowDone := false
	for _, line := range strings.Split(tech, "\n") {
		if strings.HasPrefix(line, "| M3 | **Model checks:**") &&
			strings.HasSuffix(strings.TrimSpace(line), "| Done |") {
			foundM3RowDone = true
		}
	}
	if !foundM3RowDone {
		t.Error("docs/technical-design.md build order M3 row is not Done")
	}
	if head, _, ok := strings.Cut(tech, "## Change log"); !ok {
		t.Error("docs/technical-design.md missing Change log section")
	} else if strings.Contains(head, "#90 stays open") {
		t.Error("docs/technical-design.md still says #90 stays open outside historical change log")
	}
}
