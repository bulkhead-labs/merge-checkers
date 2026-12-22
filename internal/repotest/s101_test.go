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
		"no retry", "zero usage",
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
		"| [Models](#model-providers) | In progress |",
		"| [Evals](#evals) | In progress |",
		"| M3 | **Model checks:**", "| In progress |",
		"#101", "invalid_usage", "EvidenceReference", "SeededEvidenceReference",
		"EvidenceCaseCount == 12", "#90 stays open",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
}
