package repotest

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestS_107_ModelIDDocsAnd108Wording(t *testing.T) {
	modelChecks := readRepoFile(t, filepath.Join("docs", "spec", "model-checks.md"))
	for _, want := range []string{
		"model id 1..128 bytes",
		"no leading/trailing `/` or `//`",
		"slashless ids stay valid",
		"1..128 bytes",
		"non-empty segment separator",
	} {
		if !strings.Contains(modelChecks, want) {
			t.Errorf("docs/spec/model-checks.md missing %q", want)
		}
	}
	for _, stale := range []string{
		"1..128 printable",
		"1..128 characters",
	} {
		if strings.Contains(modelChecks, stale) {
			t.Errorf("docs/spec/model-checks.md still contains stale wording %q", stale)
		}
	}
	evalReport := readRepoFile(t, filepath.Join("docs", "spec", "eval-report.md"))
	for _, want := range []string{
		"1..128 bytes",
		"boundless/deepseek-v4.1-flash-1017-abliterated",
		"non-empty segment separator",
		"Model refs match `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`",
	} {
		if !strings.Contains(evalReport, want) {
			t.Errorf("docs/spec/eval-report.md missing %q", want)
		}
	}
	if strings.Contains(evalReport, "[A-Za-z0-9._:-]{0,63}") || strings.Contains(evalReport, "64-character") {
		t.Error("docs/spec/eval-report.md still contains old 64-character model id wording")
	}

	tech := readRepoFile(t, "docs/technical-design.md")
	for _, stale := range []string{
		"remains an open M3 decision",
	} {
		if strings.Contains(tech, stale) {
			t.Errorf("docs/technical-design.md still contains stale #108 wording %q", stale)
		}
	}
	for _, want := range []string{
		"Real-mode key source when M3 model keys live in the DB",
		"remains a later/M4 open item, not an M3 decision",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	readme := readRepoFile(t, filepath.Join("evals", "README.md"))
	for _, stale := range []string{
		"Live capped model runs and nightly scheduling wait for M4.",
	} {
		if strings.Contains(readme, stale) {
			t.Errorf("evals/README.md still contains stale #108 wording %q", stale)
		}
	}
	for _, want := range []string{
		"Capped live M3 evidence is committed",
		"evals/reports/m3-seeded-2026-12-22.json",
		"nightly/scheduled live eval runs",
		"wait for M4",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("evals/README.md missing %q", want)
		}
	}
}
