package repotest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestS_90_5_EvalEvidenceDocsAndConfig(t *testing.T) {
	root := repoRoot(t)
	cfgPath := filepath.Join(root, "evals", "configs", "first-check-fake.json")
	cfgRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read first-check-fake.json: %v", err)
	}
	cfgText := string(cfgRaw)
	for _, want := range []string{
		"../../internal/checks/firstcheck/prompt.md",
		`"provider": "fake"`,
		`"verdict": "deny"`,
		"verdict-v1",
	} {
		if !strings.Contains(cfgText, want) {
			t.Errorf("evals/configs/first-check-fake.json missing %q", want)
		}
	}
	for _, forbidden := range []string{"base_url", "api_key", "http://", "https://"} {
		if strings.Contains(cfgText, forbidden) {
			t.Errorf("offline first-check-fake.json contains forbidden %q", forbidden)
		}
	}
	reportsDir := filepath.Join(root, "evals", "reports")
	if _, err := os.Stat(filepath.Join(reportsDir, "README.md")); err != nil {
		t.Errorf("evals/reports/README.md missing: %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(reportsDir, "m3-seeded-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range matches {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, forbidden := range []string{"base_url", "http://", "https://", "raw_text", "raw_response", "api_key", "findings"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("%s contains forbidden evidence field/value %q", path, forbidden)
			}
		}
	}

	evalsReadme := readRepoFile(t, filepath.Join("evals", "README.md"))
	for _, want := range []string{
		"evals/configs/first-check-fake.json",
		"internal/checks/firstcheck/prompt.md",
		"structured_output_tier",
		"anthropic",
		"M3 seeded evidence (S-90-5)",
		"m3-seeded-evidence-v1",
		"evals/reports/m3-seeded-<YYYY-MM-DD>.json",
		"Current blocker",
		"pending Abdul",
		"do not fabricate",
		"report_sha256",
	} {
		if !strings.Contains(evalsReadme, want) {
			t.Errorf("evals/README.md missing %q", want)
		}
	}
	evalSpec := readRepoFile(t, filepath.Join("docs", "spec", "eval-report.md"))
	for _, want := range []string{
		"structured_output_tier", "anthropic", "m3-seeded-evidence-v1",
		"models", "report_sha256", "M3 stays In progress",
	} {
		if !strings.Contains(evalSpec, want) {
			t.Errorf("docs/spec/eval-report.md missing %q", want)
		}
	}
	modelSpec := readRepoFile(t, filepath.Join("docs", "spec", "model-checks.md"))
	for _, want := range []string{
		"PR 3 offline eval integration and M3 evidence",
		"m3-seeded-evidence-v1", "structured_output_tier",
		"Live-run blocker", "pending Abdul",
		"S-90-5 production policy",
	} {
		if !strings.Contains(modelSpec, want) {
			t.Errorf("docs/spec/model-checks.md missing %q", want)
		}
	}
	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"| [Models](#model-providers) | In progress |",
		"| [Evals](#evals) | In progress |",
		"| M3 | **Model checks:**", "| In progress |",
		"M3 model checks PR 3 offline part (#90; live evidence pending)",
		"m3-seeded-evidence-v1",
		"Live S-90-5 seeded evidence (blocker, Abdul)",
		"first-check-fake.json",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
}
