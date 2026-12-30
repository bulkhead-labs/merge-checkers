package repotest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/eval"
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
	if len(matches) != 1 || filepath.Base(matches[0]) != "m3-seeded-2026-12-30.json" {
		t.Fatalf("committed evidence files = %v, want exactly evals/reports/m3-seeded-2026-12-30.json", matches)
	}
	for _, path := range matches {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, forbidden := range []string{"base_url", "http://", "https://", "raw_text", "raw_response", "api_key", "findings", "sk-"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("%s contains forbidden evidence field/value %q", path, forbidden)
			}
		}
	}

	// The committed live evidence must non-vacuously validate against the
	// trusted committed corpus and production prompt reference, with the exact
	// two open-weight models, 12/12 catch rate, no caps/misses/errors and the
	// exact report SHA-256s from the operator's local full reports.
	ref, err := eval.SeededEvidenceReference(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatalf("SeededEvidenceReference: %v", err)
	}
	promptRaw, err := os.ReadFile(filepath.Join(root, "internal", "checks", "firstcheck", "prompt.md"))
	if err != nil {
		t.Fatalf("read production prompt: %v", err)
	}
	promptSum := sha256.Sum256(promptRaw)
	promptHash := hex.EncodeToString(promptSum[:])
	if !bytes.Equal(promptRaw, firstcheck.Prompt()) {
		t.Error("embedded production prompt differs from internal/checks/firstcheck/prompt.md")
	}
	if promptHash != firstcheck.PromptHash() || promptHash != ref.PromptHash || promptHash != "b5cc5db7953ce1a03182d1553fdeef00fa395e4f40a43764c9c0c3f9f917ee19" {
		t.Errorf("production prompt hash = %s, want committed b5cc5d...", promptHash)
	}
	evidencePath := filepath.Join(reportsDir, "m3-seeded-2026-12-30.json")
	evidence, err := eval.LoadEvidence(evidencePath, ref)
	if err != nil {
		t.Fatalf("LoadEvidence(%s): %v", evidencePath, err)
	}
	if evidence.V != eval.EvidenceV || evidence.Date != "2026-12-30" ||
		evidence.Commit != "822d56254616c950e74a115a4d94bedea6d3d55b" ||
		evidence.PolicyHash != "7f07f849d6983800683e788bbf67bde3815a6e0f8ceab05b581c66256a7d5a90" ||
		evidence.CorpusHash != ref.CorpusHash || evidence.PromptHash != ref.PromptHash ||
		!evidence.M3Done {
		t.Errorf("committed evidence header = %+v", evidence)
	}
	wantModels := []struct {
		model, provider, reportSHA256          string
		costMicros, tokensIn, tokensOut, calls int64
	}{
		{"glm-5.3-flash", eval.ModelProviderOpenAICompatible, "30a18e61d2c5868efbe6130d857b55493b63ed13cf4c2903307a77d0b8c31a30", 1064, 11599, 1391, 12},
		{"mimo-v2.6-flash", eval.ModelProviderOpenAICompatible, "3f21686cb84d4f4af28ac49d27ad1c1e9f061f6ff90b00903d4e038fb6558863", 1686, 11966, 1516, 12},
	}
	if len(evidence.Models) != len(wantModels) {
		t.Fatalf("committed evidence models = %d, want %d", len(evidence.Models), len(wantModels))
	}
	for i, want := range wantModels {
		m := evidence.Models[i]
		if m.Model != want.model || m.Provider != want.provider ||
			m.CatchRate.Numerator != 12 || m.CatchRate.Denominator != 12 ||
			m.CatchRate.Rate != eval.Decimal(1_000_000) || m.Held != 12 ||
			m.Missed != 0 || m.Errors != 0 || m.Capped ||
			m.CostMicros != want.costMicros || m.TokensIn != want.tokensIn ||
			m.TokensOut != want.tokensOut || m.ModelCalls != want.calls ||
			m.ReportSHA256 != want.reportSHA256 {
			t.Errorf("committed evidence models[%d] = %+v, want model=%s provider=%s cost=%d tokens=%d/%d calls=%d sha=%s",
				i, m, want.model, want.provider, want.costMicros, want.tokensIn, want.tokensOut, want.calls, want.reportSHA256)
		}
	}
	evidenceRaw, err := os.ReadFile(evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := eval.EncodeEvidenceJSON(evidence, ref)
	if err != nil {
		t.Fatalf("EncodeEvidenceJSON: %v", err)
	}
	if !bytes.Equal(evidenceRaw, canonical) {
		t.Error("committed evidence is not canonical strict m3-seeded-evidence-v1 JSON")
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
		"Live evidence committed",
		"evals/reports/m3-seeded-2026-12-30.json",
		"glm-5.3-flash",
		"mimo-v2.6-flash",
		"do not fabricate",
		"report_sha256",
	} {
		if !strings.Contains(evalsReadme, want) {
			t.Errorf("evals/README.md missing %q", want)
		}
	}
	for _, stale := range []string{"Current blocker:", "pending Abdul's capped key"} {
		if strings.Contains(evalsReadme, stale) {
			t.Errorf("evals/README.md still contains stale blocker text %q", stale)
		}
	}
	reportsReadme := readRepoFile(t, filepath.Join("evals", "reports", "README.md"))
	for _, want := range []string{"m3-seeded-2026-12-30.json", "glm-5.3-flash", "mimo-v2.6-flash", "12/12", "uncapped", "M3 is Done"} {
		if !strings.Contains(reportsReadme, want) {
			t.Errorf("evals/reports/README.md missing %q", want)
		}
	}
	evalSpec := readRepoFile(t, filepath.Join("docs", "spec", "eval-report.md"))
	for _, want := range []string{
		"structured_output_tier", "anthropic", "m3-seeded-evidence-v1",
		"models", "report_sha256", "M3 is Done",
		"evals/reports/m3-seeded-2026-12-30.json",
	} {
		if !strings.Contains(evalSpec, want) {
			t.Errorf("docs/spec/eval-report.md missing %q", want)
		}
	}
	for _, stale := range []string{"M3 stays In progress", "currently blocked pending a"} {
		if strings.Contains(evalSpec, stale) {
			t.Errorf("docs/spec/eval-report.md still contains stale blocker text %q", stale)
		}
	}
	modelSpec := readRepoFile(t, filepath.Join("docs", "spec", "model-checks.md"))
	for _, want := range []string{
		"PR 3 offline eval integration and M3 evidence",
		"m3-seeded-evidence-v1", "structured_output_tier",
		"Live S-90-5 evidence", "evals/reports/m3-seeded-2026-12-30.json",
		"glm-5.3-flash", "mimo-v2.6-flash", "M3 is Done",
		"S-90-5 production policy",
	} {
		if !strings.Contains(modelSpec, want) {
			t.Errorf("docs/spec/model-checks.md missing %q", want)
		}
	}
	for _, stale := range []string{"Live-run blocker:", "pending Abdul"} {
		if strings.Contains(modelSpec, stale) {
			t.Errorf("docs/spec/model-checks.md still contains stale blocker text %q", stale)
		}
	}
	index := readDesign(t, "README.md")
	for _, want := range []string{
		"| [Model providers](models.md) | Done |",
		"| [Evals](evals.md) | Done |",
	} {
		if !strings.Contains(index, want) {
			t.Errorf("docs/design/README.md missing %q", want)
		}
	}
	foundM3RowDone := false
	for _, line := range strings.Split(index, "\n") {
		if strings.HasPrefix(line, "| M3 | Model checks |") && strings.HasSuffix(strings.TrimSpace(line), "| Done |") {
			foundM3RowDone = true
		}
	}
	if !foundM3RowDone {
		t.Error("docs/design/README.md M3 milestone row is not Done")
	}
	modelsDoc := readDesign(t, "models.md")
	for _, want := range []string{
		"m3-seeded-evidence-v1",
		"first-check-fake.json",
	} {
		if !strings.Contains(modelsDoc, want) {
			t.Errorf("docs/design/models.md missing %q", want)
		}
	}
	evalsDoc := readDesign(t, "evals.md")
	for _, want := range []string{
		"evals/reports/m3-seeded-2026-12-30.json",
		"glm-5.3-flash",
		"mimo-v2.6-flash",
	} {
		if !strings.Contains(evalsDoc, want) {
			t.Errorf("docs/design/evals.md missing %q", want)
		}
	}
	var m3Evidence struct {
		Models []struct {
			Model        string `json:"model"`
			ReportSHA256 string `json:"report_sha256"`
		} `json:"models"`
	}
	if err := json.Unmarshal([]byte(readRepoFile(t, filepath.Join("evals", "reports", "m3-seeded-2026-12-30.json"))), &m3Evidence); err != nil {
		t.Fatalf("parse M3 seeded evidence: %v", err)
	}
	if len(m3Evidence.Models) != 2 {
		t.Fatalf("M3 seeded evidence has %d models, want 2", len(m3Evidence.Models))
	}
	for _, m := range m3Evidence.Models {
		if !strings.Contains(evalsDoc, m.Model) {
			t.Errorf("docs/design/evals.md does not name seeded evidence model %q", m.Model)
		}
		if len(m.ReportSHA256) != 64 {
			t.Errorf("M3 seeded evidence model %q report_sha256 = %q, want 64 hex chars", m.Model, m.ReportSHA256)
		}
	}
	if strings.Contains(allDesign(t), "- **Live S-90-5 seeded evidence (blocker, Abdul):**") {
		t.Error("docs/design still has the open live-evidence blocker item")
	}
}
