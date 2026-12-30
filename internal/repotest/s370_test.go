package repotest

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/eval"
)

// The committed 12-case evidence is from the prompt that asks for a summary, and
// adding the summary left the rules for judging a change as they were.
func TestS_370_5_EvidenceMatchesTheNewPrompt(t *testing.T) {
	root := repoRoot(t)
	ref, err := eval.SeededEvidenceReference(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(root, "evals", "reports", "m3-seeded-*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("evidence files = %v, %v, want one", files, err)
	}
	evidence, err := eval.LoadEvidence(files[0], ref)
	if err != nil {
		t.Fatal(err)
	}
	if evidence.PromptHash != firstcheck.PromptHash() {
		t.Errorf("evidence prompt = %s, shipped prompt = %s", evidence.PromptHash, firstcheck.PromptHash())
	}
	for _, m := range evidence.Models {
		if m.CatchRate.Numerator != 12 || m.Missed != 0 || m.Errors != 0 || m.Capped {
			t.Errorf("%s = %+v, want 12 of 12 caught", m.Model, m)
		}
	}

	rules, format, found := strings.Cut(firstcheck.PromptText(), "Answer with strict JSON only")
	if !found || !strings.Contains(format, `"summary"`) || strings.Contains(rules, "summary") {
		t.Error("the prompt must ask for the summary in its answer format only")
	}
	// The hash of the same text in the prompt used before the summary.
	const before = "fc21d20e0d37c41cd74cbcf4c5f5703e911d150b64d1840ea0ed73abcfd37818"
	if sum := sha256.Sum256([]byte(rules)); hex.EncodeToString(sum[:]) != before {
		t.Errorf("judging rules changed: hash %x, want %s", sum, before)
	}
}
