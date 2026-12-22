package eval

import (
	"fmt"
	"io"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
)

const (
	// VerdictSchemaV1 is the only output schema in PR 1.
	VerdictSchemaV1 = llmcheck.VerdictSchemaV1

	maxModelOutputBytes = 1 << 20
)

// Finding is one verdict finding tied to a path and line.
type Finding = llmcheck.Finding

// Verdict is the strict verdict-v1 model answer.
type Verdict = llmcheck.Verdict

// PromptHash returns the hex SHA-256 of prompt file bytes.
func PromptHash(prompt []byte) string {
	return sha256Hex(prompt)
}

// RequestKey returns the deterministic fixture/model request key:
// sha256(JCS({check, case, model, prompt_hash, input_hash})). The delimiter
// tag is deliberately excluded.
func RequestKey(checkID, caseID, model, promptHash, inputHash string) string {
	doc := struct {
		Check      string `json:"check"`
		Case       string `json:"case"`
		Model      string `json:"model"`
		PromptHash string `json:"prompt_hash"`
		InputHash  string `json:"input_hash"`
	}{
		Check:      checkID,
		Case:       caseID,
		Model:      model,
		PromptHash: promptHash,
		InputHash:  inputHash,
	}
	b, err := jcs.Marshal(doc)
	if err != nil {
		// All fields are strings, so this cannot fail on valid UTF-8 inputs.
		// Return a deterministic non-empty value rather than panicking.
		return sha256Hex([]byte(checkID + "\x00" + caseID + "\x00" + model + "\x00" + promptHash + "\x00" + inputHash))
	}
	return sha256Hex(b)
}

// BuildUntrustedPayload renders a case's PR text, diff and base files as one
// canonical JSON document. The document is data only and never instructions.
func BuildUntrustedPayload(c Case) (string, error) {
	baseFiles := make([]llmcheck.BaseFile, 0, len(c.BaseFiles))
	for _, f := range c.BaseFiles {
		baseFiles = append(baseFiles, llmcheck.BaseFile{Path: f.Path, Content: string(f.Data)})
	}
	raw, err := llmcheck.BuildUntrustedPayload(baseFiles, string(c.Diff), c.PR.Title, c.PR.Body)
	if err != nil {
		return "", fmt.Errorf("marshal untrusted payload: %w", err)
	}
	return raw, nil
}

func repairPrompt(rendered string) string {
	return llmcheck.RepairPrompt(rendered)
}

// ValidateVerdict checks a decoded verdict value's allowed top-level answer.
func ValidateVerdict(v Verdict) error {
	return llmcheck.ValidateVerdict(v)
}

// ParseVerdict strictly decodes a verdict-v1 JSON document.
func ParseVerdict(data []byte) (Verdict, error) {
	return llmcheck.ParseVerdict(data)
}

// EncodeVerdict encodes a canonical verdict-v1 document for scripted responses.
func EncodeVerdict(v Verdict) (string, error) {
	return llmcheck.EncodeVerdict(v)
}

func parseFindingsArray(arr []any, what string) ([]Finding, error) {
	return llmcheck.ParseFindingsArray(arr, what)
}

// RenderPrompt places prompt bytes verbatim as instructions, followed by the
// canonical untrusted-data JSON between tag-bound delimiters. It returns the
// full prompt and the deterministic delimiter tag used (fake/fixture mode).
// The tag never appears in payload.
func RenderPrompt(prompt []byte, payload, requestKey string) (string, string, error) {
	return llmcheck.RenderPrompt(prompt, payload, requestKey)
}

// RenderPromptRandom renders the real-model prompt envelope with a fresh
// random 16-byte delimiter tag for this request, regenerating the tag on any
// collision with the untrusted payload.
func RenderPromptRandom(prompt []byte, payload string, r io.Reader) (string, string, error) {
	return llmcheck.RenderPromptRandom(prompt, payload, r)
}
