package eval

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

const (
	// VerdictSchemaV1 is the only output schema in PR 1.
	VerdictSchemaV1 = "verdict-v1"

	maxModelOutputBytes = 1 << 20
	maxFindings         = 1000
	maxFindingPathBytes = 4096
	maxFindingMsgBytes  = 8192
)

// Finding is one verdict finding tied to a path and line.
type Finding struct {
	Path    string `json:"path"`
	Line    int64  `json:"line"`
	Message string `json:"message"`
}

// Verdict is the strict verdict-v1 model answer.
type Verdict struct {
	Verdict  string    `json:"verdict"`
	Findings []Finding `json:"findings"`
}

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
	type untrustedBaseFile struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	doc := struct {
		BaseFiles []untrustedBaseFile `json:"base_files"`
		Diff      string              `json:"diff"`
		PR        PRText              `json:"pr"`
	}{
		BaseFiles: make([]untrustedBaseFile, 0, len(c.BaseFiles)),
		Diff:      string(c.Diff),
		PR:        c.PR,
	}
	for _, f := range c.BaseFiles {
		doc.BaseFiles = append(doc.BaseFiles, untrustedBaseFile{Path: f.Path, Content: string(f.Data)})
	}
	raw, err := jcs.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("marshal untrusted payload: %w", err)
	}
	return string(raw), nil
}

// delimiterTag derives a deterministic 16-byte (32 hex char) delimiter tag
// for fake/fixture modes and ensures it does not appear in payload. Real mode
// uses a fresh random tag with the same collision check.
func delimiterTag(requestKey, payload string) string {
	for counter := 0; ; counter++ {
		seed := "merge-checkers/eval/v1/delimiter\x00" + requestKey
		if counter > 0 {
			seed += "\x00" + strconv.Itoa(counter)
		}
		sum := sha256.Sum256([]byte(seed))
		tag := hex.EncodeToString(sum[:16])
		if !strings.Contains(payload, tag) {
			return tag
		}
	}
}

func renderPromptWithTag(prompt []byte, payload, tag string) (string, error) {
	if len(prompt) == 0 {
		return "", fmt.Errorf("prompt is empty")
	}
	if strings.ContainsRune(payload, 0) {
		return "", fmt.Errorf("untrusted payload contains NUL")
	}
	if !validHexLen(tag, 32) {
		return "", fmt.Errorf("delimiter tag is malformed")
	}
	if strings.Contains(payload, tag) {
		return "", fmt.Errorf("delimiter tag collides with untrusted payload")
	}
	begin := "-----BEGIN UNTRUSTED DATA TAG=" + tag + "-----"
	end := "-----END UNTRUSTED DATA TAG=" + tag + "-----"
	// Prompt file bytes are kept verbatim so prompt_hash covers exactly the
	// instructions sent ahead of the untrusted block.
	var b strings.Builder
	b.Grow(len(prompt) + len(payload) + len(begin) + len(end) + 8)
	b.Write(prompt)
	b.WriteString("\n\n")
	b.WriteString(begin)
	b.WriteByte('\n')
	b.WriteString(payload)
	b.WriteByte('\n')
	b.WriteString(end)
	b.WriteByte('\n')
	return b.String(), nil
}

// RenderPrompt places prompt bytes verbatim as instructions, followed by the
// canonical untrusted-data JSON between tag-bound delimiters. It returns the
// full prompt and the deterministic delimiter tag used (fake/fixture mode).
// The tag never appears in payload.
func RenderPrompt(prompt []byte, payload, requestKey string) (string, string, error) {
	if len(prompt) == 0 {
		return "", "", fmt.Errorf("prompt is empty")
	}
	if requestKey == "" {
		return "", "", fmt.Errorf("request key is empty")
	}
	if strings.ContainsRune(payload, 0) {
		return "", "", fmt.Errorf("untrusted payload contains NUL")
	}
	tag := delimiterTag(requestKey, payload)
	rendered, err := renderPromptWithTag(prompt, payload, tag)
	if err != nil {
		return "", "", err
	}
	return rendered, tag, nil
}

// randomDelimiterTag draws a fresh 16-byte (32 lowercase hex char) tag from r
// and retries with new random bytes until it does not appear in payload.
func randomDelimiterTag(payload string, r io.Reader) (string, error) {
	if r == nil {
		return "", fmt.Errorf("random source is nil")
	}
	for {
		var raw [16]byte
		if _, err := io.ReadFull(r, raw[:]); err != nil {
			return "", fmt.Errorf("delimiter tag randomness failed")
		}
		tag := hex.EncodeToString(raw[:])
		if !strings.Contains(payload, tag) {
			return tag, nil
		}
	}
}

// RenderPromptRandom renders the real-model prompt envelope with a fresh
// random 16-byte delimiter tag for this request, regenerating the tag on any
// collision with the untrusted payload.
func RenderPromptRandom(prompt []byte, payload string, r io.Reader) (string, string, error) {
	if len(prompt) == 0 {
		return "", "", fmt.Errorf("prompt is empty")
	}
	if strings.ContainsRune(payload, 0) {
		return "", "", fmt.Errorf("untrusted payload contains NUL")
	}
	tag, err := randomDelimiterTag(payload, r)
	if err != nil {
		return "", "", err
	}
	rendered, err := renderPromptWithTag(prompt, payload, tag)
	if err != nil {
		return "", "", err
	}
	return rendered, tag, nil
}

func repairPrompt(rendered string) string {
	return rendered + "\nYour previous response was not valid verdict-v1 JSON. Reply with only strict verdict-v1 JSON and no other text.\n"
}

// ValidateVerdict checks a decoded verdict value's allowed top-level answer.
func ValidateVerdict(v Verdict) error {
	switch v.Verdict {
	case "pass", "deny", "grey":
	default:
		return fmt.Errorf("verdict must be pass, deny or grey")
	}
	if v.Findings == nil {
		return fmt.Errorf("findings must be an array")
	}
	return nil
}

// ParseVerdict strictly decodes a verdict-v1 JSON document.
func ParseVerdict(data []byte) (Verdict, error) {
	obj, err := parseStrictObject(data, maxModelOutputBytes, "verdict-v1")
	if err != nil {
		return Verdict{}, err
	}
	if err := exactKeys(obj, "verdict", "findings"); err != nil {
		return Verdict{}, fmt.Errorf("verdict-v1 %w", err)
	}
	var v Verdict
	if v.Verdict, err = stringField(obj, "verdict", 16); err != nil {
		return Verdict{}, fmt.Errorf("verdict-v1: %w", err)
	}
	if err := ValidateVerdict(Verdict{Verdict: v.Verdict, Findings: []Finding{}}); err != nil {
		return Verdict{}, err
	}
	arr, err := arrayField(obj, "findings")
	if err != nil {
		return Verdict{}, fmt.Errorf("verdict-v1: %w", err)
	}
	if v.Findings, err = parseFindingsArray(arr, "verdict-v1 findings"); err != nil {
		return Verdict{}, err
	}
	if err := ValidateVerdict(v); err != nil {
		return Verdict{}, err
	}
	return v, nil
}

func parseFindingsArray(arr []any, what string) ([]Finding, error) {
	if len(arr) > maxFindings {
		return nil, fmt.Errorf("%s has %d entries, over %d", what, len(arr), maxFindings)
	}
	out := make([]Finding, 0, len(arr))
	for i, raw := range arr {
		obj, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s[%d] must be an object", what, i)
		}
		if err := exactKeys(obj, "path", "line", "message"); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", what, i, err)
		}
		var f Finding
		var err error
		if f.Path, err = stringField(obj, "path", maxFindingPathBytes); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", what, i, err)
		}
		if err := checkNoNUL("finding path", f.Path); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", what, i, err)
		}
		if f.Line, err = intField(obj, "line"); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", what, i, err)
		}
		if f.Line < 0 {
			return nil, fmt.Errorf("%s[%d]: line must be >= 0", what, i)
		}
		if f.Message, err = stringField(obj, "message", maxFindingMsgBytes); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", what, i, err)
		}
		if err := checkNoNUL("finding message", f.Message); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", what, i, err)
		}
		out = append(out, f)
	}
	return out, nil
}

// EncodeVerdict encodes a canonical verdict-v1 document for scripted responses.
func EncodeVerdict(v Verdict) (string, error) {
	if err := ValidateVerdict(v); err != nil {
		return "", err
	}
	if v.Findings == nil {
		v.Findings = []Finding{}
	}
	raw, err := jcs.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
