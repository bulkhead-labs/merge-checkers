// Package llmcheck holds the shared LLM check contract: the untrusted prompt
// envelope, the strict verdict-v1 decoder and the canonical
// llm-run-output-v1 output record. It performs no I/O, HTTP or DB work.
package llmcheck

import (
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// VerdictSchemaV1 is the only verdict schema version.
const VerdictSchemaV1 = "verdict-v1"

// Strict verdict-v1 output caps.
const (
	MaxOutputBytes     = 1 << 20
	MaxFindings        = 50
	MaxFindingPathByte = 1024
	MaxFindingMsgBytes = 4096
)

// VerdictSchema is the strict verdict-v1 JSON schema used for tier-1
// structured output. Every key is required because strict mode needs that, and
// summary is last so the verdict is written before it. It carries no limits:
// providers may reject them, and local decoding always enforces ours.
var VerdictSchema = []byte(`{"type":"object","properties":{"verdict":{"type":"string","enum":["pass","deny","grey"]},"findings":{"type":"array","items":{"type":"object","properties":{"path":{"type":"string"},"line":{"type":"integer"},"message":{"type":"string"}},"required":["path","line","message"],"additionalProperties":false}},"summary":{"type":"string","description":"At most three short plain-English sentences: what the change does and what it could affect."}},"required":["verdict","findings","summary"],"additionalProperties":false}`)

// Finding is one verdict finding tied to a path and line.
type Finding struct {
	Path    string `json:"path"`
	Line    int64  `json:"line"`
	Message string `json:"message"`
}

// Verdict is the strict verdict-v1 model answer. Summary is optional untrusted
// text that explains the change; "" means there is none. It decides nothing.
type Verdict struct {
	Verdict  string    `json:"verdict"`
	Findings []Finding `json:"findings"`
	Summary  string    `json:"summary,omitempty"`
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
	if len(v.Findings) > MaxFindings {
		return fmt.Errorf("findings has %d entries, over %d", len(v.Findings), MaxFindings)
	}
	for i, f := range v.Findings {
		if len(f.Path) > MaxFindingPathByte {
			return fmt.Errorf("finding[%d] path is over %d bytes", i, MaxFindingPathByte)
		}
		if len(f.Message) > MaxFindingMsgBytes {
			return fmt.Errorf("finding[%d] message is over %d bytes", i, MaxFindingMsgBytes)
		}
		if !utf8.ValidString(f.Path) || !utf8.ValidString(f.Message) {
			return fmt.Errorf("finding[%d] is not valid UTF-8", i)
		}
		if err := checkNoNUL("finding path", f.Path); err != nil {
			return err
		}
		if err := checkNoNUL("finding message", f.Message); err != nil {
			return err
		}
		if f.Line < 0 {
			return fmt.Errorf("finding[%d] line must be >= 0", i)
		}
	}
	if v.Summary != "" {
		return validateSummary(v.Summary)
	}
	return nil
}

// ParseVerdict decodes a model's verdict-v1 answer. verdict and findings are
// strict: exact fields, pass|deny|grey, findings <= 50, path <= 1024 bytes
// valid UTF-8, message <= 4 KiB valid UTF-8, line >= 0, no floats, unknown
// fields or trailing data. summary is the one optional field, and an unusable
// one is dropped without an error, unless it is an array or object (see
// answerSummary).
func ParseVerdict(data []byte) (Verdict, error) {
	obj, err := parseStrictObject(data, MaxOutputBytes, VerdictSchemaV1)
	if err != nil {
		return Verdict{}, err
	}
	summary := obj["summary"]
	v, err := parseVerdictObject(obj)
	if err != nil {
		return Verdict{}, err
	}
	if v.Summary, err = answerSummary(summary); err != nil {
		return Verdict{}, err
	}
	return v, nil
}

// parseStoredVerdict decodes the verdict inside an output record. Unlike a
// model answer, a summary that is present must already be in its stored form,
// so decoding and encoding a record always gives the same bytes.
func parseStoredVerdict(obj map[string]any) (Verdict, error) {
	summary, present := obj["summary"]
	v, err := parseVerdictObject(obj)
	if err != nil || !present {
		return v, err
	}
	s, ok := summary.(string)
	if !ok {
		return Verdict{}, fmt.Errorf("verdict-v1: summary must be a JSON string")
	}
	if err := validateSummary(s); err != nil {
		return Verdict{}, fmt.Errorf("verdict-v1: %w", err)
	}
	v.Summary = s
	return v, nil
}

// parseVerdictObject strictly decodes verdict and findings. It removes summary
// from obj and leaves it to the caller; any other extra field is an error.
func parseVerdictObject(obj map[string]any) (Verdict, error) {
	delete(obj, "summary")
	if err := exactKeys(obj, "verdict", "findings"); err != nil {
		return Verdict{}, fmt.Errorf("verdict-v1 %w", err)
	}
	var v Verdict
	var err error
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

// ParseFindingsArray validates a decoded findings array against the strict
// verdict-v1 caps.
func ParseFindingsArray(arr []any, what string) ([]Finding, error) {
	return parseFindingsArray(arr, what)
}

func parseFindingsArray(arr []any, what string) ([]Finding, error) {
	if len(arr) > MaxFindings {
		return nil, fmt.Errorf("%s has %d entries, over %d", what, len(arr), MaxFindings)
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
		if f.Path, err = stringField(obj, "path", MaxFindingPathByte); err != nil {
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
		if f.Message, err = stringField(obj, "message", MaxFindingMsgBytes); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", what, i, err)
		}
		if err := checkNoNUL("finding message", f.Message); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", what, i, err)
		}
		out = append(out, f)
	}
	return out, nil
}

// EncodeVerdict encodes a canonical verdict-v1 document.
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

// KindForVerdict maps a verdict string to its verdict outcome name. Only
// pass, deny and grey are valid verdict-v1 answers.
func KindForVerdict(v string) (string, bool) {
	switch v {
	case "pass", "deny", "grey":
		return v, true
	default:
		return "", false
	}
}

var _ = errors.New
