package llmcheck

import (
	"bytes"
	"fmt"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// OutputSchemaV1 identifies the llm-run-output-v1 raw output record.
const OutputSchemaV1 = "llm-run-output-v1"

const (
	MaxTextBytes          = 64 << 10
	MaxOutputRecordBytes  = 1 << 20
	MaxOutputRecordAttmpt = 1000
)

// OutputRecord is the canonical llm-run-output-v1 record stored in the blob
// store and referenced by run.recorded.output. Verdict is nil for error
// outcomes; Error is empty for pass/deny/grey outcomes.
type OutputRecord struct {
	V              int      `json:"v"`
	Schema         string   `json:"schema"`
	Outcome        string   `json:"outcome"`
	Verdict        *Verdict `json:"verdict"`
	Error          string   `json:"error"`
	Provider       string   `json:"provider"`
	Model          string   `json:"model"`
	CapabilityTier int      `json:"capability_tier"`
	Attempts       int64    `json:"attempts"`
	RawText        string   `json:"raw_text"`
	ReasoningText  string   `json:"reasoning_text"`
}

var validOutputErrors = map[string]bool{
	"model_key_unavailable":    true,
	"model_host_not_allowed":   true,
	"model_config_invalid":     true,
	"input_unreadable":         true,
	"input_invalid":            true,
	"input_too_large":          true,
	"rate_limited":             true,
	"spend_cap_exceeded":       true,
	"model_timeout":            true,
	"provider_fault":           true,
	"auth_failed":              true,
	"refusal":                  true,
	"invalid_output":           true,
	"usage_missing":            true,
	"invalid_usage":            true,
	"response_too_large":       true,
	"model_runner_unavailable": true,
	"canceled":                 true,
	"no_implementation":        true,
}

// ValidOutputErrorCode reports whether code is in the closed output-record
// error code set.
func ValidOutputErrorCode(code string) bool { return validOutputErrors[code] }

// ValidProvider reports whether provider is a supported provider name.
func ValidProvider(p string) bool {
	return p == "openai-compatible" || p == "anthropic"
}

// ValidModelID checks the provider model-id shape (1..128 bytes, first ASCII
// alphanumeric, then letters/digits/._:-, with `/` only as a non-empty segment
// separator: no leading/trailing `/` or `//`).
func ValidModelID(id string) error {
	if len(id) == 0 || len(id) > 128 {
		return fmt.Errorf("model id is empty or too long")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !alnum {
				return fmt.Errorf("model id must start with a letter or digit")
			}
			continue
		}
		if alnum || c == '.' || c == '_' || c == ':' || c == '-' {
			continue
		}
		if c == '/' {
			if i == len(id)-1 || id[i+1] == '/' {
				return fmt.Errorf("model id contains an empty segment")
			}
			continue
		}
		return fmt.Errorf("model id contains an invalid character")
	}
	return nil
}

// CapText returns s as valid UTF-8, truncated on a UTF-8 boundary to at most
// max bytes, appending no ellipsis. Invalid UTF-8 is replaced with U+FFFD.
func CapText(s string, max int) string {
	if !utf8.ValidString(s) {
		s = string([]rune(s)) // replaces each invalid byte with U+FFFD
	}
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// Validate checks every llm-run-output-v1 invariant and profile caps.
func (r OutputRecord) Validate() error {
	if r.V != 1 {
		return fmt.Errorf("llm-run-output-v1: v must be 1")
	}
	if r.Schema != VerdictSchemaV1 {
		return fmt.Errorf("llm-run-output-v1: schema must be %s", VerdictSchemaV1)
	}
	if !ValidProvider(r.Provider) {
		return fmt.Errorf("llm-run-output-v1: invalid provider")
	}
	if err := ValidModelID(r.Model); err != nil {
		return fmt.Errorf("llm-run-output-v1: %w", err)
	}
	if r.CapabilityTier < 1 || r.CapabilityTier > 3 {
		return fmt.Errorf("llm-run-output-v1: capability_tier must be 1..3")
	}
	if r.Attempts < 0 || r.Attempts > MaxOutputRecordAttmpt {
		return fmt.Errorf("llm-run-output-v1: attempts out of range")
	}
	if len(r.RawText) > MaxTextBytes || len(r.ReasoningText) > MaxTextBytes {
		return fmt.Errorf("llm-run-output-v1: raw or reasoning text exceeds %d bytes", MaxTextBytes)
	}
	if !utf8.ValidString(r.RawText) || !utf8.ValidString(r.ReasoningText) {
		return fmt.Errorf("llm-run-output-v1: raw or reasoning text is not valid UTF-8")
	}
	switch r.Outcome {
	case "pass", "deny", "grey":
		if r.Verdict == nil {
			return fmt.Errorf("llm-run-output-v1: non-error outcome requires verdict")
		}
		if err := ValidateVerdict(*r.Verdict); err != nil {
			return fmt.Errorf("llm-run-output-v1: %w", err)
		}
		if r.Verdict.Verdict != r.Outcome {
			return fmt.Errorf("llm-run-output-v1: verdict does not match outcome")
		}
		if r.Error != "" {
			return fmt.Errorf("llm-run-output-v1: non-error outcome must not carry error")
		}
	case "error":
		if r.Verdict != nil {
			return fmt.Errorf("llm-run-output-v1: error outcome must have null verdict")
		}
		if !validOutputErrors[r.Error] {
			return fmt.Errorf("llm-run-output-v1: unknown error code")
		}
	default:
		return fmt.Errorf("llm-run-output-v1: invalid outcome")
	}
	return nil
}

// EncodeOutputRecord validates and encodes the canonical JCS record bytes.
func EncodeOutputRecord(r OutputRecord) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	raw, err := jcs.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("llm-run-output-v1: %w", err)
	}
	if len(raw) > MaxOutputRecordBytes {
		return nil, fmt.Errorf("llm-run-output-v1: record exceeds %d bytes", MaxOutputRecordBytes)
	}
	return raw, nil
}

// DecodeOutputRecord strictly decodes canonical JCS llm-run-output-v1 bytes.
func DecodeOutputRecord(data []byte) (OutputRecord, error) {
	if len(data) == 0 || len(data) > MaxOutputRecordBytes {
		return OutputRecord{}, fmt.Errorf("llm-run-output-v1: document size is out of range")
	}
	canon, err := jcs.Canonicalize(data)
	if err != nil {
		return OutputRecord{}, fmt.Errorf("llm-run-output-v1: %w", err)
	}
	if !bytes.Equal(canon, data) {
		return OutputRecord{}, fmt.Errorf("llm-run-output-v1: not canonical JCS")
	}
	obj, err := parseStrictObject(data, MaxOutputRecordBytes, OutputSchemaV1)
	if err != nil {
		return OutputRecord{}, err
	}
	if err := exactKeys(obj, "v", "schema", "outcome", "verdict", "error", "provider", "model", "capability_tier", "attempts", "raw_text", "reasoning_text"); err != nil {
		return OutputRecord{}, fmt.Errorf("%s %w", OutputSchemaV1, err)
	}
	var r OutputRecord
	var n int64
	r.V = 1
	if v, err := intField(obj, "v"); err != nil || v != 1 {
		return OutputRecord{}, fmt.Errorf("%s: v must be 1", OutputSchemaV1)
	}
	if r.Schema, err = stringField(obj, "schema", 32); err != nil {
		return OutputRecord{}, fmt.Errorf("%s: %w", OutputSchemaV1, err)
	}
	if r.Outcome, err = stringField(obj, "outcome", 16); err != nil {
		return OutputRecord{}, fmt.Errorf("%s: %w", OutputSchemaV1, err)
	}
	if r.Error, err = stringField(obj, "error", 128); err != nil {
		return OutputRecord{}, fmt.Errorf("%s: %w", OutputSchemaV1, err)
	}
	if r.Provider, err = stringField(obj, "provider", 32); err != nil {
		return OutputRecord{}, fmt.Errorf("%s: %w", OutputSchemaV1, err)
	}
	if r.Model, err = stringField(obj, "model", 128); err != nil {
		return OutputRecord{}, fmt.Errorf("%s: %w", OutputSchemaV1, err)
	}
	if n, err = intField(obj, "capability_tier"); err != nil {
		return OutputRecord{}, fmt.Errorf("%s: %w", OutputSchemaV1, err)
	}
	r.CapabilityTier = int(n)
	if n, err = intField(obj, "attempts"); err != nil {
		return OutputRecord{}, fmt.Errorf("%s: %w", OutputSchemaV1, err)
	}
	r.Attempts = n
	if r.RawText, err = stringField(obj, "raw_text", MaxTextBytes); err != nil {
		return OutputRecord{}, fmt.Errorf("%s: %w", OutputSchemaV1, err)
	}
	if r.ReasoningText, err = stringField(obj, "reasoning_text", MaxTextBytes); err != nil {
		return OutputRecord{}, fmt.Errorf("%s: %w", OutputSchemaV1, err)
	}
	rawVerdict, present := obj["verdict"]
	if !present {
		return OutputRecord{}, fmt.Errorf("%s: missing field \"verdict\"", OutputSchemaV1)
	}
	if rawVerdict != nil {
		vm, ok := rawVerdict.(map[string]any)
		if !ok {
			return OutputRecord{}, fmt.Errorf("%s: verdict must be null or an object", OutputSchemaV1)
		}
		vb, err := jcs.Marshal(vm)
		if err != nil {
			return OutputRecord{}, fmt.Errorf("%s: verdict: %w", OutputSchemaV1, err)
		}
		v, err := ParseVerdict(vb)
		if err != nil {
			return OutputRecord{}, fmt.Errorf("%s: %w", OutputSchemaV1, err)
		}
		r.Verdict = &v
	}
	if err := r.Validate(); err != nil {
		return OutputRecord{}, err
	}
	return r, nil
}
