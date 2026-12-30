// Package fakemodel is the scripted fake OpenAI-compatible and Anthropic model
// server used by tests, the capability probe tests and (in a later PR) mc dev.
// It is a plain HTTP handler for loopback servers and never makes outbound
// network calls, reads secrets or logs headers/keys.
package fakemodel

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/models/strictjson"
)

const (
	// ScriptSchema and ScriptVersion identify fakemodel-script-v1.
	ScriptSchema   = "fakemodel-script-v1"
	ScriptVersion  = 1
	MaxScriptBytes = 1 << 20
)

// Script is the strict fakemodel-script-v1 document.
type Script struct {
	V         int            `json:"v"`
	Default   *ResponseSpec  `json:"default"`
	Queue     []ResponseSpec `json:"queue,omitempty"`
	Exhausted string         `json:"exhausted,omitempty"`
	Match     []MatchSpec    `json:"match,omitempty"`
}

// MatchSpec is one scripted match entry: when any decoded system or user
// message text contains Contains, Response is served instead of the queue or
// default without using up a queue entry. Contains is compared with the
// decoded text; model requests carry the PR diff as JSON inside the message,
// so quotes, backslashes, tabs and newlines in the diff are escaped there.
type MatchSpec struct {
	Contains string       `json:"contains"`
	Response ResponseSpec `json:"response"`
}

// UsageSpec is the scripted token usage. Both counts are required when the
// object is present.
type UsageSpec struct {
	PromptTokens             *int64 `json:"prompt_tokens"`
	CompletionTokens         *int64 `json:"completion_tokens"`
	CacheReadInputTokens     *int64 `json:"cache_read_input_tokens,omitempty"`
	CacheCreationInputTokens *int64 `json:"cache_creation_input_tokens,omitempty"`
}

// Finding is one verdict finding for a scripted verdict response.
type Finding struct {
	Path    string `json:"path"`
	Line    int64  `json:"line"`
	Message string `json:"message"`
}

// ResponseSpec is one scripted model response. The allowed fields depend on
// kind; ParseScript validates them strictly.
type ResponseSpec struct {
	Kind             string     `json:"kind,omitempty"`
	Content          string     `json:"content,omitempty"`
	Verdict          string     `json:"verdict,omitempty"`
	Findings         []Finding  `json:"findings,omitempty"`
	Summary          string     `json:"summary,omitempty"`
	Think            string     `json:"think,omitempty"`
	ReasoningContent string     `json:"reasoning_content,omitempty"`
	Usage            *UsageSpec `json:"usage,omitempty"`
	OmitUsage        bool       `json:"omit_usage,omitempty"`
	Status           int        `json:"status,omitempty"`
	ErrorMessage     string     `json:"error_message,omitempty"`
	ErrorType        string     `json:"error_type,omitempty"`
	ErrorCode        string     `json:"error_code,omitempty"`
	DelayMS          int64      `json:"delay_ms,omitempty"`
	Size             int64      `json:"size,omitempty"`
	Model            string     `json:"model,omitempty"`
	FinishReason     string     `json:"finish_reason,omitempty"`
	UnsupportedTiers []int      `json:"unsupported_tiers,omitempty"`
}

// ParseScript strictly decodes and validates fakemodel-script-v1.
func ParseScript(data []byte) (*Script, error) {
	var s Script
	if err := strictjson.UnmarshalLimit(data, &s, MaxScriptBytes); err != nil {
		return nil, fmt.Errorf("%s: %w", ScriptSchema, err)
	}
	norm, err := normalizeScript(s)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ScriptSchema, err)
	}
	return &norm, nil
}

// LoadScript reads and parses a script file, bounded to MaxScriptBytes.
func LoadScript(path string) (*Script, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("read script: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("read script: not a regular file")
	}
	if info.Size() <= 0 || info.Size() > MaxScriptBytes {
		return nil, fmt.Errorf("read script: file size is out of range")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read script: %w", err)
	}
	return ParseScript(data)
}

func normalizeScript(s Script) (Script, error) {
	if s.V != ScriptVersion {
		return Script{}, fmt.Errorf("v must be 1")
	}
	if s.Default == nil {
		return Script{}, fmt.Errorf("default response is required")
	}
	switch s.Exhausted {
	case "", "error", "default":
	default:
		return Script{}, fmt.Errorf("exhausted must be error or default")
	}
	if s.Exhausted == "" {
		s.Exhausted = "error"
	}
	if len(s.Queue) > 1000 {
		return Script{}, fmt.Errorf("queue has too many entries")
	}
	if len(s.Match) > 100 {
		return Script{}, fmt.Errorf("match has too many entries")
	}
	def, err := normalizeSpec(*s.Default)
	if err != nil {
		return Script{}, fmt.Errorf("default: %w", err)
	}
	s.Default = &def
	out := Script{V: s.V, Default: s.Default, Exhausted: s.Exhausted, Queue: make([]ResponseSpec, 0, len(s.Queue))}
	for i := range s.Queue {
		sp, err := normalizeSpec(s.Queue[i])
		if err != nil {
			return Script{}, fmt.Errorf("queue[%d]: %w", i, err)
		}
		out.Queue = append(out.Queue, sp)
	}
	if len(s.Match) > 0 {
		out.Match = make([]MatchSpec, 0, len(s.Match))
		for i := range s.Match {
			m := s.Match[i]
			if m.Contains == "" {
				return Script{}, fmt.Errorf("match[%d]: contains is required", i)
			}
			if len(m.Contains) > 4096 {
				return Script{}, fmt.Errorf("match[%d]: contains is too long", i)
			}
			if strings.ContainsRune(m.Contains, 0) {
				return Script{}, fmt.Errorf("match[%d]: contains must not contain NUL", i)
			}
			if !utf8.ValidString(m.Contains) {
				return Script{}, fmt.Errorf("match[%d]: contains must be valid UTF-8", i)
			}
			sp, err := normalizeSpec(m.Response)
			if err != nil {
				return Script{}, fmt.Errorf("match[%d].response: %w", i, err)
			}
			out.Match = append(out.Match, MatchSpec{Contains: m.Contains, Response: sp})
		}
	}
	return out, nil
}

func normalizeSpec(sp ResponseSpec) (ResponseSpec, error) {
	kind := sp.Kind
	if kind == "" {
		kind = "ok"
	}
	sp.Kind = kind
	if sp.OmitUsage && sp.Usage != nil {
		return ResponseSpec{}, fmt.Errorf("usage and omit_usage cannot both be set")
	}
	if sp.Usage != nil {
		if err := validateUsageSpec(*sp.Usage); err != nil {
			return ResponseSpec{}, err
		}
	}
	if sp.Model != "" {
		if err := validateModelID(sp.Model); err != nil {
			return ResponseSpec{}, fmt.Errorf("model: %w", err)
		}
	}
	for _, tier := range sp.UnsupportedTiers {
		if tier < 1 || tier > 3 {
			return ResponseSpec{}, fmt.Errorf("unsupported_tiers entries must be 1, 2 or 3")
		}
	}
	if len(sp.UnsupportedTiers) > 3 {
		return ResponseSpec{}, fmt.Errorf("unsupported_tiers has too many entries")
	}
	if sp.Status != 0 && (sp.Status < 400 || sp.Status > 599) {
		return ResponseSpec{}, fmt.Errorf("status must be 400..599")
	}
	if sp.DelayMS != 0 && sp.DelayMS > 60_000 {
		return ResponseSpec{}, fmt.Errorf("delay_ms must be 0..60000")
	}
	if sp.Size != 0 && (sp.Size <= 1<<20 || sp.Size > 8<<20) {
		return ResponseSpec{}, fmt.Errorf("size must be over 1 MiB and at most 8 MiB")
	}
	if sp.FinishReason != "" {
		if len(sp.FinishReason) > 64 || strings.ContainsAny(sp.FinishReason, "\r\n\x00") {
			return ResponseSpec{}, fmt.Errorf("finish_reason is invalid")
		}
	}
	if strings.ContainsRune(sp.Content, 0) || strings.ContainsRune(sp.Think, 0) || strings.ContainsRune(sp.ReasoningContent, 0) {
		return ResponseSpec{}, fmt.Errorf("content must not contain NUL")
	}
	if !utf8.ValidString(sp.Content) || !utf8.ValidString(sp.Think) || !utf8.ValidString(sp.ReasoningContent) {
		return ResponseSpec{}, fmt.Errorf("content must be valid UTF-8")
	}
	if len(sp.Summary) > 8192 || strings.ContainsRune(sp.Summary, 0) || !utf8.ValidString(sp.Summary) {
		return ResponseSpec{}, fmt.Errorf("summary must be valid UTF-8 without NUL, at most 8192 bytes")
	}
	if err := validateFindings(sp.Findings); err != nil {
		return ResponseSpec{}, err
	}
	hasPayload := sp.Content != "" || sp.Verdict != "" || len(sp.Findings) > 0
	switch kind {
	case "ok", "delay":
		if kind == "delay" {
			if sp.DelayMS <= 0 {
				return ResponseSpec{}, fmt.Errorf("delay requires delay_ms > 0")
			}
		} else if sp.DelayMS != 0 {
			return ResponseSpec{}, fmt.Errorf("delay_ms is only valid for kind delay")
		}
		if sp.Status != 0 || sp.ErrorMessage != "" || sp.ErrorType != "" || sp.ErrorCode != "" || sp.Size != 0 {
			return ResponseSpec{}, fmt.Errorf("http fields are only valid for http_error/oversized")
		}
		if sp.Think != "" || sp.ReasoningContent != "" {
			return ResponseSpec{}, fmt.Errorf("think/reasoning_content require kind think")
		}
		if !payloadValid(sp) {
			return ResponseSpec{}, fmt.Errorf("kind %s requires content or verdict", kind)
		}
	case "think":
		if !payloadValid(sp) {
			return ResponseSpec{}, fmt.Errorf("kind think requires content or verdict")
		}
		if sp.Think == "" && sp.ReasoningContent == "" {
			return ResponseSpec{}, fmt.Errorf("kind think requires think or reasoning_content")
		}
		if sp.DelayMS != 0 || sp.Status != 0 || sp.ErrorMessage != "" || sp.ErrorType != "" || sp.ErrorCode != "" || sp.Size != 0 {
			return ResponseSpec{}, fmt.Errorf("http fields are only valid for http_error/oversized")
		}
	case "broken_json":
		if sp.Content == "" {
			return ResponseSpec{}, fmt.Errorf("kind broken_json requires content")
		}
		if sp.Verdict != "" || len(sp.Findings) > 0 || sp.Think != "" || sp.ReasoningContent != "" ||
			sp.Status != 0 || sp.ErrorMessage != "" || sp.ErrorType != "" || sp.ErrorCode != "" || sp.DelayMS != 0 || sp.Size != 0 {
			return ResponseSpec{}, fmt.Errorf("kind broken_json accepts content and usage only")
		}
	case "refusal":
		if sp.Content != "" || sp.Verdict != "" || len(sp.Findings) > 0 {
			return ResponseSpec{}, fmt.Errorf("kind refusal does not accept content, verdict or findings")
		}
		if sp.Think != "" || sp.ReasoningContent != "" || sp.Status != 0 || sp.ErrorMessage != "" || sp.ErrorType != "" || sp.ErrorCode != "" || sp.DelayMS != 0 || sp.Size != 0 {
			return ResponseSpec{}, fmt.Errorf("kind refusal accepts finish_reason and usage only")
		}
	case "http_error":
		if sp.Status == 0 {
			sp.Status = 500
		}
		if sp.Content != "" || sp.Verdict != "" || len(sp.Findings) > 0 || sp.Think != "" || sp.ReasoningContent != "" || sp.DelayMS != 0 || sp.Size != 0 {
			return ResponseSpec{}, fmt.Errorf("kind http_error accepts status and error fields only")
		}
		if sp.Usage != nil || sp.OmitUsage {
			return ResponseSpec{}, fmt.Errorf("kind http_error does not carry usage")
		}
	case "invalid_json", "truncated", "timeout":
		if hasPayload || sp.Status != 0 || sp.ErrorMessage != "" || sp.ErrorType != "" || sp.ErrorCode != "" || sp.DelayMS != 0 || sp.Size != 0 {
			return ResponseSpec{}, fmt.Errorf("kind %s accepts usage/omit_usage only", kind)
		}
		if sp.Think != "" || sp.ReasoningContent != "" {
			return ResponseSpec{}, fmt.Errorf("kind %s does not accept reasoning fields", kind)
		}
	case "oversized":
		if sp.Size == 0 {
			sp.Size = (1 << 20) + 1024
		}
		if hasPayload || sp.Status != 0 || sp.ErrorMessage != "" || sp.ErrorType != "" || sp.ErrorCode != "" || sp.DelayMS != 0 || sp.Think != "" || sp.ReasoningContent != "" {
			return ResponseSpec{}, fmt.Errorf("kind oversized accepts size and usage only")
		}
	default:
		return ResponseSpec{}, fmt.Errorf("unknown kind %q", kind)
	}
	if sp.Findings != nil && sp.Verdict == "" {
		return ResponseSpec{}, fmt.Errorf("findings require verdict")
	}
	if sp.Summary != "" && sp.Verdict == "" {
		return ResponseSpec{}, fmt.Errorf("summary requires verdict")
	}
	if sp.Verdict != "" {
		switch sp.Verdict {
		case "pass", "deny", "grey":
		default:
			return ResponseSpec{}, fmt.Errorf("verdict must be pass, deny or grey")
		}
	}
	return sp, nil
}

func payloadValid(sp ResponseSpec) bool {
	if sp.Content != "" && (sp.Verdict != "" || len(sp.Findings) > 0) {
		return false
	}
	return sp.Content != "" || sp.Verdict != ""
}

func validateUsageSpec(u UsageSpec) error {
	const maxSafe = int64(1) << 53
	if u.PromptTokens == nil || u.CompletionTokens == nil {
		return fmt.Errorf("usage requires prompt_tokens and completion_tokens")
	}
	for _, v := range []*int64{u.PromptTokens, u.CompletionTokens, u.CacheReadInputTokens, u.CacheCreationInputTokens} {
		if v == nil {
			continue
		}
		if *v < 0 || *v > maxSafe {
			return fmt.Errorf("usage token counts must be 0..2^53")
		}
	}
	return nil
}

func validateFindings(findings []Finding) error {
	if len(findings) > 1000 {
		return fmt.Errorf("too many findings")
	}
	for i, f := range findings {
		if len(f.Path) > 4096 || len(f.Message) > 8192 {
			return fmt.Errorf("finding[%d] is too long", i)
		}
		if f.Line < 0 {
			return fmt.Errorf("finding[%d] line must be >= 0", i)
		}
		if strings.ContainsRune(f.Path, 0) || strings.ContainsRune(f.Message, 0) {
			return fmt.Errorf("finding[%d] must not contain NUL", i)
		}
		if !utf8.ValidString(f.Path) || !utf8.ValidString(f.Message) {
			return fmt.Errorf("finding[%d] must be valid UTF-8", i)
		}
	}
	return nil
}

func validateModelID(id string) error {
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

// RenderVerdict renders the canonical verdict JSON for a scripted verdict. An
// empty summary is left out.
func RenderVerdict(verdict string, findings []Finding, summary string) (string, error) {
	if findings == nil {
		findings = []Finding{}
	}
	type findingOut struct {
		Path    string `json:"path"`
		Line    int64  `json:"line"`
		Message string `json:"message"`
	}
	out := struct {
		Verdict  string       `json:"verdict"`
		Findings []findingOut `json:"findings"`
		Summary  string       `json:"summary,omitempty"`
	}{Verdict: verdict, Summary: summary}
	for _, f := range findings {
		out.Findings = append(out.Findings, findingOut{Path: f.Path, Line: f.Line, Message: f.Message})
	}
	if out.Findings == nil {
		out.Findings = []findingOut{}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
