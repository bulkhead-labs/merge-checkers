package models

import (
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

var thinkBlockRE = regexp.MustCompile(`(?is)<think(?:\s[^>]*)?>(.*?)</think\s*>`)

// StripReasoning removes <think>...</think> blocks (case-insensitive, multiple
// allowed, including an unclosed trailing block which fails closed) from raw
// model text and collects the stripped reasoning together with an explicit
// reasoning_content field. It returns the text to parse, the combined
// reasoning text and whether each reasoning form was observed. Parsing only
// ever sees the returned text.
func StripReasoning(raw, reasoningContent string) (text, reasoning string, sawThinkTags, sawReasoningContent bool) {
	var parts []string
	if strings.TrimSpace(reasoningContent) != "" {
		sawReasoningContent = true
		parts = append(parts, reasoningContent)
	}
	matches := thinkBlockRE.FindAllStringSubmatchIndex(raw, -1)
	if len(matches) > 0 {
		sawThinkTags = true
		var b strings.Builder
		last := 0
		for _, m := range matches {
			b.WriteString(raw[last:m[0]])
			inner := raw[m[2]:m[3]]
			if strings.TrimSpace(inner) != "" {
				parts = append(parts, inner)
			}
			last = m[1]
		}
		b.WriteString(raw[last:])
		raw = b.String()
	}
	// An unclosed <think> fails closed: treat the remainder as reasoning and
	// leave nothing after it for parsing.
	lower := strings.ToLower(raw)
	if idx := strings.Index(lower, "<think"); idx >= 0 {
		sawThinkTags = true
		tail := raw[idx:]
		if strings.TrimSpace(tail) != "" {
			parts = append(parts, tail)
		}
		raw = raw[:idx]
	}
	return raw, strings.Join(parts, "\n"), sawThinkTags, sawReasoningContent
}

// ExtractJSONValue finds the first balanced JSON object or array in text that
// is valid JSON. It is used for tier-3 plain-text extraction and never parses
// anything outside the returned substring.
func ExtractJSONValue(text string) (string, bool) {
	const maxCandidates = 512
	candidates := 0
	for i := 0; i < len(text); i++ {
		if text[i] != '{' && text[i] != '[' {
			continue
		}
		candidates++
		if candidates > maxCandidates {
			return "", false
		}
		end, ok := balancedJSONEnd(text, i)
		if !ok {
			continue
		}
		sub := text[i:end]
		if utf8.ValidString(sub) && json.Valid([]byte(sub)) {
			return sub, true
		}
	}
	return "", false
}

func balancedJSONEnd(text string, start int) (int, bool) {
	var stack []byte
	inString := false
	escaped := false
	for i := start; i < len(text); i++ {
		c := text[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{':
			stack = append(stack, '}')
		case '[':
			stack = append(stack, ']')
		case '}', ']':
			if len(stack) == 0 || stack[len(stack)-1] != c {
				return 0, false
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

// ExtractStructuredText applies tier-3 extraction to text that has already had
// reasoning stripped. When no balanced JSON value exists the stripped text is
// returned unchanged so the strict decoder fails closed.
func ExtractStructuredText(stripped string) string {
	if v, ok := ExtractJSONValue(stripped); ok {
		return v
	}
	return stripped
}
