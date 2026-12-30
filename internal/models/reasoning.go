package models

import (
	"regexp"
	"strings"
)

var (
	leadingThinkRE     = regexp.MustCompile(`(?is)^\s*<think(?:\s[^>]*)?>(.*?)</think\s*>`)
	leadingThinkOpenRE = regexp.MustCompile(`(?i)^\s*<think`)
)

// StripReasoning removes the <think>...</think> block a model writes before
// its answer and collects it together with an explicit reasoning_content
// field. It returns the text to parse, the combined reasoning text and whether
// each reasoning form was observed.
//
// Only one block at the very start is reasoning, and it ends at the first
// closing tag. Tags anywhere else may be quoted from the pull request, so
// cutting there could join or uncover text the model never gave as its answer:
// they stay, and the strict decoder judges the whole. A block that never closes
// leaves nothing to parse.
func StripReasoning(raw, reasoningContent string) (text, reasoning string, sawThinkTags, sawReasoningContent bool) {
	var parts []string
	if strings.TrimSpace(reasoningContent) != "" {
		sawReasoningContent = true
		parts = append(parts, reasoningContent)
	}
	if m := leadingThinkRE.FindStringSubmatchIndex(raw); m != nil {
		sawThinkTags = true
		if inner := raw[m[2]:m[3]]; strings.TrimSpace(inner) != "" {
			parts = append(parts, inner)
		}
		raw = raw[m[1]:]
	} else if leadingThinkOpenRE.MatchString(raw) {
		sawThinkTags = true
		parts = append(parts, raw)
		raw = ""
	}
	return raw, strings.Join(parts, "\n"), sawThinkTags, sawReasoningContent
}

// answerText returns the text a strict decoder may read as the model's answer,
// given text that already had its reasoning stripped. It never picks a JSON
// value out of other text, because a model may quote the pull request there.
//
// An answer the provider cut off is never whole, so it gives "". At tier 3
// (plainText) one Markdown code fence around the entire answer is removed.
// Everything else is returned unchanged, so any other text around the JSON
// makes the decoder refuse the answer.
func answerText(stripped, finishReason string, plainText bool) string {
	if cutOff(finishReason) {
		return ""
	}
	if !plainText {
		return stripped
	}
	body, opened := strings.CutPrefix(strings.TrimSpace(stripped), "```")
	body, closed := strings.CutSuffix(body, "```")
	if !opened || !closed {
		return stripped
	}
	if len(body) >= 4 && strings.EqualFold(body[:4], "json") {
		body = body[4:]
	}
	return strings.TrimSpace(body)
}

// cutOff reports whether a finish or stop reason says the provider stopped the
// model before it was done.
func cutOff(finishReason string) bool {
	switch strings.ToLower(strings.TrimSpace(finishReason)) {
	case "length", "max_tokens", "max_output_tokens", "model_length", "model_context_window_exceeded",
		"insufficient_system_resource", "network_error", "sensitive", "abort", "error":
		return true
	}
	return false
}
