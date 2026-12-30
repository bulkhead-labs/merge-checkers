package llmcheck

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxSummaryBytes caps a verdict summary, in UTF-8 bytes after its whitespace
// is collapsed. A longer summary is dropped, never cut: half a sentence can
// reverse its meaning.
const MaxSummaryBytes = 1024

// answerSummary returns the usable summary in a model answer's summary value,
// or "" for none. A missing, malformed or too long summary is not an error: it
// must never change the verdict beside it. An array or object is an error,
// because dropping it could hide the model's own verdict: text quoted without
// escaping can open an object there that swallows the rest of the answer.
func answerSummary(value any) (string, error) {
	switch value.(type) {
	case []any, map[string]any:
		return "", fmt.Errorf("verdict-v1: summary must not be an array or object")
	}
	s, ok := value.(string)
	if !ok {
		return "", nil
	}
	s = strings.Join(strings.Fields(s), " ")
	if validateSummary(s) != nil {
		return "", nil
	}
	return s, nil
}

// validateSummary checks a summary in its stored form: not empty, at most
// MaxSummaryBytes of valid UTF-8, single spaces only between words, and no
// control, bidirectional or invisible character. The text stays untrusted.
func validateSummary(s string) error {
	switch {
	case s == "":
		return fmt.Errorf("summary is empty")
	case len(s) > MaxSummaryBytes:
		return fmt.Errorf("summary is over %d bytes", MaxSummaryBytes)
	case !utf8.ValidString(s):
		return fmt.Errorf("summary is not valid UTF-8")
	case s != strings.Join(strings.Fields(s), " "):
		return fmt.Errorf("summary whitespace is not collapsed")
	}
	for _, r := range s {
		if !visibleRune(r) {
			return fmt.Errorf("summary contains a control or invisible character")
		}
	}
	return nil
}

// visibleRune reports whether r is U+0020 or renders as something. It is the
// character rule of facts.ValidateDenyReason, copied because this package must
// not import the engine; a test keeps the two equal.
func visibleRune(r rune) bool {
	return unicode.IsPrint(r) && !unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) &&
		!unicode.Is(unicode.Variation_Selector, r) && r != '\u2800'
}
