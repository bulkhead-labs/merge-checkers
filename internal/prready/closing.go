package prready

import (
	"regexp"
	"strings"
	"unicode"
)

// GitHub ignores negation words in PR titles, bodies and commit messages: a
// closing keyword followed by an issue reference closes the issue even when
// the sentence says "does not close #201".
var closingKeywordRE = regexp.MustCompile(`(?i)\b(close[sd]?|fix(?:e[sd])?|resolve[sd]?)\b(?:\s*:\s*|\s+)(https?://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/[0-9]+|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[0-9]+|#[0-9]+)`)

var negationWords = map[string]bool{
	"not":        true,
	"never":      true,
	"no":         true,
	"nor":        true,
	"without":    true,
	"avoid":      true,
	"avoids":     true,
	"avoiding":   true,
	"prevent":    true,
	"prevents":   true,
	"preventing": true,
	"skip":       true,
	"skips":      true,
	"cannot":     true,
}

// ClosingHit is one negated closing keyword followed by an issue reference.
type ClosingHit struct {
	Source     string
	Line       int
	Phrase     string
	Reference  string
	Suggestion string
}

// NegatedClosingKeywords returns every closing keyword followed by an issue
// reference in text that is preceded by a negation word in the same sentence.
// A soft line wrap carries the negation across one newline; a sentence end, a
// blank line or a new list item stops it.
func NegatedClosingKeywords(source, text string) []ClosingHit {
	var hits []ClosingHit
	for _, m := range closingKeywordRE.FindAllStringSubmatchIndex(text, -1) {
		keywordStart := m[0]
		if !precededByNegation(text, keywordStart) {
			continue
		}
		ref := text[m[4]:m[5]]
		hits = append(hits, ClosingHit{
			Source:     source,
			Line:       1 + strings.Count(text[:keywordStart], "\n"),
			Phrase:     text[m[0]:m[1]],
			Reference:  ref,
			Suggestion: "Refs " + ref,
		})
	}
	return hits
}

func precededByNegation(text string, keywordStart int) bool {
	lineStart := strings.LastIndexByte(text[:keywordStart], '\n') + 1
	prefix := text[lineStart:keywordStart]
	context := afterLastSentence(prefix)
	if strings.TrimSpace(prefix) == "" {
		// The keyword starts its line: a soft wrap can put the negation on the
		// previous line. Stop at a blank line or a sentence end. A list item
		// line (for example "- closes #5") has a non-blank prefix, so it never
		// reaches this branch.
		curStart := lineStart
		for curStart > 0 && len(context) < 160 {
			prevEnd := curStart - 1 // the newline before curStart
			prevStart := strings.LastIndexByte(text[:prevEnd], '\n') + 1
			prevLine := text[prevStart:prevEnd]
			if strings.TrimSpace(prevLine) == "" || endsWithSentence(prevLine) {
				break
			}
			tail := afterLastSentence(prevLine)
			context = tail + " " + context
			if tail != prevLine {
				// A sentence ended inside the previous line; nothing before it
				// applies to the keyword.
				break
			}
			curStart = prevStart
		}
	}
	collapsed := strings.Join(strings.Fields(context), " ")
	if len(collapsed) > 40 {
		collapsed = collapsed[len(collapsed)-40:]
	}
	return hasNegationWord(collapsed)
}

func afterLastSentence(s string) string {
	last := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '.', '!', '?':
			if i+1 == len(s) || isSpace(s[i+1]) {
				last = i
			}
		}
	}
	if last < 0 {
		return s
	}
	return s[last+1:]
}

func endsWithSentence(line string) bool {
	s := strings.TrimRight(line, " \t\r")
	s = strings.TrimRight(s, "\"'”’)]}")
	if s == "" {
		return false
	}
	switch s[len(s)-1] {
	case '.', '!', '?':
		return true
	}
	return false
}

func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

func hasNegationWord(s string) bool {
	s = strings.ReplaceAll(s, "’", "'")
	var word strings.Builder
	flush := func() bool {
		if word.Len() == 0 {
			return false
		}
		w := strings.ToLower(word.String())
		word.Reset()
		return negationWords[w] || strings.HasSuffix(w, "n't")
	}
	for _, r := range s {
		if unicode.IsLetter(r) || r == '\'' {
			word.WriteRune(r)
			continue
		}
		if flush() {
			return true
		}
	}
	return flush()
}
