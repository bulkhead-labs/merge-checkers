package prready

import (
	"strings"
	"testing"
)

func TestS_278_3_NegatedClosingKeywords(t *testing.T) {
	flagged := []struct {
		name string
		text string
		ref  string
		want string
	}{
		{"does not close", "This does not close #201.", "#201", "Refs #201"},
		{"do not fix", "do not fix #5", "#5", "Refs #5"},
		{"doesn't resolve", "doesn't resolve #7", "#7", "Refs #7"},
		{"never closes", "never closes #9", "#9", "Refs #9"},
		{"no longer fixes", "no longer fixes #12", "#12", "Refs #12"},
		{"avoid close", "avoid close #13", "#13", "Refs #13"},
		{"prevents fix", "prevents fix #14", "#14", "Refs #14"},
		{"skip close", "skip close #15", "#15", "Refs #15"},
		{"without close", "without close #16", "#16", "Refs #16"},
		{"nor fix", "nor fix #17", "#17", "Refs #17"},
		{"cannot close", "cannot close #18", "#18", "Refs #18"},
		{"can't fix", "can't fix #19", "#19", "Refs #19"},
		{"won't resolve", "won't resolve #20", "#20", "Refs #20"},
		{"colon form", "does not close: #21", "#21", "Refs #21"},
		{"owner repo ref", "does not fix owner/repo#7", "owner/repo#7", "Refs owner/repo#7"},
		{"full url", "does not close https://github.com/acme/app/issues/42", "https://github.com/acme/app/issues/42", "Refs https://github.com/acme/app/issues/42"},
		{"soft wrap", "This does not\nclose #201", "#201", "Refs #201"},
		{"soft wrap with keyword mid-line", "This does not\nreally close #201", "#201", "Refs #201"},
		{"soft wrap two lines", "This does not\nreally\nclose #201", "#201", "Refs #201"},
		{"curly apostrophe", "doesn’t close #22", "#22", "Refs #22"},
		{"nothing", "Nothing here closes #23.", "#23", "Refs #23"},
		{"rather than", "It stays open rather than close #24", "#24", "Refs #24"},
		{"fails to", "The PR fails to close #25", "#25", "Refs #25"},
		{"fail to", "The checks fail to close #26", "#26", "Refs #26"},
		{"semicolon stops earlier negation", "does not close #27; closes #2", "#27", "Refs #27"},
	}
	for _, tc := range flagged {
		t.Run(tc.name, func(t *testing.T) {
			hits := NegatedClosingKeywords("body", tc.text)
			if len(hits) != 1 {
				t.Fatalf("NegatedClosingKeywords(%q) = %+v, want 1 hit", tc.text, hits)
			}
			hit := hits[0]
			if hit.Reference != tc.ref || hit.Suggestion != tc.want {
				t.Errorf("hit = %+v, want reference %q suggestion %q", hit, tc.ref, tc.want)
			}
		})
	}

	notFlagged := []struct {
		name string
		text string
	}{
		{"Refs", "Refs #201"},
		{"normal closing keyword", "closes #201"},
		{"normal closing keyword sentence", "Fixes #5."},
		{"prose fix", "a fix for the flaky test"},
		{"sentence end resets", "No behaviour change. Fixes #5"},
		{"wrapped sentence end resets", "No behaviour change.\nFixes #5"},
		{"semicolon ends negation", "No functional change; closes #28"},
		{"wrapped semicolon ends negation", "No functional change;\ncloses #28"},
		{"blank line stops carry", "This does not\n\nclose #201"},
		{"new list item stops carry", "No behaviour change.\n- Fixes #5"},
		{"wrapped list item stops carry", "This does not\n- really closes #28"},
		{"numbered list item", "1. Fixes #5"},
		{"list item with negation on its own line", "does not\n- closes #5"},
		{"rather alone is not a negation", "rather close #28"},
		{"fail without to is not a negation", "fail close #28"},
		{"no reference", "This does not close anything"},
		{"word boundary", "not closeable #5"},
		{"negation outside window", "not " + strings.Repeat("x ", 25) + "close #5"},
		{"negation after reference", "closes #5, does not fix it"},
		{"adjective closing", "closed loop #5"},
	}
	for _, tc := range notFlagged {
		t.Run(tc.name, func(t *testing.T) {
			if hits := NegatedClosingKeywords("body", tc.text); len(hits) != 0 {
				t.Errorf("NegatedClosingKeywords(%q) = %+v, want no hits", tc.text, hits)
			}
		})
	}
}

func TestS_278_3_NegatedClosingKeywordSourceAndLine(t *testing.T) {
	hits := NegatedClosingKeywords("commit abc123", "line one\nThis does not\nclose #201\nno longer fixes #9")
	if len(hits) != 2 {
		t.Fatalf("hits = %+v, want 2", hits)
	}
	if hits[0].Source != "commit abc123" || hits[0].Line != 3 || hits[0].Suggestion != "Refs #201" {
		t.Errorf("hits[0] = %+v, want source commit abc123 line 3 Refs #201", hits[0])
	}
	if hits[1].Line != 4 || hits[1].Suggestion != "Refs #9" {
		t.Errorf("hits[1] = %+v, want line 4 Refs #9", hits[1])
	}
}
