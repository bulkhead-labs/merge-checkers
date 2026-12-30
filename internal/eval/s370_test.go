package eval

import (
	"strings"
	"testing"
)

func TestS_370_5_ReportCarriesTheSummary(t *testing.T) {
	report := func(summary string) (string, string) {
		r := &Report{V: ReportV, Set: SetSeeded, Cases: []CaseReport{{
			ID: "c1", Verdicts: []VerdictReport{{Check: "first-check", Outcome: "deny", Findings: []Finding{}, Summary: summary}},
		}}}
		js, err := RenderJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		md, err := RenderMarkdown(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(js), string(md)
	}
	js, md := report("Adds `x` | <b>")
	if !strings.Contains(js, `"summary": "Adds `) || !strings.Contains(md, "- `c1` / `first-check`: Adds 'x' \\| &lt;b&gt;\n") {
		t.Errorf("summary missing or not escaped:\n%s\n%s", js, md)
	}
	if _, md = report("![x](https://example.test/a) www.example.test"); !strings.Contains(md, "!&#91;x&#93;(https&#58;//example.test/a) www&#46;example.test\n") {
		t.Errorf("summary can still be a link or image:\n%s", md)
	}
	js, md = report("")
	if strings.Contains(js, `"summary": ""`) || strings.Contains(md, "AI check summaries") {
		t.Errorf("a report without summaries mentions them:\n%s\n%s", js, md)
	}
}
