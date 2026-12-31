package play_test

import (
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
	"github.com/bulkhead-labs/merge-checkers/internal/play"
)

// Every scripted answer has its own usable summary, and the verdicts and
// findings mc play depends on are unchanged.
func TestS_370_1_PlayScriptSummaries(t *testing.T) {
	script, err := fakemodel.ParseScript([]byte(play.ModelScript()))
	if err != nil {
		t.Fatal(err)
	}
	if len(script.Match) != 3 {
		t.Fatalf("match entries = %d, want 3", len(script.Match))
	}
	want := map[string]struct {
		verdict, summary string
		findings         int
	}{
		play.LoginBypassLine: {"deny", play.LoginSummary, 1},
		play.ReadmeMatch:     {"pass", play.ReadmeSummary, 0},
		play.DeployMatch:     {"pass", play.DeploySummary, 0},
		"":                   {"pass", play.DefaultSummary, 0},
	}
	seen := map[string]bool{}
	for _, m := range append(script.Match, fakemodel.MatchSpec{Response: *script.Default}) {
		w, ok := want[m.Contains]
		if !ok {
			t.Errorf("unexpected match text %q", m.Contains)
			continue
		}
		answer, err := fakemodel.RenderVerdict(m.Response.Verdict, m.Response.Findings, m.Response.Summary)
		if err != nil {
			t.Fatal(err)
		}
		v, err := llmcheck.ParseVerdict([]byte(answer))
		if err != nil || v.Verdict != w.verdict || v.Summary != w.summary || len(v.Findings) != w.findings {
			t.Errorf("answer for %q = %+v, %v, want %+v", m.Contains, v, err, w)
		}
		if v.Summary == "" || seen[v.Summary] {
			t.Errorf("summary %q is empty or used twice", v.Summary)
		}
		seen[v.Summary] = true
		if slow := m.Contains == play.DeployMatch; slow != (m.Response.DelayMS == play.DeployDelayMS) || !slow && m.Response.DelayMS != 0 {
			t.Errorf("answer for %q takes %d ms, want a delay only for PR #4", m.Contains, m.Response.DelayMS)
		}
	}
}

// The fake model refuses a summary anywhere but beside a verdict.
func TestS_370_1_FakeModelSummaryNeedsVerdict(t *testing.T) {
	for script, ok := range map[string]bool{
		`{"v":1,"default":{"verdict":"pass","summary":"ok"}}`:                                                          true,
		`{"v":1,"default":{"content":"{}","summary":"ok"}}`:                                                            false,
		`{"v":1,"default":{"kind":"refusal","summary":"ok"}}`:                                                          false,
		`{"v":1,"default":{"kind":"http_error","status":500,"summary":"ok"}}`:                                          false,
		`{"v":1,"default":{"kind":"timeout","summary":"ok"}}`:                                                          false,
		`{"v":1,"default":{"verdict":"pass","summary":"a\u0000b"}}`:                                                    false,
		`{"v":1,"default":{"verdict":"pass","summary":7}}`:                                                             false,
		`{"v":1,"default":{"verdict":"pass"},"queue":[{"content":"x","summary":"` + strings.Repeat("a", 9000) + `"}]}`: false,
	} {
		if _, err := fakemodel.ParseScript([]byte(script)); (err == nil) != ok {
			t.Errorf("ParseScript(%.80s) = %v, want ok %v", script, err, ok)
		}
	}
}
