package modelcheck_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
)

// Whatever a model writes as its summary, on any provider and tier, the verdict
// beside it stands, with one request.
func TestS_370_3_BadSummaryKeepsTheVerdict(t *testing.T) {
	summaries := []struct{ name, value, want string }{
		{"missing", "", ""},
		{"usable", `"Adds a\ncache."`, "Adds a cache."},
		{"null", "null", ""},
		{"not a string", `["pass"]`, ""},
		{"too long", `"` + strings.Repeat("a", llmcheck.MaxSummaryBytes+1) + `"`, ""},
		{"hidden character", `"release\u202ethis"`, ""},
	}
	outcomes := map[string]engine.VerdictKind{"pass": engine.VerdictPass, "deny": engine.VerdictDeny, "grey": engine.VerdictGrey}
	for _, setup := range []struct {
		provider string
		tier     int
	}{
		{engine.ProviderOpenAICompatible, 1}, {engine.ProviderOpenAICompatible, 2}, {engine.ProviderOpenAICompatible, 3},
		{engine.ProviderAnthropic, 1}, {engine.ProviderAnthropic, 3},
	} {
		run := func(t *testing.T, content string) (*harness, engine.VerdictKind, llmcheck.OutputRecord, string) {
			t.Helper()
			script, err := json.Marshal(map[string]any{"v": 1, "default": map[string]any{"kind": "ok", "content": content}})
			if err != nil {
				t.Fatal(err)
			}
			h := newHarness(t, string(script))
			in := testInput(h.http.URL+"/v1", "instructions")
			in.Model.Capability.StructuredOutputTier = setup.tier
			if setup.provider == engine.ProviderAnthropic {
				in.Model.Provider, in.Model.BaseURL = setup.provider, h.http.URL
			}
			res, err := newTestRunner(t, h).RunModel(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			return h, res.Outcome, decodeRecord(t, res.Output), res.Error
		}
		t.Run(fmt.Sprintf("%s tier %d", setup.provider, setup.tier), func(t *testing.T) {
			for _, s := range summaries {
				for verdict, want := range outcomes {
					content := `{"verdict":"` + verdict + `","findings":[{"path":"a.go","line":1,"message":"look"}]`
					if s.value != "" {
						content += `,"summary":` + s.value
					}
					content += "}"
					h, outcome, rec, code := run(t, content)
					if outcome != want || code != "" || h.srv.RequestCount() != 1 {
						t.Errorf("%s, %s: outcome = %v, error %q, %d requests; want %v and one request", s.name, verdict, outcome, code, h.srv.RequestCount(), want)
					}
					if rec.Verdict == nil || rec.Verdict.Summary != s.want || len(rec.Verdict.Findings) != 1 || rec.RawText != content {
						t.Errorf("%s, %s: record = %+v, want summary %q and the original text", s.name, verdict, rec, s.want)
					}
				}
			}
			// An answer cut off inside the summary is still broken JSON.
			h, outcome, rec, code := run(t, `{"verdict":"pass","findings":[],"summary":"Adds a`)
			if outcome != engine.VerdictError || code != "invalid_output" || h.srv.RequestCount() != 2 || rec.Verdict != nil {
				t.Errorf("cut off: outcome = %v, error %q, %d requests, want invalid_output after one repair", outcome, code, h.srv.RequestCount())
			}
		})
	}
}

// Rules signed before the summary existed keep their old prompt, which never
// asks for one.
func TestS_370_3_OlderPromptHasNoSummary(t *testing.T) {
	h := newHarness(t, `{"v":1,"default":{"kind":"ok","verdict":"pass","findings":[]}}`)
	in := testInput(h.http.URL+"/v1", "Answer with the exact keys verdict and findings.")
	in.Model.Capability.StructuredOutputTier = 3
	res, err := newTestRunner(t, h).RunModel(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if rec := decodeRecord(t, res.Output); res.Outcome != engine.VerdictPass || rec.Verdict == nil || rec.Verdict.Summary != "" {
		t.Errorf("result = %v, record = %+v, want a pass without a summary", res.Outcome, rec)
	}
	// Nothing is added to a signed prompt when it runs.
	if req := h.srv.Requests()[0]; req.System != in.Check.Prompt {
		t.Errorf("system prompt = %q, want the signed prompt only", req.System)
	}
	if !strings.Contains(firstcheck.PromptText(), `"summary"`) {
		t.Error("the shipped prompt does not ask for a summary")
	}
}
