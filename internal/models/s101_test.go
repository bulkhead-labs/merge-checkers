package models

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func s101UsageServer(t *testing.T, body string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(hs.Close)
	return hs, &calls
}

func s101OpenAIBody(usagePart string) string {
	return `{"id":"chatcmpl-s101","object":"chat.completion","model":"m1",` +
		`"choices":[{"index":0,"message":{"role":"assistant","content":"{\"verdict\":\"deny\",\"findings\":[]}"},"finish_reason":"stop"}]` +
		usagePart + `}`
}

func s101AnthropicBody(usagePart string) string {
	return `{"id":"msg_s101","type":"message","role":"assistant","model":"claude-test",` +
		`"content":[{"type":"text","text":"{\"verdict\":\"deny\",\"findings\":[]}"}],` +
		`"stop_reason":"end_turn","stop_sequence":null` + usagePart + `}`
}

func s101ZeroResponse(r Response) bool {
	return r.Kind == "" && r.Text == "" && r.RawText == "" && r.ReasoningText == "" &&
		r.Usage == (Usage{}) && r.Model == "" && len(r.Attempts) == 0
}

func TestS_101_OpenAICompatibleUsageClassification(t *testing.T) {
	cases := []struct {
		name          string
		usagePart     string
		wantComplete  string
		wantLegacy    string
		wantValidResp bool
	}{
		{"negative", `,"usage":{"prompt_tokens":-1,"completion_tokens":1}`, CodeInvalidUsage, CodeInvalidUsage, false},
		{"overflow above 2^53", `,"usage":{"prompt_tokens":9007199254740993,"completion_tokens":1}`, CodeInvalidUsage, CodeInvalidUsage, false},
		{"malformed usage type", `,"usage":"bad"`, CodeInvalidUsage, CodeInvalidUsage, false},
		{"malformed token type", `,"usage":{"prompt_tokens":"1","completion_tokens":1}`, CodeInvalidUsage, CodeInvalidUsage, false},
		{"malformed float token", `,"usage":{"prompt_tokens":1.5,"completion_tokens":1}`, CodeInvalidUsage, CodeInvalidUsage, false},
		{"missing usage omitted", ``, CodeUsageMissing, CodeMissingUsage, false},
		{"missing usage null", `,"usage":null`, CodeUsageMissing, CodeMissingUsage, false},
		{"missing usage empty", `,"usage":{}`, CodeUsageMissing, CodeMissingUsage, false},
		{"missing completion token", `,"usage":{"prompt_tokens":1}`, CodeUsageMissing, CodeMissingUsage, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts, calls := s101UsageServer(t, s101OpenAIBody(tc.usagePart))
			a := newTestOpenAIAdapter(t, ts.URL+"/v1", fastRetryOpts())
			resp, err := a.Complete(context.Background(), Request{
				Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3,
			})
			me, ok := AsError(err)
			if !ok || me.Code != tc.wantComplete {
				t.Fatalf("Complete error = %v, want %s", err, tc.wantComplete)
			}
			if resp.Kind != KindProviderError || resp.Usage != (Usage{}) ||
				len(resp.Attempts) != 1 || resp.Attempts[0].ErrorCode != tc.wantComplete ||
				resp.Attempts[0].Usage != (Usage{}) || calls.Load() != 1 {
				t.Errorf("Complete response = %+v calls=%d, want one zero-usage %s attempt", resp, calls.Load(), tc.wantComplete)
			}
			legacy, err := NewOpenAICompatible(ts.URL+"/v1", []byte(testAdapterKey))
			if err != nil {
				t.Fatalf("NewOpenAICompatible: %v", err)
			}
			defer legacy.Close()
			genResp, genErr := legacy.Generate(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 64})
			gme, ok := AsError(genErr)
			if !ok || gme.Code != tc.wantLegacy {
				t.Fatalf("Generate error = %v, want legacy %s", genErr, tc.wantLegacy)
			}
			if !s101ZeroResponse(genResp) || calls.Load() != 2 {
				t.Errorf("Generate response = %+v calls=%d, want zero response and one single attempt", genResp, calls.Load())
			}
		})
	}

	// Valid usage still succeeds.
	ts, calls := s101UsageServer(t, s101OpenAIBody(`,"usage":{"prompt_tokens":12,"completion_tokens":3}`))
	a := newTestOpenAIAdapter(t, ts.URL+"/v1", fastRetryOpts())
	resp, err := a.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
	if err != nil {
		t.Fatalf("Complete valid usage: %v", err)
	}
	if resp.Kind != KindOK || resp.Usage != (Usage{PromptTokens: 12, CompletionTokens: 3}) ||
		len(resp.Attempts) != 1 || calls.Load() != 1 {
		t.Errorf("valid usage response = %+v calls=%d", resp, calls.Load())
	}
}

func TestS_101_AnthropicUsageClassification(t *testing.T) {
	cases := []struct {
		name         string
		usagePart    string
		wantComplete string
	}{
		{"negative input", `,"usage":{"input_tokens":-1,"output_tokens":1}`, CodeInvalidUsage},
		{"negative output", `,"usage":{"input_tokens":1,"output_tokens":-1}`, CodeInvalidUsage},
		{"overflow input above 2^53", `,"usage":{"input_tokens":9007199254740993,"output_tokens":1}`, CodeInvalidUsage},
		{"overflow output above 2^53", `,"usage":{"input_tokens":1,"output_tokens":9007199254740993}`, CodeInvalidUsage},
		{"malformed input type", `,"usage":{"input_tokens":"1","output_tokens":1}`, CodeInvalidUsage},
		{"malformed output type", `,"usage":{"input_tokens":1,"output_tokens":"1"}`, CodeInvalidUsage},
		{"malformed float input", `,"usage":{"input_tokens":1.5,"output_tokens":1}`, CodeInvalidUsage},
		{"malformed cache read type", `,"usage":{"input_tokens":1,"output_tokens":1,"cache_read_input_tokens":"2"}`, CodeInvalidUsage},
		{"negative cache creation", `,"usage":{"input_tokens":1,"output_tokens":1,"cache_creation_input_tokens":-1}`, CodeInvalidUsage},
		{"cache read overflow", `,"usage":{"input_tokens":1,"output_tokens":1,"cache_read_input_tokens":9007199254740993}`, CodeInvalidUsage},
		{"summed input overflow", `,"usage":{"input_tokens":9007199254740992,"output_tokens":1,"cache_read_input_tokens":1}`, CodeInvalidUsage},
		{"missing usage omitted", ``, CodeUsageMissing},
		{"missing usage null", `,"usage":null`, CodeUsageMissing},
		{"missing usage empty", `,"usage":{}`, CodeUsageMissing},
		{"missing input token", `,"usage":{"output_tokens":1}`, CodeUsageMissing},
		{"missing output token", `,"usage":{"input_tokens":1}`, CodeUsageMissing},
		{"null input token", `,"usage":{"input_tokens":null,"output_tokens":1}`, CodeUsageMissing},
		{"null output token", `,"usage":{"input_tokens":1,"output_tokens":null}`, CodeUsageMissing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts, calls := s101UsageServer(t, s101AnthropicBody(tc.usagePart))
			a := newTestAnthropicAdapter(t, ts.URL, fastRetryOpts())
			resp, err := a.Complete(context.Background(), Request{
				Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3,
			})
			me, ok := AsError(err)
			if !ok || me.Code != tc.wantComplete {
				t.Fatalf("Complete error = %v, want %s", err, tc.wantComplete)
			}
			if resp.Kind != KindProviderError || resp.Usage != (Usage{}) ||
				len(resp.Attempts) != 1 || resp.Attempts[0].ErrorCode != tc.wantComplete ||
				resp.Attempts[0].Usage != (Usage{}) || calls.Load() != 1 {
				t.Errorf("Complete response = %+v calls=%d, want one zero-usage %s attempt", resp, calls.Load(), tc.wantComplete)
			}
			genResp, genErr := a.Generate(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
			gme, ok := AsError(genErr)
			if !ok || gme.Code != tc.wantComplete {
				t.Fatalf("Generate error = %v, want %s", genErr, tc.wantComplete)
			}
			if genResp.Kind != KindProviderError || genResp.Usage != (Usage{}) ||
				len(genResp.Attempts) != 1 || genResp.Attempts[0].ErrorCode != tc.wantComplete ||
				calls.Load() != 2 {
				t.Errorf("Generate response = %+v calls=%d, want zero-usage %s attempt", genResp, calls.Load(), tc.wantComplete)
			}
		})
	}

	for _, tc := range []struct {
		name      string
		usagePart string
	}{
		{"cache fields absent", `,"usage":{"input_tokens":10,"output_tokens":5}`},
		{"cache fields null", `,"usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":null,"cache_creation_input_tokens":null}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, calls := s101UsageServer(t, s101AnthropicBody(tc.usagePart))
			a := newTestAnthropicAdapter(t, ts.URL, fastRetryOpts())
			resp, err := a.Complete(context.Background(), Request{
				Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3,
			})
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			if resp.Kind != KindOK || resp.Usage != (Usage{PromptTokens: 10, CompletionTokens: 5}) ||
				len(resp.Attempts) != 1 || calls.Load() != 1 {
				t.Errorf("response = %+v calls=%d, want zero-defaulted cache usage", resp, calls.Load())
			}
		})
	}
}

func TestS_101_ProbeInvalidUsageFailsClosed(t *testing.T) {
	openAIBody := `{"id":"chatcmpl-s101","object":"chat.completion","model":"probe-model",` +
		`"choices":[{"index":0,"message":{"role":"assistant","content":"{\"ok\":\"probe-v1\"}"},"finish_reason":"stop"}],` +
		`"usage":{"prompt_tokens":-1,"completion_tokens":1}}`
	hs, calls := s101UsageServer(t, openAIBody)
	_, err := Probe(context.Background(), ProbeOptions{
		Provider: ProviderOpenAICompatible, BaseURL: hs.URL + "/v1", Model: "probe-model",
		KeyName: "model_api_key", KeySource: testKeySource("model_api_key"),
		ContextTokens: 4096, MaxOutputTokens: 128, Timeout: 2 * time.Second,
	})
	if me, ok := AsError(err); !ok || me.Code != CodeInvalidUsage {
		t.Fatalf("OpenAI probe error = %v, want invalid_usage", err)
	}
	if calls.Load() != 1 {
		t.Errorf("OpenAI probe calls = %d, want 1 (no retry)", calls.Load())
	}

	anthropicBody := `{"id":"msg_s101","type":"message","role":"assistant","model":"probe-model",` +
		`"content":[{"type":"text","text":"{\"ok\":\"probe-v1\"}"}],` +
		`"stop_reason":"end_turn","stop_sequence":null,` +
		`"usage":{"input_tokens":"1","output_tokens":1}}`
	ts, acalls := s101UsageServer(t, anthropicBody)
	_, err = Probe(context.Background(), ProbeOptions{
		Provider: ProviderAnthropic, BaseURL: ts.URL, Model: "probe-model",
		KeyName: "model_api_key", KeySource: testKeySource("model_api_key"),
		ContextTokens: 4096, MaxOutputTokens: 128, Timeout: 2 * time.Second,
	})
	if me, ok := AsError(err); !ok || me.Code != CodeInvalidUsage {
		t.Fatalf("Anthropic probe error = %v, want invalid_usage", err)
	}
	if acalls.Load() != 1 {
		t.Errorf("Anthropic probe calls = %d, want 1 (no retry)", acalls.Load())
	}
}
