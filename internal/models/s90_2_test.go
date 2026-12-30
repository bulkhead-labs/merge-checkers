package models

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const probeOKJSON = `{"ok":"probe-v1"}`

func TestS_90_2_ProbeTierFallbackAndProfile(t *testing.T) {
	optsFor := func(provider, baseURL, model string) ProbeOptions {
		return ProbeOptions{
			Provider: provider, BaseURL: baseURL, Model: model, KeyName: "model_api_key",
			KeySource: testKeySource("model_api_key"), ContextTokens: 8192, MaxOutputTokens: 256,
			Timeout: 2 * time.Second,
		}
	}
	t.Run("openai tier 1 works profile strict deterministic", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(probeOKJSON)+`,"usage":{"prompt_tokens":7,"completion_tokens":2}}}`)
		p, err := Probe(context.Background(), optsFor(ProviderOpenAICompatible, ts.URL+"/v1", "probe-model"))
		if err != nil {
			t.Fatalf("Probe: %v", err)
		}
		if p.V != 1 || p.Provider != ProviderOpenAICompatible || p.Model != "probe-model" ||
			p.BaseURL != ts.URL+"/v1" || p.ContextTokens != 8192 || p.MaxOutputTokens != 256 ||
			p.Capability.V != 1 || p.Capability.StructuredOutputTier != 1 ||
			p.Capability.Refusals != "error" || p.Capability.ReasoningOutput.ThinkTags ||
			p.Capability.ReasoningOutput.ReasoningContent {
			t.Errorf("profile = %+v", p)
		}
		raw1, err := EncodeProfile(p)
		if err != nil {
			t.Fatal(err)
		}
		raw2, err := EncodeProfile(p)
		if err != nil || string(raw1) != string(raw2) {
			t.Errorf("profile encoding not deterministic")
		}
		text := string(raw1)
		for _, unexpected := range []string{"time", "latency", "prompt_tokens", "completion_tokens", "cost"} {
			if strings.Contains(text, unexpected) {
				t.Errorf("profile contains variable field %q: %s", unexpected, text)
			}
		}
		roundTrip, err := DecodeProfile(raw1)
		if err != nil || roundTrip != p {
			t.Errorf("round trip = %+v, %v", roundTrip, err)
		}
		reqs := srv.Requests()
		if len(reqs) != 1 {
			t.Fatalf("requests = %d, want 1", len(reqs))
		}
		rec := reqs[0]
		if rec.ResponseFormatType != "json_schema" || !rec.JSONSchemaStrict || rec.RequestedTier != 1 ||
			rec.Model != "probe-model" || rec.MaxTokens > 32 || rec.System == "" || len(rec.Messages) != 2 || rec.Messages[0].Role != "system" || rec.Messages[1].Role != "user" {
			t.Errorf("probe request = %+v", rec)
		}
	})

	t.Run("openai tier 1 unsupported falls back to tier 2", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(probeOKJSON)+`,"unsupported_tiers":[1]}}`)
		p, err := Probe(context.Background(), optsFor(ProviderOpenAICompatible, ts.URL+"/v1", "probe-model"))
		if err != nil {
			t.Fatalf("Probe: %v", err)
		}
		if p.Capability.StructuredOutputTier != 2 {
			t.Errorf("tier = %d, want 2", p.Capability.StructuredOutputTier)
		}
		reqs := srv.Requests()
		if len(reqs) != 2 || reqs[0].ResponseFormatType != "json_schema" || reqs[1].ResponseFormatType != "json_object" {
			t.Errorf("requests = %+v", reqs)
		}
	})

	t.Run("openai tiers 1 and 2 unsupported falls back to tier 3", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString("```\n"+probeOKJSON+"\n```")+`,"unsupported_tiers":[1,2]}}`)
		p, err := Probe(context.Background(), optsFor(ProviderOpenAICompatible, ts.URL+"/v1", "probe-model"))
		if err != nil {
			t.Fatalf("Probe: %v", err)
		}
		if p.Capability.StructuredOutputTier != 3 {
			t.Errorf("tier = %d, want 3", p.Capability.StructuredOutputTier)
		}
		reqs := srv.Requests()
		if len(reqs) != 3 || reqs[0].ResponseFormatType != "json_schema" ||
			reqs[1].ResponseFormatType != "json_object" || reqs[2].ResponseFormatType != "" {
			t.Errorf("requests = %+v", reqs)
		}
	})

	t.Run("reasoning flags observed", func(t *testing.T) {
		_, ts := startFakeModel(t, `{"v":1,"default":{"kind":"think","content":`+jsonString(probeOKJSON)+`,"think":"thinking","reasoning_content":"field"}}`)
		p, err := Probe(context.Background(), optsFor(ProviderOpenAICompatible, ts.URL+"/v1", "probe-model"))
		if err != nil {
			t.Fatalf("Probe: %v", err)
		}
		if !p.Capability.ReasoningOutput.ThinkTags || !p.Capability.ReasoningOutput.ReasoningContent {
			t.Errorf("reasoning flags = %+v", p.Capability.ReasoningOutput)
		}
	})

	t.Run("anthropic tier 1 and plain fallback", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(probeOKJSON)+`}}`)
		p, err := Probe(context.Background(), optsFor(ProviderAnthropic, ts.URL, "claude-test"))
		if err != nil {
			t.Fatalf("anthropic probe: %v", err)
		}
		if p.Capability.StructuredOutputTier != 1 || p.Provider != ProviderAnthropic || p.Model != "claude-test" {
			t.Errorf("anthropic profile = %+v", p)
		}
		reqs := srv.Requests()
		if len(reqs) != 1 || reqs[0].Path != "/v1/messages" || !reqs[0].OutputConfigFormat || reqs[0].RequestedTier != 1 {
			t.Errorf("anthropic request = %+v", reqs)
		}

		srv2, ts2 := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(probeOKJSON)+`,"unsupported_tiers":[1]}}`)
		p, err = Probe(context.Background(), optsFor(ProviderAnthropic, ts2.URL, "claude-test"))
		if err != nil {
			t.Fatalf("anthropic fallback probe: %v", err)
		}
		if p.Capability.StructuredOutputTier != 3 {
			t.Errorf("anthropic fallback tier = %d, want 3", p.Capability.StructuredOutputTier)
		}
		reqs = srv2.Requests()
		if len(reqs) != 2 || !reqs[0].OutputConfigFormat || reqs[1].OutputConfigFormat || reqs[1].RequestedTier != 3 {
			t.Errorf("anthropic fallback requests = %+v", reqs)
		}
	})
}

func TestS_90_2_ProbeFailClosedExplanatoryAndSecretSafe(t *testing.T) {
	base := func(baseURL string) ProbeOptions {
		return ProbeOptions{
			Provider: ProviderOpenAICompatible, BaseURL: baseURL, Model: "probe-model",
			KeyName: "model_api_key", KeySource: testKeySource("model_api_key"),
			ContextTokens: 4096, MaxOutputTokens: 128, Timeout: 25 * time.Millisecond,
		}
	}
	cases := []struct {
		name       string
		script     string
		wantCode   string
		wantCount  int
		wantStatus int
	}{
		{"auth failure", `{"v":1,"default":{"kind":"http_error","status":401,"error_message":"placeholder body"}}`, CodeAuthFailed, 1, 401},
		{"timeout", `{"v":1,"default":{"kind":"timeout"}}`, CodeModelTimeout, 1, 0},
		{"refusal", `{"v":1,"default":{"kind":"refusal"}}`, CodeRefusal, 1, 0},
		{"broken output", `{"v":1,"default":{"kind":"ok","content":"not json"}}`, CodeInvalidOutput, 1, 0},
		{"wrong probe value", `{"v":1,"default":{"kind":"ok","content":"{\"ok\":\"wrong\"}"}}`, CodeInvalidOutput, 1, 0},
		{"wrong-case probe field", `{"v":1,"default":{"kind":"ok","content":"{\"OK\":\"probe-v1\"}"}}`, CodeInvalidOutput, 1, 0},
		{"case-variant duplicate probe field", `{"v":1,"default":{"kind":"ok","content":"{\"ok\":\"probe-v1\",\"OK\":\"probe-v1\"}"}}`, CodeInvalidOutput, 1, 0},
		{"missing usage", `{"v":1,"default":{"kind":"ok","content":` + jsonString(probeOKJSON) + `,"omit_usage":true}}`, CodeUsageMissing, 1, 0},
		{"unrelated 400 fails closed", `{"v":1,"default":{"kind":"http_error","status":400,"error_message":"bad model name"}}`, CodeProviderFault, 1, 400},
		{"malformed response", `{"v":1,"default":{"kind":"invalid_json"}}`, CodeProviderFault, 1, 0},
		{"response too large", `{"v":1,"default":{"kind":"oversized"}}`, CodeResponseTooLarge, 1, 0},
		{"unsupported at all tiers", `{"v":1,"default":{"kind":"ok","content":` + jsonString(probeOKJSON) + `,"unsupported_tiers":[1,2,3]}}`, CodeProviderFault, 3, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, ts := startFakeModel(t, tc.script)
			_, err := Probe(context.Background(), base(ts.URL+"/v1"))
			me, ok := AsError(err)
			if !ok || me.Code != tc.wantCode {
				t.Fatalf("error = %v, want %s", err, tc.wantCode)
			}
			if me.HTTPStatus != tc.wantStatus {
				t.Errorf("HTTPStatus = %d, want %d", me.HTTPStatus, tc.wantStatus)
			}
			if srv.RequestCount() != tc.wantCount {
				t.Errorf("requests = %d, want %d", srv.RequestCount(), tc.wantCount)
			}
			if strings.Contains(err.Error(), "placeholder") || strings.Contains(err.Error(), testAdapterKey) {
				t.Errorf("error leaked text: %v", err)
			}
		})
	}

	t.Run("network failure fails closed", func(t *testing.T) {
		ts := httptest.NewServer(nil)
		url := ts.URL + "/v1"
		ts.Close()
		_, err := Probe(context.Background(), base(url))
		if me, ok := AsError(err); !ok || me.Code != CodeProviderFault {
			t.Fatalf("network error = %v", err)
		}
	})

	t.Run("key unavailable", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(probeOKJSON)+`}}`)
		opts := base(ts.URL + "/v1")
		opts.KeySource = KeySourceFunc(func(string, string) (Secret, error) { return Secret{}, errors.New("missing key") })
		_, err := Probe(context.Background(), opts)
		if me, ok := AsError(err); !ok || me.Code != CodeModelKeyUnavailable || srv.RequestCount() != 0 {
			t.Errorf("key error = %v count=%d", err, srv.RequestCount())
		}
	})

	t.Run("invalid options fail closed", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(probeOKJSON)+`}}`)
		mutate := []func(*ProbeOptions){
			func(o *ProbeOptions) { o.Provider = "other" },
			func(o *ProbeOptions) { o.BaseURL = "http://example.com/v1" },
			func(o *ProbeOptions) { o.Model = "bad model" },
			func(o *ProbeOptions) { o.KeyName = "Bad-Name" },
			func(o *ProbeOptions) { o.KeySource = nil },
			func(o *ProbeOptions) { o.ContextTokens = 0 },
			func(o *ProbeOptions) { o.ContextTokens = MaxContextTokens + 1 },
			func(o *ProbeOptions) { o.MaxOutputTokens = 0 },
			func(o *ProbeOptions) { o.MaxOutputTokens = MaxOutputTokensLimit + 1 },
			func(o *ProbeOptions) { o.Timeout = 400 * time.Second },
		}
		for i, fn := range mutate {
			opts := base(ts.URL + "/v1")
			fn(&opts)
			_, err := Probe(context.Background(), opts)
			me, ok := AsError(err)
			if !ok || (me.Code != CodeModelConfigInvalid && me.Code != CodeModelKeyUnavailable) {
				t.Errorf("mutation %d error = %v", i, err)
			}
		}
		if srv.RequestCount() != 0 {
			t.Errorf("invalid options sent requests: %d", srv.RequestCount())
		}
	})
}

func TestS_90_2_ProfileStrictSchema(t *testing.T) {
	valid := map[string]any{
		"v": 1, "provider": "openai-compatible", "model": "model-id",
		"base_url": "https://api.example.com/v1", "context_tokens": 128000, "max_output_tokens": 4096,
		"capability": map[string]any{
			"v": 1, "structured_output_tier": 1,
			"reasoning_output": map[string]any{"think_tags": false, "reasoning_content": false},
			"refusals":         "error",
		},
	}
	raw, _ := json.MarshalIndent(valid, "", "  ")
	if _, err := DecodeProfile(raw); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
	badRaw := []string{
		`null`, `[]`, `{}`, `{"v":1}`,
		strings.Replace(string(raw), `"v": 1`, `"v": 2`, 1),
		strings.Replace(string(raw), `"structured_output_tier": 1`, `"structured_output_tier": 4`, 1),
		strings.Replace(string(raw), `"structured_output_tier": 1`, `"structured_output_tier": 0`, 1),
		strings.Replace(string(raw), `"refusals": "error"`, `"refusals": "ignore"`, 1),
		strings.Replace(string(raw), `"provider": "openai-compatible"`, `"provider": "other"`, 1),
		strings.Replace(string(raw), `"base_url": "https://api.example.com/v1"`, `"base_url": "http://api.example.com/v1"`, 1),
		strings.Replace(string(raw), `"context_tokens": 128000`, `"context_tokens": 0`, 1),
		strings.Replace(string(raw), `"max_output_tokens": 4096`, `"max_output_tokens": 1000001`, 1),
		strings.Replace(string(raw), `"model": "model-id"`, `"model": "bad model"`, 1),
		strings.Replace(string(raw), `"v": 1`, `"v": 1, "v": 1`, 1),
		strings.Replace(string(raw), `"v": 1`, `"V": 1`, 1),
		strings.Replace(string(raw), `"v": 1`, `"v": 1, "V": 1`, 1),
		strings.Replace(string(raw), `"provider": "openai-compatible"`, `"Provider": "openai-compatible"`, 1),
		strings.Replace(string(raw), `"think_tags": false`, `"Think_Tags": false`, 1),
		strings.Replace(string(raw), `"think_tags": false`, `"think_tags": false, "THINK_TAGS": false`, 1),
		strings.Replace(string(raw), `"provider": "openai-compatible",`, `"provider": "openai-compatible", "extra": true,`, 1),
		strings.Replace(string(raw), `"think_tags": false`, `"think_tags": "no"`, 1),
		string(raw) + ` {}`,
		string(append([]byte{0xff}, raw...)),
	}
	for i, b := range badRaw {
		if _, err := DecodeProfile([]byte(b)); err == nil {
			t.Errorf("invalid profile %d accepted: %s", i, b)
		}
	}
	// EncodeProfile validates before encoding.
	p := Profile{V: 1, Provider: ProviderOpenAICompatible, Model: "m", BaseURL: "https://api.example.com/v1",
		ContextTokens: 1, MaxOutputTokens: 1,
		Capability: CapabilityProfile{V: 1, StructuredOutputTier: 9, Refusals: RefusalHandlingError}}
	if _, err := EncodeProfile(p); err == nil {
		t.Error("EncodeProfile accepted invalid profile")
	}
}

// The probe reads a plain-text reply by the same rule as a check: the whole
// reply, or one code fence around it, and never a value inside other text.
func TestS_370_3_ProbeReadsOnlyTheWholeReply(t *testing.T) {
	for _, tc := range []struct {
		name, content, finish string
		ok                    bool
	}{
		{"whole reply", probeOKJSON, "", true},
		{"code fence", "```json\n" + probeOKJSON + "\n```", "", true},
		{"reasoning first", "<think>why</think>" + probeOKJSON, "", true},
		{"prose around it", "Here you go: " + probeOKJSON, "", false},
		{"broken value around it", `{"ok":"` + probeOKJSON + `"}`, "", false},
		{"cut off", probeOKJSON, "length", false},
	} {
		for _, provider := range []string{ProviderOpenAICompatible, ProviderAnthropic} {
			_, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(tc.content)+`,"finish_reason":`+jsonString(tc.finish)+`,"unsupported_tiers":[1,2]}}`)
			baseURL := ts.URL
			if provider == ProviderOpenAICompatible {
				baseURL += "/v1"
			}
			p, err := Probe(context.Background(), ProbeOptions{
				Provider: provider, BaseURL: baseURL, Model: "m1", KeyName: "model_api_key",
				KeySource: testKeySource("model_api_key"), ContextTokens: 8192, MaxOutputTokens: 256, Timeout: 2 * time.Second,
			})
			if tc.ok {
				if err != nil || p.Capability.StructuredOutputTier != 3 {
					t.Errorf("%s, %s: profile = %+v, error %v, want tier 3", tc.name, provider, p, err)
				}
			} else if me, ok := AsError(err); !ok || me.Code != CodeInvalidOutput {
				t.Errorf("%s, %s: error = %v, want invalid_output", tc.name, provider, err)
			}
		}
	}
}
