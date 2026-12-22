package fakemodel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func mustScript(t *testing.T, raw string) *Script {
	t.Helper()
	s, err := ParseScript([]byte(raw))
	if err != nil {
		t.Fatalf("ParseScript: %v", err)
	}
	return s
}

func startServer(t *testing.T, raw string) (*Server, *httptest.Server) {
	t.Helper()
	srv, err := NewServer(mustScript(t, raw))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

func postJSON(t *testing.T, url, bearer, apiKey, body string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if apiKey != "" {
		req.Header.Set("X-Api-Key", apiKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, data
}

func TestS_90_3_FakeModelServerWireAndScripts(t *testing.T) {
	t.Run("strict script validation", func(t *testing.T) {
		bad := []struct {
			name string
			raw  string
		}{
			{"not json", `{`},
			{"wrong version", `{"v":2,"default":{"verdict":"deny"}}`},
			{"missing default", `{"v":1}`},
			{"unknown field", `{"v":1,"default":{"verdict":"deny"},"x":1}`},
			{"duplicate key", `{"v":1,"default":{"verdict":"deny"},"default":{"verdict":"pass"}}`},
			{"wrong-case field", `{"v":1,"Default":{"verdict":"deny"}}`},
			{"case-variant duplicate key", `{"v":1,"default":{"verdict":"deny"},"Default":{"verdict":"pass"}}`},
			{"wrong-case nested field", `{"v":1,"default":{"Kind":"ok","verdict":"deny"}}`},
			{"case-variant duplicate nested field", `{"v":1,"default":{"verdict":"deny","Verdict":"pass"}}`},
			{"wrong-case usage field", `{"v":1,"default":{"verdict":"deny","usage":{"Prompt_Tokens":1,"completion_tokens":2}}}`},
			{"bad kind", `{"v":1,"default":{"kind":"nope"}}`},
			{"bad verdict", `{"v":1,"default":{"verdict":"error"}}`},
			{"findings without verdict", `{"v":1,"default":{"findings":[{"path":"a","line":0,"message":"m"}]}}`},
			{"content and verdict", `{"v":1,"default":{"content":"x","verdict":"deny"}}`},
			{"bad http status", `{"v":1,"default":{"kind":"http_error","status":200}}`},
			{"usage and omit", `{"v":1,"default":{"verdict":"deny","usage":{"prompt_tokens":1,"completion_tokens":1},"omit_usage":true}}`},
			{"usage missing field", `{"v":1,"default":{"verdict":"deny","usage":{"prompt_tokens":1}}}`},
			{"negative usage", `{"v":1,"default":{"verdict":"deny","usage":{"prompt_tokens":-1,"completion_tokens":1}}}`},
			{"bad unsupported tier", `{"v":1,"default":{"verdict":"deny","unsupported_tiers":[4]}}`},
			{"think without reasoning", `{"v":1,"default":{"kind":"think","verdict":"deny"}}`},
			{"delay zero", `{"v":1,"default":{"kind":"delay","verdict":"deny","delay_ms":0}}`},
			{"delay too long", `{"v":1,"default":{"kind":"delay","verdict":"deny","delay_ms":70000}}`},
			{"oversized small", `{"v":1,"default":{"kind":"oversized","size":10}}`},
			{"refusal with content", `{"v":1,"default":{"kind":"refusal","content":"x"}}`},
			{"broken_json without content", `{"v":1,"default":{"kind":"broken_json"}}`},
			{"bad exhausted", `{"v":1,"default":{"verdict":"deny"},"exhausted":"maybe"}}`},
			{"bad model override", `{"v":1,"default":{"verdict":"deny","model":"bad model"}}`},
			{"leading slash model override", `{"v":1,"default":{"verdict":"deny","model":"/a"}}`},
			{"trailing slash model override", `{"v":1,"default":{"verdict":"deny","model":"a/"}}`},
			{"empty segment model override", `{"v":1,"default":{"verdict":"deny","model":"a//b"}}`},
			{"overlong model override", `{"v":1,"default":{"verdict":"deny","model":"` + strings.Repeat("a", 129) + `"}}`},
			{"trailing data", `{"v":1,"default":{"verdict":"deny"}} {}`},
		}
		for _, tc := range bad {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := ParseScript([]byte(tc.raw)); err == nil {
					t.Errorf("ParseScript(%s) succeeded, want error", tc.name)
				}
			})
		}
		if _, err := NewServer(nil); err == nil {
			t.Error("NewServer(nil) succeeded")
		}
		// Valid refusal without content, delay with content, oversized default size.
		if _, err := ParseScript([]byte(`{"v":1,"default":{"kind":"refusal","usage":{"prompt_tokens":1,"completion_tokens":2}}}`)); err != nil {
			t.Errorf("valid refusal rejected: %v", err)
		}
		if _, err := ParseScript([]byte(`{"v":1,"default":{"kind":"delay","delay_ms":5,"verdict":"deny"}}`)); err != nil {
			t.Errorf("valid delay rejected: %v", err)
		}
		if _, err := ParseScript([]byte(`{"v":1,"default":{"kind":"oversized"}}`)); err != nil {
			t.Errorf("valid oversized rejected: %v", err)
		}
		if _, err := ParseScript([]byte(`{"v":1,"default":{"verdict":"deny","model":"boundless/deepseek-v4.1-flash-1017-abliterated"}}`)); err != nil {
			t.Errorf("valid slash model override rejected: %v", err)
		}
	})

	t.Run("queue order exhaustion and configurable default", func(t *testing.T) {
		reqBody := `{"model":"m1","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`
		srv, ts := startServer(t, `{"v":1,"default":{"kind":"ok","content":"{\"verdict\":\"pass\",\"findings\":[]}"},"queue":[{"kind":"ok","content":"one"},{"kind":"ok","content":"two"}]}`)
		contentOf := func(resp *http.Response, data []byte) string {
			t.Helper()
			if resp.StatusCode != 200 {
				t.Fatalf("status = %d body=%s", resp.StatusCode, data)
			}
			var out struct {
				Choices []struct {
					Message struct {
						Content string `json:"content"`
					} `json:"message"`
				} `json:"choices"`
			}
			if err := json.Unmarshal(data, &out); err != nil || len(out.Choices) != 1 {
				t.Fatalf("decode response %s: %v", data, err)
			}
			return out.Choices[0].Message.Content
		}
		resp, data := postJSON(t, ts.URL+"/v1/chat/completions", "", "", reqBody)
		if got := contentOf(resp, data); got != "one" {
			t.Errorf("first content = %q", got)
		}
		resp, data = postJSON(t, ts.URL+"/v1/chat/completions", "", "", reqBody)
		if got := contentOf(resp, data); got != "two" {
			t.Errorf("second content = %q", got)
		}
		resp, data = postJSON(t, ts.URL+"/v1/chat/completions", "", "", reqBody)
		if resp.StatusCode != 500 || !strings.Contains(string(data), "script_exhausted") {
			t.Errorf("exhausted = %d %s", resp.StatusCode, data)
		}
		if srv.RequestCount() != 3 {
			t.Errorf("request count = %d, want 3", srv.RequestCount())
		}

		_, ts2 := startServer(t, `{"v":1,"default":{"kind":"ok","content":"fallback"},"queue":[{"kind":"ok","content":"only"}],"exhausted":"default"}`)
		resp, data = postJSON(t, ts2.URL+"/v1/chat/completions", "", "", reqBody)
		if got := contentOf(resp, data); got != "only" {
			t.Errorf("queue content = %q", got)
		}
		resp, data = postJSON(t, ts2.URL+"/v1/chat/completions", "", "", reqBody)
		if got := contentOf(resp, data); got != "fallback" {
			t.Errorf("exhausted default content = %q", got)
		}
	})

	t.Run("openai wire validation", func(t *testing.T) {
		_, ts := startServer(t, `{"v":1,"default":{"verdict":"deny"}}`)
		url := ts.URL + "/v1/chat/completions"
		for name, body := range map[string]string{
			"malformed":     `{`,
			"missing model": `{"max_tokens":1,"messages":[{"role":"user","content":"x"}]}`,
			"no messages":   `{"model":"m","max_tokens":1,"messages":[]}`,
			"bad role":      `{"model":"m","max_tokens":1,"messages":[{"role":"tool","content":"x"}]}`,
			"array content": `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"text","text":"x"}]}]}`,
			"bad max":       `{"model":"m","max_tokens":0,"messages":[{"role":"user","content":"x"}]}`,
			"tools":         `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"tools":[{"type":"function"}]}`,
			"bad rf type":   `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"response_format":{"type":"text"}}`,
			"bad rf empty":  `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"response_format":{}}`,
			"strict false":  `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"response_format":{"type":"json_schema","json_schema":{"name":"x","strict":false,"schema":{"type":"object"}}}}`,
			"bad schema":    `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"response_format":{"type":"json_schema","json_schema":{"name":"x","strict":true,"schema":[]}}}`,
			"extra rf key":  `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"response_format":{"type":"json_object","x":1}}`,
		} {
			resp, data := postJSON(t, url, "", "", body)
			if resp.StatusCode != 400 {
				t.Errorf("%s: status = %d body=%s, want 400", name, resp.StatusCode, data)
			}
		}
		for _, model := range []string{"boundless/deepseek-v4.1-flash-1017-abliterated", "openai/gpt-oss-120b"} {
			resp, data := postJSON(t, url, "", "", `{"model":"`+model+`","max_tokens":1,"messages":[{"role":"user","content":"x"}]}`)
			if resp.StatusCode != 200 {
				t.Errorf("slash model %q: status = %d body=%s, want 200", model, resp.StatusCode, data)
			}
		}
		for _, model := range []string{"/a", "a/", "a//b", "bad model"} {
			resp, data := postJSON(t, url, "", "", `{"model":"`+model+`","max_tokens":1,"messages":[{"role":"user","content":"x"}]}`)
			if resp.StatusCode != 400 {
				t.Errorf("bad model %q: status = %d body=%s, want 400", model, resp.StatusCode, data)
			}
		}
		resp, err := http.Get(ts.URL + "/v1/models")
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("models GET = %v", err)
		}
		_ = resp.Body.Close()
		resp, _ = http.Get(url)
		if resp.StatusCode != 405 {
			t.Errorf("GET chat completions = %d, want 405", resp.StatusCode)
		}
		_ = resp.Body.Close()
		resp, _ = http.Get(ts.URL + "/nope")
		if resp.StatusCode != 404 {
			t.Errorf("unknown path = %d, want 404", resp.StatusCode)
		}
		_ = resp.Body.Close()
	})

	t.Run("openai scripted kinds", func(t *testing.T) {
		reqBody := `{"model":"m1","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`
		specs := []struct {
			name  string
			spec  string
			check func(t *testing.T, resp *http.Response, data []byte)
		}{
			{
				name: "verdict deny findings",
				spec: `{"kind":"ok","verdict":"deny","findings":[{"path":"a.go","line":3,"message":"bad"}]}`,
				check: func(t *testing.T, resp *http.Response, data []byte) {
					var out struct {
						Choices []struct {
							Message struct {
								Content string `json:"content"`
							} `json:"message"`
							FinishReason string `json:"finish_reason"`
						} `json:"choices"`
						Usage map[string]int64 `json:"usage"`
					}
					if err := json.Unmarshal(data, &out); err != nil {
						t.Fatal(err)
					}
					if len(out.Choices) != 1 || out.Choices[0].FinishReason != "stop" ||
						out.Choices[0].Message.Content != `{"verdict":"deny","findings":[{"path":"a.go","line":3,"message":"bad"}]}` ||
						out.Usage["prompt_tokens"] != 10 || out.Usage["completion_tokens"] != 5 {
						t.Errorf("response = %s", data)
					}
				},
			},
			{
				name: "think and reasoning",
				spec: `{"kind":"think","content":"{\"verdict\":\"pass\",\"findings\":[]}","think":"why","reasoning_content":"because"}`,
				check: func(t *testing.T, resp *http.Response, data []byte) {
					var out struct {
						Choices []struct {
							Message struct {
								Content          string `json:"content"`
								ReasoningContent string `json:"reasoning_content"`
							} `json:"message"`
						} `json:"choices"`
					}
					if err := json.Unmarshal(data, &out); err != nil {
						t.Fatal(err)
					}
					m := out.Choices[0].Message
					if m.Content != `<think>why</think>{"verdict":"pass","findings":[]}` || m.ReasoningContent != "because" {
						t.Errorf("message = %+v", m)
					}
				},
			},
			{
				name: "broken json",
				spec: `{"kind":"broken_json","content":"{\"verdict\":"}`,
				check: func(t *testing.T, resp *http.Response, data []byte) {
					var out struct {
						Choices []struct {
							Message struct {
								Content string `json:"content"`
							} `json:"message"`
						} `json:"choices"`
					}
					if err := json.Unmarshal(data, &out); err != nil || len(out.Choices) != 1 ||
						out.Choices[0].Message.Content != `{"verdict":` {
						t.Errorf("body = %s", data)
					}
				},
			},
			{
				name: "refusal",
				spec: `{"kind":"refusal","usage":{"prompt_tokens":4,"completion_tokens":1}}`,
				check: func(t *testing.T, resp *http.Response, data []byte) {
					var out struct {
						Choices []struct {
							Message struct {
								Content *string `json:"content"`
								Refusal string  `json:"refusal"`
							} `json:"message"`
							FinishReason string `json:"finish_reason"`
						} `json:"choices"`
					}
					if err := json.Unmarshal(data, &out); err != nil {
						t.Fatal(err)
					}
					if out.Choices[0].FinishReason != "refusal" || out.Choices[0].Message.Content != nil ||
						out.Choices[0].Message.Refusal == "" {
						t.Errorf("refusal response = %s", data)
					}
				},
			},
			{
				name: "http error 429",
				spec: `{"kind":"http_error","status":429,"error_message":"slow down","error_code":"rate_limit"}`,
				check: func(t *testing.T, resp *http.Response, data []byte) {
					if resp.StatusCode != 429 || !strings.Contains(string(data), "slow down") {
						t.Errorf("http_error = %d %s", resp.StatusCode, data)
					}
				},
			},
			{
				name: "omit usage",
				spec: `{"kind":"ok","verdict":"pass","omit_usage":true}`,
				check: func(t *testing.T, resp *http.Response, data []byte) {
					if strings.Contains(string(data), `"usage"`) {
						t.Errorf("usage not omitted: %s", data)
					}
				},
			},
			{
				name: "model override",
				spec: `{"kind":"ok","verdict":"grey","model":"answered-model"}`,
				check: func(t *testing.T, resp *http.Response, data []byte) {
					if !strings.Contains(string(data), `"model":"answered-model"`) {
						t.Errorf("model override missing: %s", data)
					}
				},
			},
		}
		for _, tc := range specs {
			t.Run(tc.name, func(t *testing.T) {
				_, ts := startServer(t, `{"v":1,"default":`+tc.spec+`}`)
				resp, data := postJSON(t, ts.URL+"/v1/chat/completions", "", "", reqBody)
				if resp.StatusCode < 400 {
					tc.check(t, resp, data)
				} else {
					// http_error cases have a non-2xx status; still run their check.
					tc.check(t, resp, data)
				}
			})
		}
	})

	t.Run("invalid json truncated oversized", func(t *testing.T) {
		reqBody := `{"model":"m1","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`
		_, ts := startServer(t, `{"v":1,"default":{"kind":"invalid_json"}}`)
		resp, data := postJSON(t, ts.URL+"/v1/chat/completions", "", "", reqBody)
		if resp.StatusCode != 200 || json.Valid(data) {
			t.Errorf("invalid_json = %d %q", resp.StatusCode, data)
		}

		_, tsTrunc := startServer(t, `{"v":1,"default":{"kind":"truncated"}}`)
		req, _ := http.NewRequest(http.MethodPost, tsTrunc.URL+"/v1/chat/completions", strings.NewReader(reqBody))
		r, err := http.DefaultClient.Do(req)
		if err == nil {
			_, err = io.ReadAll(r.Body)
			_ = r.Body.Close()
		}
		if err == nil {
			t.Error("truncated response read without error")
		}

		_, tsBig := startServer(t, `{"v":1,"default":{"kind":"oversized","size":1049600}}`)
		req, _ = http.NewRequest(http.MethodPost, tsBig.URL+"/v1/chat/completions", strings.NewReader(reqBody))
		r, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("oversized request: %v", err)
		}
		body, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil || len(body) != 1049600 {
			t.Errorf("oversized body len=%d err=%v", len(body), err)
		}
	})

	t.Run("delay and timeout respect context without goroutine leak", func(t *testing.T) {
		reqBody := `{"model":"m1","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`
		_, tsDelay := startServer(t, `{"v":1,"default":{"kind":"delay","delay_ms":40,"verdict":"pass"}}`)
		start := time.Now()
		req, _ := http.NewRequest(http.MethodPost, tsDelay.URL+"/v1/chat/completions", strings.NewReader(reqBody))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if elapsed := time.Since(start); elapsed < 30*time.Millisecond {
			t.Errorf("delay elapsed = %v", elapsed)
		}
		// Cancelled delay returns promptly.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		defer cancel()
		req, _ = http.NewRequestWithContext(ctx, http.MethodPost, tsDelay.URL+"/v1/chat/completions", strings.NewReader(reqBody))
		if _, err := http.DefaultClient.Do(req); err == nil {
			t.Error("cancelled delay request succeeded")
		}

		srvTimeout, err := NewServer(mustScript(t, `{"v":1,"default":{"kind":"timeout"}}`))
		if err != nil {
			t.Fatal(err)
		}
		tsTimeout := httptest.NewServer(srvTimeout.Handler())
		tctx, tcancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		req, _ = http.NewRequestWithContext(tctx, http.MethodPost, tsTimeout.URL+"/v1/chat/completions", strings.NewReader(reqBody))
		_, err = http.DefaultClient.Do(req)
		tcancel()
		if err == nil {
			t.Error("timeout request succeeded")
		}
		done := make(chan struct{})
		go func() { tsTimeout.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("timeout handler leaked; server Close blocked")
		}
	})

	t.Run("probe unsupported tiers and anthropic wire", func(t *testing.T) {
		_, ts := startServer(t, `{"v":1,"default":{"kind":"ok","content":"{\"ok\":\"probe-v1\"}","unsupported_tiers":[1,2]}}`)
		openaiReq := func(rf string) string {
			if rf == "" {
				return `{"model":"m1","max_tokens":8,"messages":[{"role":"user","content":"probe"}]}`
			}
			return `{"model":"m1","max_tokens":8,"messages":[{"role":"user","content":"probe"}],"response_format":` + rf + `}`
		}
		schemaRF := `{"type":"json_schema","json_schema":{"name":"probe","strict":true,"schema":{"type":"object"}}}`
		resp, data := postJSON(t, ts.URL+"/v1/chat/completions", "", "", openaiReq(schemaRF))
		if resp.StatusCode != 400 || !strings.Contains(string(data), "not supported") {
			t.Errorf("unsupported tier1 = %d %s", resp.StatusCode, data)
		}
		resp, data = postJSON(t, ts.URL+"/v1/chat/completions", "", "", openaiReq(`{"type":"json_object"}`))
		if resp.StatusCode != 400 || !strings.Contains(string(data), "not supported") {
			t.Errorf("unsupported tier2 = %d %s", resp.StatusCode, data)
		}
		resp, data = postJSON(t, ts.URL+"/v1/chat/completions", "", "", openaiReq(""))
		if resp.StatusCode != 200 || !strings.Contains(string(data), "probe-v1") {
			t.Errorf("tier3 response = %d %s", resp.StatusCode, data)
		}

		// Anthropic wire shape.
		anthropicReq := `{"model":"claude-test","max_tokens":8,"system":[{"type":"text","text":"sys"}],"messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}],"output_config":{"format":{"type":"json_schema","schema":{"type":"object"}}},"fallbacks":"default"}`
		resp, data = postJSON(t, ts.URL+"/v1/messages?beta=true", "", "", anthropicReq)
		if resp.StatusCode != 400 || !strings.Contains(string(data), "output_config") {
			t.Errorf("anthropic unsupported tier1 = %d %s", resp.StatusCode, data)
		}
		anthropicPlain := `{"model":"claude-test","max_tokens":8,"messages":[{"role":"user","content":"hello"}]}`
		resp, data = postJSON(t, ts.URL+"/v1/messages", "", "", anthropicPlain)
		if resp.StatusCode != 200 {
			t.Fatalf("anthropic plain = %d %s", resp.StatusCode, data)
		}
		var anth struct {
			Type    string `json:"type"`
			Role    string `json:"role"`
			Model   string `json:"model"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			StopReason string           `json:"stop_reason"`
			Usage      map[string]int64 `json:"usage"`
		}
		if err := json.Unmarshal(data, &anth); err != nil {
			t.Fatal(err)
		}
		if anth.Type != "message" || anth.Role != "assistant" || anth.Model != "claude-test" ||
			len(anth.Content) != 1 || anth.Content[0].Text != `{"ok":"probe-v1"}` ||
			anth.StopReason != "end_turn" || anth.Usage["input_tokens"] != 10 || anth.Usage["output_tokens"] != 5 {
			t.Errorf("anthropic response = %s", data)
		}

		// Anthropic refusal, usage cached fields and thinking block.
		_, tsA := startServer(t, `{"v":1,"default":{"kind":"think","content":"{\"verdict\":\"deny\",\"findings\":[]}","think":"t","reasoning_content":"r","usage":{"prompt_tokens":7,"completion_tokens":3,"cache_read_input_tokens":2,"cache_creation_input_tokens":1},"model":"claude-answered"}}`)
		resp, data = postJSON(t, tsA.URL+"/v1/messages", "", "", anthropicPlain)
		if resp.StatusCode != 200 {
			t.Fatalf("anthropic think = %d %s", resp.StatusCode, data)
		}
		var out struct {
			Model   string `json:"model"`
			Content []struct {
				Type     string `json:"type"`
				Text     string `json:"text"`
				Thinking string `json:"thinking"`
			} `json:"content"`
			Usage map[string]int64 `json:"usage"`
		}
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		if out.Model != "claude-answered" || len(out.Content) != 2 || out.Content[0].Type != "thinking" ||
			out.Content[0].Thinking != "r" || out.Content[1].Type != "text" || !strings.Contains(out.Content[1].Text, "<think>t</think>") ||
			out.Usage["input_tokens"] != 7 || out.Usage["cache_read_input_tokens"] != 2 || out.Usage["cache_creation_input_tokens"] != 1 {
			t.Errorf("anthropic think response = %s", data)
		}
		_, tsR := startServer(t, `{"v":1,"default":{"kind":"refusal","usage":{"prompt_tokens":2,"completion_tokens":1}}}`)
		resp, data = postJSON(t, tsR.URL+"/v1/messages", "", "", anthropicPlain)
		if resp.StatusCode != 200 || !strings.Contains(string(data), `"stop_reason":"refusal"`) || !strings.Contains(string(data), `"content":[]`) {
			t.Errorf("anthropic refusal = %d %s", resp.StatusCode, data)
		}
	})

	t.Run("loopback only", func(t *testing.T) {
		srv, _ := startServer(t, `{"v":1,"default":{"verdict":"deny"}}`)
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"m1","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}`))
		req.RemoteAddr = "192.0.2.10:12345"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || srv.RequestCount() != 0 {
			t.Errorf("non-loopback status=%d count=%d", rec.Code, srv.RequestCount())
		}
	})

	t.Run("capture redacts headers and never stores keys", func(t *testing.T) {
		const bearer = "bearer-marker-secret-123"
		const apiKey = "api-key-marker-secret-456"
		srv, ts := startServer(t, `{"v":1,"default":{"kind":"ok","content":"{}"}}`)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/chat/completions",
			strings.NewReader(`{"model":"m1","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("X-Api-Key", apiKey)
		req.Header.Set("Cookie", "session="+bearer)
		req.Header.Set("X-Visible", "yes")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		reqs := srv.Requests()
		if len(reqs) != 1 {
			t.Fatalf("requests = %d", len(reqs))
		}
		rec := reqs[0]
		if rec.Headers.Get("Authorization") != "[redacted]" || rec.Headers.Get("X-Api-Key") != "[redacted]" ||
			rec.Headers.Get("Cookie") != "[redacted]" || rec.Headers.Get("X-Visible") != "yes" {
			t.Errorf("captured headers = %v", rec.Headers)
		}
		if !rec.AuthorizationPresent || !rec.APIKeyPresent || rec.Query != "" || rec.Model != "m1" ||
			len(rec.Messages) != 1 || rec.Messages[0].Content != "hi" {
			t.Errorf("record = %+v", rec)
		}
		raw, _ := json.Marshal(srv.Requests())
		if bytes.Contains(raw, []byte(bearer)) || bytes.Contains(raw, []byte(apiKey)) {
			t.Error("captured request JSON contains a key")
		}
		// Mutating the returned copy must not mutate server state.
		reqs[0].Headers.Set("X-Visible", "mutated")
		if srv.Requests()[0].Headers.Get("X-Visible") != "yes" {
			t.Error("Requests() returned mutable server state")
		}
	})
}
