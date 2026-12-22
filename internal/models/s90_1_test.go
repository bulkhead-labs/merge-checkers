package models

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
)

const testAdapterKey = "worker-model-key-123"

func testKeySource(name string) KeySource {
	return KeySourceFunc(func(got string) (Secret, error) {
		if got != name {
			return Secret{}, errors.New("unknown key")
		}
		return NewSecret([]byte(testAdapterKey)), nil
	})
}

func startFakeModel(t *testing.T, raw string) (*fakemodel.Server, *httptest.Server) {
	t.Helper()
	script, err := fakemodel.ParseScript([]byte(raw))
	if err != nil {
		t.Fatalf("ParseScript: %v", err)
	}
	srv, err := fakemodel.NewServer(script)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

func newTestOpenAIAdapter(t *testing.T, baseURL string, opts AdapterOptions) *OpenAICompatible {
	t.Helper()
	a, err := NewOpenAIAdapter(baseURL, "model_api_key", testKeySource("model_api_key"), opts)
	if err != nil {
		t.Fatalf("NewOpenAIAdapter: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func newTestAnthropicAdapter(t *testing.T, baseURL string, opts AdapterOptions) *Anthropic {
	t.Helper()
	a, err := NewAnthropic(baseURL, "model_api_key", testKeySource("model_api_key"), opts)
	if err != nil {
		t.Fatalf("NewAnthropic: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func fastRetryOpts() AdapterOptions {
	return AdapterOptions{
		RetryBaseDelay: time.Millisecond,
		Sleep:          func(context.Context, time.Duration) error { return nil },
	}
}

var probeTestSchema = json.RawMessage(`{"type":"object","properties":{"verdict":{"type":"string"}},"required":["verdict"],"additionalProperties":false}`)

func TestS_90_1_OpenAICompatibleAdapter(t *testing.T) {
	const verdict = `{"verdict":"deny","findings":[]}`

	t.Run("structured output tiers", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			tier     int
			wantType string
			content  string
			wantText string
		}{
			{"tier1 json schema", 1, "json_schema", verdict, verdict},
			{"tier2 json object", 2, "json_object", verdict, verdict},
			{"tier3 plain extraction", 3, "", "Here is the verdict:\n" + verdict + "\nDone.", verdict},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(tc.content)+`,"usage":{"prompt_tokens":12,"completion_tokens":3}}}`)
				a := newTestOpenAIAdapter(t, ts.URL+"/v1", AdapterOptions{})
				resp, err := a.Complete(context.Background(), Request{
					Model: "open-weight-v1", Prompt: "prompt text", System: "system text",
					MaxOutputTokens: 512, StructuredOutputTier: tc.tier,
					JSONSchema: probeTestSchema, SchemaName: "verdict",
				})
				if err != nil {
					t.Fatalf("Complete: %v", err)
				}
				if resp.Kind != KindOK || resp.Text != tc.wantText || resp.RawText != tc.content ||
					resp.Usage.PromptTokens != 12 || resp.Usage.CompletionTokens != 3 ||
					resp.Model != "open-weight-v1" || len(resp.Attempts) != 1 {
					t.Errorf("response = %+v", resp)
				}
				reqs := srv.Requests()
				if len(reqs) != 1 {
					t.Fatalf("requests = %d", len(reqs))
				}
				rec := reqs[0]
				if rec.Path != "/v1/chat/completions" || rec.Query != "" || rec.Model != "open-weight-v1" ||
					rec.MaxTokens != 512 || rec.System != "system text" || len(rec.Messages) != 2 ||
					rec.Messages[0].Role != "system" || rec.Messages[1].Role != "user" ||
					rec.ResponseFormatType != tc.wantType || rec.RequestedTier != tc.tier {
					t.Errorf("captured = %+v", rec)
				}
				if tc.tier == 1 && (!rec.JSONSchemaPresent || !rec.JSONSchemaStrict || rec.JSONSchemaName != "verdict") {
					t.Errorf("tier1 schema capture = %+v", rec)
				}
				if tc.tier != 1 && rec.JSONSchemaPresent {
					t.Errorf("unexpected schema for tier %d", tc.tier)
				}
				if rec.Headers.Get("Authorization") != "[redacted]" || !rec.AuthorizationPresent || rec.APIKeyPresent {
					t.Errorf("auth headers = %v", rec.Headers)
				}
				raw, _ := json.Marshal(reqs)
				if strings.Contains(string(raw), testAdapterKey) {
					t.Error("captured request contains the key")
				}
			})
		}
	})

	t.Run("tier 1 and 2 do not extract JSON from prose", func(t *testing.T) {
		content := "prose before " + verdict + " prose after"
		_, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(content)+`}}`)
		a := newTestOpenAIAdapter(t, ts.URL+"/v1", AdapterOptions{})
		for _, tier := range []int{1, 2} {
			resp, err := a.Complete(context.Background(), Request{
				Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: tier, JSONSchema: probeTestSchema,
			})
			if err != nil {
				t.Fatal(err)
			}
			if resp.Text != content {
				t.Errorf("tier %d extracted prose: %q", tier, resp.Text)
			}
		}
	})

	t.Run("think tags and reasoning_content stripped and preserved", func(t *testing.T) {
		_, ts := startFakeModel(t, `{"v":1,"default":{"kind":"think","content":`+jsonString(verdict)+`,"think":"hidden chain","reasoning_content":"explicit reasoning","usage":{"prompt_tokens":10,"completion_tokens":4}}}`)
		a := newTestOpenAIAdapter(t, ts.URL+"/v1", AdapterOptions{})
		resp, err := a.Complete(context.Background(), Request{
			Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 1, JSONSchema: probeTestSchema,
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Text != verdict || !strings.Contains(resp.RawText, "<think>hidden chain</think>") ||
			!strings.Contains(resp.ReasoningText, "hidden chain") || !strings.Contains(resp.ReasoningText, "explicit reasoning") ||
			!resp.SawThinkTags || !resp.SawReasoningContent {
			t.Errorf("think response = %+v", resp)
		}

		// Case-insensitive multiple think blocks plus an unclosed tail fail closed.
		_, ts2 := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString("<THINK>one</THINK>{\"verdict\":\"grey\",\"findings\":[]}<think>two</think>")+`}}`)
		a2 := newTestOpenAIAdapter(t, ts2.URL+"/v1", AdapterOptions{})
		resp, err = a2.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Text != `{"verdict":"grey","findings":[]}` || !resp.SawThinkTags ||
			!strings.Contains(resp.ReasoningText, "one") || !strings.Contains(resp.ReasoningText, "two") {
			t.Errorf("multi think response = %+v", resp)
		}
	})

	t.Run("refusal is an error with usage and no retry", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"refusal","usage":{"prompt_tokens":5,"completion_tokens":1}}}`)
		a := newTestOpenAIAdapter(t, ts.URL+"/v1", fastRetryOpts())
		resp, err := a.Complete(context.Background(), Request{
			Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 1, JSONSchema: probeTestSchema,
		})
		if me, ok := AsError(err); !ok || me.Code != CodeRefusal {
			t.Fatalf("error = %v, want refusal", err)
		}
		if resp.Kind != KindRefusal || resp.Usage.PromptTokens != 5 || resp.Usage.CompletionTokens != 1 ||
			len(resp.Attempts) != 1 || resp.Attempts[0].Refused != true || srv.RequestCount() != 1 {
			t.Errorf("refusal response = %+v count=%d", resp, srv.RequestCount())
		}
	})

	t.Run("missing usage errors and is not retried", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(verdict)+`,"omit_usage":true}}`)
		a := newTestOpenAIAdapter(t, ts.URL+"/v1", fastRetryOpts())
		resp, err := a.Complete(context.Background(), Request{
			Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 1, JSONSchema: probeTestSchema,
		})
		if me, ok := AsError(err); !ok || me.Code != CodeUsageMissing {
			t.Fatalf("error = %v, want usage_missing", err)
		}
		if len(resp.Attempts) != 1 || srv.RequestCount() != 1 {
			t.Errorf("missing usage attempts=%d count=%d", len(resp.Attempts), srv.RequestCount())
		}
	})

	t.Run("response over 1 MiB fails closed without retry", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"oversized"}}`)
		a := newTestOpenAIAdapter(t, ts.URL+"/v1", fastRetryOpts())
		_, err := a.Complete(context.Background(), Request{
			Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 1, JSONSchema: probeTestSchema,
		})
		if me, ok := AsError(err); !ok || me.Code != CodeResponseTooLarge {
			t.Fatalf("error = %v, want response_too_large", err)
		}
		if srv.RequestCount() != 1 {
			t.Errorf("oversized was retried: count=%d", srv.RequestCount())
		}
	})

	t.Run("timeouts and retryable faults retry once with bounded backoff", func(t *testing.T) {
		// timeout then success
		srv, ts := startFakeModel(t, `{"v":1,"default":{"verdict":"pass"},"queue":[{"kind":"timeout"},{"kind":"ok","content":`+jsonString(verdict)+`}]}`)
		var sleeps []time.Duration
		a := newTestOpenAIAdapter(t, ts.URL+"/v1", AdapterOptions{
			RetryBaseDelay: 7 * time.Millisecond, RetryMaxDelay: 20 * time.Millisecond,
			Sleep: func(_ context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil },
		})
		resp, err := a.Complete(context.Background(), Request{
			Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 1, JSONSchema: probeTestSchema, Timeout: 30 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("timeout+retry: %v", err)
		}
		if resp.Kind != KindOK || len(resp.Attempts) != 2 || resp.Attempts[0].ErrorCode != CodeModelTimeout ||
			!resp.Attempts[0].Retryable || resp.Attempts[1].ErrorCode != "" || len(sleeps) != 1 ||
			sleeps[0] != 7*time.Millisecond {
			t.Errorf("timeout retry resp=%+v sleeps=%v count=%d", resp, sleeps, srv.RequestCount())
		}
		// timeout twice -> model_timeout, two attempts
		srv2, ts2 := startFakeModel(t, `{"v":1,"default":{"kind":"timeout"}}`)
		a2 := newTestOpenAIAdapter(t, ts2.URL+"/v1", fastRetryOpts())
		_, err = a2.Complete(context.Background(), Request{
			Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 1, JSONSchema: probeTestSchema, Timeout: 25 * time.Millisecond,
		})
		if me, ok := AsError(err); !ok || me.Code != CodeModelTimeout {
			t.Fatalf("timeout error = %v", err)
		}
		if srv2.RequestCount() != 2 {
			t.Errorf("timeout retry count = %d, want 2", srv2.RequestCount())
		}
		// 5xx then success
		_, ts3 := startFakeModel(t, `{"v":1,"default":{"verdict":"pass"},"queue":[{"kind":"http_error","status":500,"error_message":"placeholder provider body"},{"kind":"ok","content":`+jsonString(verdict)+`}]}`)
		a3 := newTestOpenAIAdapter(t, ts3.URL+"/v1", fastRetryOpts())
		resp, err = a3.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
		if err != nil || len(resp.Attempts) != 2 || resp.Attempts[0].HTTPStatus != 500 ||
			resp.Attempts[0].ErrorCode != CodeProviderFault || !resp.Attempts[0].Retryable {
			t.Errorf("500 retry resp=%+v err=%v", resp, err)
		}
		// 429 then success
		_, ts4 := startFakeModel(t, `{"v":1,"default":{"verdict":"pass"},"queue":[{"kind":"http_error","status":429},{"kind":"ok","content":`+jsonString(verdict)+`}]}`)
		a4 := newTestOpenAIAdapter(t, ts4.URL+"/v1", fastRetryOpts())
		resp, err = a4.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
		if err != nil || len(resp.Attempts) != 2 || resp.Attempts[0].HTTPStatus != 429 {
			t.Errorf("429 retry resp=%+v err=%v", resp, err)
		}
		// 5xx twice -> provider_fault; error never exposes provider body
		srv5, ts5 := startFakeModel(t, `{"v":1,"default":{"kind":"http_error","status":500,"error_message":"placeholder provider body secret"}}`)
		a5 := newTestOpenAIAdapter(t, ts5.URL+"/v1", fastRetryOpts())
		_, err = a5.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
		if me, ok := AsError(err); !ok || me.Code != CodeProviderFault || strings.Contains(err.Error(), "placeholder") {
			t.Errorf("500 error = %v", err)
		}
		if srv5.RequestCount() != 2 {
			t.Errorf("500 retry count = %d, want 2", srv5.RequestCount())
		}
	})

	t.Run("no retry for 400 401 403 404 and auth classification", func(t *testing.T) {
		for _, tc := range []struct {
			status int
			code   string
		}{
			{400, CodeProviderFault}, {401, CodeAuthFailed}, {403, CodeAuthFailed}, {404, CodeProviderFault},
		} {
			t.Run(fmt.Sprintf("status %d", tc.status), func(t *testing.T) {
				srv, ts := startFakeModel(t, fmt.Sprintf(`{"v":1,"default":{"kind":"http_error","status":%d,"error_message":"placeholder body"}}`, tc.status))
				a := newTestOpenAIAdapter(t, ts.URL+"/v1", fastRetryOpts())
				_, err := a.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
				me, ok := AsError(err)
				if !ok || me.Code != tc.code || me.HTTPStatus != tc.status {
					t.Errorf("error = %#v, want %s status %d", me, tc.code, tc.status)
				}
				if srv.RequestCount() != 1 {
					t.Errorf("status %d was retried: count=%d", tc.status, srv.RequestCount())
				}
				if strings.Contains(err.Error(), "placeholder") || strings.Contains(err.Error(), testAdapterKey) {
					t.Error("error leaked provider body or key")
				}
			})
		}
	})

	t.Run("disable retry", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"http_error","status":503}}`)
		a := newTestOpenAIAdapter(t, ts.URL+"/v1", AdapterOptions{DisableRetry: true})
		_, err := a.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
		if me, ok := AsError(err); !ok || me.Code != CodeProviderFault {
			t.Fatalf("error = %v", err)
		}
		if srv.RequestCount() != 1 {
			t.Errorf("DisableRetry count = %d, want 1", srv.RequestCount())
		}
	})

	t.Run("key only in Authorization header and never in errors", func(t *testing.T) {
		const key = "key-marker-XYZ-987"
		var seenMu sync.Mutex
		var seenAuth, seenURL, seenBody string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			seenMu.Lock()
			seenAuth = r.Header.Get("Authorization")
			seenURL = r.URL.String()
			seenBody = string(body)
			seenMu.Unlock()
			w.Header().Set("x-request-id", "req-secret-id")
			w.Header().Set("x-provider-secret", "header-secret-value")
			http.Error(w, "provider-body-secret-value", http.StatusInternalServerError)
		}))
		defer ts.Close()
		a, err := NewOpenAIAdapter(ts.URL+"/v1", "model_api_key", KeySourceFunc(func(string) (Secret, error) {
			return NewSecret([]byte(key)), nil
		}), fastRetryOpts())
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		_, err = a.Complete(context.Background(), Request{Model: "m1", Prompt: "hello", MaxOutputTokens: 32, StructuredOutputTier: 3})
		if err == nil {
			t.Fatal("expected provider error")
		}
		seenMu.Lock()
		gotAuth, gotURL, gotBody := seenAuth, seenURL, seenBody
		seenMu.Unlock()
		if gotAuth != "Bearer "+key {
			t.Errorf("Authorization = %q", gotAuth)
		}
		if strings.Contains(gotURL, key) || strings.Contains(gotBody, key) {
			t.Error("key leaked into URL or body")
		}
		if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "provider-body-secret") ||
			strings.Contains(err.Error(), "header-secret") {
			t.Errorf("error leaked secret/provider text: %v", err)
		}
	})

	t.Run("missing key fails closed without request", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"verdict":"deny"}}`)
		a, err := NewOpenAIAdapter(ts.URL+"/v1", "model_api_key", KeySourceFunc(func(string) (Secret, error) {
			return Secret{}, errors.New("missing key")
		}), AdapterOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		_, err = a.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 32, StructuredOutputTier: 3})
		if me, ok := AsError(err); !ok || me.Code != CodeModelKeyUnavailable {
			t.Fatalf("error = %v, want model_key_unavailable", err)
		}
		if srv.RequestCount() != 0 {
			t.Error("request sent without key")
		}
	})

	t.Run("provider error responses carry usage per issue 94", func(t *testing.T) {
		var hits atomic.Int64
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"usage":{"prompt_tokens":7,"completion_tokens":2},"choices":[]}`))
		}))
		defer ts.Close()
		a := newTestOpenAIAdapter(t, ts.URL+"/v1", fastRetryOpts())
		legacy, err := NewOpenAICompatible(ts.URL+"/v1", []byte(testAdapterKey))
		if err != nil {
			t.Fatal(err)
		}
		defer legacy.Close()
		req := Request{Model: "m1", Prompt: "p", MaxOutputTokens: 32}
		genResp, err := legacy.Generate(context.Background(), req)
		if err != nil {
			t.Fatalf("legacy Generate: %v", err)
		}
		if genResp.Kind != KindProviderError || genResp.Usage.PromptTokens != 7 || genResp.Usage.CompletionTokens != 2 {
			t.Errorf("legacy provider error usage = %+v", genResp)
		}
		resp, err := a.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 32, StructuredOutputTier: 3})
		if me, ok := AsError(err); !ok || me.Code != CodeProviderFault {
			t.Fatalf("Complete error = %v", err)
		}
		if resp.Usage.PromptTokens != 7 || resp.Usage.CompletionTokens != 2 ||
			len(resp.Attempts) != 1 || resp.Attempts[0].Usage.PromptTokens != 7 || resp.Attempts[0].Usage.CompletionTokens != 2 {
			t.Errorf("Complete provider error usage = %+v", resp)
		}
		if hits.Load() != 2 {
			t.Errorf("hits = %d, want 2", hits.Load())
		}
	})

	t.Run("nonstring content provider error carries usage", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"usage":{"prompt_tokens":3,"completion_tokens":1},"choices":[{"message":{"content":123},"finish_reason":"stop"}]}`))
		}))
		defer ts.Close()
		legacy, err := NewOpenAICompatible(ts.URL+"/v1", []byte(testAdapterKey))
		if err != nil {
			t.Fatal(err)
		}
		defer legacy.Close()
		resp, err := legacy.Generate(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 32})
		if err != nil || resp.Kind != KindProviderError || resp.Usage.PromptTokens != 3 {
			t.Errorf("response = %+v err=%v", resp, err)
		}
	})

	t.Run("null content and malformed choices attach usage and fail as provider fault", func(t *testing.T) {
		cases := []struct {
			name string
			body string
			p, c int64
		}{
			{
				"null content",
				`{"usage":{"prompt_tokens":7,"completion_tokens":2},"choices":[{"message":{"content":null},"finish_reason":"stop"}]}`,
				7, 2,
			},
			{
				"malformed choices object",
				`{"usage":{"prompt_tokens":4,"completion_tokens":1},"choices":{}}`,
				4, 1,
			},
			{
				"malformed choices string",
				`{"usage":{"prompt_tokens":5,"completion_tokens":3},"choices":"bad"}`,
				5, 3,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var hits atomic.Int64
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(tc.body))
				}))
				defer ts.Close()
				legacy, err := NewOpenAICompatible(ts.URL+"/v1", []byte(testAdapterKey))
				if err != nil {
					t.Fatal(err)
				}
				defer legacy.Close()
				genResp, err := legacy.Generate(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 32})
				if err != nil {
					t.Fatalf("legacy Generate: %v", err)
				}
				if genResp.Kind != KindProviderError || genResp.Usage.PromptTokens != tc.p || genResp.Usage.CompletionTokens != tc.c {
					t.Errorf("legacy provider error = %+v", genResp)
				}
				a := newTestOpenAIAdapter(t, ts.URL+"/v1", fastRetryOpts())
				resp, err := a.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 32, StructuredOutputTier: 3})
				if me, ok := AsError(err); !ok || me.Code != CodeProviderFault {
					t.Fatalf("Complete error = %v, want provider_fault", err)
				}
				if resp.Kind != KindProviderError || resp.Usage.PromptTokens != tc.p || resp.Usage.CompletionTokens != tc.c ||
					len(resp.Attempts) != 1 || resp.Attempts[0].Usage.PromptTokens != tc.p || resp.Attempts[0].Usage.CompletionTokens != tc.c {
					t.Errorf("Complete provider error = %+v", resp)
				}
				if hits.Load() != 2 {
					t.Errorf("hits = %d, want 2", hits.Load())
				}
			})
		}
	})

	t.Run("null optional refusal and reasoning fields are valid", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"usage":{"prompt_tokens":2,"completion_tokens":1},"choices":[{"message":{"content":"{\"verdict\":\"deny\",\"findings\":[]}","refusal":null,"reasoning_content":null,"reasoning":null},"finish_reason":"stop"}]}`))
		}))
		defer ts.Close()
		a := newTestOpenAIAdapter(t, ts.URL+"/v1", AdapterOptions{})
		resp, err := a.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 32, StructuredOutputTier: 3})
		if err != nil || resp.Kind != KindOK || resp.Text != verdict || resp.Usage.PromptTokens != 2 {
			t.Errorf("null optional fields response = %+v err=%v", resp, err)
		}
	})

	t.Run("seam prompt and request size caps issue 94", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"verdict":"deny"}}`)
		a := newTestOpenAIAdapter(t, ts.URL+"/v1", AdapterOptions{})
		_, err := a.Complete(context.Background(), Request{
			Model: "m1", Prompt: strings.Repeat("a", MaxPromptBytes+1), MaxOutputTokens: 32, StructuredOutputTier: 3,
		})
		if me, ok := AsError(err); !ok || me.Code != CodeInputTooLarge {
			t.Fatalf("oversized prompt error = %v", err)
		}
		legacy, err := NewOpenAICompatible(ts.URL+"/v1", []byte(testAdapterKey))
		if err != nil {
			t.Fatal(err)
		}
		defer legacy.Close()
		_, err = legacy.Generate(context.Background(), Request{Model: "m1", Prompt: strings.Repeat("a", MaxPromptBytes+1), MaxOutputTokens: 32})
		if me, ok := AsError(err); !ok || me.Code != CodeInputTooLarge {
			t.Fatalf("legacy oversized prompt error = %v", err)
		}
		// Serialized request cap catches JSON-escaping expansion below the prompt cap.
		_, _, err = buildChatRequest(Request{
			Model: "m1", Prompt: strings.Repeat("\x01", 1500<<10), MaxOutputTokens: 32, StructuredOutputTier: 3,
		}, false)
		if me, ok := AsError(err); !ok || me.Code != CodeInputTooLarge {
			t.Fatalf("request body cap error = %v", err)
		}
		if srv.RequestCount() != 0 {
			t.Errorf("oversized requests reached server: %d", srv.RequestCount())
		}
	})
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestS_90_1_OpenAICompatibleTransportSafety(t *testing.T) {
	valid := []string{
		"https://api.example.com/v1", "https://api.example.com", "http://localhost/v1",
		"http://127.0.0.1:8080/v1", "http://[::1]:8080/v1", "https://10.0.0.5/v1",
	}
	for _, u := range valid {
		if err := ValidateBaseURL(u); err != nil {
			t.Errorf("ValidateBaseURL(%q) = %v, want ok", u, err)
		}
	}
	invalid := []string{
		"", "http://api.example.com/v1", "http://localhost.evil.com/v1",
		"https://user:pass@api.example.com/v1", "https://api.example.com/v1?x=1",
		"https://api.example.com/v1?", "https://api.example.com/v1#frag",
		"https://api.example.com/v1 path", "https://api.example.com/v1\t",
		"https://api.example.com/v1\u00a0", "https://api.example.com/a/../b",
		"https://169.254.169.254/latest", "https://169.254.10.20/v1",
		"https://[fe80::1]/v1", "https://[::ffff:169.254.169.254]/v1",
		"https://0.0.0.0/v1", "https://[::]/v1", "https://metadata.google.internal/v1",
		"https://metadata.goog/v1", "https://[fe80::1%25eth0]/v1",
		"https://api.example.com/v1\\evil", "ftp://api.example.com/v1", "file:///etc/passwd",
		"https://metadata.google.internal./v1", "https://metadata.goog./v1",
		"https://metadata./v1", "https://METADATA.GOOGLE.INTERNAL./v1",
		"https://169.254.169.254./v1", "https://api.example.com/v1%00evil",
		"https://api.example.com/v1%0a", "https://api.example.com/v1%20evil",
		"https://api.example.com/v1%5cevil", "https://api.example.com/v1%ff",
	}
	for _, u := range invalid {
		if err := ValidateBaseURL(u); err == nil {
			t.Errorf("ValidateBaseURL(%q) succeeded, want error", u)
		}
	}

	// Transport config: no proxy env, TLS verification on, TLS >= 1.2, redirects rejected.
	client := newSafeHTTPClient(nil)
	safe, ok := client.Transport.(*safeRoundTripper)
	if !ok {
		t.Fatal("client transport is not safeRoundTripper")
	}
	tr, ok := safe.rt.(*http.Transport)
	if !ok {
		t.Fatal("inner transport is not *http.Transport")
	}
	if tr.Proxy != nil {
		t.Error("transport uses a proxy function")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.TLSClientConfig.InsecureSkipVerify {
		t.Errorf("TLS config = %+v", tr.TLSClientConfig)
	}
	if client.CheckRedirect == nil || client.CheckRedirect(nil, nil) == nil {
		t.Error("redirects are not refused")
	}

	// Redirect is never followed and never carries the key to another host.
	var otherHits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
	}))
	defer other.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	a := newTestOpenAIAdapter(t, redirect.URL+"/v1", AdapterOptions{})
	_, err := a.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 32, StructuredOutputTier: 3})
	if me, ok := AsError(err); !ok || me.Code != CodeProviderFault {
		t.Errorf("redirect error = %v", err)
	}
	if otherHits.Load() != 0 {
		t.Error("redirect was followed")
	}
	aa := newTestAnthropicAdapter(t, redirect.URL, AdapterOptions{})
	_, err = aa.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 32, StructuredOutputTier: 3})
	if me, ok := AsError(err); !ok || me.Code != CodeProviderFault {
		t.Errorf("anthropic redirect error = %v", err)
	}
	if otherHits.Load() != 0 {
		t.Error("anthropic redirect was followed")
	}

	// TLS verification stays on: a self-signed server is refused.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer tlsSrv.Close()
	tlsAdapter := newTestOpenAIAdapter(t, tlsSrv.URL+"/v1", AdapterOptions{})
	_, err = tlsAdapter.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 32, StructuredOutputTier: 3})
	if me, ok := AsError(err); !ok || me.Code != CodeProviderFault {
		t.Errorf("self-signed TLS error = %v", err)
	}

	// Proxy env vars are ignored (transport Proxy is nil; nothing reaches the proxy listener).
	var proxyHits atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)
	srv, ts := startFakeModel(t, `{"v":1,"default":{"verdict":"deny"}}`)
	envAdapter := newTestOpenAIAdapter(t, ts.URL+"/v1", AdapterOptions{})
	_, err = envAdapter.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 32, StructuredOutputTier: 3})
	if err != nil {
		t.Errorf("loopback request with proxy env failed: %v", err)
	}
	if proxyHits.Load() != 0 || srv.RequestCount() != 1 {
		t.Errorf("proxy hits=%d server count=%d", proxyHits.Load(), srv.RequestCount())
	}

}

func TestS_90_1_AnthropicAdapter(t *testing.T) {
	const verdict = `{"verdict":"deny","findings":[]}`

	t.Run("structured output request shape usage mapping and redaction", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(verdict)+`,"usage":{"prompt_tokens":10,"completion_tokens":5,"cache_read_input_tokens":2,"cache_creation_input_tokens":3}}}`)
		a := newTestAnthropicAdapter(t, ts.URL, AdapterOptions{})
		resp, err := a.Complete(context.Background(), Request{
			Model: "claude-test", Prompt: "prompt text", System: "system text", MaxOutputTokens: 64,
			StructuredOutputTier: 1, JSONSchema: probeTestSchema, SchemaName: "verdict", Timeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatalf("Complete: %v", err)
		}
		if resp.Kind != KindOK || resp.Text != verdict || resp.Model != "claude-test" ||
			resp.Usage.PromptTokens != 15 || resp.Usage.CompletionTokens != 5 || len(resp.Attempts) != 1 {
			t.Errorf("response = %+v", resp)
		}
		reqs := srv.Requests()
		if len(reqs) != 1 {
			t.Fatalf("requests = %d", len(reqs))
		}
		rec := reqs[0]
		if rec.Provider != "anthropic" || rec.Path != "/v1/messages" || rec.Query != "" ||
			rec.Model != "claude-test" || rec.MaxTokens != 64 || rec.System != "system text" ||
			len(rec.Messages) != 1 || rec.Messages[0].Content != "prompt text" ||
			!rec.OutputConfigFormat || rec.OutputConfigType != "json_schema" || rec.RequestedTier != 1 ||
			rec.FallbackRequested {
			t.Errorf("captured = %+v", rec)
		}
		if !rec.APIKeyPresent || rec.AuthorizationPresent || rec.Headers.Get("X-Api-Key") != "[redacted]" {
			t.Errorf("auth headers = %v provider=%v auth=%v", rec.Headers, rec.APIKeyPresent, rec.AuthorizationPresent)
		}
		raw, _ := json.Marshal(reqs)
		if strings.Contains(string(raw), testAdapterKey) {
			t.Error("captured anthropic request contains key")
		}
	})

	t.Run("tier 3 extraction and reasoning blocks", func(t *testing.T) {
		_, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString("prefix "+verdict+" suffix")+`}}`)
		a := newTestAnthropicAdapter(t, ts.URL, AdapterOptions{})
		resp, err := a.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
		if err != nil || resp.Text != verdict || !strings.Contains(resp.RawText, "prefix") {
			t.Errorf("tier3 response = %+v err=%v", resp, err)
		}
		_, ts2 := startFakeModel(t, `{"v":1,"default":{"kind":"think","content":`+jsonString(verdict)+`,"think":"tag reason","reasoning_content":"block reason"}}`)
		a2 := newTestAnthropicAdapter(t, ts2.URL, AdapterOptions{})
		resp, err = a2.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 1, JSONSchema: probeTestSchema})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Text != verdict || !resp.SawThinkTags || !resp.SawReasoningContent ||
			!strings.Contains(resp.ReasoningText, "tag reason") || !strings.Contains(resp.ReasoningText, "block reason") {
			t.Errorf("anthropic reasoning = %+v", resp)
		}
	})

	t.Run("zero timeout uses safe default for large output budget", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(verdict)+`}}`)
		a := newTestAnthropicAdapter(t, ts.URL, AdapterOptions{})
		resp, err := a.Complete(context.Background(), Request{
			Model: "claude-test", Prompt: "p", MaxOutputTokens: 100000, StructuredOutputTier: 3,
		})
		if err != nil || resp.Kind != KindOK || resp.Text != verdict || srv.RequestCount() != 1 {
			t.Errorf("large output zero-timeout response = %+v err=%v count=%d", resp, err, srv.RequestCount())
		}
	})

	t.Run("refusal missing usage oversized no retry", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"refusal","usage":{"prompt_tokens":5,"completion_tokens":1}}}`)
		a := newTestAnthropicAdapter(t, ts.URL, fastRetryOpts())
		resp, err := a.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
		if me, ok := AsError(err); !ok || me.Code != CodeRefusal {
			t.Fatalf("refusal error = %v", err)
		}
		if resp.Kind != KindRefusal || resp.Usage.PromptTokens != 5 || srv.RequestCount() != 1 {
			t.Errorf("refusal response = %+v count=%d", resp, srv.RequestCount())
		}

		srv2, ts2 := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(verdict)+`,"omit_usage":true}}`)
		a2 := newTestAnthropicAdapter(t, ts2.URL, fastRetryOpts())
		_, err = a2.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
		if me, ok := AsError(err); !ok || me.Code != CodeUsageMissing || srv2.RequestCount() != 1 {
			t.Errorf("missing usage error=%v count=%d", err, srv2.RequestCount())
		}

		srv3, ts3 := startFakeModel(t, `{"v":1,"default":{"kind":"oversized"}}`)
		a3 := newTestAnthropicAdapter(t, ts3.URL, fastRetryOpts())
		_, err = a3.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
		if me, ok := AsError(err); !ok || me.Code != CodeResponseTooLarge || srv3.RequestCount() != 1 {
			t.Errorf("oversized error=%v count=%d", err, srv3.RequestCount())
		}
	})

	t.Run("timeout and retryable statuses", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"verdict":"pass"},"queue":[{"kind":"timeout"},{"kind":"ok","content":`+jsonString(verdict)+`}]}`)
		a := newTestAnthropicAdapter(t, ts.URL, fastRetryOpts())
		resp, err := a.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3, Timeout: 30 * time.Millisecond})
		if err != nil || len(resp.Attempts) != 2 || resp.Attempts[0].ErrorCode != CodeModelTimeout ||
			!resp.Attempts[0].Retryable || srv.RequestCount() != 2 {
			t.Errorf("timeout retry resp=%+v err=%v count=%d", resp, err, srv.RequestCount())
		}
		srv2, ts2 := startFakeModel(t, `{"v":1,"default":{"kind":"timeout"}}`)
		a2 := newTestAnthropicAdapter(t, ts2.URL, fastRetryOpts())
		_, err = a2.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3, Timeout: 25 * time.Millisecond})
		if me, ok := AsError(err); !ok || me.Code != CodeModelTimeout || srv2.RequestCount() != 2 {
			t.Errorf("timeout exhausted error=%v count=%d", err, srv2.RequestCount())
		}
		_, ts3 := startFakeModel(t, `{"v":1,"default":{"verdict":"pass"},"queue":[{"kind":"http_error","status":500},{"kind":"http_error","status":429},{"kind":"ok","content":`+jsonString(verdict)+`}]}`)
		a3 := newTestAnthropicAdapter(t, ts3.URL, fastRetryOpts())
		// Only one infrastructure retry: 500 then 429 is second attempt and fails.
		_, err = a3.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
		if me, ok := AsError(err); !ok || me.Code != CodeProviderFault {
			t.Errorf("500+429 error = %v", err)
		}
		for _, tc := range []struct {
			status int
			code   string
		}{{400, CodeProviderFault}, {401, CodeAuthFailed}, {403, CodeAuthFailed}, {404, CodeProviderFault}} {
			srvN, tsN := startFakeModel(t, fmt.Sprintf(`{"v":1,"default":{"kind":"http_error","status":%d,"error_message":"placeholder body"}}`, tc.status))
			an := newTestAnthropicAdapter(t, tsN.URL, fastRetryOpts())
			_, err := an.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3})
			me, ok := AsError(err)
			if !ok || me.Code != tc.code || me.HTTPStatus != tc.status || srvN.RequestCount() != 1 {
				t.Errorf("status %d error=%v count=%d", tc.status, err, srvN.RequestCount())
			}
			if strings.Contains(err.Error(), "placeholder") || strings.Contains(err.Error(), testAdapterKey) {
				t.Error("anthropic error leaked provider body or key")
			}
		}
	})

	t.Run("structured output unsupported error is classified without retry", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(verdict)+`,"unsupported_tiers":[1]}}`)
		a := newTestAnthropicAdapter(t, ts.URL, fastRetryOpts())
		_, err := a.Complete(context.Background(), Request{
			Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 1, JSONSchema: probeTestSchema,
		})
		if me, ok := AsError(err); !ok || me.Code != CodeProviderFault || !IsStructuredUnsupported(err) {
			t.Fatalf("unsupported error = %v", err)
		}
		if srv.RequestCount() != 1 {
			t.Errorf("unsupported tier retried: %d", srv.RequestCount())
		}
	})

	t.Run("fallback off by default on enables beta and records answered model", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(verdict)+`}}`)
		a := newTestAnthropicAdapter(t, ts.URL, AdapterOptions{})
		resp, err := a.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 1, JSONSchema: probeTestSchema})
		if err != nil || resp.Model != "claude-test" {
			t.Fatalf("fallback off resp=%+v err=%v", resp, err)
		}
		rec := srv.Requests()[0]
		if rec.FallbackRequested || rec.Query != "" {
			t.Errorf("fallback off request = %+v", rec)
		}
		if strings.Contains(rec.Headers.Get("Anthropic-Beta"), "fallback") {
			t.Errorf("fallback off sent beta header: %v", rec.Headers)
		}

		srv2, ts2 := startFakeModel(t, `{"v":1,"default":{"kind":"ok","content":`+jsonString(verdict)+`,"model":"claude-fallback-answered"}}`)
		a2 := newTestAnthropicAdapter(t, ts2.URL, AdapterOptions{})
		resp, err = a2.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 1, JSONSchema: probeTestSchema, Fallback: true})
		if err != nil {
			t.Fatalf("fallback on: %v", err)
		}
		if resp.Model != "claude-fallback-answered" {
			t.Errorf("answered model = %q", resp.Model)
		}
		rec2 := srv2.Requests()[0]
		if !rec2.FallbackRequested || rec2.Query != "beta=true" {
			t.Errorf("fallback request = %+v", rec2)
		}
		if !strings.Contains(rec2.Headers.Get("Anthropic-Beta"), "server-side-fallback") {
			t.Errorf("fallback beta header = %v", rec2.Headers)
		}
	})

	t.Run("fallback answered model must be non-empty and valid", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"","content":[{"type":"text","text":"{\"verdict\":\"deny\",\"findings\":[]}"}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}`))
		}))
		defer ts.Close()
		a := newTestAnthropicAdapter(t, ts.URL, AdapterOptions{})
		_, err := a.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 64, StructuredOutputTier: 3, Fallback: true})
		if me, ok := AsError(err); !ok || me.Code != CodeProviderFault {
			t.Errorf("missing answered model error = %v", err)
		}
	})

	t.Run("key only in x-api-key header env ignored errors safe", func(t *testing.T) {
		const key = "anthropic-key-marker-XYZ"
		t.Setenv("ANTHROPIC_API_KEY", "PLACEHOLDER_ENV_KEY_MUST_BE_IGNORED")
		t.Setenv("OPENAI_API_KEY", "PLACEHOLDER_ENV_KEY_MUST_BE_IGNORED")
		var mu sync.Mutex
		var seenAPIKey, seenAuth, seenURL, seenBody string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			seenAPIKey = r.Header.Get("X-Api-Key")
			seenAuth = r.Header.Get("Authorization")
			seenURL = r.URL.String()
			seenBody = string(body)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"api_error","message":"provider-body-secret-anthropic"}}`))
		}))
		defer ts.Close()
		a, err := NewAnthropic(ts.URL, "model_api_key", KeySourceFunc(func(string) (Secret, error) {
			return NewSecret([]byte(key)), nil
		}), fastRetryOpts())
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		_, err = a.Complete(context.Background(), Request{Model: "claude-test", Prompt: "hello", MaxOutputTokens: 32, StructuredOutputTier: 3})
		if err == nil {
			t.Fatal("expected error")
		}
		mu.Lock()
		gotKey, gotAuth, gotURL, gotBody := seenAPIKey, seenAuth, seenURL, seenBody
		mu.Unlock()
		if gotKey != key || gotAuth != "" {
			t.Errorf("auth headers api-key=%q authorization=%q", gotKey, gotAuth)
		}
		if strings.Contains(gotURL, key) || strings.Contains(gotBody, key) {
			t.Error("key leaked into URL/body")
		}
		if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "provider-body-secret") ||
			strings.Contains(err.Error(), "PLACEHOLDER") {
			t.Errorf("error leaked text: %v", err)
		}
	})

	t.Run("missing key and invalid tier", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"verdict":"deny"}}`)
		a, err := NewAnthropic(ts.URL, "model_api_key", KeySourceFunc(func(string) (Secret, error) {
			return Secret{}, errors.New("missing")
		}), AdapterOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		_, err = a.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 32, StructuredOutputTier: 3})
		if me, ok := AsError(err); !ok || me.Code != CodeModelKeyUnavailable || srv.RequestCount() != 0 {
			t.Errorf("missing key error=%v count=%d", err, srv.RequestCount())
		}
		a2 := newTestAnthropicAdapter(t, ts.URL, AdapterOptions{})
		_, err = a2.Complete(context.Background(), Request{Model: "claude-test", Prompt: "p", MaxOutputTokens: 32, StructuredOutputTier: 2})
		if me, ok := AsError(err); !ok || me.Code != CodeModelConfigInvalid || srv.RequestCount() != 0 {
			t.Errorf("tier2 error=%v count=%d", err, srv.RequestCount())
		}
	})

	t.Run("seam request cap", func(t *testing.T) {
		srv, ts := startFakeModel(t, `{"v":1,"default":{"verdict":"deny"}}`)
		a := newTestAnthropicAdapter(t, ts.URL, AdapterOptions{})
		_, err := a.Complete(context.Background(), Request{
			Model: "claude-test", Prompt: strings.Repeat("a", MaxPromptBytes+1), MaxOutputTokens: 32, StructuredOutputTier: 3,
		})
		if me, ok := AsError(err); !ok || me.Code != CodeInputTooLarge || srv.RequestCount() != 0 {
			t.Errorf("oversized anthropic prompt error=%v count=%d", err, srv.RequestCount())
		}
		// Serialized request cap catches JSON-escaping expansion below the prompt cap.
		_, err = a.Complete(context.Background(), Request{
			Model: "claude-test", Prompt: strings.Repeat("\x01", 1500<<10), MaxOutputTokens: 32, StructuredOutputTier: 3,
		})
		if me, ok := AsError(err); !ok || me.Code != CodeInputTooLarge || srv.RequestCount() != 0 {
			t.Errorf("oversized anthropic request body error=%v count=%d", err, srv.RequestCount())
		}
		_, err = a.Complete(context.Background(), Request{
			Model: "claude-test", Prompt: strings.Repeat("\x01", 1500<<10), MaxOutputTokens: 32, StructuredOutputTier: 3, Fallback: true,
		})
		if me, ok := AsError(err); !ok || me.Code != CodeInputTooLarge || srv.RequestCount() != 0 {
			t.Errorf("oversized anthropic fallback request body error=%v count=%d", err, srv.RequestCount())
		}
	})
}

func TestS_90_1_SecretsRedaction(t *testing.T) {
	const raw = "super-secret-key-marker"
	s := NewSecret([]byte(raw))
	if s.IsEmpty() {
		t.Fatal("secret empty")
	}
	for _, got := range []string{
		fmt.Sprintf("%s", s),
		fmt.Sprintf("%v", s),
		fmt.Sprintf("%+v", s),
		fmt.Sprintf("%#v", s),
		fmt.Sprintf("%q", s),
	} {
		if strings.Contains(got, raw) || !strings.Contains(got, "redacted") {
			t.Errorf("formatted secret = %q", got)
		}
	}
	rawJSON, _ := json.Marshal(s)
	if strings.Contains(string(rawJSON), raw) || !strings.Contains(string(rawJSON), "redacted") {
		t.Errorf("json secret = %s", rawJSON)
	}
	rawText, _ := s.MarshalText()
	if strings.Contains(string(rawText), raw) {
		t.Errorf("text secret = %s", rawText)
	}
	s.Clear()
	if !s.IsEmpty() {
		t.Error("secret not cleared")
	}
	if err := ValidateKeyName("model_api_key"); err != nil {
		t.Errorf("valid key name rejected: %v", err)
	}
	for _, bad := range []string{"", "Upper", "1leading", "has-dash", strings.Repeat("a", 65), "a.b"} {
		if err := ValidateKeyName(bad); err == nil {
			t.Errorf("ValidateKeyName(%q) succeeded", bad)
		}
	}
}
