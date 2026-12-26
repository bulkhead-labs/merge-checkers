package models

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateBaseURL(t *testing.T) {
	valid := []string{
		"https://api.example.com/v1",
		"https://api.example.com",
		"https://localhost:8443/v1",
		"http://localhost/v1",
		"http://localhost:11434/v1",
		"http://127.0.0.1:8080/v1",
		"http://127.9.8.7/v1",
		"http://[::1]:8080/v1",
		"https://example.com:443/base/",
	}
	for _, u := range valid {
		if err := ValidateBaseURL(u); err != nil {
			t.Errorf("ValidateBaseURL(%q) = %v, want ok", u, err)
		}
	}
	invalid := []string{
		"",
		"http://api.example.com/v1",
		"http://localhost.evil.com/v1",
		"http://127.0.0.1.evil.com/v1",
		"https://user:pass@api.example.com/v1",
		"https://api.example.com/v1?x=1",
		"https://api.example.com/v1?",
		"https://api.example.com/v1#frag",
		"ftp://api.example.com/v1",
		"file:///etc/passwd",
		"//api.example.com/v1",
		"https://",
		"https://api.example.com/v1 path",
		"https://api.example.com/v1\n",
		"https://api.example.com/%2f",
		"not a url",
	}
	for _, u := range invalid {
		if err := ValidateBaseURL(u); err == nil {
			t.Errorf("ValidateBaseURL(%q) succeeded, want error", u)
		}
	}
}

func TestValidateModelID(t *testing.T) {
	valid := []string{
		"glm-5.3-flash",
		"mimo-v2.6-flash",
		"gpt-4o",
		"a",
		strings.Repeat("a", 128),
		"boundless/deepseek-v4.1-flash-1017-abliterated",
		"openai/gpt-oss-120b",
		"a/b/c",
		"org_1/model.v2:beta-3/sub",
	}
	for _, id := range valid {
		if err := ValidateModelID(id); err != nil {
			t.Errorf("ValidateModelID(%q) = %v, want ok", id, err)
		}
	}
	invalid := []string{
		"",
		strings.Repeat("a", 129),
		"/a",
		"a/",
		"a//b",
		"//",
		"a//",
		"-bad",
		".bad",
		"_bad",
		":bad",
		"bad model",
		"bad\tid",
		"bad\nid",
		"bad\x00id",
		"bad\x7fid",
		"caf\u00e9",
		"a\xffb",
	}
	for _, id := range invalid {
		if err := ValidateModelID(id); err == nil {
			t.Errorf("ValidateModelID(%q) succeeded, want error", id)
		}
	}
}

func TestCostMicros(t *testing.T) {
	price := Price{InputMicrosPerMTok: 2_000_000, OutputMicrosPerMTok: 4_000_000}
	cost, err := CostMicros(Usage{PromptTokens: 1000, CompletionTokens: 500}, price)
	if err != nil || cost != 4000 {
		t.Fatalf("CostMicros = %d, %v, want 4000", cost, err)
	}
	// Round up: any non-zero usage with non-zero price costs at least 1 micro.
	cost, err = CostMicros(Usage{PromptTokens: 1}, Price{InputMicrosPerMTok: 1})
	if err != nil || cost != 1 {
		t.Fatalf("ceil cost = %d, %v, want 1", cost, err)
	}
	cost, err = CostMicros(Usage{PromptTokens: 1500}, Price{InputMicrosPerMTok: 1000})
	if err != nil || cost != 2 {
		t.Fatalf("ceil cost = %d, %v, want 2", cost, err)
	}
	cost, err = CostMicros(Usage{PromptTokens: 1000, CompletionTokens: 1000}, Price{})
	if err != nil || cost != 0 {
		t.Fatalf("zero price cost = %d, %v, want 0", cost, err)
	}
	if _, err := CostMicros(Usage{PromptTokens: -1}, price); err == nil {
		t.Error("negative usage accepted")
	}
	if _, err := CostMicros(Usage{PromptTokens: 1}, Price{InputMicrosPerMTok: -1}); err == nil {
		t.Error("negative price accepted")
	}
	if _, err := CostMicros(Usage{PromptTokens: 1 << 53}, Price{InputMicrosPerMTok: 1 << 53}); err == nil {
		t.Error("overflowing cost accepted")
	}
}

func newLegacyTestClient(t *testing.T, baseURL string, key []byte) *OpenAICompatible {
	t.Helper()
	c, err := NewOpenAIAdapter(baseURL, "model_api_key", KeySourceFunc(func(name, baseURL string) (Secret, error) {
		if name != "model_api_key" {
			return Secret{}, errors.New("unknown key")
		}
		return NewSecret(key), nil
	}), AdapterOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestNewOpenAIAdapterValidation(t *testing.T) {
	if _, err := NewOpenAIAdapter("http://example.com/v1", "model_api_key", testFixedKeySource("key"), AdapterOptions{}); err == nil {
		t.Error("invalid base URL accepted")
	}
	key := []byte("worker-model-key")
	c, err := NewOpenAIAdapter("http://127.0.0.1:1/v1", "model_api_key", testFixedKeySource(string(key)), AdapterOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if _, err := NewOpenAIAdapter("http://127.0.0.1:1/v1", "Bad-Name", testFixedKeySource("key"), AdapterOptions{}); err == nil {
		t.Error("bad key name accepted")
	}
	if _, err := NewOpenAIAdapter("http://127.0.0.1:1/v1", "model_api_key", nil, AdapterOptions{}); err == nil {
		t.Error("nil key source accepted")
	}
	for _, bad := range [][]byte{nil, {}, []byte("has space"), []byte("line\nbreak"), []byte("nul\x00")} {
		c := newLegacyTestClient(t, "http://127.0.0.1:1/v1", bad)
		if _, err := c.Generate(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 32}); err == nil {
			t.Errorf("bad key %q accepted", bad)
		}
	}
}

func testFixedKeySource(key string) KeySource {
	return KeySourceFunc(func(name, baseURL string) (Secret, error) {
		if name != "model_api_key" || key == "" {
			return Secret{}, errors.New("missing key")
		}
		return NewSecret([]byte(key)), nil
	})
}

func encodeChat(w http.ResponseWriter, content, finishReason string, refusal *string, usage map[string]any) {
	msg := map[string]any{"role": "assistant", "content": content}
	if refusal != nil {
		msg["refusal"] = *refusal
	}
	resp := map[string]any{
		"id":      "chatcmpl-test",
		"object":  "chat.completion",
		"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": finishReason}},
	}
	if usage != nil {
		resp["usage"] = usage
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func TestOpenAICompatibleGenerate(t *testing.T) {
	key := []byte("worker-model-key-123")
	t.Setenv("OPENAI_API_KEY", "PLACEHOLDER_ENV_KEY_MUST_BE_IGNORED")
	var mode atomic.Value
	mode.Store("ok")
	var sawMu sync.Mutex
	var sawAuth, sawPath, sawModel, sawPrompt string
	var sawMax int64
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var req struct {
			Model     string `json:"model"`
			MaxTokens int64  `json:"max_tokens"`
			Messages  []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		sawMu.Lock()
		sawAuth = r.Header.Get("Authorization")
		sawPath = r.URL.Path
		sawModel = req.Model
		sawMax = req.MaxTokens
		if len(req.Messages) == 1 {
			sawPrompt = req.Messages[0].Content
		}
		sawMu.Unlock()
		usage := map[string]any{"prompt_tokens": 12, "completion_tokens": 3}
		switch mode.Load().(string) {
		case "ok":
			encodeChat(w, `{"verdict":"deny","findings":[]}`, "stop", nil, usage)
		case "refusal_filter":
			encodeChat(w, "", "content_filter", nil, usage)
		case "refusal_field":
			msgRefusal := "cannot help"
			encodeChat(w, "", "stop", &msgRefusal, usage)
		case "status500":
			http.Error(w, "provider exploded with placeholder detail", http.StatusInternalServerError)
		case "malformed_json":
			_, _ = io.WriteString(w, "{not json")
		case "missing_usage":
			encodeChat(w, `{"verdict":"deny","findings":[]}`, "stop", nil, nil)
		case "missing_usage_field":
			encodeChat(w, `{"verdict":"deny","findings":[]}`, "stop", nil, map[string]any{"prompt_tokens": 1})
		case "invalid_usage":
			encodeChat(w, `{"verdict":"deny","findings":[]}`, "stop", nil, map[string]any{"prompt_tokens": -1, "completion_tokens": 1})
		case "huge":
			_, _ = io.WriteString(w, strings.Repeat("a", MaxResponseBytes+100))
		case "slow":
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
			encodeChat(w, `{"verdict":"deny","findings":[]}`, "stop", nil, usage)
		case "no_choices":
			_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":1},"choices":[]}`)
		case "nonstring_content":
			_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":1},"choices":[{"message":{"content":123},"finish_reason":"stop"}]}`)
		case "trailing":
			_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":1},"choices":[{"message":{"content":"x"},"finish_reason":"stop"}]} {}`)
		}
	}))
	defer srv.Close()

	client := newLegacyTestClient(t, srv.URL+"/v1", key)
	defer client.Close()
	req := Request{Model: "open-weight-v1", Prompt: "prompt text", MaxOutputTokens: 512}
	res, err := client.Generate(context.Background(), req)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if res.Kind != KindOK || res.Text != `{"verdict":"deny","findings":[]}` ||
		res.Usage.PromptTokens != 12 || res.Usage.CompletionTokens != 3 {
		t.Errorf("ok response = %+v", res)
	}
	sawMu.Lock()
	gotAuth, gotPath, gotModel, gotMax, gotPrompt := sawAuth, sawPath, sawModel, sawMax, sawPrompt
	sawMu.Unlock()
	if gotAuth != "Bearer "+string(key) || gotPath != "/v1/chat/completions" ||
		gotModel != "open-weight-v1" || gotMax != 512 || gotPrompt != "prompt text" {
		t.Errorf("request saw auth=%q path=%q model=%q max=%d prompt=%q", gotAuth, gotPath, gotModel, gotMax, gotPrompt)
	}
	if strings.Contains(gotAuth, "PLACEHOLDER") {
		t.Error("client used environment key instead of injected key")
	}

	for _, tc := range []struct {
		mode string
		want string
	}{
		{"refusal_filter", KindRefusal},
		{"refusal_field", KindRefusal},
		{"status500", KindProviderError},
		{"malformed_json", KindProviderError},
		{"no_choices", KindProviderError},
		{"nonstring_content", KindProviderError},
		{"trailing", KindProviderError},
		{"slow", KindTimeout},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			mode.Store(tc.mode)
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
			defer cancel()
			got, err := client.Generate(ctx, req)
			if err != nil {
				t.Fatalf("Generate(%s): %v", tc.mode, err)
			}
			if got.Kind != tc.want {
				t.Errorf("Generate(%s).Kind = %q, want %q", tc.mode, got.Kind, tc.want)
			}
			if tc.mode == "refusal_filter" && got.Usage.PromptTokens != 12 {
				t.Errorf("refusal usage lost: %+v", got.Usage)
			}
		})
	}

	for _, tc := range []struct {
		mode string
		code string
	}{
		{"missing_usage", CodeMissingUsage},
		{"missing_usage_field", CodeMissingUsage},
		{"invalid_usage", CodeInvalidUsage},
		{"huge", CodeResponseTooLarge},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			mode.Store(tc.mode)
			_, err := client.Generate(context.Background(), req)
			me, ok := AsError(err)
			if !ok || me.Code != tc.code {
				t.Errorf("Generate(%s) error = %v, want %s", tc.mode, err, tc.code)
			}
		})
	}

	// Context cancellation is not a timeout retry.
	mode.Store("slow")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.Generate(ctx, req); err == nil {
		t.Error("canceled context succeeded")
	}
	if _, ok := AsError(func() error {
		_, err := client.Generate(ctx, req)
		return err
	}()); !ok {
		t.Error("canceled context did not return a classified Error")
	}

	// Redirects are never followed and never carry the key to another host.
	var otherHits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
	}))
	defer other.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	rc := newLegacyTestClient(t, redirect.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := rc.Generate(context.Background(), req)
	if err != nil || got.Kind != KindProviderError {
		t.Errorf("redirect Generate = %+v, %v", got, err)
	}
	if otherHits.Load() != 0 {
		t.Error("redirect was followed")
	}
	_ = rc.Close()

	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Generate(context.Background(), req); err == nil {
		t.Error("Generate after Close succeeded")
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
