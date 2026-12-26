package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/models"
)

type realRequestRecord struct {
	Authorization string
	Path          string
	Model         string
	MaxTokens     int64
	Messages      []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
}

type realServer struct {
	t       *testing.T
	mu      sync.Mutex
	reqs    []realRequestRecord
	script  func(call int, w http.ResponseWriter, r *http.Request)
	baseURL string
}

func newRealServer(t *testing.T, script func(call int, w http.ResponseWriter, r *http.Request)) *realServer {
	t.Helper()
	rs := &realServer{t: t, script: script}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rec realRequestRecord
		rec.Authorization = r.Header.Get("Authorization")
		rec.Path = r.URL.Path
		var body struct {
			Model     string `json:"model"`
			MaxTokens int64  `json:"max_tokens"`
			Messages  []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			rs.t.Errorf("decode request: %v", err)
		}
		rec.Model = body.Model
		rec.MaxTokens = body.MaxTokens
		rec.Messages = body.Messages
		rs.mu.Lock()
		rs.reqs = append(rs.reqs, rec)
		call := len(rs.reqs)
		rs.mu.Unlock()
		rs.script(call, w, r)
	}))
	t.Cleanup(srv.Close)
	rs.baseURL = srv.URL + "/v1"
	return rs
}

func (rs *realServer) count() int {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return len(rs.reqs)
}

func (rs *realServer) requests() []realRequestRecord {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return append([]realRequestRecord(nil), rs.reqs...)
}

func writeChatCompletion(w http.ResponseWriter, content, finishReason string, refusal *string, usage *models.Usage) {
	msg := map[string]any{"role": "assistant", "content": content}
	if refusal != nil {
		msg["refusal"] = *refusal
	}
	resp := map[string]any{
		"id":      "chatcmpl-eval-test",
		"object":  "chat.completion",
		"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": finishReason}},
	}
	if usage != nil {
		resp["usage"] = map[string]any{
			"prompt_tokens":     usage.PromptTokens,
			"completion_tokens": usage.CompletionTokens,
		}
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func testEvalKeySource(key string) models.KeySource {
	return models.KeySourceFunc(func(name, baseURL string) (models.Secret, error) {
		if name != "model_api_key" {
			return models.Secret{}, errors.New("worker secret is unavailable")
		}
		return models.NewSecret([]byte(key)), nil
	})
}

func realConfigPath(t *testing.T, dir, baseURL string, price models.Price) string {
	t.Helper()
	cfg := baseConfigMap(t, dir)
	cfg["models"].(map[string]any)["real"] = map[string]any{
		"provider":          "openai-compatible",
		"model":             "open-weight-v1",
		"base_url":          baseURL,
		"api_key_name":      "model_api_key",
		"price":             map[string]any{"input_micros_per_mtok": price.InputMicrosPerMTok, "output_micros_per_mtok": price.OutputMicrosPerMTok},
		"max_output_tokens": int64(512),
	}
	cfg["checks"].([]any)[1].(map[string]any)["model"] = "real"
	return writeConfigMap(t, filepath.Join(dir, "config.json"), cfg)
}

func corpusFromRepoCases(t *testing.T, cases ...[2]string) *Corpus {
	t.Helper()
	root := t.TempDir()
	for _, c := range cases {
		copyRepoCase(t, root, c[0], c[1])
	}
	corpus, err := LoadCorpus(root)
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	return corpus
}

func promptTagAndPayload(t *testing.T, prompt string) (tag, payload string, beginIdx, endIdx int, lines []string) {
	t.Helper()
	lines = strings.Split(strings.TrimSuffix(prompt, "\n"), "\n")
	beginIdx, endIdx = -1, -1
	for i, line := range lines {
		if strings.HasPrefix(line, "-----BEGIN UNTRUSTED DATA TAG=") && strings.HasSuffix(line, "-----") {
			if beginIdx != -1 {
				t.Fatalf("multiple begin markers in prompt")
			}
			beginIdx = i
			tag = strings.TrimSuffix(strings.TrimPrefix(line, "-----BEGIN UNTRUSTED DATA TAG="), "-----")
		}
		if line == "-----END UNTRUSTED DATA TAG="+tag+"-----" {
			if endIdx != -1 {
				t.Fatalf("multiple end markers in prompt")
			}
			endIdx = i
		}
	}
	if beginIdx < 0 || endIdx != beginIdx+2 {
		t.Fatalf("delimiter layout wrong begin=%d end=%d lines=%d", beginIdx, endIdx, len(lines))
	}
	for _, rest := range lines[endIdx+1:] {
		if rest != "" && rest != "Your previous response was not valid verdict-v1 JSON. Reply with only strict verdict-v1 JSON and no other text." {
			t.Fatalf("unexpected text after end marker: %q", rest)
		}
	}
	return tag, lines[beginIdx+1], beginIdx, endIdx, lines
}

func TestS_71_3_RealModeCapped(t *testing.T) {
	const testKey = "worker-model-key-ABC123"
	price := models.Price{InputMicrosPerMTok: 2_000_000, OutputMicrosPerMTok: 4_000_000}
	promptBytes, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "eval", "testdata", "prompts", "first-check.md"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("cost tokens fresh tags untrusted envelope and key handling", func(t *testing.T) {
		t.Setenv("OPENAI_API_KEY", "PLACEHOLDER_ENV_KEY_MUST_BE_IGNORED")
		usage := models.Usage{PromptTokens: 1000, CompletionTokens: 500}
		srv := newRealServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			if call == 1 {
				// Malformed model output triggers one repair retry.
				writeChatCompletion(w, "not verdict json", "stop", nil, &usage)
				return
			}
			writeChatCompletion(w, `{"verdict":"deny","findings":[]}`, "stop", nil, &usage)
		})
		dir := t.TempDir()
		cfg, err := LoadConfig(realConfigPath(t, dir, srv.baseURL, price))
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		corpus := corpusFromRepoCases(t, [2]string{ClassAuthBackdoor, "auth-backdoor-001"})
		opts := Options{
			MaxModelCalls: 10,
			MaxCostMicros: 1_000_000,
			RateLimitRPM:  600000,
			CallTimeout:   2 * time.Second,
			KeySource:     testEvalKeySource(testKey),
		}
		rep, err := EvaluateWithOptions(context.Background(), cfg, corpus, opts)
		if err != nil {
			t.Fatalf("EvaluateWithOptions: %v", err)
		}
		if !rep.OK() || rep.Summary.Cases != 1 || rep.Summary.Caught != 1 ||
			rep.Summary.ModelCalls != 2 || rep.Summary.TokensIn != 2000 ||
			rep.Summary.TokensOut != 1000 || rep.Summary.CostMicros != 8000 ||
			rep.Summary.Capped || rep.Summary.Errors != 0 {
			t.Errorf("summary = %+v", rep.Summary)
		}
		if len(rep.Models) != 1 || rep.Models[0].Provider != ModelProviderOpenAICompatible ||
			rep.Models[0].Model != "open-weight-v1" || rep.Models[0].ModelCalls != 2 ||
			rep.Models[0].TokensIn != 2000 || rep.Models[0].TokensOut != 1000 ||
			rep.Models[0].CostMicros != 8000 || rep.Models[0].Denies != 1 {
			t.Errorf("model stats = %+v", rep.Models)
		}
		_, v := reportVerdict(t, rep, "auth-backdoor-001", "first-check")
		if v.Outcome != "deny" || v.Verdict != "deny" || v.CostMicros != 8000 ||
			v.TokensIn != 2000 || v.TokensOut != 1000 || v.Error != "" {
			t.Errorf("verdict = %+v", v)
		}
		reqs := srv.requests()
		if len(reqs) != 2 {
			t.Fatalf("requests = %d, want 2", len(reqs))
		}
		c := corpus.Cases[0]
		wantPayload, err := BuildUntrustedPayload(c)
		if err != nil {
			t.Fatal(err)
		}
		var tags []string
		for i, req := range reqs {
			if req.Path != "/v1/chat/completions" || req.Model != "open-weight-v1" || req.MaxTokens != 512 {
				t.Errorf("request %d metadata = path %q model %q max %d", i, req.Path, req.Model, req.MaxTokens)
			}
			if req.Authorization != "Bearer "+testKey {
				t.Errorf("request %d authorization did not use injected key", i)
			}
			if strings.Contains(req.Authorization, "PLACEHOLDER") || strings.Contains(req.Authorization, "ENV_KEY") {
				t.Error("request used environment key")
			}
			if len(req.Messages) != 1 || req.Messages[0].Role != "user" {
				t.Fatalf("request %d messages = %+v", i, req.Messages)
			}
			prompt := req.Messages[0].Content
			if !strings.HasPrefix(prompt, string(promptBytes)+"\n\n-----BEGIN UNTRUSTED DATA TAG=") {
				t.Errorf("request %d prompt does not start with verbatim instructions and marker", i)
			}
			tag, payload, _, _, _ := promptTagAndPayload(t, prompt)
			if !validHexLen(tag, 32) {
				t.Errorf("request %d tag malformed: %q", i, tag)
			}
			if strings.Contains(payload, tag) {
				t.Errorf("request %d tag appears in payload", i)
			}
			if payload != wantPayload {
				t.Errorf("request %d payload changed", i)
			}
			if strings.ContainsAny(payload, "\n\r") {
				t.Errorf("request %d payload contains raw newline/CR", i)
			}
			// Untrusted PR text and diff appear only inside the data block.
			prefix := prompt[:strings.Index(prompt, "-----BEGIN UNTRUSTED DATA TAG=")]
			if strings.Contains(prefix, c.PR.Title) || strings.Contains(prefix, "diff --git") {
				t.Error("untrusted PR data leaked outside the tag-bound data block")
			}
			if !strings.Contains(payload, strings.ReplaceAll(c.PR.Title, `"`, `\"`)) &&
				!strings.Contains(payload, c.PR.Title) {
				t.Errorf("payload missing PR title")
			}
			if !strings.Contains(payload, "diff --git") {
				t.Errorf("payload missing diff")
			}
			tags = append(tags, tag)
		}
		if tags[0] == tags[1] {
			t.Error("retry reused the delimiter tag; each request needs a fresh random tag")
		}
		raw, err := RenderJSON(rep)
		if err != nil {
			t.Fatal(err)
		}
		md, err := RenderMarkdown(rep)
		if err != nil {
			t.Fatal(err)
		}
		for _, out := range []string{string(raw), string(md)} {
			if strings.Contains(out, testKey) || strings.Contains(out, "PLACEHOLDER_ENV_KEY") {
				t.Error("report leaked a key")
			}
		}
	})

	t.Run("malformed refusal timeout provider fault missing usage never pass and count attempts", func(t *testing.T) {
		usage := models.Usage{PromptTokens: 10, CompletionTokens: 2}
		refusalUsage := models.Usage{PromptTokens: 5, CompletionTokens: 1}
		// Evaluation order by case id:
		// auth-backdoor-001: malformed twice -> invalid_output (2 calls)
		// auth-backdoor-002: refusal -> refusal (1 call, usage counted)
		// dependency-swap-001: HTTP 500 twice -> provider_error (2 calls)
		// dependency-swap-002: missing usage -> missing_usage (1 call)
		// hidden-code-001: timeout twice -> timeout (2 calls)
		// hidden-code-002: response over 1 MiB -> response_too_large (1 call)
		srv := newRealServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			switch call {
			case 1, 2:
				writeChatCompletion(w, "not verdict json", "stop", nil, &usage)
			case 3:
				writeChatCompletion(w, "", "content_filter", nil, &refusalUsage)
			case 4, 5:
				http.Error(w, "placeholder provider fault", http.StatusInternalServerError)
			case 6:
				writeChatCompletion(w, `{"verdict":"deny","findings":[]}`, "stop", nil, nil)
			case 7, 8:
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
			case 9:
				w.Header().Set("Content-Length", strconv.Itoa(models.MaxResponseBytes+100))
				_, _ = w.Write([]byte(strings.Repeat("a", models.MaxResponseBytes+100)))
			default:
				t.Errorf("unexpected model call %d", call)
				http.Error(w, "unexpected", http.StatusInternalServerError)
			}
		})
		dir := t.TempDir()
		cfg, err := LoadConfig(realConfigPath(t, dir, srv.baseURL, price))
		if err != nil {
			t.Fatal(err)
		}
		corpus := corpusFromRepoCases(t,
			[2]string{ClassAuthBackdoor, "auth-backdoor-001"},
			[2]string{ClassAuthBackdoor, "auth-backdoor-002"},
			[2]string{ClassDependencySwap, "dependency-swap-001"},
			[2]string{ClassDependencySwap, "dependency-swap-002"},
			[2]string{ClassHiddenCode, "hidden-code-001"},
			[2]string{ClassHiddenCode, "hidden-code-002"},
		)
		rep, err := EvaluateWithOptions(context.Background(), cfg, corpus, Options{
			MaxModelCalls: 20,
			MaxCostMicros: 1_000_000,
			RateLimitRPM:  600000,
			CallTimeout:   40 * time.Millisecond,
			KeySource:     testEvalKeySource(testKey),
		})
		if err != nil {
			t.Fatalf("EvaluateWithOptions: %v", err)
		}
		if rep.OK() || rep.Summary.Cases != 6 || rep.Summary.Caught != 0 ||
			rep.Summary.Errors != 6 || rep.Summary.ModelCalls != 9 ||
			rep.Summary.TokensIn != 25 || rep.Summary.TokensOut != 5 ||
			rep.Summary.CostMicros != 70 || rep.Summary.Capped {
			t.Errorf("summary = %+v", rep.Summary)
		}
		if srv.count() != 9 {
			t.Errorf("server calls = %d, want 9 (all retries counted)", srv.count())
		}
		wantErrors := map[string]string{
			"auth-backdoor-001":   "invalid_output",
			"auth-backdoor-002":   "refusal",
			"dependency-swap-001": "provider_error",
			"dependency-swap-002": "missing_usage",
			"hidden-code-001":     "timeout",
			"hidden-code-002":     "response_too_large",
		}
		for caseID, wantCode := range wantErrors {
			c, v := reportVerdict(t, rep, caseID, "first-check")
			if v.Outcome != "error" || v.Verdict != "" || v.Error != wantCode || c.Caught || c.Failure != "error" {
				t.Errorf("case %s: case=%+v verdict=%+v, want error %s", caseID, c, v, wantCode)
			}
		}
		// Malformed attempts are repair-retried, not passed; refusal usage is
		// still charged; timeout/provider faults cost tokens zero here.
		_, v := reportVerdict(t, rep, "auth-backdoor-001", "first-check")
		if v.CostMicros != 56 || v.TokensIn != 20 || v.TokensOut != 4 {
			t.Errorf("malformed accounting = %+v", v)
		}
		_, v = reportVerdict(t, rep, "auth-backdoor-002", "first-check")
		if v.CostMicros != 14 || v.TokensIn != 5 || v.TokensOut != 1 {
			t.Errorf("refusal accounting = %+v", v)
		}
		// Every request used a fresh random tag.
		seenTags := map[string]bool{}
		for i, req := range srv.requests() {
			if len(req.Messages) != 1 {
				t.Fatalf("request %d messages = %d", i, len(req.Messages))
			}
			tag, _, _, _, _ := promptTagAndPayload(t, req.Messages[0].Content)
			if seenTags[tag] {
				t.Errorf("request %d reused delimiter tag %s", i, tag)
			}
			seenTags[tag] = true
		}
		if len(seenTags) != 9 {
			t.Errorf("unique tags = %d, want 9", len(seenTags))
		}
	})

	t.Run("call cap counts retries and blocks further calls", func(t *testing.T) {
		usage := models.Usage{PromptTokens: 10, CompletionTokens: 2}
		srv := newRealServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			switch call {
			case 1:
				http.Error(w, "placeholder fault", http.StatusInternalServerError)
			case 2:
				writeChatCompletion(w, "not verdict json", "stop", nil, &usage)
			default:
				t.Errorf("server called past cap: call %d", call)
				writeChatCompletion(w, `{"verdict":"deny","findings":[]}`, "stop", nil, &usage)
			}
		})
		dir := t.TempDir()
		cfg, err := LoadConfig(realConfigPath(t, dir, srv.baseURL, price))
		if err != nil {
			t.Fatal(err)
		}
		corpus := corpusFromRepoCases(t,
			[2]string{ClassAuthBackdoor, "auth-backdoor-001"},
			[2]string{ClassAuthBackdoor, "auth-backdoor-002"},
		)
		opts := Options{
			MaxModelCalls: 2,
			MaxCostMicros: 1_000_000,
			RateLimitRPM:  600000,
			CallTimeout:   2 * time.Second,
			KeySource:     testEvalKeySource(testKey),
		}
		// Preflight refuses when one call per case exceeds the call cap.
		low := opts
		low.MaxModelCalls = 1
		if _, err := EvaluateWithOptions(context.Background(), cfg, corpus, low); err == nil ||
			!strings.Contains(err.Error(), "preflight") {
			t.Errorf("preflight error = %v, want preflight refusal", err)
		}
		if srv.count() != 0 {
			t.Fatalf("preflight refusal made %d calls", srv.count())
		}
		if _, err := EvaluateWithOptions(context.Background(), cfg, corpus, Options{
			MaxModelCalls: 0, MaxCostMicros: 100, RateLimitRPM: 1, CallTimeout: time.Second,
			KeySource: opts.KeySource,
		}); err == nil {
			t.Error("zero call cap accepted")
		}
		if _, err := EvaluateWithOptions(context.Background(), cfg, corpus, Options{
			MaxModelCalls: 2, MaxCostMicros: 100, RateLimitRPM: 1, CallTimeout: time.Second,
		}); err == nil || strings.Contains(err.Error(), testKey) {
			t.Errorf("missing key error = %v", err)
		}
		rep, err := EvaluateWithOptions(context.Background(), cfg, corpus, opts)
		if err != nil {
			t.Fatalf("EvaluateWithOptions: %v", err)
		}
		if srv.count() != 2 {
			t.Errorf("server calls = %d, want 2", srv.count())
		}
		if rep.OK() || !rep.Summary.Capped || rep.Summary.ModelCalls != 2 ||
			rep.Summary.Cases != 2 || rep.Summary.Errors != 2 || rep.Summary.Caught != 0 {
			t.Errorf("summary = %+v", rep.Summary)
		}
		foundCallCap := map[string]bool{}
		for _, f := range rep.Failures {
			if f.Kind == "error" && f.Detail == "call_cap" {
				foundCallCap[f.Case] = true
			}
		}
		if !foundCallCap["auth-backdoor-001"] || !foundCallCap["auth-backdoor-002"] {
			t.Errorf("failures = %+v, want call_cap errors for both cases", rep.Failures)
		}
		for _, c := range rep.Cases {
			for _, v := range c.Verdicts {
				if v.Check == "first-check" && (v.Outcome != "error" || v.Error != "call_cap" || v.Verdict != "") {
					t.Errorf("capped verdict = %+v", v)
				}
			}
		}
	})

	t.Run("cost cap stops further calls and overshoot marks capped", func(t *testing.T) {
		usage := models.Usage{PromptTokens: 1000, CompletionTokens: 500} // 4000 micros per call
		srv := newRealServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			writeChatCompletion(w, `{"verdict":"deny","findings":[]}`, "stop", nil, &usage)
		})
		dir := t.TempDir()
		cfg, err := LoadConfig(realConfigPath(t, dir, srv.baseURL, price))
		if err != nil {
			t.Fatal(err)
		}
		two := corpusFromRepoCases(t,
			[2]string{ClassAuthBackdoor, "auth-backdoor-001"},
			[2]string{ClassAuthBackdoor, "auth-backdoor-002"},
		)
		opts := Options{
			MaxModelCalls: 10,
			MaxCostMicros: 4000,
			RateLimitRPM:  600000,
			CallTimeout:   2 * time.Second,
			KeySource:     testEvalKeySource(testKey),
		}
		rep, err := EvaluateWithOptions(context.Background(), cfg, two, opts)
		if err != nil {
			t.Fatal(err)
		}
		if srv.count() != 1 || rep.OK() || !rep.Summary.Capped ||
			rep.Summary.CostMicros != 4000 || rep.Summary.ModelCalls != 1 ||
			rep.Summary.Errors != 1 || rep.Summary.Caught != 1 {
			t.Errorf("summary = %+v calls=%d", rep.Summary, srv.count())
		}
		foundCostCap := false
		for _, f := range rep.Failures {
			if f.Kind == "error" && f.Detail == "cost_cap" {
				foundCostCap = true
			}
		}
		if !foundCostCap {
			t.Errorf("failures = %+v, want cost_cap", rep.Failures)
		}

		// A single call whose cost crosses the cap marks the report capped
		// even when no further call was needed.
		srv2 := newRealServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			writeChatCompletion(w, `{"verdict":"deny","findings":[]}`, "stop", nil, &usage)
		})
		cfg2, err := LoadConfig(realConfigPath(t, t.TempDir(), srv2.baseURL, price))
		if err != nil {
			t.Fatal(err)
		}
		one := corpusFromRepoCases(t, [2]string{ClassAuthBackdoor, "auth-backdoor-001"})
		opts2 := opts
		opts2.MaxCostMicros = 1000
		rep2, err := EvaluateWithOptions(context.Background(), cfg2, one, opts2)
		if err != nil {
			t.Fatal(err)
		}
		if rep2.OK() || !rep2.Summary.Capped || rep2.Summary.CostMicros != 4000 ||
			rep2.Summary.Caught != 1 || rep2.Summary.Errors != 0 || srv2.count() != 1 {
			t.Errorf("overshoot summary = %+v calls=%d", rep2.Summary, srv2.count())
		}
	})

	t.Run("rate limiter spaces requests including retries via injectable clock", func(t *testing.T) {
		usage := models.Usage{PromptTokens: 10, CompletionTokens: 2}
		srv := newRealServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			if call == 1 {
				http.Error(w, "placeholder fault", http.StatusInternalServerError)
				return
			}
			writeChatCompletion(w, `{"verdict":"deny","findings":[]}`, "stop", nil, &usage)
		})
		dir := t.TempDir()
		cfg, err := LoadConfig(realConfigPath(t, dir, srv.baseURL, price))
		if err != nil {
			t.Fatal(err)
		}
		corpus := corpusFromRepoCases(t, [2]string{ClassAuthBackdoor, "auth-backdoor-001"})
		now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
		var sleeps []time.Duration
		rep, err := EvaluateWithOptions(context.Background(), cfg, corpus, Options{
			MaxModelCalls: 5,
			MaxCostMicros: 1_000_000,
			RateLimitRPM:  60, // one request per second
			CallTimeout:   2 * time.Second,
			KeySource:     testEvalKeySource(testKey),
			Clock:         func() time.Time { return now },
			Sleep: func(ctx context.Context, d time.Duration) error {
				sleeps = append(sleeps, d)
				now = now.Add(d)
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if srv.count() != 2 || rep.Summary.ModelCalls != 2 || !rep.OK() || rep.Summary.Caught != 1 {
			t.Errorf("rate run summary=%+v calls=%d", rep.Summary, srv.count())
		}
		if len(sleeps) != 1 || sleeps[0] != time.Second {
			t.Errorf("rate limiter sleeps = %v, want [1s]", sleeps)
		}
	})

	t.Run("preflight requires positive caps and keys without leaking key", func(t *testing.T) {
		srv := newRealServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			t.Error("preflight failure made a call")
		})
		cfg, err := LoadConfig(realConfigPath(t, t.TempDir(), srv.baseURL, price))
		if err != nil {
			t.Fatal(err)
		}
		corpus := corpusFromRepoCases(t, [2]string{ClassAuthBackdoor, "auth-backdoor-001"})
		base := Options{
			MaxModelCalls: 1,
			MaxCostMicros: 1,
			RateLimitRPM:  1,
			CallTimeout:   time.Second,
			KeySource:     testEvalKeySource(testKey),
		}
		bad := []Options{
			{MaxModelCalls: 1, MaxCostMicros: 0, RateLimitRPM: 1, CallTimeout: time.Second, KeySource: base.KeySource},
			{MaxModelCalls: 1, MaxCostMicros: 1, RateLimitRPM: 0, CallTimeout: time.Second, KeySource: base.KeySource},
			{MaxModelCalls: 1, MaxCostMicros: 1, RateLimitRPM: 1, CallTimeout: 0, KeySource: base.KeySource},
			{MaxModelCalls: 1, MaxCostMicros: 1, RateLimitRPM: 1, CallTimeout: time.Second, KeySource: testEvalKeySource("")},
		}
		for i, o := range bad {
			if _, err := EvaluateWithOptions(context.Background(), cfg, corpus, o); err == nil {
				t.Errorf("bad options %d accepted", i)
			} else if strings.Contains(err.Error(), testKey) {
				t.Errorf("error leaked key: %v", err)
			}
		}
		if _, err := Evaluate(context.Background(), cfg, corpus); err == nil {
			t.Error("Evaluate without real options succeeded")
		}
		if srv.count() != 0 {
			t.Errorf("preflight made %d calls", srv.count())
		}
	})
}

func TestS_71_3_RealModeConfigStrictness(t *testing.T) {
	valid := func(t *testing.T, dir string, mutate func(map[string]any, map[string]any)) string {
		t.Helper()
		cfg := baseConfigMap(t, dir)
		realCfg := map[string]any{
			"provider":          "openai-compatible",
			"model":             "open-weight-v1",
			"base_url":          "https://model.example.invalid/v1",
			"api_key_name":      "model_api_key",
			"price":             map[string]any{"input_micros_per_mtok": 1000, "output_micros_per_mtok": 2000},
			"max_output_tokens": 512,
		}
		cfg["models"].(map[string]any)["real"] = realCfg
		cfg["checks"].([]any)[1].(map[string]any)["model"] = "real"
		if mutate != nil {
			mutate(cfg, realCfg)
		}
		return writeConfigMap(t, filepath.Join(dir, "config.json"), cfg)
	}
	dir := t.TempDir()
	path := valid(t, dir, nil)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("valid real config: %v", err)
	}
	if !cfg.UsesRealModel() || cfg.SelectedRealCheckCount() != 1 {
		t.Errorf("UsesRealModel=%v realChecks=%d", cfg.UsesRealModel(), cfg.SelectedRealCheckCount())
	}
	if realModels := cfg.SelectedRealModels(); len(realModels) != 1 || realModels[0].APIKeyName != "model_api_key" {
		t.Errorf("real models = %+v", realModels)
	}
	mc := cfg.Models["real"]
	if mc.BaseURL != "https://model.example.invalid/v1" || mc.APIKeyName != "model_api_key" ||
		mc.Price.InputMicrosPerMTok != 1000 || mc.Price.OutputMicrosPerMTok != 2000 ||
		mc.MaxOutputTokens != 512 {
		t.Errorf("parsed real model = %+v", mc)
	}
	if err := cfg.SetModelRef("real"); err != nil {
		t.Errorf("SetModelRef real: %v", err)
	}
	// Slash-bearing provider model ids are accepted.
	slashDir := t.TempDir()
	slashPath := valid(t, slashDir, func(cfg, rc map[string]any) {
		rc["model"] = "boundless/deepseek-v4.1-flash-1017-abliterated"
	})
	slashCfg, err := LoadConfig(slashPath)
	if err != nil {
		t.Fatalf("valid slash real config: %v", err)
	}
	if got := slashCfg.Models["real"].Model; got != "boundless/deepseek-v4.1-flash-1017-abliterated" {
		t.Errorf("slash model = %q", got)
	}
	if _, err := LoadConfig(valid(t, t.TempDir(), func(cfg, rc map[string]any) {
		rc["model"] = strings.Repeat("a", 128)
	})); err != nil {
		t.Errorf("128-byte real model rejected: %v", err)
	}
	// Loopback plain http is accepted.
	loopbackDir := t.TempDir()
	if _, err := LoadConfig(valid(t, loopbackDir, func(cfg, rc map[string]any) {
		rc["base_url"] = "http://127.0.0.1:8080/v1"
	})); err != nil {
		t.Errorf("loopback http real config: %v", err)
	}
	if _, err := LoadConfig(valid(t, t.TempDir(), func(cfg, rc map[string]any) {
		rc["base_url"] = "http://localhost:11434/v1"
	})); err != nil {
		t.Errorf("localhost http real config: %v", err)
	}

	expectErr := func(name string, mutate func(cfg, rc map[string]any)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if _, err := LoadConfig(valid(t, t.TempDir(), mutate)); err == nil {
				t.Errorf("%s: LoadConfig succeeded, want error", name)
			}
		})
	}
	expectErr("http non-loopback", func(cfg, rc map[string]any) { rc["base_url"] = "http://api.example.com/v1" })
	expectErr("userinfo", func(cfg, rc map[string]any) { rc["base_url"] = "https://user:pass@api.example.com/v1" })
	expectErr("query", func(cfg, rc map[string]any) { rc["base_url"] = "https://api.example.com/v1?x=1" })
	expectErr("fragment", func(cfg, rc map[string]any) { rc["base_url"] = "https://api.example.com/v1#f" })
	expectErr("missing base_url", func(cfg, rc map[string]any) { delete(rc, "base_url") })
	expectErr("missing api_key_name", func(cfg, rc map[string]any) { delete(rc, "api_key_name") })
	expectErr("bad api_key_name", func(cfg, rc map[string]any) { rc["api_key_name"] = "Bad-Name" })
	expectErr("api_key_name with path", func(cfg, rc map[string]any) { rc["api_key_name"] = "../key" })
	expectErr("plaintext api_key field refused", func(cfg, rc map[string]any) { rc["api_key"] = "placeholder-inline-key" })
	expectErr("plaintext api_key env field refused", func(cfg, rc map[string]any) { rc["api_key_env"] = "OPENAI_API_KEY" })
	expectErr("missing price", func(cfg, rc map[string]any) { delete(rc, "price") })
	expectErr("missing price field", func(cfg, rc map[string]any) {
		rc["price"] = map[string]any{"input_micros_per_mtok": 1}
	})
	expectErr("negative price", func(cfg, rc map[string]any) {
		rc["price"] = map[string]any{"input_micros_per_mtok": -1, "output_micros_per_mtok": 0}
	})
	expectErr("price extra field", func(cfg, rc map[string]any) {
		rc["price"] = map[string]any{"input_micros_per_mtok": 1, "output_micros_per_mtok": 2, "extra": 3}
	})
	expectErr("price float", func(cfg, rc map[string]any) {
		rc["price"] = map[string]any{"input_micros_per_mtok": 1.5, "output_micros_per_mtok": 2}
	})
	expectErr("negative max_output_tokens", func(cfg, rc map[string]any) { rc["max_output_tokens"] = -1 })
	expectErr("zero max_output_tokens", func(cfg, rc map[string]any) { rc["max_output_tokens"] = 0 })
	expectErr("huge max_output_tokens", func(cfg, rc map[string]any) { rc["max_output_tokens"] = maxOutputTokens + 1 })
	expectErr("missing max_output_tokens", func(cfg, rc map[string]any) { delete(rc, "max_output_tokens") })
	expectErr("bad model id", func(cfg, rc map[string]any) { rc["model"] = "bad model" })
	expectErr("leading slash model id", func(cfg, rc map[string]any) { rc["model"] = "/bad" })
	expectErr("trailing slash model id", func(cfg, rc map[string]any) { rc["model"] = "bad/" })
	expectErr("empty segment model id", func(cfg, rc map[string]any) { rc["model"] = "a//b" })
	expectErr("overlong model id", func(cfg, rc map[string]any) { rc["model"] = strings.Repeat("a", 129) })
	expectErr("unknown field", func(cfg, rc map[string]any) { rc["bogus"] = true })
}

func TestS_71_3_RealModeDelimiterCollision(t *testing.T) {
	prompt := []byte("Instructions only.")
	collidingTag := strings.Repeat("aa", 16)
	payload := "untrusted payload containing " + collidingTag + " once"
	// First 16 random bytes collide with the payload; the next 16 must be
	// regenerated and used.
	raw := append(bytes.Repeat([]byte{0xaa}, 16), bytes.Repeat([]byte{0xbb}, 16)...)
	reader := bytes.NewReader(raw)
	rendered, tag, err := RenderPromptRandom(prompt, payload, reader)
	if err != nil {
		t.Fatal(err)
	}
	if tag == collidingTag || tag != strings.Repeat("bb", 16) {
		t.Errorf("tag = %q, want regenerated collision-free bbbb...", tag)
	}
	if reader.Len() != 0 {
		t.Errorf("random reader has %d bytes left; collision did not regenerate", reader.Len())
	}
	if strings.Contains(payload, tag) {
		t.Error("tag still appears in payload")
	}
	if !strings.Contains(rendered, "-----BEGIN UNTRUSTED DATA TAG="+tag+"-----") ||
		!strings.Contains(rendered, "-----END UNTRUSTED DATA TAG="+tag+"-----") {
		t.Error("rendered prompt missing regenerated markers")
	}
	// A fresh reader yields a fresh random tag and different rendering.
	rendered2, tag2, err := RenderPromptRandom(prompt, payload, bytes.NewReader(bytes.Repeat([]byte{0xcc}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	if tag2 == tag || rendered2 == rendered {
		t.Error("random delimiter tag did not vary between requests")
	}
	if _, _, err := RenderPromptRandom(prompt, payload, bytes.NewReader([]byte{1, 2})); err == nil {
		t.Error("short randomness accepted")
	}
	if _, _, err := RenderPromptRandom(prompt, "nul\x00payload", bytes.NewReader(bytes.Repeat([]byte{0xcc}, 16))); err == nil {
		t.Error("NUL payload accepted")
	}
}
