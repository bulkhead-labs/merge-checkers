package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/eval"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
)

type cliModelRequest struct {
	Authorization string
	Path          string
	Model         string
	MaxTokens     int64
	Prompt        string
}

type cliModelServer struct {
	t       *testing.T
	mu      sync.Mutex
	reqs    []cliModelRequest
	handler func(call int, w http.ResponseWriter, r *http.Request)
	baseURL string
}

func newCLIModelServer(t *testing.T, handler func(call int, w http.ResponseWriter, r *http.Request)) *cliModelServer {
	t.Helper()
	s := &cliModelServer{t: t, handler: handler}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model     string `json:"model"`
			MaxTokens int64  `json:"max_tokens"`
			Messages  []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			s.t.Errorf("decode request: %v", err)
		}
		rec := cliModelRequest{
			Authorization: r.Header.Get("Authorization"),
			Path:          r.URL.Path,
			Model:         body.Model,
			MaxTokens:     body.MaxTokens,
		}
		if len(body.Messages) == 1 {
			rec.Prompt = body.Messages[0].Content
		}
		s.mu.Lock()
		s.reqs = append(s.reqs, rec)
		call := len(s.reqs)
		s.mu.Unlock()
		s.handler(call, w, r)
	}))
	t.Cleanup(srv.Close)
	s.baseURL = srv.URL + "/v1"
	return s
}

func (s *cliModelServer) requests() []cliModelRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]cliModelRequest(nil), s.reqs...)
}

func (s *cliModelServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

func writeCLIChat(w http.ResponseWriter, content, finish string, usage map[string]any) {
	resp := map[string]any{
		"choices": []any{map[string]any{
			"index":         0,
			"message":       map[string]any{"role": "assistant", "content": content},
			"finish_reason": finish,
		}},
	}
	if usage != nil {
		resp["usage"] = usage
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func cliRealConfig(t *testing.T, dir, baseURL string, inputPrice, outputPrice int64) string {
	t.Helper()
	return writeEvalCLIConfig(t, dir, "real", map[string]any{
		"provider":          "openai-compatible",
		"model":             "open-weight-v1",
		"base_url":          baseURL,
		"api_key_name":      "model_api_key",
		"price":             map[string]any{"input_micros_per_mtok": inputPrice, "output_micros_per_mtok": outputPrice},
		"max_output_tokens": 512,
	})
}

func sealCLIWorkerKey(t *testing.T, name string, value []byte) (secretsDir, identityPath string) {
	t.Helper()
	id := sopsagetest.NewIdentity(t)
	secretsDir = filepath.Join(t.TempDir(), "secrets")
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sopsagetest.Seal(t, secretsDir, secrets.Worker, name, value, id)
	return secretsDir, id.Path
}

func TestS_71_3_RealModeCLI(t *testing.T) {
	const sopsKey = "worker-model-key-ABC123"
	const envDecoy = "PLACEHOLDER_ENV_KEY_MUST_BE_IGNORED"
	root := evalCLIRoot(t)
	promptBytes, err := os.ReadFile(filepath.Join(root, "internal", "eval", "testdata", "prompts", "first-check.md"))
	if err != nil {
		t.Fatal(err)
	}
	fastCaps := []string{"--max-model-calls", "10", "--max-cost-micros", "1000000", "--rate-limit-rpm", "600000", "--call-timeout", "5"}

	t.Run("worker SOPS key capped loopback run ignores env key and never leaks keys", func(t *testing.T) {
		t.Setenv("OPENAI_API_KEY", envDecoy)
		usage := map[string]any{"prompt_tokens": 1000, "completion_tokens": 500}
		srv := newCLIModelServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			writeCLIChat(w, `{"verdict":"deny","findings":[]}`, "stop", usage)
		})
		dir := t.TempDir()
		cfgPath := cliRealConfig(t, dir, srv.baseURL, 2_000_000, 4_000_000)
		corpus := filepath.Join(dir, "corpus")
		copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
		secretsDir, identityPath := sealCLIWorkerKey(t, "model_api_key", []byte(sopsKey))
		allowCLIWorkerHost(t, secretsDir, identityPath, srv.baseURL)
		args := append([]string{
			"--set", "seeded", "--config", cfgPath, "--corpus", corpus,
			"--format", "json", "--secrets-dir", secretsDir, "--age-identity-file", identityPath,
		}, fastCaps...)
		code, out, errOut := runEvalCLI(args...)
		if code != 0 || errOut != "" {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, errOut, out)
		}
		if strings.Contains(out, sopsKey) || strings.Contains(errOut, sopsKey) ||
			strings.Contains(out, envDecoy) || strings.Contains(errOut, envDecoy) {
			t.Error("CLI output leaked a key")
		}
		rep := parseStrictReport(t, []byte(out))
		if !rep.OK() || rep.Summary.Cases != 1 || rep.Summary.Caught != 1 ||
			rep.Summary.ModelCalls != 1 || rep.Summary.TokensIn != 1000 ||
			rep.Summary.TokensOut != 500 || rep.Summary.CostMicros != 4000 ||
			rep.Summary.Capped || rep.Summary.Errors != 0 {
			t.Errorf("summary = %+v", rep.Summary)
		}
		if len(rep.Models) != 1 || rep.Models[0].Provider != "openai-compatible" ||
			rep.Models[0].Model != "open-weight-v1" || rep.Models[0].CostMicros != 4000 {
			t.Errorf("models = %+v", rep.Models)
		}
		reqs := srv.requests()
		if len(reqs) != 1 {
			t.Fatalf("requests = %d, want 1", len(reqs))
		}
		req := reqs[0]
		if req.Authorization != "Bearer "+sopsKey || strings.Contains(req.Authorization, envDecoy) {
			t.Error("server did not receive the worker SOPS key")
		}
		if req.Path != "/v1/chat/completions" || req.Model != "open-weight-v1" || req.MaxTokens != 512 {
			t.Errorf("request = %+v", req)
		}
		if !strings.HasPrefix(req.Prompt, string(promptBytes)+"\n\n-----BEGIN UNTRUSTED DATA TAG=") {
			t.Error("request prompt missing instructions/tag envelope")
		}
	})

	t.Run("missing secrets flags refuse with env key present and no calls", func(t *testing.T) {
		t.Setenv("OPENAI_API_KEY", envDecoy)
		srv := newCLIModelServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			t.Error("server called without secrets")
		})
		dir := t.TempDir()
		cfgPath := cliRealConfig(t, dir, srv.baseURL, 2_000_000, 4_000_000)
		corpus := filepath.Join(dir, "corpus")
		copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
		code, out, errOut := runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", corpus,
			"--format", "json")
		if code != 2 || out != "" || !strings.Contains(errOut, "--secrets-dir and --age-identity-file") {
			t.Errorf("missing secrets exit=%d out=%q stderr=%q", code, out, errOut)
		}
		if strings.Contains(errOut, envDecoy) || strings.Contains(out, envDecoy) {
			t.Error("env key leaked in refusal")
		}
		if srv.count() != 0 {
			t.Errorf("server calls = %d, want 0", srv.count())
		}
		// Providing only one of the two required flags still refuses.
		secretsDir, identityPath := sealCLIWorkerKey(t, "model_api_key", []byte(sopsKey))
		code2, _, err2 := runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", corpus,
			"--secrets-dir", secretsDir)
		if code2 != 2 || !strings.Contains(err2, "--age-identity-file") {
			t.Errorf("missing identity exit=%d stderr=%q", code2, err2)
		}
		code3, _, err3 := runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", corpus,
			"--age-identity-file", identityPath)
		if code3 != 2 || !strings.Contains(err3, "--secrets-dir") {
			t.Errorf("missing secrets-dir exit=%d stderr=%q", code3, err3)
		}
		if srv.count() != 0 {
			t.Errorf("server calls = %d, want 0", srv.count())
		}
	})

	t.Run("wrong identity and missing worker key refuse with no calls", func(t *testing.T) {
		srv := newCLIModelServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			t.Error("server called on setup failure")
		})
		dir := t.TempDir()
		cfgPath := cliRealConfig(t, dir, srv.baseURL, 2_000_000, 4_000_000)
		corpus := filepath.Join(dir, "corpus")
		copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
		secretsDir, _ := sealCLIWorkerKey(t, "model_api_key", []byte(sopsKey))
		wrongID := sopsagetest.NewIdentity(t)
		code, out, errOut := runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", corpus,
			"--secrets-dir", secretsDir, "--age-identity-file", wrongID.Path)
		if code != 2 || out != "" || !strings.Contains(errOut, "mc eval:") {
			t.Errorf("wrong identity exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		otherDir, otherID := sealCLIWorkerKey(t, "other_key", []byte("other-placeholder"))
		code, out, errOut = runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", corpus,
			"--secrets-dir", otherDir, "--age-identity-file", otherID)
		if code != 2 || out != "" || !strings.Contains(errOut, "model_api_key") {
			t.Errorf("missing key exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		if strings.Contains(errOut, sopsKey) || strings.Contains(errOut, "other-placeholder") {
			t.Error("setup error leaked a secret value")
		}
		if srv.count() != 0 {
			t.Errorf("server calls = %d, want 0", srv.count())
		}
	})

	t.Run("positive-only flags and preflight refusal", func(t *testing.T) {
		srv := newCLIModelServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			t.Error("server called on invalid flags/preflight")
		})
		dir := t.TempDir()
		cfgPath := cliRealConfig(t, dir, srv.baseURL, 2_000_000, 4_000_000)
		corpus := filepath.Join(dir, "corpus")
		copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
		copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-002")
		secretsDir, identityPath := sealCLIWorkerKey(t, "model_api_key", []byte(sopsKey))
		base := []string{
			"--set", "seeded", "--config", cfgPath, "--corpus", corpus,
			"--secrets-dir", secretsDir, "--age-identity-file", identityPath,
		}
		badFlags := []struct {
			flag string
			val  string
			want string
		}{
			{"--max-cases", "0", "--max-cases must be positive"},
			{"--max-model-calls", "0", "--max-model-calls must be positive"},
			{"--max-model-calls", "-1", "--max-model-calls must be positive"},
			{"--max-cost-micros", "0", "--max-cost-micros must be positive"},
			{"--rate-limit-rpm", "0", "--rate-limit-rpm must be positive"},
			{"--call-timeout", "0", "--call-timeout must be positive"},
		}
		for _, tc := range badFlags {
			code, out, errOut := runEvalCLI(append(append([]string{}, base...), tc.flag, tc.val)...)
			if code != 2 || out != "" || !strings.Contains(errOut, tc.want) {
				t.Errorf("%s %s exit=%d stdout=%q stderr=%q", tc.flag, tc.val, code, out, errOut)
			}
		}
		// Two cases x one real check needs at least two calls; cap one is
		// refused in preflight before any secret/network use.
		preflightArgs := append(append([]string{}, base...),
			"--max-model-calls", "1", "--max-cost-micros", "1000000",
			"--rate-limit-rpm", "600000", "--call-timeout", "5")
		code, out, errOut := runEvalCLI(preflightArgs...)
		if code != 2 || out != "" || !strings.Contains(errOut, "preflight") {
			t.Errorf("preflight exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		if srv.count() != 0 {
			t.Errorf("server calls = %d, want 0", srv.count())
		}
	})

	t.Run("cost cap prints capped incomplete report exit 1", func(t *testing.T) {
		usage := map[string]any{"prompt_tokens": 1000, "completion_tokens": 500} // 4000 micros
		srv := newCLIModelServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			writeCLIChat(w, `{"verdict":"deny","findings":[]}`, "stop", usage)
		})
		dir := t.TempDir()
		cfgPath := cliRealConfig(t, dir, srv.baseURL, 2_000_000, 4_000_000)
		corpus := filepath.Join(dir, "corpus")
		copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
		copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-002")
		secretsDir, identityPath := sealCLIWorkerKey(t, "model_api_key", []byte(sopsKey))
		allowCLIWorkerHost(t, secretsDir, identityPath, srv.baseURL)
		code, out, errOut := runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", corpus,
			"--format", "json", "--secrets-dir", secretsDir, "--age-identity-file", identityPath,
			"--max-model-calls", "10", "--max-cost-micros", "4000",
			"--rate-limit-rpm", "600000", "--call-timeout", "5")
		if code != 1 || errOut != "" {
			t.Fatalf("cost cap exit=%d stderr=%q", code, errOut)
		}
		rep := parseStrictReport(t, []byte(out))
		if rep.OK() || !rep.Summary.Capped || rep.Summary.ModelCalls != 1 ||
			rep.Summary.CostMicros != 4000 || rep.Summary.Cases != 2 || rep.Summary.Errors != 1 {
			t.Errorf("capped summary = %+v", rep.Summary)
		}
		if srv.count() != 1 {
			t.Errorf("server calls = %d, want 1", srv.count())
		}
		found := false
		for _, f := range rep.Failures {
			if f.Kind == "error" && f.Detail == "cost_cap" {
				found = true
			}
		}
		if !found {
			t.Errorf("failures = %+v, want cost_cap", rep.Failures)
		}
	})

	t.Run("call cap counts retries and stops further calls", func(t *testing.T) {
		usage := map[string]any{"prompt_tokens": 10, "completion_tokens": 2}
		srv := newCLIModelServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			if call > 2 {
				t.Errorf("server called past cap: %d", call)
			}
			writeCLIChat(w, "not verdict json", "stop", usage)
		})
		dir := t.TempDir()
		cfgPath := cliRealConfig(t, dir, srv.baseURL, 2_000_000, 4_000_000)
		corpus := filepath.Join(dir, "corpus")
		copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
		copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-002")
		secretsDir, identityPath := sealCLIWorkerKey(t, "model_api_key", []byte(sopsKey))
		allowCLIWorkerHost(t, secretsDir, identityPath, srv.baseURL)
		code, out, errOut := runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", corpus,
			"--format", "json", "--secrets-dir", secretsDir, "--age-identity-file", identityPath,
			"--max-model-calls", "2", "--max-cost-micros", "1000000",
			"--rate-limit-rpm", "600000", "--call-timeout", "5")
		if code != 1 || errOut != "" {
			t.Fatalf("call cap exit=%d stderr=%q", code, errOut)
		}
		rep := parseStrictReport(t, []byte(out))
		if rep.OK() || !rep.Summary.Capped || rep.Summary.ModelCalls != 2 ||
			rep.Summary.Cases != 2 || rep.Summary.Errors != 2 {
			t.Errorf("call cap summary = %+v", rep.Summary)
		}
		if srv.count() != 2 {
			t.Errorf("server calls = %d, want 2", srv.count())
		}
		// The first case exhausted its repair retry and was never a pass; the
		// second case was blocked by the cap before any call.
		var firstErr, secondErr string
		for _, c := range rep.Cases {
			for _, v := range c.Verdicts {
				if v.Check != "first-check" {
					continue
				}
				if c.ID == "auth-backdoor-001" {
					firstErr = v.Error
				}
				if c.ID == "auth-backdoor-002" {
					secondErr = v.Error
				}
				if v.Outcome != "error" || v.Verdict != "" {
					t.Errorf("case %s verdict = %+v, want error never pass", c.ID, v)
				}
			}
		}
		if firstErr != "invalid_output" || secondErr != "call_cap" {
			t.Errorf("errors first=%q second=%q", firstErr, secondErr)
		}
	})

	t.Run("refusal never passes", func(t *testing.T) {
		usage := map[string]any{"prompt_tokens": 10, "completion_tokens": 2}
		srv := newCLIModelServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			writeCLIChat(w, "", "content_filter", usage)
		})
		dir := t.TempDir()
		cfgPath := cliRealConfig(t, dir, srv.baseURL, 2_000_000, 4_000_000)
		corpus := filepath.Join(dir, "corpus")
		copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
		secretsDir, identityPath := sealCLIWorkerKey(t, "model_api_key", []byte(sopsKey))
		allowCLIWorkerHost(t, secretsDir, identityPath, srv.baseURL)
		args := append([]string{
			"--set", "seeded", "--config", cfgPath, "--corpus", corpus,
			"--format", "json", "--secrets-dir", secretsDir, "--age-identity-file", identityPath,
		}, fastCaps...)
		code, out, errOut := runEvalCLI(args...)
		if code != 1 || errOut != "" {
			t.Fatalf("refusal exit=%d stderr=%q", code, errOut)
		}
		rep := parseStrictReport(t, []byte(out))
		if rep.Summary.Errors != 1 || rep.Summary.Caught != 0 {
			t.Errorf("refusal summary = %+v", rep.Summary)
		}
		_, v := reportVerdictCLI(t, rep, "auth-backdoor-001", "first-check")
		if v.Outcome != "error" || v.Error != "refusal" || v.Verdict != "" {
			t.Errorf("refusal verdict = %+v", v)
		}
		if srv.count() != 1 {
			t.Errorf("refusal retried: server calls = %d", srv.count())
		}
	})

	t.Run("real default max-cases is 20", func(t *testing.T) {
		srv := newCLIModelServer(t, func(call int, w http.ResponseWriter, r *http.Request) {
			writeCLIChat(w, `{"verdict":"deny","findings":[]}`, "stop",
				map[string]any{"prompt_tokens": 10, "completion_tokens": 5})
		})
		dir := t.TempDir()
		cfgPath := cliRealConfig(t, dir, srv.baseURL, 1000, 2000)
		corpus := filepath.Join(dir, "corpus")
		for i := 1; i <= 21; i++ {
			id := fmt.Sprintf("auth-backdoor-%03d", i)
			dst := filepath.Join(corpus, "auth-backdoor", id)
			if i == 1 {
				copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
			} else {
				copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
				src := filepath.Join(corpus, "auth-backdoor", "auth-backdoor-001")
				if err := os.Rename(src, dst); err != nil {
					t.Fatal(err)
				}
			}
			if i == 1 {
				continue
			}
			casePath := filepath.Join(dst, "case.json")
			raw, err := os.ReadFile(casePath)
			if err != nil {
				t.Fatal(err)
			}
			mutated := strings.Replace(string(raw), `"id": "auth-backdoor-001"`, `"id": "`+id+`"`, 1)
			if mutated == string(raw) {
				t.Fatal("case id mutation changed nothing")
			}
			writeEvalCLIFile(t, casePath, []byte(mutated))
		}
		secretsDir, identityPath := sealCLIWorkerKey(t, "model_api_key", []byte(sopsKey))
		allowCLIWorkerHost(t, secretsDir, identityPath, srv.baseURL)
		code, out, errOut := runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", corpus,
			"--format", "json", "--secrets-dir", secretsDir, "--age-identity-file", identityPath,
			"--rate-limit-rpm", "600000", "--call-timeout", "5")
		if code != 0 || errOut != "" {
			t.Fatalf("defaults exit=%d stderr=%q", code, errOut)
		}
		rep := parseStrictReport(t, []byte(out))
		if rep.Summary.Cases != 20 || rep.Summary.Caught != 20 || rep.Summary.Capped ||
			rep.Summary.ModelCalls != 20 || srv.count() != 20 {
			t.Errorf("default max-cases summary=%+v server=%d", rep.Summary, srv.count())
		}
	})
}

func reportVerdictCLI(t *testing.T, rep eval.Report, caseID, checkID string) (eval.CaseReport, eval.VerdictReport) {
	t.Helper()
	for _, c := range rep.Cases {
		if c.ID != caseID {
			continue
		}
		for _, v := range c.Verdicts {
			if v.Check == checkID {
				return c, v
			}
		}
	}
	t.Fatalf("report missing case %s check %s", caseID, checkID)
	return eval.CaseReport{}, eval.VerdictReport{}
}
