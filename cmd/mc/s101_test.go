package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func s101CLIRawServer(t *testing.T, body string) (*httptest.Server, *atomic.Int64) {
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

func TestS_101_EvalCLIInvalidUsageExitOne(t *testing.T) {
	const keyMarker = "s101-worker-key-MARKER"
	const envDecoy = "PLACEHOLDER_ENV_KEY_MUST_BE_IGNORED"
	for _, provider := range []string{"openai-compatible", "anthropic"} {
		t.Run(provider, func(t *testing.T) {
			t.Setenv("OPENAI_API_KEY", envDecoy)
			t.Setenv("ANTHROPIC_API_KEY", envDecoy)
			var body, baseURL string
			var hs *httptest.Server
			var calls *atomic.Int64
			if provider == "openai-compatible" {
				body = `{"id":"chatcmpl-s101","object":"chat.completion","model":"open-weight-v1",` +
					`"choices":[{"index":0,"message":{"role":"assistant","content":"{\"verdict\":\"deny\",\"findings\":[]}"},"finish_reason":"stop"}],` +
					`"usage":{"prompt_tokens":-1,"completion_tokens":1}}`
				hs, calls = s101CLIRawServer(t, body)
				baseURL = hs.URL + "/v1"
			} else {
				body = `{"id":"msg_s101","type":"message","role":"assistant","model":"claude-open-weight-v1",` +
					`"content":[{"type":"text","text":"{\"verdict\":\"deny\",\"findings\":[]}"}],` +
					`"stop_reason":"end_turn","stop_sequence":null,` +
					`"usage":{"input_tokens":"1","output_tokens":1}}`
				hs, calls = s101CLIRawServer(t, body)
				baseURL = hs.URL
			}
			dir := t.TempDir()
			modelID := "open-weight-v1"
			if provider == "anthropic" {
				modelID = "claude-open-weight-v1"
			}
			cfgPath := writeEvalCLIConfig(t, dir, "real", map[string]any{
				"provider":               provider,
				"model":                  modelID,
				"base_url":               baseURL,
				"api_key_name":           "model_api_key",
				"price":                  map[string]any{"input_micros_per_mtok": 1000, "output_micros_per_mtok": 2000},
				"max_output_tokens":      512,
				"structured_output_tier": 1,
			})
			corpus := filepath.Join(dir, "corpus")
			copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
			secretsDir, identityPath := sealCLIWorkerKey(t, "model_api_key", []byte(keyMarker))
			allowCLIWorkerHost(t, secretsDir, identityPath, hs.URL)
			code, out, errOut := runEvalCLI(
				"--set", "seeded", "--config", cfgPath, "--corpus", corpus, "--format", "json",
				"--secrets-dir", secretsDir, "--age-identity-file", identityPath,
				"--max-model-calls", "5", "--max-cost-micros", "1000000",
				"--rate-limit-rpm", "600000", "--call-timeout", "5",
			)
			if code != 1 || errOut != "" {
				t.Fatalf("exit=%d stderr=%q stdout=%q, want report exit 1", code, errOut, out)
			}
			for _, text := range []string{out, errOut} {
				if strings.Contains(text, keyMarker) || strings.Contains(text, envDecoy) {
					t.Error("CLI output leaked a key")
				}
			}
			rep := parseStrictReport(t, []byte(out))
			if rep.OK() || rep.Summary.Cases != 1 || rep.Summary.Caught != 0 ||
				rep.Summary.Errors != 1 || rep.Summary.ModelCalls != 1 ||
				rep.Summary.TokensIn != 0 || rep.Summary.TokensOut != 0 || rep.Summary.CostMicros != 0 ||
				rep.Summary.Capped {
				t.Errorf("summary = %+v", rep.Summary)
			}
			var found bool
			for _, v := range rep.Cases[0].Verdicts {
				if v.Check == "first-check" {
					found = true
					if v.Outcome != "error" || v.Verdict != "" || v.Error != "invalid_usage" ||
						v.CostMicros != 0 || v.TokensIn != 0 || v.TokensOut != 0 {
						t.Errorf("verdict = %+v, want error invalid_usage zero usage/cost", v)
					}
				}
			}
			if !found {
				t.Error("report missing first-check verdict")
			}
			if calls.Load() != 1 {
				t.Errorf("model calls = %d, want 1 (no retry)", calls.Load())
			}
		})
	}
}

func TestS_101_ProbeCLIInvalidUsage(t *testing.T) {
	const keyMarker = "s101-probe-key-MARKER"
	const envDecoy = "PLACEHOLDER_ENV_KEY_MUST_BE_IGNORED"
	t.Setenv("OPENAI_API_KEY", envDecoy)
	t.Setenv("ANTHROPIC_API_KEY", envDecoy)
	secretsDir, identityPath := sealCLIWorkerKey(t, "model_api_key", []byte(keyMarker))
	for _, provider := range []string{"openai-compatible", "anthropic"} {
		t.Run(provider, func(t *testing.T) {
			var body, baseURL, serverURL string
			var calls *atomic.Int64
			if provider == "openai-compatible" {
				body = `{"id":"chatcmpl-s101","object":"chat.completion","model":"probe-model",` +
					`"choices":[{"index":0,"message":{"role":"assistant","content":"{\"ok\":\"probe-v1\"}"},"finish_reason":"stop"}],` +
					`"usage":{"prompt_tokens":-1,"completion_tokens":1}}`
				hs, c := s101CLIRawServer(t, body)
				calls = c
				baseURL = hs.URL + "/v1"
				serverURL = hs.URL
			} else {
				body = `{"id":"msg_s101","type":"message","role":"assistant","model":"probe-model",` +
					`"content":[{"type":"text","text":"{\"ok\":\"probe-v1\"}"}],` +
					`"stop_reason":"end_turn","stop_sequence":null,` +
					`"usage":{"input_tokens":-1,"output_tokens":1}}`
				hs, c := s101CLIRawServer(t, body)
				calls = c
				baseURL = hs.URL
				serverURL = hs.URL
			}
			allowCLIWorkerHost(t, secretsDir, identityPath, serverURL)
			code, out, errOut := runModelsCLI(probeCLIArgs(baseURL, provider, "probe-model", "model_api_key", secretsDir, identityPath)...)
			if code != 1 || out != "" || !strings.Contains(errOut, "invalid_usage") {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want exit 1 invalid_usage", code, out, errOut)
			}
			if calls.Load() != 1 {
				t.Errorf("probe calls = %d, want 1 (no retry)", calls.Load())
			}
			for _, text := range []string{out, errOut} {
				if strings.Contains(text, keyMarker) || strings.Contains(text, envDecoy) {
					t.Error("probe output leaked a key")
				}
			}
		})
	}
}
