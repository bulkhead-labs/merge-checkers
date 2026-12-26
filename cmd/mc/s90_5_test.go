package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
)

func TestS_90_5_EvalCLIAnthropicWorkerSOPS(t *testing.T) {
	const keyMarker = "anthropic-worker-key-S905"
	const envDecoy = "PLACEHOLDER_ANTHROPIC_ENV_KEY"
	t.Setenv("ANTHROPIC_API_KEY", envDecoy)

	sc, err := fakemodel.ParseScript([]byte(`{"v":1,"default":{"kind":"ok","verdict":"deny","findings":[]}}`))
	if err != nil {
		t.Fatalf("ParseScript: %v", err)
	}
	srv, err := fakemodel.NewServer(sc)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	baseHandler := srv.Handler()
	workerDigest := sha256.Sum256([]byte(keyMarker))
	decoyDigest := sha256.Sum256([]byte(envDecoy))
	var mu sync.Mutex
	var sawRequest, matchedWorker, matchedDecoy bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Compare the exact auth header server-side in constant time via
		// fixed-size digests; only booleans are retained, never raw headers,
		// keys or digests in logs or error strings.
		gotDigest := sha256.Sum256([]byte(r.Header.Get("X-Api-Key")))
		workerMatch := subtle.ConstantTimeCompare(gotDigest[:], workerDigest[:]) == 1
		decoyMatch := subtle.ConstantTimeCompare(gotDigest[:], decoyDigest[:]) == 1
		mu.Lock()
		sawRequest = true
		if workerMatch {
			matchedWorker = true
		}
		if decoyMatch {
			matchedDecoy = true
		}
		mu.Unlock()
		baseHandler.ServeHTTP(w, r)
	})
	hs := httptest.NewServer(handler)
	t.Cleanup(hs.Close)

	dir := t.TempDir()
	cfgPath := writeEvalCLIConfig(t, dir, "real", map[string]any{
		"provider":               "anthropic",
		"model":                  "claude-open-weight-v1",
		"base_url":               hs.URL,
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
	if code != 0 || errOut != "" {
		t.Fatalf("exit=%d stderr=%q stdout=%q", code, errOut, out)
	}
	if strings.Contains(out, keyMarker) || strings.Contains(out, envDecoy) ||
		strings.Contains(errOut, keyMarker) || strings.Contains(errOut, envDecoy) {
		t.Error("CLI output leaked a key")
	}
	rep := parseStrictReport(t, []byte(out))
	if !rep.OK() || rep.Summary.Cases != 1 || rep.Summary.Caught != 1 || rep.Summary.Errors != 0 {
		t.Errorf("summary = %+v", rep.Summary)
	}
	if len(rep.Models) != 1 || rep.Models[0].Provider != "anthropic" ||
		rep.Models[0].Model != "claude-open-weight-v1" || rep.Models[0].Denies != 1 {
		t.Errorf("models = %+v", rep.Models)
	}
	reqs := srv.Requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	req := reqs[0]
	if req.Provider != "anthropic" || req.Path != "/v1/messages" || req.RequestedTier != 1 ||
		!req.OutputConfigFormat || !req.APIKeyPresent ||
		req.Headers.Get("X-Api-Key") != "[redacted]" ||
		strings.Contains(strings.Join(req.Headers["X-Api-Key"], ","), keyMarker) ||
		strings.Contains(strings.Join(req.Headers["X-Api-Key"], ","), envDecoy) {
		t.Errorf("anthropic request = %+v headers=%v", req, req.Headers)
	}
	mu.Lock()
	gotSawRequest, gotMatchedWorker, gotMatchedDecoy := sawRequest, matchedWorker, matchedDecoy
	mu.Unlock()
	if !gotSawRequest {
		t.Error("server did not see the Anthropic request")
	}
	if !gotMatchedWorker {
		t.Error("server-side auth comparison did not match the sealed worker SOPS key")
	}
	if gotMatchedDecoy {
		t.Error("server-side auth comparison matched the ANTHROPIC_API_KEY env decoy")
	}
}
