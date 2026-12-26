package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/models"
	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
)

// setCLIWorkerSecret merges one worker secret into an existing sealed file
// using its current recipients and the test identity.
func setCLIWorkerSecret(t *testing.T, secretsDir, identityPath, name string, value []byte) {
	t.Helper()
	recipients, err := sopsage.Recipients(secretsDir, secrets.Worker)
	if err != nil {
		t.Fatalf("worker recipients: %v", err)
	}
	ids, err := secrets.LoadIdentityFile(identityPath)
	if err != nil {
		t.Fatalf("worker identity: %v", err)
	}
	sealer := sopsage.Sealer{Dir: secretsDir, Recipients: recipients, Identities: ids}
	if err := sealer.Set(secrets.Worker, name, value); err != nil {
		t.Fatalf("seal worker secret %s: %v", name, err)
	}
}

// allowCLIWorkerHost seals the loopback host:port host binding for rawURL.
func allowCLIWorkerHost(t *testing.T, secretsDir, identityPath, rawURL string) {
	t.Helper()
	entry, err := models.HostEntryForURL(rawURL)
	if err != nil {
		t.Fatalf("HostEntryForURL(%q): %v", rawURL, err)
	}
	setCLIWorkerSecret(t, secretsDir, identityPath, secrets.WorkerModelAPIKeyHosts, []byte(entry))
}

func runModelsCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(append([]string{"models"}, args...), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func probeCLIArgs(baseURL, provider, modelName, keyName, secretsDir, identityPath string, extra ...string) []string {
	args := []string{
		"probe", "--provider", provider, "--base-url", baseURL, "--model", modelName,
		"--key-name", keyName, "--secrets-dir", secretsDir, "--age-identity-file", identityPath,
		"--context-tokens", "8192", "--max-output-tokens", "256", "--timeout", "2",
	}
	return append(args, extra...)
}

func startFakeForCLI(t *testing.T, script string) (*fakemodel.Server, *httptest.Server) {
	t.Helper()
	sc, err := fakemodel.ParseScript([]byte(script))
	if err != nil {
		t.Fatalf("ParseScript: %v", err)
	}
	srv, err := fakemodel.NewServer(sc)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

func TestS_90_2_ProbeFailClosedExplanatoryAndSecretSafe(t *testing.T) {
	const key = "probe-worker-key-MARKER-123"
	const envDecoy = "PLACEHOLDER_ENV_KEY_MUST_BE_IGNORED"
	t.Setenv("OPENAI_API_KEY", envDecoy)
	t.Setenv("ANTHROPIC_API_KEY", envDecoy)
	t.Setenv("ANTHROPIC_AUTH_TOKEN", envDecoy)
	t.Setenv("ANTHROPIC_BASE_URL", "https://attacker.invalid")
	secretsDir, identityPath := sealCLIWorkerKey(t, "model_api_key", []byte(key))

	t.Run("success uses sealed SOPS key and prints only strict profile", func(t *testing.T) {
		var mu = make(chan struct{}, 1)
		mu <- struct{}{}
		var seenAuth, seenURL, seenBody string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			<-mu
			seenAuth = r.Header.Get("Authorization")
			seenURL = r.URL.String()
			seenBody = string(body)
			mu <- struct{}{}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"ok\":\"probe-v1\"}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2}}`))
		}))
		defer ts.Close()
		allowCLIWorkerHost(t, secretsDir, identityPath, ts.URL)
		code, out, errOut := runModelsCLI(probeCLIArgs(ts.URL+"/v1", "openai-compatible", "probe-model", "model_api_key", secretsDir, identityPath)...)
		if code != 0 || errOut != "" {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, errOut, out)
		}
		if strings.Contains(out, key) || strings.Contains(out, envDecoy) || strings.Contains(errOut, key) {
			t.Error("output leaked a key")
		}
		profile, err := models.DecodeProfile([]byte(out))
		if err != nil {
			t.Fatalf("stdout is not a strict model-profile-v1: %v\n%s", err, out)
		}
		if profile.Provider != "openai-compatible" || profile.Model != "probe-model" ||
			profile.BaseURL != ts.URL+"/v1" || profile.ContextTokens != 8192 || profile.MaxOutputTokens != 256 ||
			profile.Capability.StructuredOutputTier != 1 || profile.Capability.Refusals != "error" {
			t.Errorf("profile = %+v", profile)
		}
		<-mu
		gotAuth, gotURL, gotBody := seenAuth, seenURL, seenBody
		mu <- struct{}{}
		if gotAuth != "Bearer "+key {
			t.Errorf("server auth = %q, want sealed SOPS key", gotAuth)
		}
		if strings.Contains(gotURL, key) || strings.Contains(gotBody, key) || strings.Contains(gotURL, envDecoy) {
			t.Error("key leaked into URL or body")
		}
		if strings.Contains(gotBody, envDecoy) {
			t.Error("env decoy reached the request")
		}
		// No --api-key flag exists.
		code, _, errOut = runModelsCLI(append(probeCLIArgs(ts.URL+"/v1", "openai-compatible", "probe-model", "model_api_key", secretsDir, identityPath), "--api-key", "literal")...)
		if code != 2 || !strings.Contains(errOut, "model_config_invalid") || strings.Contains(errOut, "literal") {
			t.Errorf("--api-key exit=%d stderr=%q", code, errOut)
		}
	})

	t.Run("bad flags exit 2 without calls", func(t *testing.T) {
		var calls atomic.Int64
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
		}))
		defer ts.Close()
		base := probeCLIArgs(ts.URL+"/v1", "openai-compatible", "probe-model", "model_api_key", secretsDir, identityPath)
		cases := [][]string{
			{"probe"},
			{"probe", "--provider", "bogus", "--base-url", ts.URL + "/v1", "--model", "probe-model", "--key-name", "model_api_key", "--secrets-dir", secretsDir, "--age-identity-file", identityPath, "--context-tokens", "1", "--max-output-tokens", "1"},
			{"probe", "--provider", "openai-compatible", "--base-url", "http://example.com/v1", "--model", "probe-model", "--key-name", "model_api_key", "--secrets-dir", secretsDir, "--age-identity-file", identityPath, "--context-tokens", "1", "--max-output-tokens", "1"},
			{"probe", "--provider", "openai-compatible", "--base-url", ts.URL + "/v1", "--model", "probe-model", "--key-name", "model_api_key", "--secrets-dir", secretsDir, "--age-identity-file", identityPath, "--context-tokens", "0", "--max-output-tokens", "1"},
			{"probe", "--provider", "openai-compatible", "--base-url", ts.URL + "/v1", "--model", "probe-model", "--key-name", "model_api_key", "--secrets-dir", secretsDir, "--age-identity-file", identityPath, "--context-tokens", "1", "--max-output-tokens", "0"},
			append(append([]string{}, base[:len(base)-2]...), "--timeout", "0"),
			append(append([]string{}, base[:len(base)-2]...), "--timeout", "301"),
			append(append([]string{}, base[:len(base)-2]...), "--timeout", "abc"),
			append(append([]string{}, base...), "--out", ""),
			append(append([]string{}, base...), "extra"),
		}
		for i, args := range cases {
			code, out, errOut := runModelsCLI(args...)
			if code != 2 || out != "" || !strings.Contains(errOut, "model_config_invalid") {
				t.Errorf("case %d exit=%d stdout=%q stderr=%q", i, code, out, errOut)
			}
			if i == 0 && !strings.Contains(errOut, "usage: mc models probe") {
				t.Errorf("case 0 stderr missing usage: %q", errOut)
			}
		}
		if calls.Load() != 0 {
			t.Errorf("bad flags made %d calls", calls.Load())
		}
	})

	t.Run("missing secrets identity or key exits 2 without calls", func(t *testing.T) {
		var calls atomic.Int64
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
		}))
		defer ts.Close()
		// Missing secrets-dir flag.
		args := []string{"probe", "--provider", "openai-compatible", "--base-url", ts.URL + "/v1", "--model", "probe-model", "--key-name", "model_api_key", "--age-identity-file", identityPath, "--context-tokens", "1", "--max-output-tokens", "1"}
		code, out, errOut := runModelsCLI(args...)
		if code != 2 || out != "" || !strings.Contains(errOut, "model_config_invalid") {
			t.Errorf("missing secrets-dir exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		// Wrong identity.
		wrong := sopsagetest.NewIdentity(t)
		code, out, errOut = runModelsCLI(probeCLIArgs(ts.URL+"/v1", "openai-compatible", "probe-model", "model_api_key", secretsDir, wrong.Path)...)
		if code != 2 || out != "" || !strings.Contains(errOut, "model_key_unavailable") {
			t.Errorf("wrong identity exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		// Missing key name in bundle.
		otherDir, otherID := sealCLIWorkerKey(t, "other_key", []byte("other-placeholder-key"))
		code, out, errOut = runModelsCLI(probeCLIArgs(ts.URL+"/v1", "openai-compatible", "probe-model", "model_api_key", otherDir, otherID)...)
		if code != 2 || out != "" || !strings.Contains(errOut, "model_key_unavailable") {
			t.Errorf("missing key exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		for _, text := range []string{out, errOut} {
			if strings.Contains(text, key) || strings.Contains(text, envDecoy) || strings.Contains(text, "other-placeholder") {
				t.Error("setup error leaked a secret value")
			}
		}
		if calls.Load() != 0 {
			t.Errorf("setup failures made %d calls", calls.Load())
		}
	})

	t.Run("probe failures exit 1 stable codes and do not touch out file", func(t *testing.T) {
		outDir := t.TempDir()
		outPath := filepath.Join(outDir, "profile.json")
		const sentinel = "existing-profile-must-not-change"
		if err := os.WriteFile(outPath, []byte(sentinel), 0o644); err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name     string
			script   string
			wantCode string
			timeout  string
			outPath  string
		}{
			{"auth failure", `{"v":1,"default":{"kind":"http_error","status":401,"error_message":"placeholder provider body"}}`, "auth_failed", "2", outPath},
			{"refusal", `{"v":1,"default":{"kind":"refusal"}}`, "refusal", "2", outPath},
			{"broken output", `{"v":1,"default":{"kind":"ok","content":"not json"}}`, "invalid_output", "2", outPath},
			{"missing usage", `{"v":1,"default":{"kind":"ok","content":"{\"ok\":\"probe-v1\"}","omit_usage":true}}`, "usage_missing", "2", outPath},
			{"malformed response", `{"v":1,"default":{"kind":"invalid_json"}}`, "provider_fault", "2", outPath},
			{"response too large", `{"v":1,"default":{"kind":"oversized"}}`, "response_too_large", "2", outPath},
			{"timeout", `{"v":1,"default":{"kind":"timeout"}}`, "model_timeout", "1", outPath},
			{"out not created", `{"v":1,"default":{"kind":"http_error","status":403,"error_message":"placeholder"}}`, "auth_failed", "2", filepath.Join(outDir, "missing.json")},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, ts := startFakeForCLI(t, tc.script)
				allowCLIWorkerHost(t, secretsDir, identityPath, ts.URL)
				args := probeCLIArgs(ts.URL+"/v1", "openai-compatible", "probe-model", "model_api_key", secretsDir, identityPath, "--out", tc.outPath)
				// Replace timeout flag value.
				for i := 0; i+1 < len(args); i++ {
					if args[i] == "--timeout" {
						args[i+1] = tc.timeout
					}
				}
				start := time.Now()
				code, out, errOut := runModelsCLI(args...)
				if tc.timeout == "1" {
					if elapsed := time.Since(start); elapsed > 5*time.Second {
						t.Errorf("timeout probe took %v", elapsed)
					}
				}
				if code != 1 || out != "" || !strings.Contains(errOut, tc.wantCode) {
					t.Fatalf("exit=%d stdout=%q stderr=%q, want code %s", code, out, errOut, tc.wantCode)
				}
				for _, leak := range []string{key, envDecoy, "placeholder provider body", "placeholder"} {
					if strings.Contains(out, leak) || strings.Contains(errOut, leak) {
						t.Errorf("error output leaked %q: %q %q", leak, out, errOut)
					}
				}
				if tc.outPath == outPath {
					got, err := os.ReadFile(outPath)
					if err != nil || string(got) != sentinel {
						t.Errorf("out file changed on failure: %q err=%v", got, err)
					}
				} else if _, err := os.Stat(tc.outPath); !os.IsNotExist(err) {
					t.Errorf("out file created on failure: %v", err)
				}
				temps, _ := filepath.Glob(filepath.Join(outDir, ".model-profile-*"))
				if len(temps) != 0 {
					t.Errorf("leftover temp files: %v", temps)
				}
			})
		}
		// The earlier successful out file test replaces the sentinel atomically.
		_, tsOK := startFakeForCLI(t, `{"v":1,"default":{"kind":"ok","content":"{\"ok\":\"probe-v1\"}"}}`)
		allowCLIWorkerHost(t, secretsDir, identityPath, tsOK.URL)
		code, out, errOut := runModelsCLI(probeCLIArgs(tsOK.URL+"/v1", "openai-compatible", "probe-model", "model_api_key", secretsDir, identityPath, "--out", outPath)...)
		if code != 0 || out != "" || errOut != "" {
			t.Fatalf("success out exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		data, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) == sentinel {
			t.Error("out file was not replaced")
		}
		if _, err := models.DecodeProfile(data); err != nil {
			t.Errorf("out file profile invalid: %v", err)
		}
		if strings.Contains(string(data), key) || strings.Contains(string(data), envDecoy) {
			t.Error("out file leaked key")
		}
		temp, _ := filepath.Glob(filepath.Join(outDir, ".model-profile-*"))
		if len(temp) != 0 {
			t.Errorf("leftover temp files after success: %v", temp)
		}
	})
}

func TestS_90_2_ProbeCLIAndStoredProfile(t *testing.T) {
	const key = "probe-worker-key-MARKER-456"
	secretsDir, identityPath := sealCLIWorkerKey(t, "model_api_key", []byte(key))

	t.Run("models dispatch and usage exit codes", func(t *testing.T) {
		code, out, errOut := runModelsCLI()
		if code != 2 || out != "" || !strings.Contains(errOut, "usage: mc models probe") {
			t.Errorf("mc models exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		code, out, errOut = runModelsCLI("bogus")
		if code != 2 || out != "" || !strings.Contains(errOut, "unknown subcommand") {
			t.Errorf("mc models bogus exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		code, out, errOut = runModelsCLI("probe", "--help")
		if code != 0 || errOut != "" || !strings.Contains(out, "usage: mc models probe") {
			t.Errorf("mc models probe --help exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
	})

	t.Run("anthropic probe and strict profile shape", func(t *testing.T) {
		_, ts := startFakeForCLI(t, `{"v":1,"default":{"kind":"ok","content":"{\"ok\":\"probe-v1\"}","usage":{"prompt_tokens":3,"completion_tokens":1}}}`)
		allowCLIWorkerHost(t, secretsDir, identityPath, ts.URL)
		code, out, errOut := runModelsCLI(probeCLIArgs(ts.URL, "anthropic", "claude-test", "model_api_key", secretsDir, identityPath)...)
		if code != 0 || errOut != "" {
			t.Fatalf("anthropic probe exit=%d stderr=%q stdout=%q", code, errOut, out)
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(out), &raw); err != nil {
			t.Fatal(err)
		}
		keys := []string{"v", "provider", "model", "base_url", "context_tokens", "max_output_tokens", "capability"}
		if len(raw) != len(keys) {
			t.Errorf("profile top-level keys = %v", raw)
		}
		for _, k := range keys {
			if _, ok := raw[k]; !ok {
				t.Errorf("profile missing %q", k)
			}
		}
		profile, err := models.DecodeProfile([]byte(out))
		if err != nil {
			t.Fatalf("DecodeProfile: %v", err)
		}
		if profile.Provider != "anthropic" || profile.Capability.StructuredOutputTier != 1 ||
			profile.Capability.Refusals != "error" {
			t.Errorf("profile = %+v", profile)
		}
		if strings.Contains(out, key) {
			t.Error("profile output leaked key")
		}
	})

	t.Run("out write errors exit 2", func(t *testing.T) {
		_, ts := startFakeForCLI(t, `{"v":1,"default":{"kind":"ok","content":"{\"ok\":\"probe-v1\"}"}}`)
		allowCLIWorkerHost(t, secretsDir, identityPath, ts.URL)
		missingDir := filepath.Join(t.TempDir(), "does-not-exist", "profile.json")
		code, out, errOut := runModelsCLI(probeCLIArgs(ts.URL+"/v1", "openai-compatible", "probe-model", "model_api_key", secretsDir, identityPath, "--out", missingDir)...)
		if code != 2 || out != "" || !strings.Contains(errOut, "model_config_invalid") {
			t.Errorf("missing out dir exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
	})
}
