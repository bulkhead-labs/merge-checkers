package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

func TestS_90_4_WorkerSecretsOnlyWorker(t *testing.T) {
	t.Run("partial settings fail start without connecting", func(t *testing.T) {
		t.Setenv(settings.EnvDatabaseURL, "postgres://unused")
		t.Setenv(settings.EnvSecretsDir, filepath.Join(t.TempDir(), "secrets"))
		t.Setenv(settings.EnvAgeIdentityFile, "")
		var out, errOut bytes.Buffer
		if code := runWorker(nil, &out, &errOut); code != 1 {
			t.Errorf("partial secrets exit = %d, want 1", code)
		}
		if !strings.Contains(errOut.String(), "must be set together") {
			t.Errorf("partial secrets stderr = %q", errOut.String())
		}
		t.Setenv(settings.EnvSecretsDir, "")
		t.Setenv(settings.EnvAgeIdentityFile, filepath.Join(t.TempDir(), "age.key"))
		errOut.Reset()
		if code := runWorker(nil, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "must be set together") {
			t.Errorf("other partial secrets exit=%d stderr=%q", code, errOut.String())
		}
	})

	t.Run("worker SOPS key source uses sealed bundle ignores env and never leaks", func(t *testing.T) {
		const marker = "worker-sops-key-MARKER-42"
		const decoy = "env-decoy-key-MUST-BE-IGNORED"
		t.Setenv("OPENAI_API_KEY", decoy)
		sc, err := fakemodel.ParseScript([]byte(`{"v":1,"default":{"kind":"ok","verdict":"deny","findings":[]}}`))
		if err != nil {
			t.Fatal(err)
		}
		fsrv, err := fakemodel.NewServer(sc)
		if err != nil {
			t.Fatal(err)
		}
		hs := newLoopbackServer(t, fsrv.Handler())
		hostEntry, err := models.HostEntryForURL(hs.URL)
		if err != nil {
			t.Fatalf("HostEntryForURL: %v", err)
		}
		id := sopsagetest.NewIdentity(t)
		dir := filepath.Join(t.TempDir(), "secrets")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		sopsagetest.Seal(t, dir, secrets.Worker, secrets.WorkerModelAPIKey, []byte(marker), id)
		sopsagetest.Seal(t, dir, secrets.Worker, secrets.WorkerModelAPIKeyHosts, []byte(hostEntry), id)
		src, err := workerKeySource(settings.Settings{SecretsDir: dir, AgeIdentityFile: id.Path})
		if err != nil {
			t.Fatalf("workerKeySource: %v", err)
		}
		defer src.Destroy()
		sec, err := src.Key(secrets.WorkerModelAPIKey, hs.URL+"/v1")
		if err != nil || sec.IsEmpty() {
			t.Fatalf("Key: %v", err)
		}
		if strings.Contains(sec.String(), marker) || strings.Contains(sec.GoString(), marker) {
			t.Error("secret formatting leaked key")
		}
		sec.Clear()
		if _, err := src.Key(secrets.WorkerModelAPIKey, "https://attacker.invalid/v1"); err == nil {
			t.Error("key released to an unlisted host")
		} else if me, ok := models.AsError(err); !ok || me.Code != models.CodeModelHostNotAllowed {
			t.Errorf("wrong host error = %v, want model_host_not_allowed", err)
		}
		if _, err := src.Key("missing_key", hs.URL+"/v1"); err == nil {
			t.Error("missing worker key returned success")
		}

		adapter, err := models.NewOpenAIAdapter(hs.URL+"/v1", secrets.WorkerModelAPIKey, src, models.AdapterOptions{DisableRetry: true})
		if err != nil {
			t.Fatalf("NewOpenAIAdapter: %v", err)
		}
		defer adapter.Close()
		resp, err := adapter.Complete(context.Background(), models.Request{
			Model: "fake-model", Prompt: `{"pr":{"title":"x"}}`, System: "sys",
			MaxOutputTokens: 32, StructuredOutputTier: 1, JSONSchema: llmcheck.VerdictSchema, SchemaName: "verdict",
		})
		if err != nil || resp.Kind != models.KindOK {
			t.Fatalf("Complete = %+v, %v", resp, err)
		}
		reqs := fsrv.Requests()
		if len(reqs) != 1 || !reqs[0].AuthorizationPresent {
			t.Fatalf("requests = %+v", reqs)
		}
		if reqs[0].Headers.Get("Authorization") != "[redacted]" || strings.Contains(reqs[0].Headers.Get("Authorization"), marker) {
			t.Error("request header not redacted or leaked key")
		}
	})

	t.Run("missing key source yields model_key_unavailable and no call", func(t *testing.T) {
		src, err := workerKeySource(settings.Settings{})
		if err != nil {
			t.Fatal(err)
		}
		defer src.Destroy()
		sc, _ := fakemodel.ParseScript([]byte(`{"v":1,"default":{"kind":"ok","verdict":"pass"}}`))
		fsrv, _ := fakemodel.NewServer(sc)
		hs := newLoopbackServer(t, fsrv.Handler())
		adapter, err := models.NewOpenAIAdapter(hs.URL+"/v1", secrets.WorkerModelAPIKey, src, models.AdapterOptions{DisableRetry: true})
		if err != nil {
			t.Fatalf("NewOpenAIAdapter: %v", err)
		}
		defer adapter.Close()
		_, err = adapter.Complete(context.Background(), models.Request{
			Model: "fake-model", Prompt: "x", MaxOutputTokens: 32, StructuredOutputTier: 1,
			JSONSchema: llmcheck.VerdictSchema, SchemaName: "verdict",
		})
		me, ok := models.AsError(err)
		if !ok || me.Code != models.CodeModelKeyUnavailable {
			t.Fatalf("Complete error = %v, want model_key_unavailable", err)
		}
		if fsrv.RequestCount() != 0 {
			t.Errorf("model called with missing key source: %d requests", fsrv.RequestCount())
		}
	})

	t.Run("bad identity or encrypted bundle fails start safely", func(t *testing.T) {
		id := sopsagetest.NewIdentity(t)
		dir := filepath.Join(t.TempDir(), "secrets")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		sopsagetest.Seal(t, dir, secrets.Worker, secrets.WorkerModelAPIKey, []byte("some-key"), id)
		other := sopsagetest.NewIdentity(t)
		if _, err := workerKeySource(settings.Settings{SecretsDir: dir, AgeIdentityFile: other.Path}); err == nil {
			t.Error("wrong identity loaded worker secrets")
		} else if strings.Contains(err.Error(), "some-key") {
			t.Error("error leaked key material")
		}
	})
}

func newLoopbackServer(t *testing.T, h http.Handler) *loopbackServer {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return &loopbackServer{URL: s.URL}
}

type loopbackServer struct{ URL string }

func TestS_90_3_MCDevFakeModelStack(t *testing.T) {
	t.Run("worker stack provisions model and sealed worker secret", func(t *testing.T) {
		stack := devstacktest.StartStack(t, devstacktest.Options{Roles: []string{"worker"}})
		sf := stack.File()
		if sf.Model == nil || sf.Model.URL == "" {
			t.Fatalf("stack.json model missing: %+v", sf)
		}
		u, err := url.Parse(sf.Model.URL)
		if err != nil || u.Hostname() != "127.0.0.1" {
			t.Fatalf("model url = %q: %v", sf.Model.URL, err)
		}
		// Default dev script returns a valid deny verdict.
		content := postFakeModel(t, sf.Model.URL, "Bearer anything")
		if !strings.Contains(content, `"verdict":"deny"`) {
			t.Errorf("default fake model content = %q, want valid deny", content)
		}

		keyPath := filepath.Join(sf.StackDir, "keys", "worker.agekey")
		sopsPath := filepath.Join(sf.StackDir, "secrets", "worker.sops.yaml")
		if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("worker age key = %v, %v; want 0600", info, err)
		}
		raw, err := os.ReadFile(sopsPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(raw, []byte("ENC[AES256_GCM")) || !bytes.Contains(raw, []byte("BEGIN AGE ENCRYPTED FILE")) {
			t.Error("worker SOPS file is not sealed")
		}
		ids, err := secrets.LoadIdentityFile(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := sopsage.Load(filepath.Join(sf.StackDir, "secrets"), secrets.Worker, ids)
		if err != nil {
			t.Fatal(err)
		}
		defer bundle.Destroy()
		key, err := bundle.Bytes(secrets.WorkerModelAPIKey)
		if err != nil || len(key) < 16 {
			t.Fatalf("worker model key: %v len=%d", err, len(key))
		}
		defer clear(key)
		marker := string(key)
		if bytes.Contains(raw, key) {
			t.Error("sealed worker SOPS contains plaintext key")
		}
		hostsRaw, err := bundle.Bytes(secrets.WorkerModelAPIKeyHosts)
		if err != nil {
			t.Fatalf("worker model key host binding: %v", err)
		}
		defer clear(hostsRaw)
		wantHosts, err := models.HostEntryForURL(sf.Model.URL)
		if err != nil {
			t.Fatalf("HostEntryForURL(model): %v", err)
		}
		if string(hostsRaw) != wantHosts {
			t.Errorf("model key hosts = %q, want %q", hostsRaw, wantHosts)
		}

		records := s14RolePIDs(t, sf.StackDir)
		if _, ok := records["model"]; !ok {
			t.Errorf("missing model pidfile: %v", records)
		}
		workerPID, ok := records["worker"]
		if !ok {
			t.Fatalf("missing worker pidfile: %v", records)
		}
		envData, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(workerPID), "environ"))
		if err != nil {
			t.Fatal(err)
		}
		text := string(envData)
		for _, want := range []string{
			"MC_SECRETS_DIR=" + filepath.Join(sf.StackDir, "secrets"),
			"MC_AGE_IDENTITY_FILE=" + keyPath,
		} {
			if !strings.Contains(text, want) {
				t.Errorf("worker env missing %s", want)
			}
		}
		if strings.Contains(text, marker) || strings.Contains(text, "signer.agekey") || strings.Contains(text, "app.agekey") {
			t.Error("worker env leaked key or another role's identity")
		}
		if findings := secrets.ScanEnv(strings.Split(strings.TrimSuffix(text, "\x00"), "\x00")); len(findings) != 0 {
			t.Errorf("worker env secret markers: %v", findings)
		}
		argv, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(workerPID), "cmdline"))
		if strings.Contains(string(argv), marker) {
			t.Error("worker argv contains model key")
		}
		for _, pid := range records {
			a, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
			e, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "environ"))
			if strings.Contains(string(a), marker) || strings.Contains(string(e), marker) {
				t.Errorf("child %d argv/env contains model key", pid)
			}
		}
		// No key in stack.json, logs, or model/worker process files.
		for _, path := range []string{filepath.Join(sf.StackDir, "stack.json")} {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, key) {
				t.Errorf("%s contains model key", path)
			}
		}
		logsDir := filepath.Join(sf.StackDir, "logs")
		entries, _ := os.ReadDir(logsDir)
		for _, ent := range entries {
			data, _ := os.ReadFile(filepath.Join(logsDir, ent.Name()))
			if bytes.Contains(data, key) {
				t.Errorf("log %s contains model key", ent.Name())
			}
		}
		// The signed secret stays out of stack.json model URL and roles.
		if len(sf.Roles) != 1 || sf.Roles[0] != "worker" {
			t.Errorf("stack roles = %v", sf.Roles)
		}
		// stop --remove cleans the worker age key and sealed secret.
		stack.Stop()
		for _, path := range []string{keyPath, sopsPath} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("%s remains after stop --remove (err=%v)", path, err)
			}
		}
	})

	t.Run("model script file option and roles none", func(t *testing.T) {
		scriptPath := filepath.Join(t.TempDir(), "script.json")
		if err := os.WriteFile(scriptPath, []byte(`{"v":1,"default":{"kind":"ok","verdict":"pass","findings":[]}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		stack := devstacktest.StartStack(t, devstacktest.Options{Roles: []string{"worker"}, ModelScript: scriptPath})
		sf := stack.File()
		if sf.Model == nil || sf.Model.URL == "" {
			t.Fatal("scripted stack missing model url")
		}
		if content := postFakeModel(t, sf.Model.URL, "Bearer placeholder"); !strings.Contains(content, `"verdict":"pass"`) {
			t.Errorf("scripted fake model content = %q, want pass", content)
		}
		none := devstacktest.StartStack(t, devstacktest.Options{Roles: []string{}})
		nsf := none.File()
		if nsf.Model != nil {
			t.Errorf("--roles none wrote model service: %+v", nsf.Model)
		}
		if len(nsf.Roles) != 0 {
			t.Errorf("--roles none roles = %v", nsf.Roles)
		}
		if _, err := os.Stat(filepath.Join(nsf.StackDir, "run", "model.pid")); !os.IsNotExist(err) {
			t.Error("--roles none started a model child")
		}
	})
}

func postFakeModel(t *testing.T, baseURL, auth string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"model":      "fake-model",
		"max_tokens": 64,
		"messages":   []map[string]string{{"role": "user", "content": "hello"}},
	})
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", auth)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("fake model request: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fake model status %d body %s", resp.StatusCode, raw)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		t.Fatalf("fake model response: %v %s", err, raw)
	}
	return out.Choices[0].Message.Content
}
