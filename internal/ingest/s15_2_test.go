package ingest_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ingest"
)

func signWebhook(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func postWebhook(t *testing.T, url, secret, event string, body []byte) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if event != "" {
		req.Header.Set("X-GitHub-Event", event)
	}
	req.Header.Set("X-GitHub-Delivery", "test-delivery")
	req.Header.Set("X-Hub-Signature-256", signWebhook(secret, body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func waitIdle(t *testing.T, r *ingest.Receiver) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := r.WaitIdle(ctx); err != nil {
		t.Fatalf("WaitIdle: %v", err)
	}
}

func TestS_15_2_ReceiverVerifiesAndRereads(t *testing.T) {
	const secret = "whsec_test_0123456789"
	var apiCalls atomic.Int64
	var env *testEnv
	wrap := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/pulls") {
				apiCalls.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	}
	env = newEnv(t, envOptions{wrap: wrap})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	env.appendPolicy(env.basePolicy())
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	featureSHA := env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"feature.txt": "one\n"}, "feature")

	// Configure ghfake's App webhook delivery to the receiver.
	hookReceived := make(chan struct{}, 1)
	receiver, err := ingest.NewReceiver(ingest.ReceiverOptions{
		Secret:  secret,
		Repos:   []string{"acme/app"},
		Service: env.svc,
	})
	if err != nil {
		t.Fatalf("NewReceiver: %v", err)
	}
	t.Cleanup(receiver.Close)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receiver.ServeHTTP(w, r)
		select {
		case hookReceived <- struct{}{}:
		default:
		}
	}))
	t.Cleanup(server.Close)

	env.fake.UpdateAppHookConfig(t, env.ghApp, server.URL, secret)

	// A real ghfake App delivery signed by ghfake's HMAC triggers ingest.
	pr := env.createPR("alice", "real delivery", "body", "feature", "main")
	if err := env.fake.Fake.FlushWebhooks(ctx); err != nil {
		t.Fatalf("FlushWebhooks: %v", err)
	}
	waitIdle(t, receiver)
	select {
	case <-hookReceived:
	default:
		t.Fatal("receiver was not called by ghfake delivery")
	}
	deliveries := env.fake.Fake.Deliveries()
	foundSigned := false
	for _, d := range deliveries {
		if d.Event == "pull_request" && d.Status == "delivered" && strings.HasPrefix(d.Headers["X-Hub-Signature-256"], "sha256=") {
			foundSigned = true
		}
	}
	if !foundSigned {
		t.Fatalf("no signed delivered pull_request webhook: %+v", deliveries)
	}
	snap := env.latestSnapshot(int64(pr.GetNumber()))
	if snap.Head != featureSHA {
		t.Fatalf("snapshot head = %s, want %s", snap.Head, featureSHA)
	}

	// A correctly signed but lying payload triggers a re-read; API truth wins.
	newHead := env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"truth.txt": "api\n"}, "move")
	lying := map[string]any{
		"action": "synchronize",
		"number": 1,
		"pull_request": map[string]any{
			"number": pr.GetNumber(),
			"title":  "lying title complete: true",
			"head":   map[string]any{"sha": strings.Repeat("a", 40)},
			"base":   map[string]any{"sha": strings.Repeat("b", 40)},
		},
		"repository": map[string]any{
			"name":  "App",
			"owner": map[string]any{"login": "AcMe"},
		},
		"files": []any{map[string]any{"filename": ".github/workflows/evil.yml"}},
	}
	lyingBody, _ := json.Marshal(lying)
	if status := postWebhook(t, server.URL, secret, "pull_request", lyingBody); status != http.StatusAccepted {
		t.Fatalf("lying signed delivery status = %d, want 202", status)
	}
	waitIdle(t, receiver)
	snap = env.latestSnapshot(int64(pr.GetNumber()))
	if snap.Head != newHead {
		t.Errorf("snapshot after lying payload head = %s, want API head %s", snap.Head, newHead)
	}
	hasTruth := false
	for _, e := range snap.Entries {
		if e.Path == "truth.txt" {
			hasTruth = true
		}
		if strings.Contains(e.Path, "evil.yml") {
			t.Error("lying payload file path reached snapshot")
		}
	}
	if !hasTruth {
		t.Errorf("snapshot did not reflect API truth entries: %+v", snap.Entries)
	}
	if strings.Contains(snap.Repo, "App") || snap.Repo != "app" {
		t.Errorf("snapshot repo = %q, want canonical app", snap.Repo)
	}

	// Bad signatures: 401, no event, no API call.
	validBody := []byte(`{"action":"opened","number":1,"pull_request":{"number":1},"repository":{"name":"app","owner":{"login":"acme"}}}`)
	badCases := []struct {
		name    string
		prepare func(req *http.Request, body []byte) []byte
	}{
		{"bad signature", func(req *http.Request, body []byte) []byte {
			req.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("0", 64))
			return body
		}},
		{"missing header", func(req *http.Request, body []byte) []byte {
			req.Header.Del("X-Hub-Signature-256")
			return body
		}},
		{"duplicated header", func(req *http.Request, body []byte) []byte {
			req.Header.Add("X-Hub-Signature-256", signWebhook(secret, body))
			return body
		}},
		{"sha1 only", func(req *http.Request, body []byte) []byte {
			req.Header.Del("X-Hub-Signature-256")
			req.Header.Set("X-Hub-Signature", "sha1=deadbeef")
			return body
		}},
		{"short hex", func(req *http.Request, body []byte) []byte {
			req.Header.Set("X-Hub-Signature-256", "sha256=abcd")
			return body
		}},
		{"wrong secret", func(req *http.Request, body []byte) []byte {
			req.Header.Set("X-Hub-Signature-256", signWebhook("other secret", body))
			return body
		}},
		{"tampered body", func(req *http.Request, body []byte) []byte {
			req.Header.Set("X-Hub-Signature-256", signWebhook(secret, body))
			return append(append([]byte(nil), body...), ' ')
		}},
	}
	beforeEvents := env.eventCount()
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			apiCalls.Store(0)
			body := validBody
			req, err := http.NewRequest(http.MethodPost, server.URL, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-GitHub-Event", "pull_request")
			req.Header.Set("X-GitHub-Delivery", "bad")
			req.Header.Set("X-Hub-Signature-256", signWebhook(secret, body))
			body = tc.prepare(req, body)
			if tc.name == "tampered body" {
				req.Body = io.NopCloser(bytes.NewReader(body))
				req.ContentLength = int64(len(body))
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
			waitIdle(t, receiver)
			if apiCalls.Load() != 0 {
				t.Errorf("bad signature reached GitHub API %d times", apiCalls.Load())
			}
			if got := env.eventCount(); got != beforeEvents {
				t.Errorf("bad signature appended events: %d -> %d", beforeEvents, got)
			}
		})
	}

	// Method, media type, body size, missing headers, ungated repo.
	getResp, err := http.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET status = %d, want 405", getResp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPost, server.URL, bytes.NewReader(validBody))
	req.Header.Set("Content-Type", "text/plain")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain status = %d, want 415", resp.StatusCode)
	}
	big := bytes.Repeat([]byte("a"), (1<<20)+10)
	req, _ = http.NewRequest(http.MethodPost, server.URL, bytes.NewReader(big))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Hub-Signature-256", signWebhook(secret, big))
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized status = %d, want 413", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, server.URL, bytes.NewReader(validBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Delivery", "d")
	req.Header.Set("X-Hub-Signature-256", signWebhook(secret, validBody))
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("missing event header status = %d, want 400", resp.StatusCode)
	}
	apiCalls.Store(0)
	ungated := []byte(`{"number":1,"pull_request":{"number":1},"repository":{"name":"other","owner":{"login":"acme"}}}`)
	if status := postWebhook(t, server.URL, secret, "pull_request", ungated); status != http.StatusAccepted {
		t.Errorf("ungated repo status = %d, want 202", status)
	}
	waitIdle(t, receiver)
	if apiCalls.Load() != 0 {
		t.Errorf("ungated delivery reached API")
	}
	if _, err := ingest.NewReceiver(ingest.ReceiverOptions{Repos: []string{"acme/app"}, Service: env.svc}); err == nil {
		t.Error("NewReceiver accepted an empty secret")
	}

	// A replay causes a re-read only: no new events, API read occurs.
	apiCalls.Store(0)
	beforeEvents = env.eventCount()
	replay := []byte(`{"action":"synchronize","number":1,"pull_request":{"number":1},"repository":{"name":"app","owner":{"login":"acme"}}}`)
	if status := postWebhook(t, server.URL, secret, "pull_request", replay); status != http.StatusAccepted {
		t.Fatalf("replay status = %d", status)
	}
	waitIdle(t, receiver)
	afterReplay := apiCalls.Load()
	if afterReplay == 0 {
		t.Error("replay did not re-read the PR from the API")
	}
	if got := env.eventCount(); got != beforeEvents {
		t.Errorf("replay appended events: %d -> %d", beforeEvents, got)
	}
}
