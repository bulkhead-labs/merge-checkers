package github_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

func s130TestPrivatePEM(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func TestS_130_ManifestExactShapeAndOrigin(t *testing.T) {
	m, err := gh.BuildManifest("acme", "https://gate.example.com", "http://127.0.0.1:4567/manifest/callback")
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	if m.Name != gh.ManifestName {
		t.Errorf("name = %q", m.Name)
	}
	if m.URL != "https://gate.example.com" {
		t.Errorf("url = %q, want https://gate.example.com", m.URL)
	}
	if m.HookAttributes.URL != "https://gate.example.com/webhooks/github" || !m.HookAttributes.Active {
		t.Errorf("hook = %+v", m.HookAttributes)
	}
	if m.RedirectURL != "http://127.0.0.1:4567/manifest/callback" {
		t.Errorf("redirect_url = %q", m.RedirectURL)
	}
	if len(m.CallbackURLs) != 1 || m.CallbackURLs[0] != "https://gate.example.com/enroll/github/callback" {
		t.Errorf("callback_urls = %v", m.CallbackURLs)
	}
	if m.Public || m.RequestOAuthOnInstall {
		t.Errorf("public=%v request_oauth_on_install=%v", m.Public, m.RequestOAuthOnInstall)
	}
	wantPerms := map[string]string{
		"checks": "write", "pull_requests": "write", "contents": "read",
		"members": "read", "administration": "read", "organization_administration": "read",
		"organization_rulesets": "read",
	}
	if len(m.DefaultPermissions) != len(wantPerms) {
		t.Fatalf("permissions = %v", m.DefaultPermissions)
	}
	for k, v := range wantPerms {
		if m.DefaultPermissions[k] != v {
			t.Errorf("permission %s = %q, want %q", k, m.DefaultPermissions[k], v)
		}
	}
	wantEvents := []string{"push", "pull_request", "pull_request_review", "check_run", "repository_ruleset"}
	if fmt.Sprint(m.DefaultEvents) != fmt.Sprint(wantEvents) {
		t.Errorf("events = %v, want %v", m.DefaultEvents, wantEvents)
	}
	// JSON carries no extra keys and exact booleans.
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"name", "url", "hook_attributes", "redirect_url", "callback_urls", "public", "request_oauth_on_install", "default_permissions", "default_events"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("manifest JSON missing %s", key)
		}
	}
	if len(raw) != 9 {
		t.Errorf("manifest JSON has extra fields: %s", data)
	}

	// Every deviation from the product shape is refused.
	cases := []struct {
		name string
		mut  func(*gh.Manifest)
	}{
		{"public", func(x *gh.Manifest) { x.Public = true }},
		{"oauth-on-install", func(x *gh.Manifest) { x.RequestOAuthOnInstall = true }},
		{"extra-permission", func(x *gh.Manifest) { x.DefaultPermissions["merge_queues"] = "read" }},
		{"wrong-permission-level", func(x *gh.Manifest) { x.DefaultPermissions["checks"] = "read" }},
		{"missing-permission", func(x *gh.Manifest) { delete(x.DefaultPermissions, "members") }},
		{"extra-event", func(x *gh.Manifest) { x.DefaultEvents = append(x.DefaultEvents, "merge_group") }},
		{"missing-event", func(x *gh.Manifest) { x.DefaultEvents = x.DefaultEvents[:4] }},
		{"duplicate-event", func(x *gh.Manifest) { x.DefaultEvents[1] = "push" }},
		{"inactive-hook", func(x *gh.Manifest) { x.HookAttributes.Active = false }},
		{"bad-hook-path", func(x *gh.Manifest) { x.HookAttributes.URL = "https://gate.example.com/other" }},
		{"two-callbacks", func(x *gh.Manifest) {
			x.CallbackURLs = append(x.CallbackURLs, "https://other.example.com/enroll/github/callback")
		}},
		{"bad-callback", func(x *gh.Manifest) { x.CallbackURLs[0] = "http://other.example.com/enroll/github/callback" }},
		{"non-loopback-redirect", func(x *gh.Manifest) { x.RedirectURL = "http://example.com/manifest/callback" }},
		{"https-redirect", func(x *gh.Manifest) { x.RedirectURL = "https://127.0.0.1:4567/manifest/callback" }},
		{"empty-name", func(x *gh.Manifest) { x.Name = "" }},
		{"missing-url", func(x *gh.Manifest) { x.URL = "" }},
		{"bad-url", func(x *gh.Manifest) { x.URL = "ftp://gate.example.com" }},
		{"url-other-host", func(x *gh.Manifest) { x.URL = "https://other.example.com" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := m
			bad.DefaultPermissions = gh.GateAppPermissions()
			bad.DefaultEvents = gh.GateAppEvents()
			bad.CallbackURLs = append([]string(nil), m.CallbackURLs...)
			tc.mut(&bad)
			if err := gh.ValidateManifest(bad); err == nil {
				t.Errorf("ValidateManifest accepted %+v", bad)
			}
		})
	}
	if _, err := gh.BuildManifest("bad/org", "https://gate.example.com", "http://127.0.0.1:1/manifest/callback"); err == nil {
		t.Error("BuildManifest accepted an invalid org")
	}
	if _, err := gh.BuildManifest("acme", "https://gate.example.com/", "http://127.0.0.1:1/manifest/callback"); err == nil {
		t.Error("BuildManifest accepted a non-canonical origin")
	}

	// Origin validation: loopback GitHub (ghfake) vs real GitHub.
	loopAPI := "http://127.0.0.1:4321/api/v3/"
	loopWeb := "http://127.0.0.1:4321"
	realAPI := "https://api.github.com"
	realWeb := "https://github.com"
	originCases := []struct {
		name, origin, api, web string
		ok                     bool
	}{
		{"real-https", "https://gate.example.com", realAPI, realWeb, true},
		{"real-http", "http://gate.example.com", realAPI, realWeb, false},
		{"real-loopback", "https://localhost", realAPI, realWeb, false},
		{"real-loopback-ip", "https://127.0.0.1:8443", realAPI, realWeb, false},
		{"real-loopback-suffix", "https://app.localhost", realAPI, realWeb, false},
		{"loopback-http", "http://127.0.0.1:8080", loopAPI, loopWeb, true},
		{"loopback-localhost", "http://localhost:8080", loopAPI, loopWeb, true},
		{"loopback-https", "https://127.0.0.1:8443", loopAPI, loopWeb, true},
		{"loopback-nonloopback-origin", "http://gate.example.com", loopAPI, loopWeb, false},
		{"loopback-https-nonloopback-origin", "https://gate.example.com", loopAPI, loopWeb, false},
		{"mixed-endpoints", "http://gate.example.com", loopAPI, realWeb, false},
		{"mixed-endpoints-https", "https://gate.example.com", loopAPI, realWeb, true},
		{"origin-userinfo", "https://user@gate.example.com", realAPI, realWeb, false},
		{"origin-path", "https://gate.example.com/", realAPI, realWeb, false},
		{"origin-query", "https://gate.example.com?x=1", realAPI, realWeb, false},
		{"origin-uppercase", "https://Gate.example.com", realAPI, realWeb, false},
		{"origin-http-nonloopback", "http://gate.example.com", loopAPI, realWeb, false},
		{"origin-loopback-bad-api", "http://127.0.0.1:8080", "not-a-url", loopWeb, false},
		{"origin-loopback-bad-web", "http://127.0.0.1:8080", loopAPI, "ftp://x", false},
		{"origin-empty", "", realAPI, realWeb, false},
	}
	for _, tc := range originCases {
		t.Run("origin/"+tc.name, func(t *testing.T) {
			err := gh.ValidateGateOrigin(tc.origin, tc.api, tc.web)
			if tc.ok && err != nil {
				t.Errorf("ValidateGateOrigin rejected valid origin: %v", err)
			}
			if !tc.ok && err == nil {
				t.Errorf("ValidateGateOrigin accepted %q api=%q web=%q", tc.origin, tc.api, tc.web)
			}
		})
	}
}

func TestS_130_ConvertAppManifestStrictAndRedacted(t *testing.T) {
	pemBytes := s130TestPrivatePEM(t)
	validResponse := func() map[string]any {
		return map[string]any{
			"id": 4242, "slug": "merge-checkers", "name": "Merge Checkers",
			"html_url":       "http://127.0.0.1/apps/merge-checkers",
			"client_id":      "Iv1.clientid",
			"client_secret":  "super-secret-client-value",
			"webhook_secret": "super-secret-webhook-value",
			"pem":            string(pemBytes),
			"permissions": map[string]string{
				"checks": "write", "pull_requests": "write", "contents": "read",
				"members": "read", "administration": "read", "organization_administration": "read",
				"organization_rulesets": "read",
			},
			"events":  []string{"push", "pull_request", "pull_request_review", "check_run", "repository_ruleset"},
			"node_id": "A_1", "owner": map[string]any{"login": "ghfake"}, "created_at": "2026-12-23T00:00:00Z",
		}
	}
	var gotAuth, gotPath, gotAccept, gotUA, gotVersion string
	var responseFunc atomic.Value
	responseFunc.Store(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotAccept = r.Header.Get("Accept")
		gotUA = r.Header.Get("User-Agent")
		gotVersion = r.Header.Get("X-GitHub-Api-Version")
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(validResponse())
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		responseFunc.Load().(func(http.ResponseWriter, *http.Request))(w, r)
	}))
	defer srv.Close()
	client, err := gh.New(srv.URL+"/api/v3/", nil)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := client.ConvertAppManifest(context.Background(), "code_ABC-123")
	if err != nil {
		t.Fatalf("ConvertAppManifest: %v", err)
	}
	if gotAuth != "" {
		t.Errorf("conversion sent Authorization %q", gotAuth)
	}
	if gotPath != "/api/v3/app-manifests/code_ABC-123/conversions" {
		t.Errorf("path = %q", gotPath)
	}
	if gotAccept != "application/vnd.github+json" || gotUA != "merge-checkers" || gotVersion != "2022-11-28" {
		t.Errorf("headers: accept=%q ua=%q version=%q", gotAccept, gotUA, gotVersion)
	}
	if conv.ID != 4242 || conv.Slug != "merge-checkers" || conv.ClientID != "Iv1.clientid" || conv.Name != "Merge Checkers" {
		t.Errorf("conversion fields = %+v", conv)
	}
	if string(conv.ClientSecret.Bytes()) != "super-secret-client-value" || string(conv.WebhookSecret.Bytes()) != "super-secret-webhook-value" {
		t.Error("secret values did not decode")
	}
	if string(conv.PEM.Bytes()) != string(pemBytes) {
		t.Error("PEM did not decode")
	}
	if len(conv.Permissions) != 7 || conv.Permissions["checks"] != "write" || len(conv.Events) != 5 {
		t.Errorf("permissions/events = %v %v", conv.Permissions, conv.Events)
	}

	// Every formatting and serialization path stays redacted.
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	logger.Info("conv", "client_secret", conv.ClientSecret, "webhook_secret", conv.WebhookSecret, "pem", conv.PEM, "conv", conv)
	jsonBytes, _ := json.Marshal(conv)
	textBytes, _ := conv.ClientSecret.MarshalText()
	for _, rendered := range []string{
		fmt.Sprintf("%v", conv),
		fmt.Sprintf("%+v", conv),
		fmt.Sprintf("%#v", conv),
		fmt.Sprintf("%s", conv),
		fmt.Sprintf("%v %+v %#v %s %q %x", conv.ClientSecret, conv.ClientSecret, conv.ClientSecret, conv.WebhookSecret, conv.WebhookSecret, conv.PEM),
		conv.ClientSecret.String(), conv.PEM.GoString(),
		string(jsonBytes), string(textBytes), logBuf.String(),
	} {
		for _, secret := range []string{"super-secret-client-value", "super-secret-webhook-value", "BEGIN RSA PRIVATE KEY"} {
			if strings.Contains(rendered, secret) {
				t.Errorf("redaction leaked %q in %q", secret, rendered)
			}
		}
	}
	if !strings.Contains(logBuf.String(), "redacted") || !strings.Contains(string(jsonBytes), "[redacted]") || !strings.Contains(fmt.Sprintf("%+v", conv), "secrets=[redacted]") {
		t.Errorf("redaction marker missing: log=%s json=%s struct=%+v", logBuf.String(), jsonBytes, conv)
	}
	// Clear zeroes the secret buffers.
	conv.Clear()
	if conv.ClientSecret.Len() != 0 || conv.WebhookSecret.Len() != 0 || conv.PEM.Len() != 0 {
		t.Error("Clear did not drop secret buffers")
	}

	// Strict validation rejects malformed conversion responses before use and
	// never echoes the code or secret values in the error.
	badCases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"zero-id", func(m map[string]any) { m["id"] = 0 }},
		{"bad-slug", func(m map[string]any) { m["slug"] = "Bad Slug" }},
		{"empty-name", func(m map[string]any) { m["name"] = "" }},
		{"bad-client-id", func(m map[string]any) { m["client_id"] = "has space" }},
		{"empty-client-secret", func(m map[string]any) { m["client_secret"] = "" }},
		{"null-webhook-secret", func(m map[string]any) { m["webhook_secret"] = nil }},
		{"bad-pem", func(m map[string]any) {
			m["pem"] = "-----BEGIN RSA PRIVATE KEY-----\nnot-a-key\n-----END RSA PRIVATE KEY-----\n"
		}},
		{"tiny-pem", func(m map[string]any) {
			key, _ := rsa.GenerateKey(rand.Reader, 1024)
			m["pem"] = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
		}},
		{"missing-permission", func(m map[string]any) {
			p := m["permissions"].(map[string]string)
			delete(p, "members")
		}},
		{"wrong-permission-level", func(m map[string]any) {
			p := m["permissions"].(map[string]string)
			p["checks"] = "read"
		}},
		{"extra-permission", func(m map[string]any) {
			p := m["permissions"].(map[string]string)
			p["merge_queues"] = "read"
		}},
		{"bad-metadata-permission", func(m map[string]any) {
			p := m["permissions"].(map[string]string)
			p["metadata"] = "write"
		}},
		{"extra-event", func(m map[string]any) { m["events"] = append(m["events"].([]string), "merge_group") }},
		{"missing-event", func(m map[string]any) { m["events"] = m["events"].([]string)[:4] }},
		{"duplicate-event", func(m map[string]any) {
			ev := append([]string(nil), m["events"].([]string)...)
			ev[1] = "push"
			m["events"] = ev
		}},
		{"wrong-type", func(m map[string]any) { m["id"] = "4242" }},
	}
	for _, tc := range badCases {
		t.Run("bad/"+tc.name, func(t *testing.T) {
			body := validResponse()
			tc.mutate(body)
			responseFunc.Store(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(body)
			})
			_, err := client.ConvertAppManifest(context.Background(), "code_ABC-123")
			if err == nil {
				t.Fatal("ConvertAppManifest accepted invalid response")
			}
			for _, secret := range []string{"super-secret-client-value", "super-secret-webhook-value", "BEGIN RSA PRIVATE KEY", "code_ABC-123"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error leaked %q: %v", secret, err)
				}
			}
		})
	}

	// Metadata read (GitHub's implicit permission) is allowed.
	t.Run("metadata-implicit", func(t *testing.T) {
		body := validResponse()
		body["permissions"].(map[string]string)["metadata"] = "read"
		responseFunc.Store(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(body)
		})
		if _, err := client.ConvertAppManifest(context.Background(), "code_ABC-123"); err != nil {
			t.Fatalf("metadata:read refused: %v", err)
		}
	})

	// Status errors, redirects, oversized bodies and bad codes fail closed
	// with sanitized errors.
	responseFunc.Store(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(w, `{"message":"super-secret-client-value"}`)
	})
	if _, err := client.ConvertAppManifest(context.Background(), "code_ABC-123"); err == nil || strings.Contains(err.Error(), "super-secret") || gh.StatusOf(err) != http.StatusUnprocessableEntity {
		t.Errorf("422 error = %v", err)
	}
	responseFunc.Store(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", http.StatusFound)
	})
	if _, err := client.ConvertAppManifest(context.Background(), "code_ABC-123"); err == nil || strings.Contains(err.Error(), "code_ABC-123") {
		t.Errorf("redirect error = %v", err)
	}
	responseFunc.Store(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"padding":"`+strings.Repeat("x", (1<<20)+1)+`"}`)
	})
	if _, err := client.ConvertAppManifest(context.Background(), "code_ABC-123"); !errors.Is(err, gh.ErrResponseTooLarge) {
		t.Errorf("oversized error = %v, want ErrResponseTooLarge", err)
	}
	responseFunc.Store(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("server called for invalid code")
	})
	for _, code := range []string{"", "has/slash", "has?query", "has space", strings.Repeat("a", 257)} {
		if _, err := client.ConvertAppManifest(context.Background(), code); err == nil {
			t.Errorf("invalid code %q accepted", code)
		}
	}
}

func TestS_130_SecretBytesUnmarshalJSONAndClear(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"plain", `"super-secret-value"`, "super-secret-value"},
		{"newlines", `"line1\nline2"`, "line1\nline2"},
		{"quotes-and-slashes", `"quote\"slash\\solidus\/"`, "quote\"slash\\solidus/"},
		{"escaped-controls", `"control\b\f\r\t"`, "control\b\f\r\t"},
		{"unicode", `"\u0041\u00e9\ud83d\ude00"`, "Aé😀"},
		{"empty-string", `""`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var s gh.SecretBytes
			if err := json.Unmarshal([]byte(tc.raw), &s); err != nil {
				t.Fatalf("unmarshal %s: %v", tc.raw, err)
			}
			got := s.Bytes()
			if string(got) != tc.want {
				t.Errorf("decoded = %q, want %q", got, tc.want)
			}
			clear(got)
			if s.Len() != len(tc.want) {
				t.Errorf("Len = %d, want %d", s.Len(), len(tc.want))
			}
			s.Clear()
			if s.Len() != 0 || len(s.Bytes()) != 0 {
				t.Errorf("Clear left data: len=%d", s.Len())
			}
		})
	}
	for _, raw := range []string{`null`, `123`, `{"a":1}`, `"bad\q"`, `"unterminated`, `"" trailing`} {
		var s gh.SecretBytes
		if err := json.Unmarshal([]byte(raw), &s); err == nil {
			t.Errorf("invalid secret JSON %q accepted", raw)
		}
	}
}
