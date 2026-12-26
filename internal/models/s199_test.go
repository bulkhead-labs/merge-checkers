package models

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestS_199_3_HostBindingParsingAndMatching(t *testing.T) {
	valid := []struct {
		name  string
		value string
		allow []string
		deny  []string
	}{
		{
			name:  "domain default https port and case",
			value: "api.deepseek.com, 127.0.0.1:8000",
			allow: []string{
				"https://api.deepseek.com/v1",
				"https://API.DEEPSEEK.COM:443/v1",
				"http://127.0.0.1:8000/v1",
			},
			deny: []string{
				"https://api.deepseek.com:8443/v1",
				"http://127.0.0.1:8001/v1",
				"https://api.deepseek.com.evil.com/v1",
				"https://evilapi.deepseek.com/v1",
				"https://api.deepseek.com./v1",
			},
		},
		{
			name:  "explicit port and case-insensitive host",
			value: "API.Example.COM:8443",
			allow: []string{"https://api.example.com:8443/v1", "https://api.example.com:8443/some/path"},
			deny:  []string{"https://api.example.com/v1"},
		},
		{
			name:  "ipv6 loopback explicit port and canonicalization",
			value: "[::1]:8000",
			allow: []string{"http://[::1]:8000/v1", "http://[0:0:0:0:0:0:0:1]:8000/v1"},
			deny:  []string{"http://[::1]:8001/v1"},
		},
		{
			name:  "localhost with port and default http port",
			value: "localhost:80, localhost:8000",
			allow: []string{"http://localhost/v1", "http://localhost:8000/v1"},
			deny:  []string{"http://localhost:8080/v1"},
		},
		{
			name:  "non-loopback ipv6 without port defaults to 443",
			value: "[2001:db8::1]",
			allow: []string{"https://[2001:db8::1]/v1"},
			deny:  []string{"https://[2001:db8::2]/v1"},
		},
		{
			name:  "explicit 443 entry matches default https port",
			value: "api.example.com:443",
			allow: []string{"https://api.example.com/v1"},
		},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			value := tc.value
			b, err := ParseHostBinding(value)
			if err != nil {
				t.Fatalf("ParseHostBinding(%q) = %v", value, err)
			}
			for _, u := range tc.allow {
				if !b.AllowsBaseURL(u) {
					t.Errorf("binding %q should allow %q", value, u)
				}
			}
			for _, u := range tc.deny {
				if b.AllowsBaseURL(u) {
					t.Errorf("binding %q should not allow %q", value, u)
				}
			}
		})
	}

	// Sixteen distinct entries are allowed; seventeen and duplicates are refused.
	entries := make([]string, 0, 17)
	for i := 0; i < 17; i++ {
		entries = append(entries, "h"+string(rune('a'+i))+".example")
	}
	if _, err := ParseHostBinding(strings.Join(entries[:16], ",")); err != nil {
		t.Errorf("16 entries refused: %v", err)
	}
	if _, err := ParseHostBinding(strings.Join(entries, ",")); err == nil {
		t.Error("17 entries accepted")
	}
	if _, err := ParseHostBinding("api.example.com, API.EXAMPLE.COM"); err == nil {
		t.Error("duplicate entry accepted")
	}

	refused := []string{
		"", " ", ",", "api.example.com,", ",api.example.com", "api.example.com,,b.example",
		"*", "*.example.com", "https://api.example.com", "api.example.com/v1",
		"user@api.example.com", "api.example.com.", ".api.example.com",
		"b\u00fccher.example", "api example.com", "api\t.example.com",
		"metadata", "metadata.google.internal", "metadata.goog", "metadata.google.internal:443",
		"169.254.169.254", "169.254.169.254:443", "169.254.1.2:443",
		"[fe80::1]:443", "[::ffff:169.254.169.254]:443",
		"127.0.0.1", "localhost", "[::1]", "::1", "127.0.0.2",
		"0.0.0.0:443", "[::]:443", "224.0.0.1:443", "[ff02::1]:443",
		"api.example.com:0", "api.example.com:65536", "api.example.com:abc",
		"api.example.com:443:1", "api.example.com:",
		"API.Example.COM:8443/base",
		"127.1", "2130706433", "0177.0.0.1", "0x7f.0.0.1",
	}
	for _, value := range refused {
		if _, err := ParseHostBinding(value); err == nil {
			t.Errorf("ParseHostBinding(%q) succeeded, want error", value)
		}
	}

	const marker = "secret-host-marker.example"
	if _, err := ParseHostBinding(marker + "/v1"); err == nil {
		t.Fatal("malformed binding accepted")
	} else if strings.Contains(err.Error(), marker) {
		t.Errorf("parse error leaked binding content: %v", err)
	}

	got, err := HostEntryForURL("http://127.0.0.1:8000/v1")
	if err != nil || got != "127.0.0.1:8000" {
		t.Errorf("HostEntryForURL loopback = %q, %v", got, err)
	}
	got, err = HostEntryForURL("https://API.Example.COM/v1")
	if err != nil || got != "api.example.com:443" {
		t.Errorf("HostEntryForURL https = %q, %v", got, err)
	}
	got, err = HostEntryForURL("http://[::1]:8000/v1")
	if err != nil || got != "[::1]:8000" {
		t.Errorf("HostEntryForURL ipv6 = %q, %v", got, err)
	}
	if _, err := HostEntryForURL("https://169.254.169.254/latest"); err == nil {
		t.Error("HostEntryForURL metadata accepted")
	}
}

func TestS_199_5_HostBoundKeySourceFailClosed(t *testing.T) {
	const keyMarker = "bound-key-marker-199"
	const hostsMarker = "secret-hosts-marker.example"
	binding, err := ParseHostBinding("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	lookups := 0
	source := NewHostBoundKeySource(func(name string) ([]byte, error) {
		lookups++
		switch name {
		case "model_api_key":
			return []byte(keyMarker), nil
		case "model_api_key_hosts":
			return []byte(hostsMarker), nil
		default:
			return nil, errors.New("missing")
		}
	}, map[string]HostBinding{"model_api_key": binding})

	sec, err := source.Key("model_api_key", "https://api.example.com/v1")
	if err != nil || sec.IsEmpty() {
		t.Fatalf("allowed host Key = %v", err)
	}
	if strings.Contains(sec.String(), keyMarker) {
		t.Error("secret formatting leaked key")
	}
	sec.Clear()

	for _, u := range []string{"https://attacker.invalid/v1", "https://api.example.com:8443/v1", "https://api.example.com./v1"} {
		if _, err := source.Key("model_api_key", u); err == nil {
			t.Errorf("Key(%q) allowed unlisted host", u)
		} else if me, ok := AsError(err); !ok || me.Code != CodeModelHostNotAllowed {
			t.Errorf("Key(%q) error = %v, want model_host_not_allowed", u, err)
		}
	}

	// A key with no binding is refused with model_host_not_allowed.
	unbound := NewHostBoundKeySource(func(string) ([]byte, error) { return []byte(keyMarker), nil }, nil)
	if _, err := unbound.Key("model_api_key", "https://api.example.com/v1"); err == nil {
		t.Error("key without binding was released")
	} else if me, ok := AsError(err); !ok || me.Code != CodeModelHostNotAllowed {
		t.Errorf("missing binding error = %v, want model_host_not_allowed", err)
	}

	// Missing key still reports model_key_unavailable.
	if _, err := source.Key("missing_key", "https://api.example.com/v1"); err == nil {
		t.Error("missing key returned success")
	} else if me, ok := AsError(err); !ok || me.Code != CodeModelKeyUnavailable {
		t.Errorf("missing key error = %v, want model_key_unavailable", err)
	}

	// Reserved `_hosts` names never resolve to a key and never call lookup.
	before := lookups
	if _, err := source.Key("model_api_key_hosts", "https://api.example.com/v1"); err == nil {
		t.Error("reserved _hosts key name resolved")
	} else if strings.Contains(err.Error(), hostsMarker) || strings.Contains(err.Error(), keyMarker) {
		t.Errorf("reserved name error leaked a value: %v", err)
	}
	if lookups != before {
		t.Errorf("reserved _hosts key name reached lookup %d times", lookups-before)
	}
	if err := ValidateKeyName("model_api_key_hosts"); err == nil {
		t.Error("ValidateKeyName accepted reserved _hosts suffix")
	}
	if _, err := NewOpenAIAdapter("https://api.example.com/v1", "model_api_key_hosts", source, AdapterOptions{}); err == nil {
		t.Error("adapter accepted reserved _hosts key name")
	} else if me, ok := AsError(err); !ok || me.Code != CodeModelConfigInvalid {
		t.Errorf("adapter reserved name error = %v", err)
	}

	// Malformed bindings are rejected without echoing their content.
	if _, err := ParseHostBinding(hostsMarker + ":notaport"); err == nil {
		t.Fatal("malformed binding accepted")
	} else if strings.Contains(err.Error(), hostsMarker) {
		t.Errorf("malformed binding error leaked content: %v", err)
	}

	// An adapter surfaces the host refusal before any request is sent.
	var hits atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer ts.Close()
	refusing := NewHostBoundKeySource(func(string) ([]byte, error) { return []byte(keyMarker), nil },
		map[string]HostBinding{"model_api_key": binding})
	a, err := NewOpenAIAdapter(ts.URL+"/v1", "model_api_key", refusing, AdapterOptions{DisableRetry: true})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	_, err = a.Complete(context.Background(), Request{Model: "m1", Prompt: "p", MaxOutputTokens: 32, StructuredOutputTier: 3})
	if me, ok := AsError(err); !ok || me.Code != CodeModelHostNotAllowed {
		t.Fatalf("Complete error = %v, want model_host_not_allowed", err)
	}
	if hits.Load() != 0 {
		t.Errorf("denied host received %d requests", hits.Load())
	}
}

func TestS_199_7_TransportOriginGuard(t *testing.T) {
	var aHits, bHits atomic.Int64
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bHits.Add(1)
	}))
	defer b.Close()

	client, err := newSafeHTTPClient(a.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get(b.URL + "/steal"); err == nil {
		t.Error("transport request to another origin succeeded")
	}
	if bHits.Load() != 0 {
		t.Errorf("other origin received %d requests", bHits.Load())
	}
	resp, err := client.Get(a.URL + "/ok")
	if err != nil {
		t.Fatalf("same origin request failed: %v", err)
	}
	_ = resp.Body.Close()
	if aHits.Load() != 1 {
		t.Errorf("same origin hits = %d, want 1", aHits.Load())
	}

	// Port mismatch is refused by the origin guard.
	otherPortURL := strings.Replace(a.URL, "127.0.0.1:", "127.0.0.1:1", 1)
	if _, err := client.Get(otherPortURL + "/steal"); err == nil {
		t.Error("transport request to another port succeeded")
	}

	// Scheme mismatch is refused by the origin guard.
	httpsURL := strings.Replace(a.URL, "http://", "https://", 1)
	if _, err := client.Get(httpsURL + "/steal"); err == nil {
		t.Error("transport request to another scheme succeeded")
	}

	// Both provider adapters pin their HTTP client to their own base URL.
	keySource := testKeySource("model_api_key")
	opena, err := NewOpenAIAdapter(a.URL+"/v1", "model_api_key", keySource, AdapterOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer opena.Close()
	req, err := http.NewRequest(http.MethodPost, b.URL+"/steal", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opena.client.Do(req); err == nil {
		t.Error("openai adapter client reached another origin")
	}
	anth, err := NewAnthropic(a.URL, "model_api_key", keySource, AdapterOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer anth.Close()
	req2, err := http.NewRequest(http.MethodPost, b.URL+"/steal", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := anth.client.Do(req2); err == nil {
		t.Error("anthropic adapter client reached another origin")
	}
	if bHits.Load() != 0 {
		t.Errorf("provider clients reached other origin %d times", bHits.Load())
	}
}
