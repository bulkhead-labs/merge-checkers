package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func s114ValidPayload(id string) Payload {
	last := "2026-12-22T11:55:00.000000Z"
	return Payload{
		V: 1, Type: EventMirrorLag, AlertID: id, Org: "acme",
		OccurredAt: "2026-12-22T12:00:00.000000Z", Trigger: TriggerLag,
		HeadSeq: 5, MirroredSeq: 3, BehindBy: 2, LagSeconds: 400,
		ConsecutiveFailures: 3, LastSuccessAt: &last, Message: MessageMirrorLag,
	}
}

func TestS_114_5_SenderPayloadHeadersHMACAndClose(t *testing.T) {
	const (
		secret = "ALERT_WEBHOOK_SECRET_CANARY_9f2c"
		canary = "ALERT_RESPONSE_BODY_CANARY"
	)
	id := "0123456789abcdef0123456789abcdef"
	var gotBody []byte
	var gotHeader http.Header
	var method string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		gotHeader = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(canary + strings.Repeat("x", 8192)))
	}))
	defer srv.Close()
	// An environment proxy must never be used.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	sender, err := NewSender(Config{URL: srv.URL + "/alerts/hook", Secret: []byte(secret)})
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	p := s114ValidPayload(id)
	if err := sender.Send(context.Background(), p); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if method != http.MethodPost {
		t.Errorf("method = %s, want POST", method)
	}
	if got := gotHeader.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := gotHeader.Get("User-Agent"); got != "mc alerts/1" {
		t.Errorf("User-Agent = %q", got)
	}
	if got := gotHeader.Get("X-MC-Event"); got != EventMirrorLag {
		t.Errorf("X-MC-Event = %q", got)
	}
	if got := gotHeader.Get("X-MC-Delivery"); got != id {
		t.Errorf("X-MC-Delivery = %q, want %q", got, id)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := gotHeader.Get("X-MC-Signature-256"); got != wantSig {
		t.Errorf("X-MC-Signature-256 = %q, want %q", got, wantSig)
	}
	var m map[string]any
	if err := json.Unmarshal(gotBody, &m); err != nil {
		t.Fatalf("payload JSON: %v body=%q", err, gotBody)
	}
	wantKeys := []string{"v", "type", "alert_id", "org", "occurred_at", "trigger", "verification_failure",
		"head_seq", "mirrored_seq", "behind_by", "lag_seconds", "consecutive_failures", "last_success_at", "message"}
	if len(m) != len(wantKeys) {
		t.Errorf("payload keys = %v, want exact %v", m, wantKeys)
	}
	for _, k := range wantKeys {
		if _, ok := m[k]; !ok {
			t.Errorf("payload missing key %q", k)
		}
	}
	if m["message"] != MessageMirrorLag || m["org"] != "acme" || m["trigger"] != TriggerLag ||
		m["verification_failure"] != false || m["behind_by"] != float64(2) || m["lag_seconds"] != float64(400) ||
		m["consecutive_failures"] != float64(3) || m["last_success_at"] != "2026-12-22T11:55:00.000000Z" {
		t.Errorf("payload values = %v", m)
	}
	if strings.Contains(string(gotBody), secret) || strings.Contains(string(gotBody), canary) {
		t.Errorf("payload leaked secret/response canary")
	}
	// Verify payload shape with closed verify_reason.
	vp := s114ValidPayload(id)
	vp.Trigger = TriggerVerificationFailure
	vp.VerificationFailure = true
	vp.VerifyReason = "hash_mismatch"
	if err := ValidatePayload(vp); err != nil {
		t.Errorf("VerifyReason payload rejected: %v", err)
	}

	sender.Close()
	if sender.secret != nil {
		t.Errorf("Close did not clear secret")
	}
	err = sender.Send(context.Background(), p)
	var se *SendError
	if !errors.As(err, &se) || se.Kind != "closed" {
		t.Errorf("Send after Close = %v, want closed error", err)
	}
	// Ensure constructor errors never echo the URL or secret.
	if _, err := NewSender(Config{URL: "http://example.com/hook", Secret: []byte(secret)}); err == nil {
		t.Error("NewSender accepted non-loopback http URL")
	} else if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "example.com") {
		t.Errorf("NewSender error leaked input: %v", err)
	}
}

func TestS_114_5_PayloadAndURLValidation(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"
	badPayloads := []struct {
		name string
		mod  func(*Payload)
	}{
		{"v", func(p *Payload) { p.V = 2 }},
		{"type", func(p *Payload) { p.Type = "other" }},
		{"alert id uppercase", func(p *Payload) { p.AlertID = strings.ToUpper(p.AlertID) }},
		{"alert id short", func(p *Payload) { p.AlertID = "abc" }},
		{"org control", func(p *Payload) { p.Org = "a\x01b" }},
		{"occurred at", func(p *Payload) { p.OccurredAt = "2026-12-22T12:00:00Z" }},
		{"trigger", func(p *Payload) { p.Trigger = "other" }},
		{"verification mismatch", func(p *Payload) { p.VerificationFailure = true }},
		{"negative counter", func(p *Payload) { p.BehindBy = -1 }},
		{"last success format", func(p *Payload) { s := "bad"; p.LastSuccessAt = &s }},
		{"unknown verify reason", func(p *Payload) {
			p.Trigger = TriggerVerificationFailure
			p.VerificationFailure = true
			p.VerifyReason = "made_up"
		}},
		{"verify reason without verify trigger", func(p *Payload) { p.VerifyReason = "hash_mismatch" }},
		{"message", func(p *Payload) { p.Message = "other" }},
	}
	for _, tc := range badPayloads {
		t.Run("payload/"+tc.name, func(t *testing.T) {
			p := s114ValidPayload(id)
			tc.mod(&p)
			if err := ValidatePayload(p); err == nil {
				t.Fatalf("ValidatePayload accepted invalid payload")
			}
		})
	}

	goodURLs := []string{
		"http://127.0.0.1:8080/hook",
		"http://localhost/hook",
		"http://[::1]:9000/x",
		"https://alerts.example.com/hook",
		"https://10.1.2.3:8443/hook",
	}
	for _, raw := range goodURLs {
		if _, err := parseWebhookURL(raw); err != nil {
			t.Errorf("parseWebhookURL(%q) = %v", raw, err)
		}
	}
	badURLs := []struct {
		name string
		url  string
	}{
		{"non-loopback http", "http://example.com/hook"},
		{"userinfo", "https://user:pass@example.com/hook"},
		{"query", "https://example.com/hook?x=1"},
		{"fragment", "https://example.com/hook#frag"},
		{"metadata host", "https://metadata.google.internal/computeMetadata/v1/"},
		{"link-local ipv4", "https://169.254.169.254/latest/meta-data/"},
		{"link-local http", "http://169.254.169.254/hook"},
		{"link-local ipv6", "https://[fe80::1]/hook"},
		{"ula ipv6 fc00", "https://[fc00::1]/hook"},
		{"ula ipv6 fd00", "https://[fd00::1]/hook"},
		{"aws ipv6 imds", "https://[fd00:ec2::254]/hook"},
		{"unspecified ipv6", "https://[::]/hook"},
		{"multicast ipv6", "https://[ff02::1]/hook"},
		{"mapped metadata", "https://[::ffff:169.254.169.254]/hook"},
		{"ftp", "ftp://example.com/hook"},
		{"empty", ""},
		{"whitespace", "https://example.com/a b"},
		{"backslash", "https://example.com\\@127.0.0.1/hook"},
		{"bad port", "https://example.com:0/hook"},
	}
	for _, tc := range badURLs {
		t.Run("url/"+tc.name, func(t *testing.T) {
			if _, err := parseWebhookURL(tc.url); err == nil {
				t.Fatalf("parseWebhookURL accepted %q", tc.url)
			}
		})
	}
	if _, err := NewSender(Config{URL: "http://127.0.0.1:1/hook", Secret: nil}); err == nil {
		t.Error("NewSender accepted empty secret")
	}
	if _, err := NewSender(Config{URL: "http://127.0.0.1:1/hook", Secret: make([]byte, maxSecretBytes+1)}); err == nil {
		t.Error("NewSender accepted oversized secret")
	}
}

func TestS_114_5_SenderRejectsRedirectsErrorsTimeoutsAndRefusedDial(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"
	const canary = "SENDER_SECRET_CANARY_88"
	p := s114ValidPayload(id)

	t.Run("redirect refused", func(t *testing.T) {
		var followed atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			followed.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()
		redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/other", http.StatusTemporaryRedirect)
		}))
		defer redirect.Close()
		s, err := NewSender(Config{URL: redirect.URL + "/hook", Secret: []byte(canary)})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		err = s.Send(context.Background(), p)
		var se *SendError
		if !errors.As(err, &se) || se.Kind != "redirect" {
			t.Errorf("redirect err = %v, want redirect", err)
		}
		if followed.Load() != 0 {
			t.Error("sender followed redirect")
		}
		if err != nil && strings.Contains(err.Error(), canary) {
			t.Error("redirect error leaked secret")
		}
	})

	t.Run("non-2xx sanitized", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("provider text " + canary))
		}))
		defer srv.Close()
		s, err := NewSender(Config{URL: srv.URL + "/hook", Secret: []byte(canary)})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		err = s.Send(context.Background(), p)
		var se *SendError
		if !errors.As(err, &se) || se.Kind != "status" || se.Status != 500 {
			t.Errorf("status err = %v", err)
		}
		if strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), "provider text") || strings.Contains(err.Error(), srv.URL) {
			t.Errorf("delivery error leaked text: %v", err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-release
		}))
		defer func() {
			close(release)
			srv.Close()
		}()
		s, err := NewSender(Config{URL: srv.URL + "/hook", Secret: []byte(canary)})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		s.timeout = 50 * time.Millisecond
		start := time.Now()
		err = s.Send(context.Background(), p)
		var se *SendError
		if !errors.As(err, &se) || se.Kind != "timeout" {
			t.Errorf("timeout err = %v", err)
		}
		if time.Since(start) > 2*time.Second {
			t.Errorf("timeout took %s", time.Since(start))
		}
	})

	t.Run("dialer refuses resolved link-local without dialing", func(t *testing.T) {
		ep, err := parseWebhookURL("https://alerts.example.com/hook")
		if err != nil {
			t.Fatal(err)
		}
		dialed := false
		d := &safeDialer{
			endpoint: ep,
			lookupIP: func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}, {IP: net.ParseIP("10.0.0.5")}}, nil
			},
			dial: func(context.Context, string, string) (net.Conn, error) {
				dialed = true
				return nil, errors.New("should not dial")
			},
		}
		if _, err := d.DialContext(context.Background(), "tcp", "alerts.example.com:443"); err == nil {
			t.Fatal("dialer accepted link-local resolution")
		}
		if dialed {
			t.Error("dialer dialed a refused address")
		}
	})

	t.Run("dialer refuses resolved IPv6 ULA and IMDS without dialing", func(t *testing.T) {
		for _, addr := range []string{"fc00::1", "fd00::1", "fd00:ec2::254"} {
			ep, err := parseWebhookURL("https://alerts.example.com/hook")
			if err != nil {
				t.Fatal(err)
			}
			dialed := false
			d := &safeDialer{
				endpoint: ep,
				lookupIP: func(context.Context, string) ([]net.IPAddr, error) {
					return []net.IPAddr{{IP: net.ParseIP(addr)}}, nil
				},
				dial: func(context.Context, string, string) (net.Conn, error) {
					dialed = true
					return nil, errors.New("should not dial")
				},
			}
			if _, err := d.DialContext(context.Background(), "tcp", "alerts.example.com:443"); err == nil {
				t.Errorf("dialer accepted resolved IPv6 address %s", addr)
			}
			if dialed {
				t.Errorf("dialer dialed refused IPv6 address %s", addr)
			}
		}
	})
}
