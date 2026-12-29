//go:build e2e

package stack

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func doM2ControlRequest(t *testing.T, client *http.Client, baseURL, method, path, body, auth, contentType string) (int, http.Header, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, baseURL+path, reader)
	if err != nil {
		t.Fatalf("build %s %s request: %v", method, path, err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("read %s %s response: %v", method, path, err)
	}
	return resp.StatusCode, resp.Header, data
}

func requireUnauthorizedControlResponse(t *testing.T, label string, status int, header http.Header, body []byte, secrets []string) {
	t.Helper()
	if status != http.StatusUnauthorized {
		t.Errorf("%s status = %d, want 401", label, status)
	}
	if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("%s Content-Type = %q, want application/json", label, ct)
	}
	if got := strings.TrimSpace(string(body)); got != `{"error":"unauthorized"}` {
		t.Errorf("%s returned an unexpected JSON error body", label)
	}
	for key := range header {
		if strings.HasPrefix(strings.ToLower(key), "access-control-") {
			t.Errorf("%s response includes CORS header %s", label, key)
		}
	}
	for _, secret := range secrets {
		if secret != "" && bytes.Contains(body, []byte(secret)) {
			t.Errorf("%s response body leaked token or invite material", label)
			break
		}
	}
}

func requireNoCORSHeaders(t *testing.T, label string, header http.Header) {
	t.Helper()
	for key := range header {
		if strings.HasPrefix(strings.ToLower(key), "access-control-") {
			t.Errorf("%s response includes CORS header %s", label, key)
		}
	}
}

func TestS_89_1_M2ControllerRequiresToken(t *testing.T) {
	fx := newM2Fixture(t, startM2Stack(t))
	client := &http.Client{Timeout: 15 * time.Second}
	token := fx.m2ControlToken
	if len(token) != 43 {
		t.Fatalf("M2 controller token length = %d, want 43", len(token))
	}
	rawToken, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(rawToken) != 32 || base64.RawURLEncoding.EncodeToString(rawToken) != token {
		t.Fatalf("M2 controller token is not canonical 32-byte base64url")
	}
	if fx.scrub(token) != "[REDACTED]" {
		t.Error("fx.scrub did not redact the M2 controller token")
	}
	if got := fx.scrub("prefix " + token + " suffix"); got != "prefix [REDACTED] suffix" {
		t.Error("fx.scrub did not redact the M2 controller token in context")
	}

	parsed, err := url.Parse(fx.bootstrapInviteURL)
	if err != nil {
		t.Fatalf("parse bootstrap setup URL: %v", err)
	}
	bootstrapCodeFormatted := strings.TrimPrefix(parsed.Fragment, "code=")
	bootstrapToken := strings.ReplaceAll(bootstrapCodeFormatted, "-", "")
	distinct := map[string]string{
		"ghfake control token":   fx.ghfakeControlTok,
		"read token":             fx.readToken,
		"propose token":          fx.proposeToken,
		"check token":            fx.checkToken,
		"bootstrap invite token": bootstrapToken,
	}
	for login, userToken := range fx.userTokens {
		distinct["user token "+login] = userToken
	}
	for name, other := range distinct {
		if other == "" {
			t.Errorf("%s is empty", name)
			continue
		}
		if token == other {
			t.Errorf("M2 controller token equals the %s", name)
		}
	}

	wrongBytes := []byte(token)
	if wrongBytes[len(wrongBytes)-1] == 'A' {
		wrongBytes[len(wrongBytes)-1] = 'B'
	} else {
		wrongBytes[len(wrongBytes)-1] = 'A'
	}
	wrongToken := string(wrongBytes)
	secrets := []string{
		token, wrongToken, bootstrapToken, bootstrapCodeFormatted, fx.bootstrapInviteURL,
		fx.ghfakeControlTok, fx.readToken, fx.proposeToken, fx.checkToken,
	}
	for _, userToken := range fx.userTokens {
		secrets = append(secrets, userToken)
	}

	authCases := []struct {
		name   string
		header string
	}{
		{"missing", ""},
		{"wrong scheme", "Basic dXNlcjpwYXNz"},
		{"empty bearer", "Bearer "},
		{"wrong token", "Bearer " + wrongToken},
	}
	endpoints := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/state", ""},
		{http.MethodGet, "/bootstrap-invite", ""},
		{http.MethodPost, "/prs", `{}`},
		{http.MethodPost, "/proposals", `{}`},
	}
	for _, endpoint := range endpoints {
		contentType := ""
		if endpoint.body != "" {
			contentType = "application/json"
		}
		for _, authCase := range authCases {
			label := fmt.Sprintf("%s %s with %s Authorization", endpoint.method, endpoint.path, authCase.name)
			status, header, body := doM2ControlRequest(t, client, fx.ctrl.serverURL, endpoint.method, endpoint.path, endpoint.body, authCase.header, contentType)
			requireUnauthorizedControlResponse(t, label, status, header, body, secrets)
		}
	}
	// Auth runs before method, content-type and body handling.
	status, header, body := doM2ControlRequest(t, client, fx.ctrl.serverURL, http.MethodDelete, "/state", "", "", "")
	requireUnauthorizedControlResponse(t, "DELETE /state with missing Authorization", status, header, body, secrets)
	status, header, body = doM2ControlRequest(t, client, fx.ctrl.serverURL, http.MethodPost, "/prs", "", "", "")
	requireUnauthorizedControlResponse(t, "POST /prs without body or content-type", status, header, body, secrets)

	validAuth := "Bearer " + token
	status, header, body = doM2ControlRequest(t, client, fx.ctrl.serverURL, http.MethodGet, "/state", "", validAuth, "")
	if status != http.StatusOK {
		t.Fatalf("GET /state with valid bearer status = %d, want 200", status)
	}
	if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("GET /state Content-Type = %q, want application/json", ct)
	}
	requireNoCORSHeaders(t, "GET /state", header)
	if bytes.Contains(body, []byte(token)) {
		t.Errorf("GET /state response body contains the M2 controller token")
	}
	var state struct {
		Org     string `json:"org"`
		Repo    string `json:"repo"`
		BaseSHA string `json:"base_sha"`
	}
	if err := json.Unmarshal(body, &state); err != nil {
		t.Fatalf("decode GET /state response: %v", err)
	}
	if state.Org != m2Org || state.Repo != m2Repo || state.BaseSHA != fx.baseSHA {
		t.Errorf("GET /state = org %q repo %q base %q, want %s %s %s", state.Org, state.Repo, state.BaseSHA, m2Org, m2Repo, fx.baseSHA)
	}

	status, header, body = doM2ControlRequest(t, client, fx.ctrl.serverURL, http.MethodGet, "/bootstrap-invite", "", validAuth, "")
	if status != http.StatusOK {
		t.Fatalf("GET /bootstrap-invite with valid bearer status = %d, want 200", status)
	}
	if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("GET /bootstrap-invite Content-Type = %q, want application/json", ct)
	}
	requireNoCORSHeaders(t, "GET /bootstrap-invite", header)
	if bytes.Contains(body, []byte(token)) {
		t.Errorf("GET /bootstrap-invite response body contains the M2 controller token")
	}
	var invite struct {
		InviteURL string `json:"invite_url"`
	}
	if err := json.Unmarshal(body, &invite); err != nil {
		t.Fatalf("decode GET /bootstrap-invite response: %v", err)
	}
	if invite.InviteURL != fx.bootstrapInviteURL {
		t.Errorf("GET /bootstrap-invite returned an unexpected invite URL")
	}

	for _, path := range []string{"/prs", "/proposals"} {
		status, header, body = doM2ControlRequest(t, client, fx.ctrl.serverURL, http.MethodPost, path, `{}`, validAuth, "application/json")
		if status != http.StatusBadRequest {
			t.Errorf("POST %s with valid bearer and empty object status = %d, want 400", path, status)
		}
		requireNoCORSHeaders(t, "POST "+path, header)
		if bytes.Contains(body, []byte(token)) {
			t.Errorf("POST %s response body contains the M2 controller token", path)
		}
	}

	fx.requireNoInviteMaterialInLogs()
	fx.requireNoControlTokenLeaks()

	// The Playwright JSON report and stderr token checks run inside
	// runM2Playwright during the S-60 browser tests; here command construction
	// proves the token stays out of argv and enters only MC_E2E_CONTROL_TOKEN.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd, err := newM2PlaywrightCmd(ctx, fx, "s60_1_release_new_push.spec.ts")
	if err != nil {
		t.Fatalf("M2 Playwright command: %v", err)
	}
	if err := validateM2PlaywrightCmd(fx, cmd); err != nil {
		t.Fatalf("M2 Playwright command validation: %v", err)
	}
	nonControllerSecrets := []string{
		bootstrapToken, bootstrapCodeFormatted, fx.bootstrapInviteURL, fx.ghfakeControlTok,
		fx.readToken, fx.proposeToken, fx.checkToken,
	}
	for _, userToken := range fx.userTokens {
		nonControllerSecrets = append(nonControllerSecrets, userToken)
	}
	for _, secret := range nonControllerSecrets {
		if secret == "" {
			continue
		}
		for _, arg := range cmd.Args {
			if strings.Contains(arg, secret) {
				t.Errorf("M2 Playwright argv contains non-controller secret material")
			}
		}
		for _, entry := range cmd.Env {
			if strings.Contains(entry, secret) {
				t.Errorf("M2 Playwright env contains non-controller secret material")
			}
		}
	}
}

func TestS_89_2_AppliedPolicyPolling(t *testing.T) {
	const wantHash = "want-policy-hash"
	t.Run("succeeds after polls", func(t *testing.T) {
		polls := 0
		err := waitPolicyApplied(context.Background(), wantHash, 2*time.Second, time.Millisecond, func(ctx context.Context, want string) (policyAppliedObservation, error) {
			polls++
			if want != wantHash {
				t.Errorf("probe wantHash = %q, want %q", want, wantHash)
			}
			if polls < 3 {
				return policyAppliedObservation{
					LatestPolicyHash: "old-policy-hash",
					SSEPolicyHash:    "old-policy-hash",
					EventTypes:       []string{"1:policy.version"},
				}, nil
			}
			return policyAppliedObservation{
				LatestPolicyHash: wantHash,
				SSEPolicyHash:    wantHash,
				EventTypes:       []string{"1:policy.version", "2:policy.version"},
				Applied:          true,
			}, nil
		})
		if err != nil {
			t.Fatalf("waitPolicyApplied after applied observation: %v", err)
		}
		if polls != 3 {
			t.Errorf("polls = %d, want 3", polls)
		}
	})

	t.Run("bounded timeout error", func(t *testing.T) {
		const latestHash = "latest-policy-hash"
		const sseHash = "sse-policy-hash"
		start := time.Now()
		err := waitPolicyApplied(context.Background(), wantHash, 120*time.Millisecond, 10*time.Millisecond, func(ctx context.Context, want string) (policyAppliedObservation, error) {
			return policyAppliedObservation{
				LatestPolicyHash: latestHash,
				SSEPolicyHash:    sseHash,
				EventTypes:       []string{"1:policy.version", "2:pr.opened"},
			}, nil
		})
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("waitPolicyApplied succeeded on a non-applied observation")
		}
		if elapsed < 80*time.Millisecond || elapsed > 5*time.Second {
			t.Errorf("timeout wait elapsed = %s, want bounded around 120ms", elapsed)
		}
		for _, want := range []string{wantHash, latestHash, sseHash, "1:policy.version", "2:pr.opened"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("timeout error missing %q: %v", want, err)
			}
		}
	})

	t.Run("context cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		polls := 0
		start := time.Now()
		err := waitPolicyApplied(ctx, wantHash, 2*time.Second, 10*time.Millisecond, func(ctx context.Context, want string) (policyAppliedObservation, error) {
			polls++
			if polls == 2 {
				cancel()
			}
			return policyAppliedObservation{
				LatestPolicyHash: "still-old",
				EventTypes:       []string{"1:policy.version"},
			}, nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waitPolicyApplied cancellation error = %v, want context.Canceled", err)
		}
		if time.Since(start) > time.Second {
			t.Errorf("cancellation took too long")
		}
		if polls < 2 {
			t.Errorf("polls = %d, want at least 2", polls)
		}
	})
}
