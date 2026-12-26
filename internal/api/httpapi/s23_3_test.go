package httpapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
)

func TestS_23_3_HTTPAuthCases(t *testing.T) {
	_, app, ctx := testDB(t)
	expired := issueToken(t, ctx, app, "acme", api.ScopeRead, -time.Minute)
	revoked := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	if err := apitest.RevokeToken(ctx, app, "acme", revoked); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	unknown, _, err := api.GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{PollInterval: 20 * time.Millisecond})

	cases := []struct {
		name   string
		header string
	}{
		{"missing header", ""},
		{"malformed scheme", "Basic abc"},
		{"missing token", "Bearer"},
		{"garbage token", "Bearer mct_short"},
		{"unknown token", "Bearer " + unknown},
		{"expired token", "Bearer " + expired},
		{"revoked token", "Bearer " + revoked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/events", nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			if resp.StatusCode != http.StatusUnauthorized {
				resp.Body.Close()
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
			if got := resp.Header.Get("WWW-Authenticate"); got != "Bearer" {
				t.Errorf("WWW-Authenticate = %q, want Bearer", got)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("Content-Type = %q", ct)
			}
			p := readProblemResponse(t, resp)
			if p.Code != apigen.ProblemCodeUnauthenticated || p.Status != 401 || p.Type != "about:blank" {
				t.Errorf("problem = %+v", p)
			}
		})
	}
}

func TestS_23_3_ScopesAndOrgBinding(t *testing.T) {
	_, app, ctx := testDB(t)
	acmeToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	appendFixture(t, ctx, app, "acme", 11)
	appendFixture(t, ctx, app, "beta", 99)
	srv := apitest.NewServer(t, app, httpapi.Options{PollInterval: 20 * time.Millisecond})

	// read token can stream; propose includes read.
	for name, token := range map[string]string{"read": acmeToken, "propose": proposeToken} {
		sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		resp, err := openStream(sctx, srv.URL, token, "", "")
		if err != nil {
			cancel()
			t.Fatalf("%s open stream: %v", name, err)
		}
		if resp.StatusCode != http.StatusOK {
			cancel()
			resp.Body.Close()
			t.Fatalf("%s status = %d, want 200", name, resp.StatusCode)
		}
		_ = resp.Body.Close()
		cancel()
	}

	// Acme's token only sees acme's log; beta's event never appears.
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resp, err := openStream(sctx, srv.URL, acmeToken, "after=0", "")
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer resp.Body.Close()
	r := bufio.NewReader(resp.Body)
	got := 0
	for got < 3 {
		frame, err := readSSEFrame(r)
		if err != nil {
			t.Fatalf("read frame: %v", err)
		}
		if !frame.HasData {
			continue
		}
		rec := decodeRecord(t, frame.Data)
		if rec.Org != "acme" {
			t.Errorf("acme token saw org %q", rec.Org)
		}
		got++
	}
}

func TestS_23_3_RevokedMidStreamEndsWithUnauthenticated(t *testing.T) {
	_, app, ctx := testDB(t)
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	// issueToken appends seq 1; start after the head so the stream is idle.
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: time.Second,
		WriteTimeout:      2 * time.Second,
	})
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := openStream(sctx, srv.URL, token, "after=1", "")
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if err := apitest.RevokeToken(ctx, app, "acme", token); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	r := bufio.NewReader(resp.Body)
	p := readUntilError(t, r)
	if p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("terminal code = %q, want unauthenticated", p.Code)
	}
}

func TestS_23_3_SyntheticProposeRouteMiddleware(t *testing.T) {
	_, app, ctx := testDB(t)
	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	s := httpapi.NewServer(app, httpapi.Options{})
	mux := http.NewServeMux()
	mux.Handle("/v1/propose", s.RequirePermission(authz.PermissionPolicyPropose, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("proposed"))
	})))
	srv := httptest.NewServer(s.Auth(mux))
	t.Cleanup(srv.Close)

	call := func(token string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/propose", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return http.DefaultClient.Do(req)
	}
	resp, err := call(readToken)
	if err != nil {
		t.Fatalf("read token call: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		resp.Body.Close()
		t.Fatalf("read token status = %d, want 403", resp.StatusCode)
	}
	p := readProblemResponse(t, resp)
	if p.Code != apigen.ProblemCodeInsufficientScope {
		t.Errorf("read token problem = %+v, want insufficient_scope", p)
	}
	resp, err = call(proposeToken)
	if err != nil {
		t.Fatalf("propose token call: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("propose token status = %d, want 200", resp.StatusCode)
	}
}

func TestS_23_3_NoPlaintextTokenInResponses(t *testing.T) {
	_, app, ctx := testDB(t)
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	srv := apitest.NewServer(t, app, httpapi.Options{PollInterval: 20 * time.Millisecond})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/events?after=999", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), token) {
		t.Errorf("problem response leaked token")
	}
	var p apigen.Problem
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if p.Code != apigen.ProblemCodeInvalidCursor {
		t.Errorf("code = %q", p.Code)
	}
}
