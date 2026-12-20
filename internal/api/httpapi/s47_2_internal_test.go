package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// TestS_47_2_SessionStubReachesNotImplementedBehindGate exercises the
// session-only stubs through the real Auth wrapper using the in-package
// context seam. Until #55 verifies the __Host-mc_session cookie, nothing an
// HTTP client sends can populate this context value; the test proves the
// routes return 401 without a session and 501 not_implemented (or 400 for
// malformed parameters) after the credential gate.
func TestS_47_2_SessionStubReachesNotImplementedBehindGate(t *testing.T) {
	srv := NewServer(nil, Options{})
	requestID := "rrq_" + strings.Repeat("a", 32)
	proposalID := "prp_" + strings.Repeat("b", 32)
	cases := []struct {
		name, method, path string
	}{
		{"getSession", http.MethodGet, "/v1/session"},
		{"endSession", http.MethodDelete, "/v1/session"},
		{"createEnrollInvite", http.MethodPost, "/v1/enroll/invites"},
		{"revokeKey", http.MethodPost, "/v1/keys/AQID/revoke"},
		{"approveReleaseRequest", http.MethodPost, "/v1/release-requests/" + requestID + "/approve"},
		{"approveProposal", http.MethodPost, "/v1/proposals/" + proposalID + "/approve"},
	}
	handler := srv.Handler()
	do := func(withSession bool, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		if withSession {
			req = req.WithContext(context.WithValue(req.Context(), sessionKey{}, true))
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	decode := func(rec *httptest.ResponseRecorder) apigen.Problem {
		t.Helper()
		if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
			t.Errorf("Content-Type = %q, want application/problem+json", ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", cc)
		}
		var p apigen.Problem
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatalf("decode problem %q: %v", rec.Body.String(), err)
		}
		return p
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(false, tc.method, tc.path)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("without session status = %d, want 401", rec.Code)
			}
			if p := decode(rec); p.Code != apigen.ProblemCodeUnauthenticated || p.Status != http.StatusUnauthorized {
				t.Errorf("without session problem = %+v, want 401 unauthenticated", p)
			}
			rec = do(true, tc.method, tc.path)
			if rec.Code != http.StatusNotImplemented {
				t.Fatalf("with session status = %d, want 501", rec.Code)
			}
			if p := decode(rec); p.Code != apigen.ProblemCodeNotImplemented || p.Status != http.StatusNotImplemented || p.Type != "about:blank" {
				t.Errorf("with session problem = %+v, want 501 not_implemented", p)
			}
		})
	}
	for _, path := range []string{
		"/v1/keys/bad!/revoke",
		"/v1/release-requests/not-a-request/approve",
		"/v1/proposals/not-a-proposal/approve",
	} {
		rec := do(true, http.MethodPost, path)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("session POST %s status = %d, want 400", path, rec.Code)
			continue
		}
		if p := decode(rec); p.Code != apigen.ProblemCodeInvalidParameter || p.Status != http.StatusBadRequest {
			t.Errorf("session POST %s problem = %+v, want 400 invalid_parameter", path, p)
		}
	}
}
