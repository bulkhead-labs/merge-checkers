package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// TestWriteServiceErrorSentinels exercises the M2 sentinel mappings directly
// and through wrapping, since the stub handlers return their 501 response
// without going through writeServiceError.
func TestWriteServiceErrorSentinels(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   apigen.ProblemCode
	}{
		{"forbidden", api.ErrForbidden, http.StatusForbidden, apigen.ProblemCodeForbidden},
		{"invalid_state", api.ErrInvalidState, http.StatusConflict, apigen.ProblemCodeInvalidState},
		{"conflict", api.ErrConflict, http.StatusConflict, apigen.ProblemCodeConflict},
		{"not_implemented", api.ErrNotImplemented, http.StatusNotImplemented, apigen.ProblemCodeNotImplemented},
		{"forbidden_wrapped", fmt.Errorf("approve: %w", api.ErrForbidden), http.StatusForbidden, apigen.ProblemCodeForbidden},
		{"invalid_state_wrapped", fmt.Errorf("apply: %w", api.ErrInvalidState), http.StatusConflict, apigen.ProblemCodeInvalidState},
		{"conflict_wrapped", fmt.Errorf("idempotency: %w", api.ErrConflict), http.StatusConflict, apigen.ProblemCodeConflict},
		{"not_implemented_wrapped", fmt.Errorf("stub: %w", api.ErrNotImplemented), http.StatusNotImplemented, apigen.ProblemCodeNotImplemented},
		{"unknown", errors.New("boom"), http.StatusInternalServerError, apigen.ProblemCodeInternal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			writeServiceError(rec, tc.err)
			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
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
			if p.Type != "about:blank" || p.Status != tc.wantStatus || p.Code != tc.wantCode {
				t.Errorf("problem = %+v, want status %d code %s", p, tc.wantStatus, tc.wantCode)
			}
			if p.Title != http.StatusText(tc.wantStatus) {
				t.Errorf("title = %q, want %q", p.Title, http.StatusText(tc.wantStatus))
			}
		})
	}
}
