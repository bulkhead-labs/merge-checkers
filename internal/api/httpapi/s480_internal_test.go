package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// Reaching the limit takes 64 denies, which TestS386_1_NobodyUsesUpAnotherPersonsDenies
// records. This checks only what the person is told.
func TestS480_2_LimitSentence(t *testing.T) {
	rec := httptest.NewRecorder()
	writeServiceError(rec, fmt.Errorf("begin: %w", api.ErrDenyLimit))
	var p apigen.Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	const want = "You had already signed at least 64 denies from other pull requests for this one's latest commit, and they still stood."
	if rec.Code != http.StatusConflict || p.Code != apigen.ProblemCodeInvalidState || p.Detail == nil || *p.Detail != want {
		t.Errorf("limit = %d %s, want 409 invalid_state %q", rec.Code, rec.Body, want)
	}
}
