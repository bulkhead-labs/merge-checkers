package httpapi

import (
	"net/http"
	"regexp"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// Shared parameter helpers for API handlers.

var proposalIDPattern = regexp.MustCompile(`^prp_[0-9a-f]{32}$`)

// validCredentialID checks the spec pattern ^[A-Za-z0-9_-]{1,1365}$ without
// a compiled regexp (Go's regexp caps repeat counts at 1000).
func validCredentialID(s string) bool {
	if len(s) < 1 || len(s) > 1365 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func invalidParameter(w http.ResponseWriter) {
	writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request parameter")
}
