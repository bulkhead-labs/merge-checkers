package httpapi

import (
	"net/http"
)

// GetDecision serves GET /v1/decisions/{decision_id}.
func (s *Server) GetDecision(w http.ResponseWriter, r *http.Request, decisionID string) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	decision, err := s.service.GetDecision(r.Context(), p, decisionID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, decision)
}
