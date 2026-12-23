package httpapi

import "net/http"

// GetPolicy serves GET /v1/policy.
func (s *Server) GetPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	view, err := s.service.GetPolicy(r.Context(), p)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}
