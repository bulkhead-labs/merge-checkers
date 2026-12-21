package httpapi

import (
	"net/http"
)

// ListKeys serves GET /v1/keys.
func (s *Server) ListKeys(w http.ResponseWriter, r *http.Request) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	list, err := s.service.ListKeys(r.Context(), p)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}
