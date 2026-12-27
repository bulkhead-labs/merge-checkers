package httpapi

import (
	"net/http"
)

// ListPeople serves GET /v1/people.
func (s *Server) ListPeople(w http.ResponseWriter, r *http.Request) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	list, err := s.service.ListPeople(r.Context(), p)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}
