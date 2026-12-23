package httpapi

import (
	"net/http"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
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

// RevokeKey serves POST /v1/keys/{credential_id}/revoke.
func (s *Server) RevokeKey(w http.ResponseWriter, r *http.Request, credentialID string, params apigen.RevokeKeyParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	if !validCredentialID(credentialID) {
		invalidParameter(w)
		return
	}
	key, ok := readIdempotencyKey(r)
	if !ok {
		invalidParameter(w)
		return
	}
	resp, created, err := s.service.RevokeKey(r.Context(), p, credentialID, key)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	if created {
		writeJSON(w, http.StatusCreated, resp)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
