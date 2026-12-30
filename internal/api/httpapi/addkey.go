package httpapi

import (
	"net/http"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

const (
	addKeyRestartMessage     = "There is no open step for adding a key here: it ran out, was already used or was started somewhere else. Start again."
	addKeyWaitingMessage     = "The key you signed in with is still waiting before it can be used. Sign in with another key, or wait."
	addKeyModelRefusedReason = "The current policy doesn't allow this kind of key. Try another key."
)

// BeginAddKey serves POST /v1/keys/add/begin.
func (s *Server) BeginAddKey(w http.ResponseWriter, r *http.Request, params apigen.BeginAddKeyParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	key, ok := readIdempotencyKey(r)
	if !ok {
		invalidParameter(w)
		return
	}
	resp, err := s.service.BeginAddKey(r.Context(), p, key)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// ConfirmAddKey serves POST /v1/keys/add/confirm.
func (s *Server) ConfirmAddKey(w http.ResponseWriter, r *http.Request, params apigen.ConfirmAddKeyParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	key, ok := readIdempotencyKey(r)
	if !ok {
		invalidParameter(w)
		return
	}
	assertion, ok := decodeApproveReleaseBody(r)
	if !ok {
		invalidParameter(w)
		return
	}
	resp, err := s.service.ConfirmAddKey(r.Context(), p, assertion, key)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// FinishAddKey serves POST /v1/keys/add/finish.
func (s *Server) FinishAddKey(w http.ResponseWriter, r *http.Request, params apigen.FinishAddKeyParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	key, ok := readIdempotencyKey(r)
	if !ok {
		invalidParameter(w)
		return
	}
	body, err := decodeEnrollBody(r, []string{"attestation"}, nil)
	if err != nil {
		invalidParameter(w)
		return
	}
	in, ok := decodeAttestation(body["attestation"])
	if !ok {
		invalidParameter(w)
		return
	}
	resp, err := s.service.FinishAddKey(r.Context(), p, in, key)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}
