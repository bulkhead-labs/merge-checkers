package httpapi

import (
	"net/http"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

const (
	// In the past tense, because the page shows them for as long as the change is
	// open. Each says only what the refusal proves, for whoever gets it.
	rejectRestartMessage    = "The gate had no open reject of this change from this sign-in. It may have run out, been used or replaced, or the gate may have restarted. Start again."
	rejectKeyWaitingMessage = "Every key you could reject with was still waiting before it could be used. My keys shows until when."
	rejectOwnRemovalMessage = "This change removes your own key or your place on the admin list, and nobody can reject that for themselves."
)

// BeginRejectProposal serves POST /v1/proposals/{proposal_id}/reject/begin.
func (s *Server) BeginRejectProposal(w http.ResponseWriter, r *http.Request, proposalID string, _ apigen.BeginRejectProposalParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	if _, ok := readIdempotencyKey(r); !ok {
		invalidParameter(w)
		return
	}
	resp, err := s.service.BeginRejectProposal(r.Context(), p, proposalID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// FinishRejectProposal serves POST /v1/proposals/{proposal_id}/reject/finish.
func (s *Server) FinishRejectProposal(w http.ResponseWriter, r *http.Request, proposalID string, _ apigen.FinishRejectProposalParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	if _, ok := readIdempotencyKey(r); !ok {
		invalidParameter(w)
		return
	}
	assertion, ok := decodeApproveReleaseBody(r)
	if !ok {
		invalidParameter(w)
		return
	}
	resp, err := s.service.FinishRejectProposal(r.Context(), p, proposalID, assertion)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
