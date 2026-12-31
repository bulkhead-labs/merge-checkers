package httpapi

import (
	"net/http"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

const (
	rejectRestartMessage    = "There is no open reject for this change here: it ran out, was already used or was started somewhere else. Start again."
	rejectKeyWaitingMessage = "Your key is still waiting before it can be used. Wait, or use another key."
	rejectOwnRemovalMessage = "This change removes your own key or your place on the admin list, so another admin has to reject it."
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
