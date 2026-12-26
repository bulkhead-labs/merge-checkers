package httpapi

import (
	"io"
	"mime"
	"net/http"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
)

const maxProposalBody = 1 << 20

func decodeCreateProposalBody(r *http.Request) (proposals.ActionRequest, bool) {
	if r.Body == nil {
		return proposals.ActionRequest{}, false
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return proposals.ActionRequest{}, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxProposalBody+1))
	if err != nil || len(body) > maxProposalBody {
		return proposals.ActionRequest{}, false
	}
	top, err := parseStrictJSONObject(body)
	if err != nil || len(top) != 1 {
		return proposals.ActionRequest{}, false
	}
	rawAction, ok := top["action"]
	if !ok {
		return proposals.ActionRequest{}, false
	}
	in, err := proposals.DecodeActionRequest(rawAction)
	if err != nil {
		return proposals.ActionRequest{}, false
	}
	return in, true
}

// CreateProposal serves POST /v1/proposals.
func (s *Server) CreateProposal(w http.ResponseWriter, r *http.Request, params apigen.CreateProposalParams) {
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
	in, ok := decodeCreateProposalBody(r)
	if !ok {
		invalidParameter(w)
		return
	}
	resp, created, err := s.service.CreateProposal(r.Context(), p, in, key)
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

// ListProposals serves GET /v1/proposals.
func (s *Server) ListProposals(w http.ResponseWriter, r *http.Request, params apigen.ListProposalsParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	if params.Limit != nil && (*params.Limit < 1 || *params.Limit > 100) {
		invalidParameter(w)
		return
	}
	if params.Status != nil && !params.Status.Valid() {
		invalidParameter(w)
		return
	}
	serviceParams := api.ListProposalsParams{Limit: 50}
	if params.Limit != nil {
		serviceParams.Limit = *params.Limit
	}
	if params.Cursor != nil {
		serviceParams.Cursor = *params.Cursor
	}
	if params.Status != nil {
		serviceParams.Status = string(*params.Status)
	}
	resp, err := s.service.ListProposals(r.Context(), p, serviceParams)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// GetProposal serves GET /v1/proposals/{proposal_id}.
func (s *Server) GetProposal(w http.ResponseWriter, r *http.Request, proposalID string) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	if !proposalIDPattern.MatchString(proposalID) {
		invalidParameter(w)
		return
	}
	resp, err := s.service.GetProposal(r.Context(), p, proposalID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// GetProposalPolicy serves GET /v1/proposals/{proposal_id}/policy.
func (s *Server) GetProposalPolicy(w http.ResponseWriter, r *http.Request, proposalID string) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	if !proposalIDPattern.MatchString(proposalID) {
		invalidParameter(w)
		return
	}
	resp, err := s.service.GetProposalPolicy(r.Context(), p, proposalID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// ApproveProposal serves POST /v1/proposals/{proposal_id}/approve.
func (s *Server) ApproveProposal(w http.ResponseWriter, r *http.Request, proposalID string, params apigen.ApproveProposalParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	if !proposalIDPattern.MatchString(proposalID) {
		invalidParameter(w)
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
	resp, err := s.service.ApproveProposal(r.Context(), p, proposalID, assertion, key)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
