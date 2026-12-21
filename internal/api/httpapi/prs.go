package httpapi

import (
	"net/http"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// ListPRs serves GET /v1/prs.
func (s *Server) ListPRs(w http.ResponseWriter, r *http.Request, params apigen.ListPRsParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	serviceParams := api.ListPRsParams{Limit: 50}
	if params.Limit != nil {
		serviceParams.Limit = *params.Limit
	}
	if params.Cursor != nil {
		serviceParams.Cursor = *params.Cursor
	}
	if params.Repo != nil {
		serviceParams.Repo = *params.Repo
	}
	if params.Status != nil {
		serviceParams.Status = string(*params.Status)
	}
	list, err := s.service.ListPRs(r.Context(), p, serviceParams)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// GetPRContent serves GET /v1/prs/{owner}/{repo}/{number}/content.
func (s *Server) GetPRContent(w http.ResponseWriter, r *http.Request, owner, repo string, number int64) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	content, err := s.service.GetPRContent(r.Context(), p, api.GetPRParams{Owner: owner, Repo: repo, Number: number})
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, content)
}

// GetPR serves GET /v1/prs/{owner}/{repo}/{number}.
func (s *Server) GetPR(w http.ResponseWriter, r *http.Request, owner, repo string, number int64) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	detail, err := s.service.GetPR(r.Context(), p, api.GetPRParams{Owner: owner, Repo: repo, Number: number})
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}
