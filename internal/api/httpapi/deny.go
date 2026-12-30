package httpapi

import (
	"net/http"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

const (
	denyRestartMessage    = "There is no open deny for this pull request here: it ran out, was already used or was started somewhere else. Start again."
	denyKeyWaitingMessage = "Your key is still waiting before it can be used. Wait, or use another key."
)

// BeginDeny serves POST /v1/prs/{owner}/{repo}/{number}/deny/begin.
func (s *Server) BeginDeny(w http.ResponseWriter, r *http.Request, owner, repo string, number int64, _ apigen.BeginDenyParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	if _, ok := readIdempotencyKey(r); !ok {
		invalidParameter(w)
		return
	}
	body, err := decodeEnrollBody(r, []string{"reason"}, nil)
	if err != nil {
		invalidParameter(w)
		return
	}
	reason, ok := rawJSONString(body["reason"])
	if !ok {
		invalidParameter(w)
		return
	}
	resp, err := s.service.BeginDeny(r.Context(), p, api.GetPRParams{Owner: owner, Repo: repo, Number: number}, reason)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// FinishDeny serves POST /v1/prs/{owner}/{repo}/{number}/deny/finish.
func (s *Server) FinishDeny(w http.ResponseWriter, r *http.Request, owner, repo string, number int64, _ apigen.FinishDenyParams) {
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
	resp, err := s.service.FinishDeny(r.Context(), p, api.GetPRParams{Owner: owner, Repo: repo, Number: number}, assertion)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
