package httpapi

import (
	"net/http"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

const (
	// In the past tense, because the page shows them for as long as its dialog is
	// open. Each says only what the refusal proves, for whoever gets it.
	denyRepeatedMessage     = "You had already denied this pull request, and that deny still stood for its latest commit."
	denyLimitMessage        = "You had already signed at least 64 denies for this commit from other pull requests, and they still stood."
	denyNotReadyMessage     = "The gate didn't know this pull request's base branch. If it is open, try again after the next push."
	denyRestartMessage      = "The gate had no open deny of this pull request from this sign-in. It may have run out, been used or replaced, or the gate may have restarted. Start again."
	denyRulesChangedMessage = "The rules changed after you started. Read them, then start again."
	denyKeyWaitingMessage   = "Every key you could deny with was still waiting before it could be used. My keys shows until when."
	denyNotListedMessage    = "You weren't on the release list, so you couldn't deny it."
	denyKeyRefusedMessage   = "You had no key that the rules accepted."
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
