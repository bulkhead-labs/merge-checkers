package httpapi

import (
	"net/http"
	"net/url"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// ExplainHold serves GET /v1/prs/{owner}/{repo}/{number}/explain.
func (s *Server) ExplainHold(w http.ResponseWriter, r *http.Request, owner, repo string, number int64, params apigen.ExplainHoldParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	detail := params.Detail != nil && *params.Detail
	out, err := s.service.ExplainHold(r.Context(), p, api.ExplainHoldParams{
		Owner: owner, Repo: repo, Number: number, Detail: detail,
	})
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// RunDoctor serves GET /v1/doctor with strict query validation: only `repo`
// (at most once) and `branch` (repeatable, at most api.MaxDoctorBranches unique
// valid branches) are accepted; unknown keys, duplicate repo values, empty
// values, too many branches and malformed encoding are 400 invalid_parameter.
func (s *Server) RunDoctor(w http.ResponseWriter, r *http.Request, _ apigen.RunDoctorParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request parameter")
		return
	}
	params := api.RunDoctorParams{}
	for key, vals := range values {
		switch key {
		case "repo":
			if len(vals) != 1 || vals[0] == "" {
				writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request parameter")
				return
			}
			params.Repo = vals[0]
		case "branch":
			if len(vals) == 0 {
				writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request parameter")
				return
			}
			for _, b := range vals {
				if b == "" {
					writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request parameter")
					return
				}
			}
			params.Branches = append(params.Branches, vals...)
			if len(params.Branches) > api.MaxDoctorBranches {
				writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request parameter")
				return
			}
		default:
			writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request parameter")
			return
		}
	}
	report, err := s.service.RunDoctor(r.Context(), p, params)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}
