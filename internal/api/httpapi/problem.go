package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

func problemBody(status int, code apigen.ProblemCode, detail string) apigen.Problem {
	body := apigen.Problem{
		Type:   "about:blank",
		Title:  http.StatusText(status),
		Status: status,
		Code:   code,
	}
	if detail != "" {
		body.Detail = &detail
	}
	return body
}

func writeProblem(w http.ResponseWriter, status int, code apigen.ProblemCode, detail string) {
	body, err := json.Marshal(problemBody(status, code, detail))
	if err != nil {
		http.Error(w, `{"type":"about:blank","title":"Internal Server Error","status":500,"code":"internal"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	data, err := json.Marshal(body)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, apigen.ProblemCodeInternal, "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func generatedParamError(w http.ResponseWriter, r *http.Request, err error) {
	// The generated binder passes parameter names and parse errors here, never
	// credentials; keep the detail stable and free of input echoes.
	writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request parameter")
}
