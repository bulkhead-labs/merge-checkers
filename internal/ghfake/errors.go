package ghfake

import (
	"encoding/json"
	"net/http"
)

// apiError is a GitHub-shaped error response. Every error ghfake writes goes
// through this type.
type apiError struct {
	Status           int               `json:"-"`
	Message          string            `json:"message"`
	DocumentationURL string            `json:"documentation_url"`
	StatusField      int               `json:"status"`
	Errors           []apiErrorItem    `json:"errors,omitempty"`
	Headers          map[string]string `json:"-"`
}

type apiErrorItem struct {
	Resource string `json:"resource,omitempty"`
	Field    string `json:"field,omitempty"`
	Code     string `json:"code,omitempty"`
	Message  string `json:"message,omitempty"`
}

const docsURL = "https://docs.github.com/rest"

func newAPIError(status int, message string) *apiError {
	return &apiError{
		Status:           status,
		Message:          message,
		DocumentationURL: docsURL,
		StatusField:      status,
	}
}

func validationError(message string, items ...apiErrorItem) *apiError {
	e := newAPIError(http.StatusUnprocessableEntity, message)
	e.Errors = items
	return e
}

func notFound() *apiError {
	return newAPIError(http.StatusNotFound, "Not Found")
}

func notImplemented(method, pattern string) *apiError {
	return newAPIError(http.StatusNotImplemented, "ghfake: not implemented: "+method+" "+pattern)
}

func notImplementedField(operationID, field string) *apiError {
	return newAPIError(http.StatusNotImplemented, "ghfake: not implemented: "+operationID+" field \""+field+"\"")
}

func writeAPIError(w http.ResponseWriter, err *apiError) {
	if err == nil {
		err = newAPIError(http.StatusInternalServerError, "Internal error")
	}
	for k, v := range err.Headers {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(err.Status)
	_ = json.NewEncoder(w).Encode(err)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeBodyField(raw map[string]json.RawMessage, key string, dst any) *apiError {
	data, ok := raw[key]
	if !ok {
		return nil
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return validationError("Validation Failed", apiErrorItem{Resource: "Field", Field: key, Code: "invalid"})
	}
	return nil
}
