package signer

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
)

const maxRequestBody = 64 << 10

// Handler serves exactly the two internal signer endpoints.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/v1/mint-read-token", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeProblem(w, newAPIError(http.StatusMethodNotAllowed, "invalid_request", "method not allowed"))
			return
		}
		var req MintRequest
		if apiErr := decodeJSONRequest(w, r, &req); apiErr != nil {
			writeProblem(w, apiErr)
			return
		}
		resp, apiErr := s.MintReadToken(r.Context(), req)
		if apiErr != nil {
			writeProblem(w, apiErr)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("/internal/v1/settle", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeProblem(w, newAPIError(http.StatusMethodNotAllowed, "invalid_request", "method not allowed"))
			return
		}
		var req SettleRequest
		if apiErr := decodeJSONRequest(w, r, &req); apiErr != nil {
			writeProblem(w, apiErr)
			return
		}
		resp, apiErr := s.Settle(r.Context(), req)
		if apiErr != nil {
			writeProblem(w, apiErr)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	return mux
}

func decodeJSONRequest(w http.ResponseWriter, r *http.Request, out any) *APIError {
	ct := r.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return newAPIError(http.StatusUnsupportedMediaType, "invalid_request", "Content-Type must be application/json")
	}
	if r.ContentLength > maxRequestBody {
		return newAPIError(http.StatusRequestEntityTooLarge, "invalid_request", "request body too large")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return newAPIError(http.StatusRequestEntityTooLarge, "invalid_request", "request body too large")
		}
		return newAPIError(http.StatusBadRequest, "invalid_request", "malformed JSON request")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return newAPIError(http.StatusRequestEntityTooLarge, "invalid_request", "request body too large")
		}
		return newAPIError(http.StatusBadRequest, "invalid_request", "trailing data after JSON request")
	}
	return nil
}

type problemBody struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

func writeProblem(w http.ResponseWriter, apiErr *APIError) {
	status := apiErr.Status
	if status == 0 {
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	body := problemBody{
		Type:   "about:blank",
		Title:  http.StatusText(status),
		Status: status,
		Code:   apiErr.Code,
		Detail: apiErr.Detail,
	}
	_ = json.NewEncoder(w).Encode(body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"type":"about:blank","title":"Internal Server Error","status":500,"code":"recompute_error"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
