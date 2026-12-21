package httpapi

import (
	"io"
	"mime"
	"net/http"
	"regexp"
	"unicode"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

const maxReleaseBody = 256 << 10

var releaseRequestIDPattern = regexp.MustCompile(`^rrq_[0-9a-f]{32}$`)

func readIdempotencyKey(r *http.Request) (string, bool) {
	values := r.Header.Values("Idempotency-Key")
	if len(values) == 0 {
		return "", true
	}
	if len(values) != 1 {
		return "", false
	}
	key := values[0]
	if len(key) < 1 || len(key) > 128 || !utf8.ValidString(key) {
		return "", false
	}
	for _, ch := range key {
		if unicode.IsControl(ch) {
			return "", false
		}
	}
	return key, true
}

func decodeCreateReleaseBody(r *http.Request) (string, bool) {
	if r.Body == nil {
		return "", false
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxReleaseBody+1))
	if err != nil || len(body) > maxReleaseBody {
		return "", false
	}
	top, err := parseStrictJSONObject(body)
	if err != nil || len(top) != 1 {
		return "", false
	}
	raw, ok := top["decision_id"]
	if !ok {
		return "", false
	}
	decisionID, ok := rawJSONString(raw)
	if !ok || len(decisionID) != 64 || !facts.ValidLowerHex(decisionID, 64) {
		return "", false
	}
	return decisionID, true
}

func decodeApproveReleaseBody(r *http.Request) (facts.ReleaseAssertion, bool) {
	if r.Body == nil {
		return facts.ReleaseAssertion{}, false
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return facts.ReleaseAssertion{}, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxReleaseBody+1))
	if err != nil || len(body) > maxReleaseBody {
		return facts.ReleaseAssertion{}, false
	}
	top, err := parseStrictJSONObject(body)
	if err != nil || len(top) != 1 {
		return facts.ReleaseAssertion{}, false
	}
	rawAssertion, ok := top["assertion"]
	if !ok {
		return facts.ReleaseAssertion{}, false
	}
	assertion, err := facts.DecodeReleaseAssertion(rawAssertion)
	if err != nil {
		return facts.ReleaseAssertion{}, false
	}
	return assertion, true
}

// CreateReleaseRequest serves POST /v1/release-requests.
func (s *Server) CreateReleaseRequest(w http.ResponseWriter, r *http.Request, params apigen.CreateReleaseRequestParams) {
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
	decisionID, ok := decodeCreateReleaseBody(r)
	if !ok {
		invalidParameter(w)
		return
	}
	resp, created, err := s.service.CreateReleaseRequest(r.Context(), p, decisionID, key)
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

// GetReleaseRequest serves GET /v1/release-requests/{request_id}.
func (s *Server) GetReleaseRequest(w http.ResponseWriter, r *http.Request, requestID string) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	if !releaseRequestIDPattern.MatchString(requestID) {
		invalidParameter(w)
		return
	}
	resp, err := s.service.GetReleaseRequest(r.Context(), p, requestID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// ApproveReleaseRequest serves POST /v1/release-requests/{request_id}/approve.
func (s *Server) ApproveReleaseRequest(w http.ResponseWriter, r *http.Request, requestID string, params apigen.ApproveReleaseRequestParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}
	if !releaseRequestIDPattern.MatchString(requestID) {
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
	resp, err := s.service.ApproveReleaseRequest(r.Context(), p, requestID, assertion, key)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
