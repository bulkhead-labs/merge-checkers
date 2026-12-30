package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
)

const maxEnrollBody = 256 << 10

var errBadEnrollBody = errors.New("invalid enrollment request body")

func decodeEnrollBody(r *http.Request, required, optional []string) (map[string]json.RawMessage, error) {
	if r.Body == nil {
		return nil, errBadEnrollBody
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return nil, errBadEnrollBody
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxEnrollBody+1))
	if err != nil || len(body) > maxEnrollBody {
		return nil, errBadEnrollBody
	}
	top, err := parseStrictJSONObject(body)
	if err != nil {
		return nil, errBadEnrollBody
	}
	allowed := map[string]bool{}
	for _, k := range required {
		allowed[k] = true
		if _, ok := top[k]; !ok {
			return nil, errBadEnrollBody
		}
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for k := range top {
		if !allowed[k] {
			return nil, errBadEnrollBody
		}
	}
	return top, nil
}

func rawJSONString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

const (
	enrollWrongAccountMessage    = "This isn't the GitHub account the invite was made for. Switch accounts and try again."
	enrollLinkUnavailableMessage = "This link has expired, was already used or isn't valid. Ask an admin for a new link."
	enrollSignInFailedMessage    = "GitHub sign-in didn't finish. Open the invite link again. If it still fails, ask for a new one."
	enrollSyncedPasskeyMessage   = "This key is a synced passkey, and the current policy doesn't allow synced passkeys. Use a hardware or device-bound key, or ask an admin to allow synced passkeys."
)

func writeEnrollError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, enroll.ErrInvalidParameter):
		writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request parameter")
	case errors.Is(err, enroll.ErrSyncedPasskeyNotAllowed):
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, enrollSyncedPasskeyMessage)
	case errors.Is(err, enroll.ErrWrongGitHubAccount):
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, enrollWrongAccountMessage)
	case errors.Is(err, enroll.ErrInviteUnavailable):
		writeProblem(w, http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated, enrollLinkUnavailableMessage)
	case errors.Is(err, enroll.ErrGitHubSignInFailed):
		writeProblem(w, http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated, enrollSignInFailedMessage)
	case errors.Is(err, enroll.ErrUnauthenticated):
		writeProblem(w, http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated, "authentication required")
	case errors.Is(err, enroll.ErrForbidden):
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, "caller is not allowed to perform this operation")
	case errors.Is(err, enroll.ErrConflict):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeConflict, "resource conflict")
	case errors.Is(err, enroll.ErrInvalidState):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeInvalidState, "resource state does not allow this operation")
	case errors.Is(err, enroll.ErrNotFound):
		writeProblem(w, http.StatusNotFound, apigen.ProblemCodeNotFound, "not found")
	case errors.Is(err, enroll.ErrChainInvalid):
		writeProblem(w, http.StatusInternalServerError, apigen.ProblemCodeChainInvalid, "event log chain verification failed")
	default:
		writeProblem(w, http.StatusInternalServerError, apigen.ProblemCodeInternal, "internal error")
	}
}

func readStrictCookie(r *http.Request, name string) (string, bool) {
	count := 0
	value := ""
	for _, header := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(header, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			cookieName, val, ok := strings.Cut(part, "=")
			cookieName = strings.TrimSpace(cookieName)
			if !ok || cookieName != name {
				continue
			}
			if strings.ContainsAny(val, " \t\r\n\"\\,") {
				return "", false
			}
			count++
			if count > 1 {
				return "", false
			}
			value = val
		}
	}
	if count != 1 || value == "" {
		return "", false
	}
	return value, true
}

func readOAuthCookie(r *http.Request) (string, bool) {
	return readStrictCookie(r, enroll.OAuthCookieName)
}

func readProofCookie(r *http.Request) (string, bool) {
	return readStrictCookie(r, enroll.ProofCookieName)
}

func setEnrollCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearEnrollCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func setOAuthCookie(w http.ResponseWriter, value string, maxAge int) {
	setEnrollCookie(w, enroll.OAuthCookieName, value, maxAge)
}

func clearOAuthCookie(w http.ResponseWriter) {
	clearEnrollCookie(w, enroll.OAuthCookieName)
}

func setProofCookie(w http.ResponseWriter, value string, maxAge int) {
	setEnrollCookie(w, enroll.ProofCookieName, value, maxAge)
}

func clearProofCookie(w http.ResponseWriter) {
	clearEnrollCookie(w, enroll.ProofCookieName)
}

// GetSetupStatus serves GET /v1/setup. Public: returns only setup_required.
func (s *Server) GetSetupStatus(w http.ResponseWriter, r *http.Request) {
	required, err := s.enroll.SetupRequired(r.Context())
	if err != nil {
		writeEnrollError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, apigen.SetupStatus{SetupRequired: required})
}

// InspectEnrollInvite serves POST /v1/enroll/inspect. Public: returns only
// kind, org and expiry; bad/used/expired values share one 401 and nothing is
// consumed.
func (s *Server) InspectEnrollInvite(w http.ResponseWriter, r *http.Request, params apigen.InspectEnrollInviteParams) {
	body, err := decodeEnrollBody(r, []string{"invite_token"}, nil)
	if err != nil {
		invalidParameter(w)
		return
	}
	token, ok := rawJSONString(body["invite_token"])
	if !ok {
		invalidParameter(w)
		return
	}
	res, err := s.enroll.InspectInvite(r.Context(), token)
	if err != nil {
		writeEnrollError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, apigen.EnrollInviteInspection{
		Kind:      apigen.EnrollInviteInspectionKind(res.Kind),
		Org:       res.Org,
		ExpiresAt: res.ExpiresAt,
	})
}

// BeginEnrollGitHubLink serves POST /v1/enroll/github/start.
func (s *Server) BeginEnrollGitHubLink(w http.ResponseWriter, r *http.Request, params apigen.BeginEnrollGitHubLinkParams) {
	body, err := decodeEnrollBody(r, []string{"invite_token"}, nil)
	if err != nil {
		invalidParameter(w)
		return
	}
	token, ok := rawJSONString(body["invite_token"])
	if !ok {
		invalidParameter(w)
		return
	}
	res, err := s.enroll.BeginGitHubLink(r.Context(), token)
	if err != nil {
		writeEnrollError(w, err)
		return
	}
	setOAuthCookie(w, res.CookieValue, res.CookieMaxAge)
	writeJSON(w, http.StatusOK, apigen.EnrollGitHubStartResponse{AuthorizeUrl: res.AuthorizeURL})
}

// FinishEnrollGitHubLink serves POST /v1/enroll/github/finish.
func (s *Server) FinishEnrollGitHubLink(w http.ResponseWriter, r *http.Request, params apigen.FinishEnrollGitHubLinkParams) {
	body, err := decodeEnrollBody(r, []string{"invite_token", "code", "state"}, nil)
	if err != nil {
		invalidParameter(w)
		return
	}
	token, ok1 := rawJSONString(body["invite_token"])
	code, ok2 := rawJSONString(body["code"])
	state, ok3 := rawJSONString(body["state"])
	if !ok1 || !ok2 || !ok3 || code == "" || state == "" {
		invalidParameter(w)
		return
	}
	cookie, ok := readOAuthCookie(r)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated, enrollSignInFailedMessage)
		return
	}
	res, err := s.enroll.FinishGitHubLink(r.Context(), token, code, state, cookie)
	if err != nil {
		writeEnrollError(w, err)
		return
	}
	clearOAuthCookie(w)
	setProofCookie(w, res.ProofCookieValue, res.ProofCookieMaxAge)
	writeJSON(w, http.StatusOK, apigen.EnrollGitHubFinishResponse{Person: res.Person})
}

// RedeemEnrollInvite serves POST /v1/enroll/redeem.
func (s *Server) RedeemEnrollInvite(w http.ResponseWriter, r *http.Request, params apigen.RedeemEnrollInviteParams) {
	body, err := decodeEnrollBody(r, []string{"invite_token"}, nil)
	if err != nil {
		invalidParameter(w)
		return
	}
	token, ok := rawJSONString(body["invite_token"])
	if !ok {
		invalidParameter(w)
		return
	}
	proof, _ := readProofCookie(r)
	resp, err := s.enroll.Redeem(r.Context(), token, proof)
	if err != nil {
		if errors.Is(err, enroll.ErrEnrollmentProof) {
			clearProofCookie(w)
		}
		writeEnrollError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// CreateEnrollInvite serves POST /v1/enroll/invites.
func (s *Server) CreateEnrollInvite(w http.ResponseWriter, r *http.Request, params apigen.CreateEnrollInviteParams) {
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
	body, err := decodeEnrollBody(r, []string{"proposal_id"}, nil)
	if err != nil {
		invalidParameter(w)
		return
	}
	proposalID, ok := rawJSONString(body["proposal_id"])
	if !ok || !proposalIDPattern.MatchString(proposalID) {
		invalidParameter(w)
		return
	}
	resp, _, err := s.service.CreateEnrollInvite(r.Context(), p, proposalID, key)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

// decodeAttestation strictly decodes a WebAuthnAttestation object. The service
// checks the encoding of each field.
func decodeAttestation(raw json.RawMessage) (enroll.RegisterInput, bool) {
	fields, err := parseStrictJSONObject(raw)
	if err != nil {
		return enroll.RegisterInput{}, false
	}
	for k := range fields {
		switch k {
		case "credential_id", "client_data_json", "attestation_object", "transports":
		default:
			return enroll.RegisterInput{}, false
		}
	}
	var in enroll.RegisterInput
	var ok1, ok2, ok3 bool
	in.CredentialID, ok1 = rawJSONString(fields["credential_id"])
	in.ClientDataJSON, ok2 = rawJSONString(fields["client_data_json"])
	in.AttestationObject, ok3 = rawJSONString(fields["attestation_object"])
	if !ok1 || !ok2 || !ok3 {
		return enroll.RegisterInput{}, false
	}
	if rawTr, ok := fields["transports"]; ok {
		trimmed := bytes.TrimSpace(rawTr)
		if len(trimmed) == 0 || trimmed[0] != '[' || json.Unmarshal(trimmed, &in.Transports) != nil {
			return enroll.RegisterInput{}, false
		}
	}
	return in, true
}

// FinishEnroll serves POST /v1/enroll/register.
func (s *Server) FinishEnroll(w http.ResponseWriter, r *http.Request, params apigen.FinishEnrollParams) {
	body, err := decodeEnrollBody(r, []string{"invite_token", "challenge_id", "attestation"}, nil)
	if err != nil {
		invalidParameter(w)
		return
	}
	token, ok1 := rawJSONString(body["invite_token"])
	challengeID, ok2 := rawJSONString(body["challenge_id"])
	if !ok1 || !ok2 {
		invalidParameter(w)
		return
	}
	in, ok := decodeAttestation(body["attestation"])
	if !ok {
		invalidParameter(w)
		return
	}
	in.InviteToken, in.ChallengeID = token, challengeID
	in.ProofCookie, _ = readProofCookie(r)
	resp, err := s.enroll.FinishEnroll(r.Context(), in)
	if err != nil {
		if errors.Is(err, enroll.ErrEnrollmentProof) {
			clearProofCookie(w)
		}
		writeEnrollError(w, err)
		return
	}
	clearProofCookie(w)
	writeJSON(w, http.StatusCreated, resp)
}
