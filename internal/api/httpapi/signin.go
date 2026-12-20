package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

const maxSignInBody = 64 << 10

var errBadSignInBody = errors.New("invalid sign-in request body")

// BeginSignIn serves POST /v1/auth/sign-in/begin.
func (s *Server) BeginSignIn(w http.ResponseWriter, r *http.Request, params apigen.BeginSignInParams) {
	resp, err := s.signIn.BeginSignIn(r.Context())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// FinishSignIn serves POST /v1/auth/sign-in/finish.
func (s *Server) FinishSignIn(w http.ResponseWriter, r *http.Request, params apigen.FinishSignInParams) {
	assertion, err := decodeSignInFinish(r)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request body")
		return
	}
	result, err := s.signIn.FinishSignIn(r.Context(), assertion)
	if err != nil {
		if errors.Is(err, api.ErrUnauthenticated) {
			writeProblem(w, http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated, "authentication failed")
			return
		}
		writeServiceError(w, err)
		return
	}
	setSessionCookie(w, result.Token, result.MaxAge)
	writeJSON(w, http.StatusOK, result.Session)
}

func decodeSignInFinish(r *http.Request) (api.SignInAssertion, error) {
	if r.Body == nil {
		return api.SignInAssertion{}, errBadSignInBody
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return api.SignInAssertion{}, errBadSignInBody
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxSignInBody+1))
	if err != nil || len(body) > maxSignInBody {
		return api.SignInAssertion{}, errBadSignInBody
	}
	top, err := parseStrictJSONObject(body)
	if err != nil {
		return api.SignInAssertion{}, errBadSignInBody
	}
	if len(top) != 1 {
		return api.SignInAssertion{}, errBadSignInBody
	}
	rawAssertion, ok := top["assertion"]
	if !ok {
		return api.SignInAssertion{}, errBadSignInBody
	}
	assertionObj, err := parseStrictJSONObject(rawAssertion)
	if err != nil {
		return api.SignInAssertion{}, errBadSignInBody
	}
	allowed := map[string]bool{
		"credential_id":      true,
		"authenticator_data": true,
		"client_data_json":   true,
		"signature":          true,
		"user_handle":        true,
	}
	for key := range assertionObj {
		if !allowed[key] {
			return api.SignInAssertion{}, errBadSignInBody
		}
	}
	str := func(key string, required bool) (string, bool, error) {
		raw, ok := assertionObj[key]
		if !ok {
			if required {
				return "", false, errBadSignInBody
			}
			return "", false, nil
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '"' {
			return "", false, errBadSignInBody
		}
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", false, errBadSignInBody
		}
		return s, true, nil
	}
	credIDText, _, err := str("credential_id", true)
	if err != nil {
		return api.SignInAssertion{}, err
	}
	authDataText, _, err := str("authenticator_data", true)
	if err != nil {
		return api.SignInAssertion{}, err
	}
	clientDataText, _, err := str("client_data_json", true)
	if err != nil {
		return api.SignInAssertion{}, err
	}
	signatureText, _, err := str("signature", true)
	if err != nil {
		return api.SignInAssertion{}, err
	}
	userHandleText, hasUserHandle, err := str("user_handle", false)
	if err != nil {
		return api.SignInAssertion{}, err
	}
	credID, err := facts.DecodeCanonicalBase64URL(credIDText, 1, 1023)
	if err != nil {
		return api.SignInAssertion{}, errBadSignInBody
	}
	authData, err := facts.DecodeCanonicalBase64URL(authDataText, 1, 4096)
	if err != nil {
		return api.SignInAssertion{}, errBadSignInBody
	}
	clientData, err := facts.DecodeCanonicalBase64URL(clientDataText, 1, 16384)
	if err != nil {
		return api.SignInAssertion{}, errBadSignInBody
	}
	signature, err := facts.DecodeCanonicalBase64URL(signatureText, 1, 4096)
	if err != nil {
		return api.SignInAssertion{}, errBadSignInBody
	}
	var userHandle []byte
	if hasUserHandle && userHandleText != "" {
		userHandle, err = facts.DecodeCanonicalBase64URL(userHandleText, 1, 1024)
		if err != nil {
			return api.SignInAssertion{}, errBadSignInBody
		}
	}
	return api.SignInAssertion{
		CredentialID:      credID,
		AuthenticatorData: authData,
		ClientDataJSON:    clientData,
		Signature:         signature,
		UserHandle:        userHandle,
	}, nil
}

// parseStrictJSONObject parses exactly one JSON object with no duplicate keys
// and no trailing data.
func parseStrictJSONObject(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errBadSignInBody
	}
	out := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errBadSignInBody
		}
		if _, dup := out[key]; dup {
			return nil, errBadSignInBody
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	closing, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := closing.(json.Delim); !ok || delim != '}' {
		return nil, errBadSignInBody
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errBadSignInBody
	}
	return out, nil
}
