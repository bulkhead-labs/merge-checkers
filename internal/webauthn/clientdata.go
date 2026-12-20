package webauthn

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"unicode/utf8"
)

const maxClientDataJSON = 8 << 10

type clientData struct {
	typ              string
	challenge        string
	origin           string
	crossOrigin      bool
	topOriginPresent bool
	tokenBinding     string // empty when absent; otherwise the status value
}

// parseClientData parses and validates the collected client data. Duplicate
// top-level keys are refused so that a second parser can never read a
// different member value than this package verified. Unknown members are
// ignored, as WebAuthn requires.
func parseClientData(raw []byte) (clientData, Reason) {
	var cd clientData
	if len(raw) == 0 || len(raw) > maxClientDataJSON || !utf8.Valid(raw) {
		return cd, ReasonMalformedClientData
	}
	trimmed := trimJSONSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return cd, ReasonMalformedClientData
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil || fields == nil {
		return cd, ReasonMalformedClientData
	}
	// Walk the top-level members again to detect duplicate keys. The first
	// pass above validated the JSON and rejects trailing data; this pass only
	// needs to observe every top-level key.
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if _, err := dec.Token(); err != nil {
		return cd, ReasonMalformedClientData
	}
	seen := make(map[string]bool, len(fields))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return cd, ReasonMalformedClientData
		}
		key, ok := tok.(string)
		if !ok {
			return cd, ReasonMalformedClientData
		}
		if seen[key] {
			return cd, ReasonMalformedClientData
		}
		seen[key] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return cd, ReasonMalformedClientData
		}
	}
	if _, err := dec.Token(); err != nil {
		return cd, ReasonMalformedClientData
	}

	typeRaw, ok := fields["type"]
	if !ok {
		return cd, ReasonMalformedClientData
	}
	typ, ok := rawString(typeRaw)
	if !ok {
		return cd, ReasonMalformedClientData
	}
	challengeRaw, ok := fields["challenge"]
	if !ok {
		return cd, ReasonMalformedClientData
	}
	challenge, ok := rawString(challengeRaw)
	if !ok {
		return cd, ReasonMalformedClientData
	}
	originRaw, ok := fields["origin"]
	if !ok {
		return cd, ReasonMalformedClientData
	}
	origin, ok := rawString(originRaw)
	if !ok {
		return cd, ReasonMalformedClientData
	}
	var crossOrigin bool
	if raw, ok := fields["crossOrigin"]; ok {
		t := trimJSONSpace(raw)
		switch string(t) {
		case "true":
			crossOrigin = true
		case "false":
			crossOrigin = false
		default:
			return cd, ReasonMalformedClientData
		}
	}
	topOriginPresent := false
	if raw, ok := fields["topOrigin"]; ok {
		if _, ok := rawString(raw); !ok {
			return cd, ReasonMalformedClientData
		}
		topOriginPresent = true
	}
	var tokenBindingStatus string
	if raw, ok := fields["tokenBinding"]; ok {
		t := trimJSONSpace(raw)
		if len(t) == 0 || t[0] != '{' {
			return cd, ReasonMalformedClientData
		}
		var tb map[string]json.RawMessage
		if err := json.Unmarshal(t, &tb); err != nil || tb == nil {
			return cd, ReasonMalformedClientData
		}
		statusRaw, ok := tb["status"]
		if !ok {
			return cd, ReasonMalformedClientData
		}
		status, ok := rawString(statusRaw)
		if !ok {
			return cd, ReasonMalformedClientData
		}
		switch status {
		case "present", "supported", "not-supported":
			tokenBindingStatus = status
		default:
			return cd, ReasonMalformedClientData
		}
	}

	cd.typ = typ
	cd.challenge = challenge
	cd.origin = origin
	cd.crossOrigin = crossOrigin
	cd.topOriginPresent = topOriginPresent
	cd.tokenBinding = tokenBindingStatus
	return cd, ""
}

// trimJSONSpace trims only RFC 8259 JSON whitespace (space, tab, CR, LF),
// not the wider Unicode whitespace set accepted by bytes.TrimSpace.
func trimJSONSpace(raw []byte) []byte {
	return bytes.Trim(raw, " \t\r\n")
}

func rawString(raw json.RawMessage) (string, bool) {
	t := trimJSONSpace(raw)
	if len(t) == 0 || t[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(t, &s); err != nil {
		return "", false
	}
	return s, true
}

func verifyClientData(cd clientData, exp Expect) Reason {
	if cd.typ != "webauthn.get" {
		return ReasonWrongType
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(cd.challenge)
	if err != nil || len(decoded) != len(exp.Challenge) {
		return ReasonChallengeMismatch
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != cd.challenge {
		return ReasonChallengeMismatch
	}
	if subtle.ConstantTimeCompare(decoded, exp.Challenge[:]) != 1 {
		return ReasonChallengeMismatch
	}
	if cd.origin != exp.Origin {
		return ReasonWrongOrigin
	}
	if cd.crossOrigin || cd.topOriginPresent {
		return ReasonCrossOrigin
	}
	if cd.tokenBinding == "present" {
		return ReasonUnsupportedClientData
	}
	return ""
}
