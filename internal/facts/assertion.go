package facts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// ReleaseAssertion is one assertion in the assertions array of a
// release.recorded event, in the same wire shape as the API contract's
// WebAuthnAssertion. Binary fields are canonical unpadded base64url.
type ReleaseAssertion struct {
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"user_handle,omitempty"`
}

// DecodeReleaseAssertion strictly decodes one release.recorded assertion. It
// accepts exactly the known fields, no unknown or duplicate fields, no
// trailing data, required JSON strings that are not null, and canonical
// unpadded base64url within the sizes the verifier accepts. Protocol checks
// (authenticator data length, ES256, flags, signature, counter) stay in
// internal/webauthn.
func DecodeReleaseAssertion(raw []byte) (ReleaseAssertion, error) {
	if len(raw) == 0 {
		return ReleaseAssertion{}, errors.New("release assertion is empty")
	}
	if len(raw) > 64*1024 {
		return ReleaseAssertion{}, errors.New("release assertion is too large")
	}
	if !utf8.Valid(raw) {
		return ReleaseAssertion{}, errors.New("release assertion is not valid UTF-8")
	}
	if err := jcs.CheckSurrogates(raw); err != nil {
		return ReleaseAssertion{}, fmt.Errorf("release assertion: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return ReleaseAssertion{}, fmt.Errorf("release assertion: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return ReleaseAssertion{}, errors.New("release assertion is not a JSON object")
	}
	fields := map[string]string{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return ReleaseAssertion{}, fmt.Errorf("release assertion: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return ReleaseAssertion{}, errors.New("release assertion key is not a string")
		}
		if _, dup := fields[key]; dup {
			return ReleaseAssertion{}, fmt.Errorf("release assertion has duplicate field %q", key)
		}
		valTok, err := dec.Token()
		if err != nil {
			return ReleaseAssertion{}, fmt.Errorf("release assertion: %w", err)
		}
		val, ok := valTok.(string)
		if !ok {
			return ReleaseAssertion{}, fmt.Errorf("release assertion field %q must be a JSON string", key)
		}
		fields[key] = val
	}
	end, err := dec.Token()
	if err != nil {
		return ReleaseAssertion{}, fmt.Errorf("release assertion: %w", err)
	}
	if delim, ok := end.(json.Delim); !ok || delim != '}' {
		return ReleaseAssertion{}, errors.New("release assertion is malformed")
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return ReleaseAssertion{}, errors.New("trailing data after release assertion")
		}
		return ReleaseAssertion{}, fmt.Errorf("release assertion: %w", err)
	}

	allowed := map[string]bool{
		"credential_id":      true,
		"authenticator_data": true,
		"client_data_json":   true,
		"signature":          true,
		"user_handle":        true,
	}
	for key := range fields {
		if !allowed[key] {
			return ReleaseAssertion{}, fmt.Errorf("unknown release assertion field %q", key)
		}
	}
	for _, key := range []string{"credential_id", "authenticator_data", "client_data_json", "signature"} {
		if _, ok := fields[key]; !ok {
			return ReleaseAssertion{}, fmt.Errorf("release assertion missing field %q", key)
		}
	}
	if _, err := DecodeCanonicalBase64URL(fields["credential_id"], 1, 1023); err != nil {
		return ReleaseAssertion{}, fmt.Errorf("credential_id %w", err)
	}
	if _, err := DecodeCanonicalBase64URL(fields["authenticator_data"], 1, 4096); err != nil {
		return ReleaseAssertion{}, fmt.Errorf("authenticator_data %w", err)
	}
	if _, err := DecodeCanonicalBase64URL(fields["client_data_json"], 1, 8192); err != nil {
		return ReleaseAssertion{}, fmt.Errorf("client_data_json %w", err)
	}
	if _, err := DecodeCanonicalBase64URL(fields["signature"], 1, 1024); err != nil {
		return ReleaseAssertion{}, fmt.Errorf("signature %w", err)
	}
	userHandle := ""
	if v, ok := fields["user_handle"]; ok {
		if v != "" {
			if _, err := DecodeCanonicalBase64URL(v, 1, 1024); err != nil {
				return ReleaseAssertion{}, fmt.Errorf("user_handle %w", err)
			}
		}
		userHandle = v
	}
	return ReleaseAssertion{
		CredentialID:      fields["credential_id"],
		AuthenticatorData: fields["authenticator_data"],
		ClientDataJSON:    fields["client_data_json"],
		Signature:         fields["signature"],
		UserHandle:        userHandle,
	}, nil
}
