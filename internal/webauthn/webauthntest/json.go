package webauthntest

import (
	"encoding/base64"
	"encoding/json"
)

// PublicKeyCredential is the browser toJSON() shape for a credential.
type PublicKeyCredential struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response any    `json:"response"`
}

// AttestationResponse is the browser response member for registration.
type AttestationResponse struct {
	AttestationObject string `json:"attestationObject"`
	ClientDataJSON    string `json:"clientDataJSON"`
}

// AssertionResponse is the browser response member for an assertion.
type AssertionResponse struct {
	AuthenticatorData string  `json:"authenticatorData"`
	ClientDataJSON    string  `json:"clientDataJSON"`
	Signature         string  `json:"signature"`
	UserHandle        *string `json:"userHandle,omitempty"`
}

// PublicKeyCredential returns the registration credential in browser shape.
func (r Registration) PublicKeyCredential() PublicKeyCredential {
	return PublicKeyCredential{
		ID:    base64.RawURLEncoding.EncodeToString(r.CredentialID),
		RawID: base64.RawURLEncoding.EncodeToString(r.CredentialID),
		Type:  "public-key",
		Response: AttestationResponse{
			AttestationObject: base64.RawURLEncoding.EncodeToString(r.AttestationObject),
			ClientDataJSON:    base64.RawURLEncoding.EncodeToString(r.ClientDataJSON),
		},
	}
}

// PublicKeyCredentialJSON marshals the registration browser JSON.
func (r Registration) PublicKeyCredentialJSON() ([]byte, error) {
	return json.Marshal(r.PublicKeyCredential())
}

// PublicKeyCredential returns the assertion credential in browser shape.
func (a Assertion) PublicKeyCredential() PublicKeyCredential {
	resp := AssertionResponse{
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(a.AuthenticatorData),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(a.ClientDataJSON),
		Signature:         base64.RawURLEncoding.EncodeToString(a.Signature),
	}
	if len(a.UserHandle) > 0 {
		h := base64.RawURLEncoding.EncodeToString(a.UserHandle)
		resp.UserHandle = &h
	}
	return PublicKeyCredential{
		ID:       base64.RawURLEncoding.EncodeToString(a.CredentialID),
		RawID:    base64.RawURLEncoding.EncodeToString(a.CredentialID),
		Type:     "public-key",
		Response: resp,
	}
}

// PublicKeyCredentialJSON marshals the assertion browser JSON.
func (a Assertion) PublicKeyCredentialJSON() ([]byte, error) {
	return json.Marshal(a.PublicKeyCredential())
}
