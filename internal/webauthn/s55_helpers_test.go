package webauthn_test

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_55_1_WebAuthnAdditiveHelpers(t *testing.T) {
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.MakeCredential(testRPID, testOrigin, []byte("registration-challenge"), []byte("u")); err != nil {
		t.Fatal(err)
	}
	challenge := testChallenge()
	a, err := auth.GetAssertion(testRPID, testOrigin, challenge[:], webauthntest.Mutate{})
	if err != nil {
		t.Fatal(err)
	}
	wantStr := base64.RawURLEncoding.EncodeToString(challenge[:])
	gotStr, gotBytes, err := webauthn.ChallengeFromClientData(a.ClientDataJSON)
	if err != nil {
		t.Fatalf("ChallengeFromClientData: %v", err)
	}
	if gotStr != wantStr || gotBytes != challenge {
		t.Errorf("ChallengeFromClientData = %q, %x; want %q, %x", gotStr, gotBytes, wantStr, challenge)
	}

	// Malformed client data and non-canonical challenges fail closed with the
	// shared reason codes.
	for _, raw := range [][]byte{
		[]byte(`{"type":"webauthn.get"`),
		[]byte(`{"type":"webauthn.get","challenge":"abc","origin":"` + testOrigin + `","challenge":"abc"}`),
		[]byte(`{"type":"webauthn.get","challenge":"AQID","origin":"` + testOrigin + `"}`),
	} {
		if _, _, err := webauthn.ChallengeFromClientData(raw); err == nil {
			t.Errorf("ChallengeFromClientData(%s) succeeded, want error", raw)
		}
	}

	count, err := webauthn.SignCountFromAuthenticatorData(a.AuthenticatorData)
	if err != nil || count != 1 {
		t.Errorf("SignCountFromAuthenticatorData = %d, %v; want 1", count, err)
	}
	for _, bad := range [][]byte{nil, make([]byte, 36), make([]byte, 38)} {
		if _, err := webauthn.SignCountFromAuthenticatorData(bad); !errors.Is(err, webauthn.ErrMalformedAuthenticatorData) {
			t.Errorf("SignCountFromAuthenticatorData(len %d) = %v, want malformed_authenticator_data", len(bad), err)
		}
	}
}
