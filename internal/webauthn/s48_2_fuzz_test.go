package webauthn_test

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func FuzzVerifyAssertion(f *testing.F) {
	auth, err := webauthntest.New(webauthntest.Options{UP: true, UV: true})
	if err != nil {
		f.Fatalf("webauthntest.New: %v", err)
	}
	chal := sha256.Sum256([]byte("fuzz seed challenge"))
	reg, err := auth.MakeCredential(testRPID, testOrigin, chal[:], []byte("user-48"))
	if err != nil {
		f.Fatalf("MakeCredential: %v", err)
	}
	a, err := auth.GetAssertion(testRPID, testOrigin, chal[:], webauthntest.Mutate{})
	if err != nil {
		f.Fatalf("GetAssertion: %v", err)
	}
	validCredID := append([]byte(nil), reg.CredentialID...)
	validSPKI := append([]byte(nil), reg.SPKI...)
	validAuthData := append([]byte(nil), a.AuthenticatorData...)
	validClientData := append([]byte(nil), a.ClientDataJSON...)
	validSig := append([]byte(nil), a.Signature...)
	validUserHandle := append([]byte(nil), a.UserHandle...)
	validCredBE := false
	validCredCount := uint32(0)
	validAlg := int64(webauthn.ES256)

	f.Add(validCredID, validSPKI, validCredBE, validCredCount, testRPID, testOrigin, chal[:],
		validAuthData, validClientData, validSig, validUserHandle, validAlg)

	f.Fuzz(func(t *testing.T,
		credID, spki []byte, credBE bool, credCount uint32,
		rpID, origin string, challenge, authData, clientData, sig, userHandle []byte, alg int64,
	) {
		var ch [32]byte
		copy(ch[:], challenge)
		cred := webauthn.Credential{
			ID:             credID,
			Alg:            webauthn.Alg(alg),
			PublicKey:      spki,
			BackupEligible: credBE,
			SignCount:      credCount,
		}
		exp := webauthn.Expect{RPID: rpID, Origin: origin, Challenge: ch}
		assertion := webauthn.Assertion{
			CredentialID:      credID,
			AuthenticatorData: authData,
			ClientDataJSON:    clientData,
			Signature:         sig,
			UserHandle:        userHandle,
		}
		_, err := webauthn.VerifyAssertion(cred, exp, assertion)
		if err != nil {
			return
		}
		// An accepted input must not have changed any verified byte or
		// expectation. UserHandle is not signed and may vary.
		if !bytes.Equal(credID, validCredID) || !bytes.Equal(spki, validSPKI) ||
			credBE != validCredBE || credCount != validCredCount ||
			rpID != testRPID || origin != testOrigin || ch != chal ||
			!bytes.Equal(authData, validAuthData) || !bytes.Equal(clientData, validClientData) ||
			!bytes.Equal(sig, validSig) || webauthn.Alg(alg) != webauthn.ES256 {
			t.Fatalf("accepted a mutation of the valid assertion")
		}
	})
}
