package webauthn_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
)

func knownReason(r webauthn.Reason) bool {
	for _, known := range webauthn.AllReasons() {
		if r == known {
			return true
		}
	}
	return false
}

func FuzzVerifyAssertion(f *testing.F) {
	var valid crossCase
	found := false
	for _, tc := range loadVectorCorpus(f) {
		if tc.name == "vector_valid" {
			valid = tc
			found = true
			break
		}
	}
	if !found {
		f.Fatal("fixed vectors have no valid entry")
	}
	if _, err := webauthn.VerifyAssertion(valid.cred, valid.exp, valid.assertion); err != nil {
		f.Fatalf("fixed valid vector does not verify: %v", err)
	}

	validCredID := append([]byte(nil), valid.cred.ID...)
	validAssertionCredID := append([]byte(nil), valid.assertion.CredentialID...)
	validSPKI := append([]byte(nil), valid.cred.PublicKey...)
	validCredBE := valid.cred.BackupEligible
	validCredCount := valid.cred.SignCount
	validRPID := valid.exp.RPID
	validOrigin := valid.exp.Origin
	validChallenge := valid.exp.Challenge
	validAuthData := append([]byte(nil), valid.assertion.AuthenticatorData...)
	validClientData := append([]byte(nil), valid.assertion.ClientDataJSON...)
	validSig := append([]byte(nil), valid.assertion.Signature...)
	validUserHandle := append([]byte(nil), valid.assertion.UserHandle...)
	validAlg := int64(valid.cred.Alg)

	f.Add(validAssertionCredID, validSPKI, validCredBE, validCredCount, validRPID, validOrigin,
		validChallenge[:], validAuthData, validClientData, validSig, validUserHandle, validAlg)

	mismatchCredID := append([]byte(nil), validAssertionCredID...)
	mismatchCredID[len(mismatchCredID)-1] ^= 0xff
	f.Add(mismatchCredID, validSPKI, validCredBE, validCredCount, validRPID, validOrigin,
		validChallenge[:], validAuthData, validClientData, validSig, validUserHandle, validAlg)

	f.Fuzz(func(t *testing.T,
		assertionCredID, spki []byte, credBE bool, credCount uint32,
		rpID, origin string, challenge, authData, clientData, sig, userHandle []byte, alg int64,
	) {
		var ch [32]byte
		copy(ch[:], challenge)
		// The stored credential ID is fixed so fuzzing Assertion.CredentialID
		// exercises the stored-credential-ID mismatch path.
		cred := webauthn.Credential{
			ID:             validCredID,
			Alg:            webauthn.Alg(alg),
			PublicKey:      spki,
			BackupEligible: credBE,
			SignCount:      credCount,
		}
		exp := webauthn.Expect{RPID: rpID, Origin: origin, Challenge: ch}
		assertion := webauthn.Assertion{
			CredentialID:      assertionCredID,
			AuthenticatorData: authData,
			ClientDataJSON:    clientData,
			Signature:         sig,
			UserHandle:        userHandle,
		}
		_, err := webauthn.VerifyAssertion(cred, exp, assertion)
		if err != nil {
			var we *webauthn.Error
			if !errors.As(err, &we) {
				t.Fatalf("VerifyAssertion error type = %T (%v), want *webauthn.Error", err, err)
			}
			if !knownReason(we.Reason) {
				t.Fatalf("VerifyAssertion reason %q is not in AllReasons()", we.Reason)
			}
			return
		}
		// An accepted input must not have changed any verified byte or
		// expectation. UserHandle is not signed and may vary.
		if !bytes.Equal(assertionCredID, validAssertionCredID) || !bytes.Equal(spki, validSPKI) ||
			credBE != validCredBE || credCount != validCredCount ||
			rpID != validRPID || origin != validOrigin || ch != validChallenge ||
			!bytes.Equal(authData, validAuthData) || !bytes.Equal(clientData, validClientData) ||
			!bytes.Equal(sig, validSig) || webauthn.Alg(alg) != webauthn.ES256 {
			t.Fatalf("accepted a mutation of the valid assertion")
		}
	})
}
