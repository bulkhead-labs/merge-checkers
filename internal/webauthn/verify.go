package webauthn

import "bytes"

// Alg is a COSE algorithm identifier. Only ES256 is accepted in v0.1.
type Alg int64

// ES256 is COSE algorithm -7 (ECDSA with SHA-256 on P-256).
const ES256 Alg = -7

// Credential is the stored credential record checked against an assertion.
type Credential struct {
	ID             []byte
	Alg            Alg
	PublicKey      []byte // SubjectPublicKeyInfo DER
	BackupEligible bool   // enrolled backup-eligible flag
	SignCount      uint32 // baseline sign count accepted before this assertion
}

// Expect is what the caller expects from this assertion. Challenge is the
// action digest; the caller computes it and this package does not import the
// engine.
type Expect struct {
	RPID      string
	Origin    string
	Challenge [32]byte
}

// Assertion is the WebAuthn assertion to verify.
type Assertion struct {
	CredentialID      []byte
	AuthenticatorData []byte
	ClientDataJSON    []byte
	Signature         []byte
	UserHandle        []byte
}

// Result is returned only for a fully valid assertion.
type Result struct {
	UserPresent    bool
	UserVerified   bool
	BackupEligible bool
	BackupState    bool
	SignCount      uint32
	UserHandle     []byte
}

// VerifyAssertion verifies a WebAuthn assertion over
// authenticatorData || sha256(clientDataJSON) with the stored SPKI ES256
// P-256 public key.
//
// The sign counter is checked last, so counter_regression only describes an
// assertion that is otherwise cryptographically valid and safe for the caller
// to record. The caller passes as Credential.SignCount the counter accepted
// before this assertion. Stored 0 and new 0 means the authenticator keeps no
// counter and is accepted; a non-zero value must strictly increase, and a
// non-zero stored value followed by 0 is a regression.
func VerifyAssertion(cred Credential, exp Expect, a Assertion) (Result, error) {
	if exp.RPID == "" || exp.Origin == "" {
		return Result{}, fail(ReasonInvalidExpectation)
	}
	if len(cred.ID) == 0 || !bytes.Equal(cred.ID, a.CredentialID) {
		return Result{}, fail(ReasonCredentialMismatch)
	}
	if len(a.ClientDataJSON) == 0 || len(a.ClientDataJSON) > maxClientDataJSON {
		return Result{}, fail(ReasonMalformedClientData)
	}
	cd, reason := parseClientData(a.ClientDataJSON)
	if reason != "" {
		return Result{}, fail(reason)
	}
	if reason := verifyClientData(cd, exp); reason != "" {
		return Result{}, fail(reason)
	}
	ad, reason := parseAuthenticatorData(a.AuthenticatorData, exp)
	if reason != "" {
		return Result{}, fail(reason)
	}
	if cred.Alg != ES256 {
		return Result{}, fail(ReasonUnsupportedAlgorithm)
	}
	pub, reason := parsePublicKey(cred.PublicKey)
	if reason != "" {
		return Result{}, fail(reason)
	}
	if len(a.Signature) == 0 || len(a.Signature) > maxES256Signature {
		return Result{}, fail(ReasonMalformedSignature)
	}
	if !verifyES256(pub, a.AuthenticatorData, a.ClientDataJSON, a.Signature) {
		return Result{}, fail(ReasonBadSignature)
	}
	if ad.backupEligible != cred.BackupEligible {
		return Result{}, fail(ReasonBackupEligibleMismatch)
	}
	if !(cred.SignCount == 0 && ad.signCount == 0) && ad.signCount <= cred.SignCount {
		return Result{}, fail(ReasonCounterRegression)
	}
	return Result{
		UserPresent:    ad.userPresent,
		UserVerified:   ad.userVerified,
		BackupEligible: ad.backupEligible,
		BackupState:    ad.backupState,
		SignCount:      ad.signCount,
		UserHandle:     append([]byte(nil), a.UserHandle...),
	}, nil
}
