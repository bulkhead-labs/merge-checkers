package webauthn_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const (
	testRPID   = "gate.example.com"
	testOrigin = "https://gate.example.com"
)

func testChallenge() [32]byte {
	return sha256.Sum256([]byte("merge-checkers action digest for S-48"))
}

func baseOptions() webauthntest.Options {
	return webauthntest.Options{UP: true, UV: true}
}

type fixture struct {
	auth *webauthntest.Authenticator
	reg  webauthntest.Registration
	cred webauthn.Credential
	exp  webauthn.Expect
}

func newFixture(t *testing.T, opts webauthntest.Options) fixture {
	t.Helper()
	auth, err := webauthntest.New(opts)
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	chal := testChallenge()
	reg, err := auth.MakeCredential(testRPID, testOrigin, chal[:], []byte("user-48"))
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	return fixture{
		auth: auth,
		reg:  reg,
		cred: webauthn.Credential{
			ID:             append([]byte(nil), reg.CredentialID...),
			Alg:            webauthn.ES256,
			PublicKey:      append([]byte(nil), reg.SPKI...),
			BackupEligible: opts.BackupEligible,
			SignCount:      0,
		},
		exp: webauthn.Expect{
			RPID:      testRPID,
			Origin:    testOrigin,
			Challenge: chal,
		},
	}
}

func (f fixture) assertion(t *testing.T, m webauthntest.Mutate) webauthn.Assertion {
	t.Helper()
	chal := testChallenge()
	return f.assertionWith(t, testRPID, testOrigin, chal[:], m)
}

func (f fixture) assertionWith(t *testing.T, rpID, origin string, challenge []byte, m webauthntest.Mutate) webauthn.Assertion {
	t.Helper()
	a, err := f.auth.GetAssertion(rpID, origin, challenge, m)
	if err != nil {
		t.Fatalf("GetAssertion: %v", err)
	}
	return webauthn.Assertion{
		CredentialID:      append([]byte(nil), a.CredentialID...),
		AuthenticatorData: append([]byte(nil), a.AuthenticatorData...),
		ClientDataJSON:    append([]byte(nil), a.ClientDataJSON...),
		Signature:         append([]byte(nil), a.Signature...),
		UserHandle:        append([]byte(nil), a.UserHandle...),
	}
}

func convertAssertion(a webauthntest.Assertion) webauthn.Assertion {
	return webauthn.Assertion{
		CredentialID:      append([]byte(nil), a.CredentialID...),
		AuthenticatorData: append([]byte(nil), a.AuthenticatorData...),
		ClientDataJSON:    append([]byte(nil), a.ClientDataJSON...),
		Signature:         append([]byte(nil), a.Signature...),
		UserHandle:        append([]byte(nil), a.UserHandle...),
	}
}

func ptr[T any](v T) *T { return &v }

func assertReason(t *testing.T, err error, want webauthn.Reason) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatalf("VerifyAssertion error = %v, want nil", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("VerifyAssertion succeeded, want reason %q", want)
	}
	var we *webauthn.Error
	if !errors.As(err, &we) {
		t.Fatalf("VerifyAssertion error type = %T (%v), want *webauthn.Error", err, err)
	}
	if we.Reason != want {
		t.Fatalf("VerifyAssertion reason = %q, want %q", we.Reason, want)
	}
	if !errors.Is(err, sentinelFor(want)) {
		t.Fatalf("errors.Is(err, sentinel %q) = false", want)
	}
}

func sentinelFor(r webauthn.Reason) error {
	switch r {
	case webauthn.ReasonInvalidExpectation:
		return webauthn.ErrInvalidExpectation
	case webauthn.ReasonCredentialMismatch:
		return webauthn.ErrCredentialMismatch
	case webauthn.ReasonMalformedClientData:
		return webauthn.ErrMalformedClientData
	case webauthn.ReasonWrongType:
		return webauthn.ErrWrongType
	case webauthn.ReasonChallengeMismatch:
		return webauthn.ErrChallengeMismatch
	case webauthn.ReasonWrongOrigin:
		return webauthn.ErrWrongOrigin
	case webauthn.ReasonCrossOrigin:
		return webauthn.ErrCrossOrigin
	case webauthn.ReasonUnsupportedClientData:
		return webauthn.ErrUnsupportedClientData
	case webauthn.ReasonMalformedAuthenticatorData:
		return webauthn.ErrMalformedAuthenticatorData
	case webauthn.ReasonUnsupportedAuthenticatorData:
		return webauthn.ErrUnsupportedAuthenticatorData
	case webauthn.ReasonRPIDMismatch:
		return webauthn.ErrRPIDMismatch
	case webauthn.ReasonUserNotPresent:
		return webauthn.ErrUserNotPresent
	case webauthn.ReasonUserNotVerified:
		return webauthn.ErrUserNotVerified
	case webauthn.ReasonUnsupportedAlgorithm:
		return webauthn.ErrUnsupportedAlgorithm
	case webauthn.ReasonMalformedPublicKey:
		return webauthn.ErrMalformedPublicKey
	case webauthn.ReasonMalformedSignature:
		return webauthn.ErrMalformedSignature
	case webauthn.ReasonBadSignature:
		return webauthn.ErrBadSignature
	case webauthn.ReasonBackupEligibleMismatch:
		return webauthn.ErrBackupEligibleMismatch
	case webauthn.ReasonCounterRegression:
		return webauthn.ErrCounterRegression
	default:
		return nil
	}
}

func rawClientData(t *testing.T, typ, challenge, origin, extra string) []byte {
	t.Helper()
	tj, err := json.Marshal(typ)
	if err != nil {
		t.Fatal(err)
	}
	cj, err := json.Marshal(challenge)
	if err != nil {
		t.Fatal(err)
	}
	oj, err := json.Marshal(origin)
	if err != nil {
		t.Fatal(err)
	}
	s := fmt.Sprintf(`{"type":%s,"challenge":%s,"origin":%s`, tj, cj, oj)
	if extra != "" {
		s += "," + extra
	}
	s += "}"
	return []byte(s)
}

func jsonString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func rawClientDataMembers(t *testing.T, members ...string) []byte {
	t.Helper()
	return []byte("{" + strings.Join(members, ",") + "}")
}
