package webauthntest_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const (
	rpID   = "gate.example.com"
	origin = "https://gate.example.com"
	userH  = "user-48"
)

func testChallenge() [32]byte {
	return sha256.Sum256([]byte("merge-checkers action digest for S-48"))
}

func TestS_48_3_RegistrationIsReal(t *testing.T) {
	aaguid := [16]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10}
	chal := testChallenge()
	chalB64 := base64.RawURLEncoding.EncodeToString(chal[:])

	for _, tc := range []struct {
		name   string
		format string
	}{
		{name: "none", format: webauthntest.FormatNone},
		{name: "packed_self_attestation", format: webauthntest.FormatPacked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := webauthntest.New(webauthntest.Options{
				AAGUID:         aaguid,
				BackupEligible: true,
				BackupState:    true,
				UV:             true,
				UP:             true,
				Counter:        7,
				CounterStep:    1,
				Format:         tc.format,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			reg, err := auth.MakeCredential(rpID, origin, chal[:], []byte(userH))
			if err != nil {
				t.Fatalf("MakeCredential: %v", err)
			}
			payload, err := reg.PublicKeyCredentialJSON()
			if err != nil {
				t.Fatalf("PublicKeyCredentialJSON: %v", err)
			}
			parsed, err := protocol.ParseCredentialCreationResponseBytes(payload)
			if err != nil {
				t.Fatalf("go-webauthn parse registration: %v\n%s", err, payload)
			}
			credParams := []protocol.CredentialParameter{{
				Type:      protocol.PublicKeyCredentialType,
				Algorithm: webauthncose.AlgES256,
			}}
			if _, err := parsed.Verify(chalB64, rpID, []string{origin}, nil, nil,
				protocol.TopOriginExplicitVerificationMode, false, true, true, nil,
				credParams, protocol.AttestationPolicy{}, protocol.SignaturePolicy{}); err != nil {
				t.Fatalf("go-webauthn Verify registration: %v", err)
			}
			att := parsed.Response.AttestationObject
			if att.Format != tc.format {
				t.Errorf("format = %q, want %q", att.Format, tc.format)
			}
			ad := att.AuthData
			if !bytes.Equal(ad.AttData.AAGUID, aaguid[:]) {
				t.Errorf("AAGUID = %x, want %x", ad.AttData.AAGUID, aaguid)
			}
			if !bytes.Equal(ad.AttData.CredentialID, reg.CredentialID) {
				t.Errorf("credential ID mismatch")
			}
			if ad.Counter != 7 {
				t.Errorf("counter = %d, want 7", ad.Counter)
			}
			if !ad.Flags.HasUserPresent() || !ad.Flags.HasUserVerified() ||
				!ad.Flags.HasBackupEligible() || !ad.Flags.HasBackupState() ||
				!ad.Flags.HasAttestedCredentialData() {
				t.Errorf("flags %08b do not match options", byte(ad.Flags))
			}
			if !bytes.Equal(ad.AttData.CredentialPublicKey, reg.COSEKey) {
				t.Errorf("credential public key bytes differ from COSE key")
			}
			key, err := webauthncose.ParsePublicKey(reg.COSEKey)
			if err != nil {
				t.Fatalf("ParsePublicKey: %v", err)
			}
			ec, ok := key.(webauthncose.EC2PublicKeyData)
			if !ok {
				t.Fatalf("COSE key type = %T, want EC2PublicKeyData", key)
			}
			spkiKey, err := x509.ParsePKIXPublicKey(reg.SPKI)
			if err != nil {
				t.Fatalf("ParsePKIXPublicKey: %v", err)
			}
			pub, ok := spkiKey.(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("SPKI key type = %T, want *ecdsa.PublicKey", spkiKey)
			}
			x := make([]byte, 32)
			y := make([]byte, 32)
			pub.X.FillBytes(x)
			pub.Y.FillBytes(y)
			if !bytes.Equal(ec.XCoord, x) || !bytes.Equal(ec.YCoord, y) {
				t.Errorf("COSE key coordinates do not match SPKI")
			}
			if ec.Algorithm != int64(webauthncose.AlgES256) {
				t.Errorf("COSE alg = %d, want ES256", ec.Algorithm)
			}
		})
	}
}

func TestS_48_3_ControllableAssertion(t *testing.T) {
	chal := testChallenge()
	auth, err := webauthntest.New(webauthntest.Options{
		AAGUID:         [16]byte{0xaa},
		BackupEligible: false,
		BackupState:    false,
		UV:             true,
		UP:             true,
		Counter:        0,
		CounterStep:    1,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential(rpID, origin, chal[:], []byte(userH))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reg.AAGUID[:1], []byte{0xaa}) {
		t.Errorf("registration AAGUID not set")
	}
	if reg.Format != webauthntest.FormatNone {
		t.Errorf("default format = %q, want none", reg.Format)
	}

	base, err := auth.GetAssertion(rpID, origin, chal[:], webauthntest.Mutate{Counter: ptr(uint32(0))})
	if err != nil {
		t.Fatal(err)
	}
	flagsOf := func(a webauthntest.Assertion) byte { return a.AuthenticatorData[32] }
	countOf := func(a webauthntest.Assertion) uint32 {
		return binary.BigEndian.Uint32(a.AuthenticatorData[33:37])
	}
	if len(base.AuthenticatorData) != 37 {
		t.Fatalf("authenticator data length = %d, want 37", len(base.AuthenticatorData))
	}
	if flagsOf(base) != 0x01|0x04 {
		t.Errorf("base flags = %#x, want UP|UV", flagsOf(base))
	}
	if countOf(base) != 0 {
		t.Errorf("base counter = %d, want 0", countOf(base))
	}
	if string(base.UserHandle) != userH {
		t.Errorf("user handle = %q, want %q", base.UserHandle, userH)
	}
	if !bytes.Contains(base.ClientDataJSON, []byte(`"type":"webauthn.get"`)) ||
		!bytes.Contains(base.ClientDataJSON, []byte(`"origin":"`+origin+`"`)) ||
		!bytes.Contains(base.ClientDataJSON, []byte(`"challenge":"`+base64.RawURLEncoding.EncodeToString(chal[:])+`"`)) {
		t.Errorf("clientDataJSON missing expected fields: %s", base.ClientDataJSON)
	}
	if !bytes.Equal(base.CredentialID, reg.CredentialID) {
		t.Errorf("assertion credential ID does not match registration")
	}

	get := func(m webauthntest.Mutate) webauthntest.Assertion {
		t.Helper()
		a, err := auth.GetAssertion(rpID, origin, chal[:], m)
		if err != nil {
			t.Fatalf("GetAssertion: %v", err)
		}
		return a
	}

	// Flags and counter are controllable.
	if f := flagsOf(get(webauthntest.Mutate{UV: ptr(false), BE: ptr(true), BS: ptr(true), AT: true, ED: true, Counter: ptr(uint32(42))})); f != 0x01|0x08|0x10|0x40|0x80 {
		t.Errorf("flag mutation = %#x", f)
	}
	if c := countOf(get(webauthntest.Mutate{Counter: ptr(uint32(42))})); c != 42 {
		t.Errorf("counter mutation = %d, want 42", c)
	}
	if a := get(webauthntest.Mutate{UP: ptr(false)}); flagsOf(a)&0x01 != 0 {
		t.Error("UP=false did not clear UP")
	}

	// Client data mutations.
	if a := get(webauthntest.Mutate{Type: ptr("webauthn.create")}); !bytes.Contains(a.ClientDataJSON, []byte(`"type":"webauthn.create"`)) {
		t.Errorf("type mutation missing: %s", a.ClientDataJSON)
	}
	if a := get(webauthntest.Mutate{Origin: ptr("https://evil.example")}); !bytes.Contains(a.ClientDataJSON, []byte(`"origin":"https://evil.example"`)) {
		t.Errorf("origin mutation missing: %s", a.ClientDataJSON)
	}
	if a := get(webauthntest.Mutate{CrossOrigin: ptr(true)}); !bytes.Contains(a.ClientDataJSON, []byte(`"crossOrigin":true`)) {
		t.Errorf("crossOrigin mutation missing: %s", a.ClientDataJSON)
	}
	if a := get(webauthntest.Mutate{TopOrigin: ptr("https://top.example")}); !bytes.Contains(a.ClientDataJSON, []byte(`"topOrigin":"https://top.example"`)) {
		t.Errorf("topOrigin mutation missing: %s", a.ClientDataJSON)
	}
	altChal := bytes.Repeat([]byte{0x11}, 32)
	if a := get(webauthntest.Mutate{Challenge: altChal}); !bytes.Contains(a.ClientDataJSON, []byte(`"challenge":"`+base64.RawURLEncoding.EncodeToString(altChal)+`"`)) {
		t.Errorf("challenge bytes mutation missing: %s", a.ClientDataJSON)
	}
	if a := get(webauthntest.Mutate{ChallengeString: ptr("not-base64!!")}); !bytes.Contains(a.ClientDataJSON, []byte(`"challenge":"not-base64!!"`)) {
		t.Errorf("challenge string mutation missing: %s", a.ClientDataJSON)
	}
	if a := get(webauthntest.Mutate{OmitClientDataKeys: []string{"origin"}}); bytes.Contains(a.ClientDataJSON, []byte(`"origin"`)) {
		t.Errorf("omit key did not remove origin: %s", a.ClientDataJSON)
	}
	if a := get(webauthntest.Mutate{DuplicateClientDataKey: "type"}); bytes.Count(a.ClientDataJSON, []byte(`"type"`)) != 2 {
		t.Errorf("duplicate key count != 2: %s", a.ClientDataJSON)
	}
	rawCD := []byte(`{"type":"webauthn.get","challenge":"x","origin":"https://raw.example"}`)
	if a := get(webauthntest.Mutate{ClientDataJSON: rawCD}); !bytes.Equal(a.ClientDataJSON, rawCD) {
		t.Errorf("raw client data override not used")
	}

	// Authenticator data mutations.
	if a := get(webauthntest.Mutate{RPID: ptr("other.example.com")}); bytes.Equal(a.AuthenticatorData[:32], base.AuthenticatorData[:32]) {
		t.Error("RP ID mutation did not change RP ID hash")
	}
	if a := get(webauthntest.Mutate{TrailingAuthenticatorData: []byte{1, 2, 3}}); len(a.AuthenticatorData) != 40 {
		t.Errorf("trailing auth data length = %d, want 40", len(a.AuthenticatorData))
	}
	rawAD := make([]byte, 37)
	if a := get(webauthntest.Mutate{AuthenticatorData: rawAD}); !bytes.Equal(a.AuthenticatorData, rawAD) {
		t.Error("raw authenticator data override not used")
	}

	// Signature mutations.
	if a := get(webauthntest.Mutate{CorruptSignature: true}); bytes.Equal(a.Signature, base.Signature) {
		t.Error("corrupt signature did not change signature")
	}
	if a := get(webauthntest.Mutate{WrongPreimage: true}); bytes.Equal(a.Signature, base.Signature) {
		t.Error("wrong preimage produced the same signature")
	}
	if a := get(webauthntest.Mutate{SignWithAnotherKey: true}); bytes.Equal(a.Signature, base.Signature) {
		t.Error("another key produced the same signature")
	}
	customSig := []byte{1, 2, 3}
	if a := get(webauthntest.Mutate{Signature: customSig}); !bytes.Equal(a.Signature, customSig) {
		t.Error("signature override not used")
	}

	// A valid base assertion is accepted by the verifier, so the software
	// authenticator is producing real signatures, not bypassing them.
	exp := webauthn.Expect{RPID: rpID, Origin: origin, Challenge: chal}
	cred := webauthn.Credential{
		ID:        reg.CredentialID,
		Alg:       webauthn.ES256,
		PublicKey: reg.SPKI,
	}
	if _, err := webauthn.VerifyAssertion(cred, exp, webauthn.Assertion{
		CredentialID:      base.CredentialID,
		AuthenticatorData: base.AuthenticatorData,
		ClientDataJSON:    base.ClientDataJSON,
		Signature:         base.Signature,
		UserHandle:        base.UserHandle,
	}); err != nil {
		t.Fatalf("valid software authenticator assertion rejected: %v", err)
	}
}

func TestS_48_3_EveryReasonHasNegative(t *testing.T) {
	chal := testChallenge()
	auth, err := webauthntest.New(webauthntest.Options{UP: true, UV: true})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential(rpID, origin, chal[:], []byte(userH))
	if err != nil {
		t.Fatal(err)
	}
	baseExp := webauthn.Expect{RPID: rpID, Origin: origin, Challenge: chal}
	baseCred := webauthn.Credential{
		ID:        append([]byte(nil), reg.CredentialID...),
		Alg:       webauthn.ES256,
		PublicKey: append([]byte(nil), reg.SPKI...),
	}
	chalStr := base64.RawURLEncoding.EncodeToString(chal[:])
	rawTokenBinding := []byte(fmt.Sprintf(`{"type":"webauthn.get","challenge":%s,"origin":%s,"tokenBinding":{"status":"present"}}`,
		jsonString(t, chalStr), jsonString(t, origin)))

	type reasonCase struct {
		name string
		cred func(*webauthn.Credential)
		exp  func(*webauthn.Expect)
		mut  webauthntest.Mutate
		want webauthn.Reason
	}
	reasonCases := []reasonCase{
		{name: "invalid_expectation", exp: func(e *webauthn.Expect) { e.RPID = "" }, want: webauthn.ReasonInvalidExpectation},
		{name: "credential_mismatch", cred: func(c *webauthn.Credential) { c.ID = []byte("other") }, want: webauthn.ReasonCredentialMismatch},
		{name: "malformed_client_data", mut: webauthntest.Mutate{DuplicateClientDataKey: "type"}, want: webauthn.ReasonMalformedClientData},
		{name: "wrong_type", mut: webauthntest.Mutate{Type: ptr("webauthn.create")}, want: webauthn.ReasonWrongType},
		{name: "challenge_mismatch", exp: func(e *webauthn.Expect) { e.Challenge[0] ^= 1 }, want: webauthn.ReasonChallengeMismatch},
		{name: "wrong_origin", mut: webauthntest.Mutate{Origin: ptr("https://evil.example")}, want: webauthn.ReasonWrongOrigin},
		{name: "cross_origin", mut: webauthntest.Mutate{CrossOrigin: ptr(true)}, want: webauthn.ReasonCrossOrigin},
		{name: "unsupported_client_data", mut: webauthntest.Mutate{ClientDataJSON: rawTokenBinding}, want: webauthn.ReasonUnsupportedClientData},
		{name: "malformed_authenticator_data", mut: webauthntest.Mutate{TrailingAuthenticatorData: []byte{0}}, want: webauthn.ReasonMalformedAuthenticatorData},
		{name: "unsupported_authenticator_data", mut: webauthntest.Mutate{AT: true}, want: webauthn.ReasonUnsupportedAuthenticatorData},
		{name: "rp_id_mismatch", mut: webauthntest.Mutate{RPID: ptr("other.example.com")}, want: webauthn.ReasonRPIDMismatch},
		{name: "user_not_present", mut: webauthntest.Mutate{UP: ptr(false)}, want: webauthn.ReasonUserNotPresent},
		{name: "user_not_verified", mut: webauthntest.Mutate{UV: ptr(false)}, want: webauthn.ReasonUserNotVerified},
		{name: "unsupported_algorithm", cred: func(c *webauthn.Credential) { c.Alg = -8 }, want: webauthn.ReasonUnsupportedAlgorithm},
		{name: "malformed_public_key", cred: func(c *webauthn.Credential) { c.PublicKey = []byte{1, 2, 3} }, want: webauthn.ReasonMalformedPublicKey},
		{name: "malformed_signature", mut: webauthntest.Mutate{Signature: []byte{}}, want: webauthn.ReasonMalformedSignature},
		{name: "bad_signature", mut: webauthntest.Mutate{CorruptSignature: true}, want: webauthn.ReasonBadSignature},
		{name: "backup_eligible_mismatch", mut: webauthntest.Mutate{BE: ptr(true)}, want: webauthn.ReasonBackupEligibleMismatch},
		{name: "counter_regression", cred: func(c *webauthn.Credential) { c.SignCount = 5 }, mut: webauthntest.Mutate{Counter: ptr(uint32(3))}, want: webauthn.ReasonCounterRegression},
	}

	observed := make(map[webauthn.Reason]bool)
	for _, tc := range reasonCases {
		t.Run(tc.name, func(t *testing.T) {
			cred := baseCred
			cred.ID = append([]byte(nil), baseCred.ID...)
			cred.PublicKey = append([]byte(nil), baseCred.PublicKey...)
			exp := baseExp
			m := tc.mut
			if m.Counter == nil && tc.want != webauthn.ReasonCounterRegression {
				m.Counter = ptr(uint32(0))
			}
			a, err := auth.GetAssertion(rpID, origin, chal[:], m)
			if err != nil {
				t.Fatalf("GetAssertion: %v", err)
			}
			if tc.cred != nil {
				tc.cred(&cred)
			}
			if tc.exp != nil {
				tc.exp(&exp)
			}
			_, err = webauthn.VerifyAssertion(cred, exp, webauthn.Assertion{
				CredentialID:      a.CredentialID,
				AuthenticatorData: a.AuthenticatorData,
				ClientDataJSON:    a.ClientDataJSON,
				Signature:         a.Signature,
				UserHandle:        a.UserHandle,
			})
			if err == nil {
				t.Fatalf("VerifyAssertion succeeded, want reason %q", tc.want)
			}
			var we *webauthn.Error
			if !errors.As(err, &we) {
				t.Fatalf("error type = %T, want *webauthn.Error", err)
			}
			if we.Reason != tc.want {
				t.Fatalf("reason = %q, want %q", we.Reason, tc.want)
			}
			observed[we.Reason] = true
		})
	}

	all := webauthn.AllReasons()
	for _, want := range all {
		if !observed[want] {
			t.Errorf("no negative case covers reason %q", want)
		}
	}
	known := make(map[webauthn.Reason]bool, len(all))
	for _, r := range all {
		known[r] = true
	}
	for got := range observed {
		if !known[got] {
			t.Errorf("observed reason %q is not in AllReasons()", got)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func jsonString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
