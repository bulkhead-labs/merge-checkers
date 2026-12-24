package webauthn_test

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	gwa "github.com/go-webauthn/webauthn/webauthn"

	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

type goOutcome string

const (
	goAccepted      goOutcome = "accepted"
	goAcceptedClone goOutcome = "accepted_clone_warning"
	goRejected      goOutcome = "rejected"
)

type stubUser struct {
	id    []byte
	creds []gwa.Credential
}

func (u *stubUser) WebAuthnID() []byte                    { return u.id }
func (u *stubUser) WebAuthnName() string                  { return "test" }
func (u *stubUser) WebAuthnDisplayName() string           { return "test" }
func (u *stubUser) WebAuthnCredentials() []gwa.Credential { return u.creds }

func assertionBrowserJSON(t *testing.T, a webauthn.Assertion) []byte {
	t.Helper()
	ba := webauthntest.Assertion{
		CredentialID:      a.CredentialID,
		AuthenticatorData: a.AuthenticatorData,
		ClientDataJSON:    a.ClientDataJSON,
		Signature:         a.Signature,
		UserHandle:        a.UserHandle,
	}
	out, err := ba.PublicKeyCredentialJSON()
	if err != nil {
		t.Fatalf("assertion browser JSON: %v", err)
	}
	return out
}

func runGoWebAuthn(t *testing.T, cred webauthn.Credential, coseKey []byte, exp webauthn.Expect, a webauthn.Assertion) goOutcome {
	t.Helper()
	payload := assertionBrowserJSON(t, a)
	parsed, err := protocol.ParseCredentialRequestResponseBytes(payload)
	if err != nil {
		return goRejected
	}
	w, err := gwa.New(&gwa.Config{
		RPDisplayName: "Merge Checkers",
		RPID:          exp.RPID,
		RPOrigins:     []string{exp.Origin},
	})
	if err != nil {
		return goRejected
	}
	credRecord := gwa.Credential{
		ID:                append([]byte(nil), cred.ID...),
		PublicKey:         append([]byte(nil), coseKey...),
		AttestationType:   "none",
		AttestationFormat: "none",
		Flags: gwa.CredentialFlags{
			UserPresent:    true,
			UserVerified:   true,
			BackupEligible: cred.BackupEligible,
		},
		Authenticator: gwa.Authenticator{
			SignCount: cred.SignCount,
		},
	}
	user := &stubUser{
		id:    []byte("user-48"),
		creds: []gwa.Credential{credRecord},
	}
	session := gwa.SessionData{
		Challenge:        base64.RawURLEncoding.EncodeToString(exp.Challenge[:]),
		UserID:           []byte("user-48"),
		UserVerification: protocol.VerificationRequired,
	}
	out, err := w.ValidateLogin(user, session, parsed)
	if err != nil {
		return goRejected
	}
	if out.Authenticator.CloneWarning {
		return goAcceptedClone
	}
	return goAccepted
}

type crossCase struct {
	name       string
	cred       webauthn.Credential
	coseKey    []byte
	exp        webauthn.Expect
	assertion  webauthn.Assertion
	wantOur    webauthn.Reason
	wantGo     goOutcome
	divergence string
}

func TestS_48_2_CrossCheckGoWebAuthn(t *testing.T) {
	cases := append(mutationCorpus(t), loadVectorCorpus(t)...)
	if len(cases) == 0 {
		t.Fatal("cross-check corpus is empty")
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := webauthn.VerifyAssertion(tc.cred, tc.exp, tc.assertion)
			assertReason(t, err, tc.wantOur)
			gotGo := runGoWebAuthn(t, tc.cred, tc.coseKey, tc.exp, tc.assertion)
			if gotGo != tc.wantGo {
				t.Fatalf("go-webauthn outcome = %q, want %q", gotGo, tc.wantGo)
			}
			ourAccepted := tc.wantOur == ""
			goAcceptedOutcome := gotGo != goRejected
			if ourAccepted != goAcceptedOutcome {
				if tc.divergence == "" {
					t.Fatalf("outcomes diverge (%v vs %q) without a documented divergence", ourAccepted, gotGo)
				}
				if ourAccepted {
					t.Fatalf("documented divergence says go-webauthn is more lenient, but ours accepted and go-webauthn rejected")
				}
			} else if tc.divergence != "" {
				t.Fatalf("documented divergence for a case where both sides agree (%v/%q)", ourAccepted, gotGo)
			}
		})
	}
}

func mutationCorpus(t *testing.T) []crossCase {
	t.Helper()
	f := newFixture(t, baseOptions())
	chal := testChallenge()
	chalStr := base64.RawURLEncoding.EncodeToString(chal[:])
	paddedStr := base64.URLEncoding.EncodeToString(chal[:])
	alphaChal := chal
	alphaChal[0] = 0xfb
	alphaChal[1] = 0xff
	stdAlpha := base64.StdEncoding.WithPadding(base64.NoPadding).EncodeToString(alphaChal[:])
	lastIdx := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", chalStr[len(chalStr)-1])
	nonCanonical := chalStr[:len(chalStr)-1] +
		string("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[lastIdx|1])

	type spec struct {
		name       string
		cred       func(*webauthn.Credential)
		coseKey    []byte
		exp        func(*webauthn.Expect)
		mutate     webauthntest.Mutate
		assertion  func(*webauthn.Assertion)
		wantOur    webauthn.Reason
		wantGo     goOutcome
		divergence string
	}
	baseCred := f.cred
	baseExp := f.exp
	specs := []spec{
		{name: "valid", wantOur: "", wantGo: goAccepted},
		{name: "valid_be_bs", cred: func(c *webauthn.Credential) { c.BackupEligible = true }, mutate: webauthntest.Mutate{BE: ptr(true), BS: ptr(true)}, wantOur: "", wantGo: goAccepted},
		{name: "wrong_type", mutate: webauthntest.Mutate{Type: ptr("webauthn.create")}, wantOur: webauthn.ReasonWrongType, wantGo: goRejected},
		{name: "type_missing", mutate: webauthntest.Mutate{OmitClientDataKeys: []string{"type"}}, wantOur: webauthn.ReasonMalformedClientData, wantGo: goRejected},
		{name: "origin_trailing_slash", mutate: webauthntest.Mutate{Origin: ptr(testOrigin + "/")}, wantOur: webauthn.ReasonWrongOrigin, wantGo: goAccepted, divergence: "origin normalization: go-webauthn compares only scheme and host and ignores the trailing slash; ours compares origin bytes exactly"},
		{name: "origin_other_port", mutate: webauthntest.Mutate{Origin: ptr("https://gate.example.com:8443")}, wantOur: webauthn.ReasonWrongOrigin, wantGo: goRejected},
		{name: "origin_uppercase_host", mutate: webauthntest.Mutate{Origin: ptr("https://GATE.example.com")}, wantOur: webauthn.ReasonWrongOrigin, wantGo: goAccepted, divergence: "origin normalization: go-webauthn compares scheme and host case-insensitively; ours compares origin bytes exactly"},
		{name: "origin_default_port", mutate: webauthntest.Mutate{Origin: ptr("https://gate.example.com:443")}, wantOur: webauthn.ReasonWrongOrigin, wantGo: goAccepted, divergence: "origin normalization: go-webauthn strips the default port; ours compares origin bytes exactly"},
		{name: "origin_http", mutate: webauthntest.Mutate{Origin: ptr("http://gate.example.com")}, wantOur: webauthn.ReasonWrongOrigin, wantGo: goRejected},
		{name: "origin_subdomain", mutate: webauthntest.Mutate{Origin: ptr("https://sub.gate.example.com")}, wantOur: webauthn.ReasonWrongOrigin, wantGo: goRejected},
		{name: "origin_null", mutate: webauthntest.Mutate{Origin: ptr("null")}, wantOur: webauthn.ReasonWrongOrigin, wantGo: goRejected},
		{name: "cross_origin_true", mutate: webauthntest.Mutate{CrossOrigin: ptr(true)}, wantOur: webauthn.ReasonCrossOrigin, wantGo: goRejected},
		{name: "top_origin_other", mutate: webauthntest.Mutate{TopOrigin: ptr("https://top.example.com")}, wantOur: webauthn.ReasonCrossOrigin, wantGo: goRejected},
		{name: "top_origin_empty", mutate: webauthntest.Mutate{TopOrigin: ptr("")}, wantOur: webauthn.ReasonCrossOrigin, wantGo: goAccepted, divergence: "topOrigin: a topOrigin member with an empty value is ignored by go-webauthn but refused by ours as present"},
		{name: "rp_id_other", mutate: webauthntest.Mutate{RPID: ptr("other.example.com")}, wantOur: webauthn.ReasonRPIDMismatch, wantGo: goRejected},
		{name: "up_off", mutate: webauthntest.Mutate{UP: ptr(false)}, wantOur: webauthn.ReasonUserNotPresent, wantGo: goRejected},
		{name: "uv_off", mutate: webauthntest.Mutate{UV: ptr(false)}, wantOur: webauthn.ReasonUserNotVerified, wantGo: goRejected},
		{name: "challenge_other_digest", exp: func(e *webauthn.Expect) { e.Challenge[0] ^= 0xff }, wantOur: webauthn.ReasonChallengeMismatch, wantGo: goRejected},
		{name: "challenge_padded", mutate: webauthntest.Mutate{ChallengeString: ptr(paddedStr)}, wantOur: webauthn.ReasonChallengeMismatch, wantGo: goRejected},
		{name: "challenge_standard_alphabet", exp: func(e *webauthn.Expect) { e.Challenge = alphaChal }, mutate: webauthntest.Mutate{ChallengeString: ptr(stdAlpha)}, wantOur: webauthn.ReasonChallengeMismatch, wantGo: goRejected},
		{name: "challenge_31_bytes", mutate: webauthntest.Mutate{Challenge: chal[:31]}, wantOur: webauthn.ReasonChallengeMismatch, wantGo: goRejected},
		{name: "challenge_33_bytes", mutate: webauthntest.Mutate{Challenge: append(append([]byte(nil), chal[:]...), 0)}, wantOur: webauthn.ReasonChallengeMismatch, wantGo: goRejected},
		{name: "challenge_non_canonical_bits", mutate: webauthntest.Mutate{ChallengeString: ptr(nonCanonical)}, wantOur: webauthn.ReasonChallengeMismatch, wantGo: goRejected},
		{name: "be_mismatch_enrolled_true", cred: func(c *webauthn.Credential) { c.BackupEligible = true }, wantOur: webauthn.ReasonBackupEligibleMismatch, wantGo: goRejected},
		{name: "be_mismatch_enrolled_false", mutate: webauthntest.Mutate{BE: ptr(true)}, wantOur: webauthn.ReasonBackupEligibleMismatch, wantGo: goRejected},
		{name: "bad_signature", mutate: webauthntest.Mutate{CorruptSignature: true}, wantOur: webauthn.ReasonBadSignature, wantGo: goRejected},
		{name: "wrong_signing_key", mutate: webauthntest.Mutate{SignWithAnotherKey: true}, wantOur: webauthn.ReasonBadSignature, wantGo: goRejected},
		{name: "wrong_preimage", mutate: webauthntest.Mutate{WrongPreimage: true}, wantOur: webauthn.ReasonBadSignature, wantGo: goRejected},
		{name: "credential_id_mismatch", assertion: func(a *webauthn.Assertion) { a.CredentialID = []byte("other-credential") }, wantOur: webauthn.ReasonCredentialMismatch, wantGo: goRejected},
		{name: "auth_data_trailing", mutate: webauthntest.Mutate{TrailingAuthenticatorData: []byte{0}}, wantOur: webauthn.ReasonMalformedAuthenticatorData, wantGo: goRejected},
		{name: "auth_data_at", mutate: webauthntest.Mutate{AT: true}, wantOur: webauthn.ReasonUnsupportedAuthenticatorData, wantGo: goRejected},
		{name: "auth_data_ed_missing_extensions", mutate: webauthntest.Mutate{ED: true}, wantOur: webauthn.ReasonUnsupportedAuthenticatorData, wantGo: goRejected},
		{name: "auth_data_ed_empty_extensions", mutate: webauthntest.Mutate{ED: true, TrailingAuthenticatorData: []byte{0xa0}}, wantOur: webauthn.ReasonUnsupportedAuthenticatorData, wantGo: goAccepted, divergence: "ED/extensions: go-webauthn accepts an authenticator data with the ED flag and an empty CBOR extension map; ours refuses any ED-flagged assertion"},
		{name: "auth_data_bs_without_be", mutate: webauthntest.Mutate{BS: ptr(true)}, wantOur: webauthn.ReasonMalformedAuthenticatorData, wantGo: goRejected},
		{name: "client_data_invalid_utf8", mutate: webauthntest.Mutate{ClientDataJSON: []byte{0xff, 0xfe, '{', '}'}}, wantOur: webauthn.ReasonMalformedClientData, wantGo: goRejected},
		{name: "client_data_not_object", mutate: webauthntest.Mutate{ClientDataJSON: []byte(`["webauthn.get"]`)}, wantOur: webauthn.ReasonMalformedClientData, wantGo: goRejected},
		{name: "client_data_duplicate_keys", mutate: webauthntest.Mutate{DuplicateClientDataKey: "type"}, wantOur: webauthn.ReasonMalformedClientData, wantGo: goAccepted, divergence: "duplicate JSON keys: go-webauthn's JSON decoder accepts duplicate client-data keys; ours refuses them"},
		{name: "client_data_duplicate_conflicting_origin", mutate: webauthntest.Mutate{ClientDataJSON: rawClientData(t, "webauthn.get", chalStr, "https://evil.example", `"origin":`+jsonString(t, testOrigin))}, wantOur: webauthn.ReasonMalformedClientData, wantGo: goAccepted, divergence: "duplicate JSON keys: go-webauthn's JSON decoder takes the last duplicate origin and accepts; ours refuses duplicate keys"},
		{name: "client_data_token_binding_present", mutate: webauthntest.Mutate{ClientDataJSON: rawClientData(t, "webauthn.get", chalStr, testOrigin, `"tokenBinding":{"status":"present"}`)}, wantOur: webauthn.ReasonUnsupportedClientData, wantGo: goAccepted, divergence: "tokenBinding: go-webauthn checks only that status is a known value; ours refuses status present"},
		{name: "client_data_token_binding_not_supported", mutate: webauthntest.Mutate{ClientDataJSON: rawClientData(t, "webauthn.get", chalStr, testOrigin, `"tokenBinding":{"status":"not-supported"}`)}, wantOur: "", wantGo: goAccepted},
		{name: "client_data_wrong_member_type", mutate: webauthntest.Mutate{ClientDataJSON: rawClientData(t, "webauthn.get", chalStr, testOrigin, `"crossOrigin":"yes"`)}, wantOur: webauthn.ReasonMalformedClientData, wantGo: goRejected},
		{name: "client_data_missing_challenge", mutate: webauthntest.Mutate{OmitClientDataKeys: []string{"challenge"}}, wantOur: webauthn.ReasonMalformedClientData, wantGo: goRejected},
		{name: "counter_regression_equal", cred: func(c *webauthn.Credential) { c.SignCount = 5 }, mutate: webauthntest.Mutate{Counter: ptr(uint32(5))}, wantOur: webauthn.ReasonCounterRegression, wantGo: goAcceptedClone, divergence: "counter handling: go-webauthn accepts a non-increasing counter and sets CloneWarning; ours refuses with counter_regression"},
		{name: "counter_regression_lower", cred: func(c *webauthn.Credential) { c.SignCount = 5 }, mutate: webauthntest.Mutate{Counter: ptr(uint32(3))}, wantOur: webauthn.ReasonCounterRegression, wantGo: goAcceptedClone, divergence: "counter handling: go-webauthn accepts a lower counter and sets CloneWarning; ours refuses with counter_regression"},
		{name: "counter_regression_zero_after_nonzero", cred: func(c *webauthn.Credential) { c.SignCount = 5 }, mutate: webauthntest.Mutate{Counter: ptr(uint32(0))}, wantOur: webauthn.ReasonCounterRegression, wantGo: goAcceptedClone, divergence: "counter handling: go-webauthn accepts a counter reset to 0 and sets CloneWarning; ours refuses with counter_regression"},
		{name: "malformed_key_garbage", cred: func(c *webauthn.Credential) { c.PublicKey = []byte{1, 2, 3} }, coseKey: []byte{1, 2, 3}, wantOur: webauthn.ReasonMalformedPublicKey, wantGo: goRejected},
	}

	out := make([]crossCase, 0, len(specs))
	for _, sp := range specs {
		cred := baseCred
		cred.ID = append([]byte(nil), baseCred.ID...)
		cred.PublicKey = append([]byte(nil), baseCred.PublicKey...)
		exp := baseExp
		m := sp.mutate
		if m.Counter == nil {
			m.Counter = ptr(uint32(0))
		}
		chalArg := chal[:]
		a := f.assertionWith(t, testRPID, testOrigin, chalArg, m)
		if sp.cred != nil {
			sp.cred(&cred)
		}
		if sp.exp != nil {
			sp.exp(&exp)
		}
		if sp.assertion != nil {
			sp.assertion(&a)
		}
		coseKey := f.reg.COSEKey
		if sp.coseKey != nil {
			coseKey = sp.coseKey
		}
		out = append(out, crossCase{
			name:       "mutation_" + sp.name,
			cred:       cred,
			coseKey:    append([]byte(nil), coseKey...),
			exp:        exp,
			assertion:  a,
			wantOur:    sp.wantOur,
			wantGo:     sp.wantGo,
			divergence: sp.divergence,
		})
	}

	// ES384 and RS256 assertions are accepted by go-webauthn; ours accepts
	// only ES256.
	p384, err := webauthntest.New(webauthntest.Options{UP: true, UV: true, Curve: webauthntest.CurveP384})
	if err != nil {
		t.Fatal(err)
	}
	p384Reg, err := p384.MakeCredential(testRPID, testOrigin, chal[:], []byte("user-48"))
	if err != nil {
		t.Fatal(err)
	}
	p384Assert, err := p384.GetAssertion(testRPID, testOrigin, chal[:], webauthntest.Mutate{Counter: ptr(uint32(0))})
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, crossCase{
		name: "mutation_es384_valid",
		cred: webauthn.Credential{
			ID: p384Reg.CredentialID, Alg: webauthn.Alg(-35), PublicKey: p384Reg.SPKI,
		},
		coseKey:    p384Reg.COSEKey,
		exp:        baseExp,
		assertion:  convertAssertion(p384Assert),
		wantOur:    webauthn.ReasonUnsupportedAlgorithm,
		wantGo:     goAccepted,
		divergence: "algorithm support: go-webauthn verifies ES384; ours accepts only ES256/P-256",
	})
	rsaAuth, err := webauthntest.New(webauthntest.Options{UP: true, UV: true, Curve: webauthntest.CurveRSA})
	if err != nil {
		t.Fatal(err)
	}
	rsaReg, err := rsaAuth.MakeCredential(testRPID, testOrigin, chal[:], []byte("user-48"))
	if err != nil {
		t.Fatal(err)
	}
	rsaAssert, err := rsaAuth.GetAssertion(testRPID, testOrigin, chal[:], webauthntest.Mutate{Counter: ptr(uint32(0))})
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, crossCase{
		name: "mutation_rs256_valid",
		cred: webauthn.Credential{
			ID: rsaReg.CredentialID, Alg: webauthn.Alg(-257), PublicKey: rsaReg.SPKI,
		},
		coseKey:    rsaReg.COSEKey,
		exp:        baseExp,
		assertion:  convertAssertion(rsaAssert),
		wantOur:    webauthn.ReasonUnsupportedAlgorithm,
		wantGo:     goAccepted,
		divergence: "algorithm support: go-webauthn verifies RS256; ours accepts only ES256/P-256",
	})
	return out
}

type assertionsFile struct {
	Description string         `json:"description"`
	Vectors     []vectorRecord `json:"vectors"`
}

type vectorRecord struct {
	Name        string           `json:"name"`
	Description string           `json:"description"`
	Credential  vectorCredential `json:"credential"`
	Expect      vectorExpect     `json:"expect"`
	Assertion   vectorAssertion  `json:"assertion"`
	OurReason   string           `json:"our_reason"`
	GoWebAuthn  string           `json:"go_webauthn"`
	Divergence  string           `json:"divergence,omitempty"`
}

type vectorCredential struct {
	ID             string `json:"id"`
	Alg            int64  `json:"alg"`
	PublicKey      string `json:"public_key"`
	COSEKey        string `json:"cose_key"`
	BackupEligible bool   `json:"backup_eligible"`
	SignCount      uint32 `json:"sign_count"`
}

type vectorExpect struct {
	RPID      string `json:"rp_id"`
	Origin    string `json:"origin"`
	Challenge string `json:"challenge"`
}

type vectorAssertion struct {
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"user_handle"`
}

func loadVectorCorpus(t *testing.T) []crossCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "assertions.json"))
	if err != nil {
		t.Fatalf("read fixed vectors: %v", err)
	}
	var file assertionsFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("decode fixed vectors: %v", err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("fixed vectors file is empty")
	}
	dec := func(name, s string) []byte {
		t.Helper()
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("%s: decode %q: %v", name, s, err)
		}
		return b
	}
	out := make([]crossCase, 0, len(file.Vectors))
	for i, v := range file.Vectors {
		if v.Name == "" {
			t.Fatalf("vector %d has no name", i)
		}
		chal := dec(v.Name+".expect.challenge", v.Expect.Challenge)
		if len(chal) != 32 {
			t.Fatalf("%s: challenge length %d, want 32", v.Name, len(chal))
		}
		var ch [32]byte
		copy(ch[:], chal)
		goOut := goOutcome(v.GoWebAuthn)
		switch goOut {
		case goAccepted, goAcceptedClone, goRejected:
		default:
			t.Fatalf("%s: unknown go_webauthn outcome %q", v.Name, v.GoWebAuthn)
		}
		wantOur := webauthn.Reason(v.OurReason)
		if wantOur != "" && sentinelFor(wantOur) == nil {
			t.Fatalf("%s: unknown our_reason %q", v.Name, v.OurReason)
		}
		out = append(out, crossCase{
			name: "vector_" + v.Name,
			cred: webauthn.Credential{
				ID:             dec(v.Name+".credential.id", v.Credential.ID),
				Alg:            webauthn.Alg(v.Credential.Alg),
				PublicKey:      dec(v.Name+".credential.public_key", v.Credential.PublicKey),
				BackupEligible: v.Credential.BackupEligible,
				SignCount:      v.Credential.SignCount,
			},
			coseKey: dec(v.Name+".credential.cose_key", v.Credential.COSEKey),
			exp: webauthn.Expect{
				RPID:      v.Expect.RPID,
				Origin:    v.Expect.Origin,
				Challenge: ch,
			},
			assertion: webauthn.Assertion{
				CredentialID:      dec(v.Name+".assertion.credential_id", v.Assertion.CredentialID),
				AuthenticatorData: dec(v.Name+".assertion.authenticator_data", v.Assertion.AuthenticatorData),
				ClientDataJSON:    dec(v.Name+".assertion.client_data_json", v.Assertion.ClientDataJSON),
				Signature:         dec(v.Name+".assertion.signature", v.Assertion.Signature),
				UserHandle:        dec(v.Name+".assertion.user_handle", v.Assertion.UserHandle),
			},
			wantOur:    wantOur,
			wantGo:     goOut,
			divergence: v.Divergence,
		})
	}
	return out
}
