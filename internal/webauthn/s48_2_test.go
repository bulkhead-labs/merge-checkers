package webauthn_test

import (
	"encoding/base64"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_48_2_FailsClosedWithReason(t *testing.T) {
	f := newFixture(t, baseOptions())
	chal := testChallenge()
	chalStr := base64.RawURLEncoding.EncodeToString(chal[:])

	p384, err := webauthntest.New(webauthntest.Options{UP: true, UV: true, Curve: webauthntest.CurveP384})
	if err != nil {
		t.Fatalf("new P-384 authenticator: %v", err)
	}
	p384Reg, err := p384.MakeCredential(testRPID, testOrigin, chal[:], []byte("user-48"))
	if err != nil {
		t.Fatalf("P-384 MakeCredential: %v", err)
	}
	rsaAuth, err := webauthntest.New(webauthntest.Options{UP: true, UV: true, Curve: webauthntest.CurveRSA})
	if err != nil {
		t.Fatalf("new RSA authenticator: %v", err)
	}
	rsaReg, err := rsaAuth.MakeCredential(testRPID, testOrigin, chal[:], []byte("user-48"))
	if err != nil {
		t.Fatalf("RSA MakeCredential: %v", err)
	}

	type testCase struct {
		name      string
		cred      func(*webauthn.Credential)
		exp       func(*webauthn.Expect)
		mutate    webauthntest.Mutate
		assertion func(*webauthn.Assertion)
		want      webauthn.Reason
	}
	cases := []testCase{
		{
			name:   "counter_regression_with_bad_signature_reports_bad_signature",
			cred:   func(c *webauthn.Credential) { c.SignCount = 5 },
			mutate: webauthntest.Mutate{Counter: ptr(uint32(3)), CorruptSignature: true},
			want:   webauthn.ReasonBadSignature,
		},
		{
			name:   "auth_data_empty",
			mutate: webauthntest.Mutate{AuthenticatorData: []byte{}},
			want:   webauthn.ReasonMalformedAuthenticatorData,
		},
		{
			name:   "auth_data_36_bytes",
			mutate: webauthntest.Mutate{AuthenticatorData: make([]byte, 36)},
			want:   webauthn.ReasonMalformedAuthenticatorData,
		},
		{
			name:   "auth_data_trailing_bytes",
			mutate: webauthntest.Mutate{TrailingAuthenticatorData: []byte{0}},
			want:   webauthn.ReasonMalformedAuthenticatorData,
		},
		{
			name:   "auth_data_at_flag",
			mutate: webauthntest.Mutate{AT: true},
			want:   webauthn.ReasonUnsupportedAuthenticatorData,
		},
		{
			name:   "auth_data_ed_flag",
			mutate: webauthntest.Mutate{ED: true},
			want:   webauthn.ReasonUnsupportedAuthenticatorData,
		},
		{
			name:   "auth_data_ed_flag_with_extension_bytes",
			mutate: webauthntest.Mutate{ED: true, TrailingAuthenticatorData: []byte{0xa0}},
			want:   webauthn.ReasonUnsupportedAuthenticatorData,
		},
		{
			name:   "auth_data_bs_without_be",
			mutate: webauthntest.Mutate{BS: ptr(true)},
			want:   webauthn.ReasonMalformedAuthenticatorData,
		},
		{
			name:   "client_data_invalid_utf8",
			mutate: webauthntest.Mutate{ClientDataJSON: []byte{0xff, 0xfe, '{', '}'}},
			want:   webauthn.ReasonMalformedClientData,
		},
		{
			name:   "client_data_not_object",
			mutate: webauthntest.Mutate{ClientDataJSON: []byte(`["webauthn.get"]`)},
			want:   webauthn.ReasonMalformedClientData,
		},
		{
			name:   "client_data_trailing_data",
			mutate: webauthntest.Mutate{ClientDataJSON: append(rawClientData(t, "webauthn.get", chalStr, testOrigin, ""), []byte(" {}")...)},
			want:   webauthn.ReasonMalformedClientData,
		},
		{
			name:   "client_data_duplicate_keys",
			mutate: webauthntest.Mutate{DuplicateClientDataKey: "type"},
			want:   webauthn.ReasonMalformedClientData,
		},
		{
			name: "client_data_duplicate_conflicting_origin",
			mutate: webauthntest.Mutate{
				ClientDataJSON: rawClientData(t, "webauthn.get", chalStr, "https://evil.example", `"origin":`+jsonString(t, testOrigin)),
			},
			want: webauthn.ReasonMalformedClientData,
		},
		{
			name: "client_data_oversized",
			mutate: webauthntest.Mutate{
				ClientDataJSON: rawClientData(t, "webauthn.get", chalStr, testOrigin, `"pad":"`+strings.Repeat("a", 8<<10)+`"`),
			},
			want: webauthn.ReasonMalformedClientData,
		},
		{
			name: "client_data_wrong_type_member_type",
			mutate: webauthntest.Mutate{
				ClientDataJSON: rawClientDataMembers(t,
					`"type":123`,
					`"challenge":`+jsonString(t, chalStr),
					`"origin":`+jsonString(t, testOrigin),
				),
			},
			want: webauthn.ReasonMalformedClientData,
		},
		{
			name: "client_data_origin_null",
			mutate: webauthntest.Mutate{
				ClientDataJSON: rawClientDataMembers(t,
					`"type":"webauthn.get"`,
					`"challenge":`+jsonString(t, chalStr),
					`"origin":null`,
				),
			},
			want: webauthn.ReasonMalformedClientData,
		},
		{
			name: "client_data_challenge_array",
			mutate: webauthntest.Mutate{
				ClientDataJSON: rawClientDataMembers(t,
					`"type":"webauthn.get"`,
					`"challenge":[]`,
					`"origin":`+jsonString(t, testOrigin),
				),
			},
			want: webauthn.ReasonMalformedClientData,
		},
		{
			name: "client_data_missing_challenge",
			mutate: webauthntest.Mutate{
				ClientDataJSON: rawClientDataMembers(t,
					`"type":"webauthn.get"`,
					`"origin":`+jsonString(t, testOrigin),
				),
			},
			want: webauthn.ReasonMalformedClientData,
		},
		{
			name: "client_data_token_binding_wrong_type",
			mutate: webauthntest.Mutate{
				ClientDataJSON: rawClientData(t, "webauthn.get", chalStr, testOrigin, `"tokenBinding":"present"`),
			},
			want: webauthn.ReasonMalformedClientData,
		},
		{
			name: "client_data_token_binding_missing_status",
			mutate: webauthntest.Mutate{
				ClientDataJSON: rawClientData(t, "webauthn.get", chalStr, testOrigin, `"tokenBinding":{}`),
			},
			want: webauthn.ReasonMalformedClientData,
		},
		{
			name: "client_data_token_binding_present",
			mutate: webauthntest.Mutate{
				ClientDataJSON: rawClientData(t, "webauthn.get", chalStr, testOrigin, `"tokenBinding":{"status":"present"}`),
			},
			want: webauthn.ReasonUnsupportedClientData,
		},
		{
			name: "client_data_leading_form_feed",
			mutate: webauthntest.Mutate{
				ClientDataJSON: append([]byte("\f"), rawClientData(t, "webauthn.get", chalStr, testOrigin, "")...),
			},
			want: webauthn.ReasonMalformedClientData,
		},
		{
			name: "client_data_leading_nbsp",
			mutate: webauthntest.Mutate{
				ClientDataJSON: append([]byte("\u00a0"), rawClientData(t, "webauthn.get", chalStr, testOrigin, "")...),
			},
			want: webauthn.ReasonMalformedClientData,
		},
		{
			name: "client_data_json_whitespace",
			mutate: webauthntest.Mutate{
				ClientDataJSON: append(append([]byte(" \t\r\n"), rawClientData(t, "webauthn.get", chalStr, testOrigin, "")...), []byte("\r\n\t ")...),
			},
			want: "",
		},
		{
			name: "client_data_token_binding_bad_status",
			mutate: webauthntest.Mutate{
				ClientDataJSON: rawClientData(t, "webauthn.get", chalStr, testOrigin, `"tokenBinding":{"status":"made-up"}`),
			},
			want: webauthn.ReasonMalformedClientData,
		},
		{
			name: "unsupported_algorithm_eddsa",
			cred: func(c *webauthn.Credential) { c.Alg = -8 },
			want: webauthn.ReasonUnsupportedAlgorithm,
		},
		{
			name: "unsupported_algorithm_rs256",
			cred: func(c *webauthn.Credential) { c.Alg = -257 },
			want: webauthn.ReasonUnsupportedAlgorithm,
		},
		{
			name: "unsupported_algorithm_zero",
			cred: func(c *webauthn.Credential) { c.Alg = 0 },
			want: webauthn.ReasonUnsupportedAlgorithm,
		},
		{
			name: "malformed_key_p384",
			cred: func(c *webauthn.Credential) { c.PublicKey = p384Reg.SPKI },
			want: webauthn.ReasonMalformedPublicKey,
		},
		{
			name: "malformed_key_rsa",
			cred: func(c *webauthn.Credential) { c.PublicKey = rsaReg.SPKI },
			want: webauthn.ReasonMalformedPublicKey,
		},
		{
			name: "malformed_key_garbage",
			cred: func(c *webauthn.Credential) { c.PublicKey = []byte{1, 2, 3} },
			want: webauthn.ReasonMalformedPublicKey,
		},
		{
			name: "malformed_key_empty",
			cred: func(c *webauthn.Credential) { c.PublicKey = nil },
			want: webauthn.ReasonMalformedPublicKey,
		},
		{
			name: "malformed_key_alg_key_mismatch_es256_with_p384",
			cred: func(c *webauthn.Credential) { c.Alg = webauthn.ES256; c.PublicKey = p384Reg.SPKI },
			want: webauthn.ReasonMalformedPublicKey,
		},
		{
			name:   "malformed_signature_non_der",
			mutate: webauthntest.Mutate{Signature: []byte{1, 2, 3}},
			want:   webauthn.ReasonBadSignature,
		},
		{
			name:   "malformed_signature_empty",
			mutate: webauthntest.Mutate{Signature: []byte{}},
			want:   webauthn.ReasonMalformedSignature,
		},
		{
			name:   "malformed_signature_oversized",
			mutate: webauthntest.Mutate{Signature: make([]byte, 73)},
			want:   webauthn.ReasonMalformedSignature,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cred := f.cred
			cred.ID = append([]byte(nil), f.cred.ID...)
			cred.PublicKey = append([]byte(nil), f.cred.PublicKey...)
			exp := f.exp
			a := f.assertion(t, tc.mutate)
			if tc.cred != nil {
				tc.cred(&cred)
			}
			if tc.exp != nil {
				tc.exp(&exp)
			}
			if tc.assertion != nil {
				tc.assertion(&a)
			}
			_, err := webauthn.VerifyAssertion(cred, exp, a)
			assertReason(t, err, tc.want)
		})
	}

	t.Run("malformed_signature_trailing_bytes", func(t *testing.T) {
		var a webauthn.Assertion
		for i := 0; i < 64; i++ {
			a = f.assertion(t, webauthntest.Mutate{})
			if len(a.Signature)+1 <= 72 {
				break
			}
		}
		if len(a.Signature)+1 > 72 {
			t.Fatalf("could not produce an ES256 signature short enough to append a byte")
		}
		a.Signature = append(append([]byte(nil), a.Signature...), 0x00)
		_, err := webauthn.VerifyAssertion(f.cred, f.exp, a)
		assertReason(t, err, webauthn.ReasonBadSignature)
	})

	t.Run("p384_assertion_with_es256_alg_unsupported", func(t *testing.T) {
		a, err := p384.GetAssertion(testRPID, testOrigin, chal[:], webauthntest.Mutate{})
		if err != nil {
			t.Fatal(err)
		}
		cred := f.cred
		cred.ID = append([]byte(nil), p384Reg.CredentialID...)
		cred.PublicKey = append([]byte(nil), p384Reg.SPKI...)
		cred.Alg = webauthn.ES256
		_, err = webauthn.VerifyAssertion(cred, f.exp, convertAssertion(a))
		assertReason(t, err, webauthn.ReasonMalformedPublicKey)
	})

	t.Run("rsa_assertion_with_es256_alg_unsupported", func(t *testing.T) {
		a, err := rsaAuth.GetAssertion(testRPID, testOrigin, chal[:], webauthntest.Mutate{})
		if err != nil {
			t.Fatal(err)
		}
		cred := f.cred
		cred.ID = append([]byte(nil), rsaReg.CredentialID...)
		cred.PublicKey = append([]byte(nil), rsaReg.SPKI...)
		cred.Alg = webauthn.ES256
		_, err = webauthn.VerifyAssertion(cred, f.exp, convertAssertion(a))
		assertReason(t, err, webauthn.ReasonMalformedPublicKey)
	})
}

func TestS_48_2_NoIO(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "list", "-f", `{{join .Imports "\n"}}`,
		"github.com/bulkhead-labs/merge-checkers/internal/webauthn")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	imports := strings.Fields(string(out))
	if len(imports) == 0 {
		t.Fatal("go list reported no imports")
	}
	allowed := func(path string) bool {
		return path == "bytes" || path == "errors" ||
			strings.HasPrefix(path, "crypto/") ||
			strings.HasPrefix(path, "encoding/") ||
			strings.HasPrefix(path, "unicode/")
	}
	for _, imp := range imports {
		if imp == "os" || imp == "net" || strings.HasPrefix(imp, "net/") ||
			imp == "io" || imp == "io/fs" || imp == "time" {
			t.Errorf("internal/webauthn imports forbidden %q (no I/O or clock)", imp)
		}
		if !allowed(imp) {
			t.Errorf("internal/webauthn imports %q, not in the allowlist", imp)
		}
	}
}
