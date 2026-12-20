package webauthn_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_48_1_ValidAssertion(t *testing.T) {
	cases := []struct {
		name string
		opts webauthntest.Options
	}{
		{
			name: "es256_be0",
			opts: webauthntest.Options{UP: true, UV: true, BackupEligible: false, BackupState: false, Counter: 3, CounterStep: 1},
		},
		{
			name: "es256_be1_bs1",
			opts: webauthntest.Options{UP: true, UV: true, BackupEligible: true, BackupState: true, Counter: 7, CounterStep: 2},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.opts)
			cred := f.cred
			cred.SignCount = tc.opts.Counter
			exp := f.exp
			a := f.assertion(t, webauthntest.Mutate{})
			res, err := webauthn.VerifyAssertion(cred, exp, a)
			if err != nil {
				t.Fatalf("VerifyAssertion: %v", err)
			}
			if !res.UserPresent || !res.UserVerified {
				t.Errorf("UP/UV = %v/%v, want true/true", res.UserPresent, res.UserVerified)
			}
			if res.BackupEligible != tc.opts.BackupEligible || res.BackupState != tc.opts.BackupState {
				t.Errorf("BE/BS = %v/%v, want %v/%v", res.BackupEligible, res.BackupState, tc.opts.BackupEligible, tc.opts.BackupState)
			}
			wantCount := tc.opts.Counter + tc.opts.CounterStep
			if res.SignCount != wantCount {
				t.Errorf("SignCount = %d, want %d", res.SignCount, wantCount)
			}
			if string(res.UserHandle) != "user-48" {
				t.Errorf("UserHandle = %q, want user-48", res.UserHandle)
			}
		})
	}
}

func TestS_48_1_EachCheck(t *testing.T) {
	f := newFixture(t, baseOptions())
	other := newFixture(t, baseOptions())

	chal := testChallenge()
	chalStr := base64.RawURLEncoding.EncodeToString(chal[:])
	paddedStr := base64.URLEncoding.EncodeToString(chal[:])

	// A challenge whose canonical base64url encoding contains '-' or '_' so
	// the standard alphabet differs.
	alphaChal := chal
	alphaChal[0] = 0xfb
	alphaChal[1] = 0xff
	stdAlpha := base64.StdEncoding.WithPadding(base64.NoPadding).EncodeToString(alphaChal[:])

	// Non-canonical trailing bits: 32 bytes encode to 43 chars; the last char
	// carries 4 bits and two zero padding bits. Setting a padding bit keeps
	// the high bits and must be refused.
	const b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := chalStr[len(chalStr)-1]
	idx := strings.IndexByte(b64urlAlphabet, last)
	if idx < 0 {
		t.Fatalf("last challenge char %q not in alphabet", last)
	}
	nonCanonical := chalStr[:len(chalStr)-1] + string(b64urlAlphabet[idx|1])

	type checkCase struct {
		name         string
		exp          func(*webauthn.Expect)
		cred         func(*webauthn.Credential)
		assertion    func(*webauthn.Assertion)
		mutate       webauthntest.Mutate
		useChallenge []byte // override challenge argument passed to GetAssertion
		want         webauthn.Reason
	}
	cases := []checkCase{
		{name: "type_create", mutate: webauthntest.Mutate{Type: ptr("webauthn.create")}, want: webauthn.ReasonWrongType},
		{name: "type_other", mutate: webauthntest.Mutate{Type: ptr("webauthn.other")}, want: webauthn.ReasonWrongType},
		{name: "type_empty", mutate: webauthntest.Mutate{Type: ptr("")}, want: webauthn.ReasonWrongType},
		{name: "type_missing", mutate: webauthntest.Mutate{OmitClientDataKeys: []string{"type"}}, want: webauthn.ReasonMalformedClientData},

		{name: "origin_trailing_slash", mutate: webauthntest.Mutate{Origin: ptr(testOrigin + "/")}, want: webauthn.ReasonWrongOrigin},
		{name: "origin_other_port", mutate: webauthntest.Mutate{Origin: ptr("https://gate.example.com:8443")}, want: webauthn.ReasonWrongOrigin},
		{name: "origin_default_port", mutate: webauthntest.Mutate{Origin: ptr("https://gate.example.com:443")}, want: webauthn.ReasonWrongOrigin},
		{name: "origin_http", mutate: webauthntest.Mutate{Origin: ptr("http://gate.example.com")}, want: webauthn.ReasonWrongOrigin},
		{name: "origin_uppercase_host", mutate: webauthntest.Mutate{Origin: ptr("https://GATE.example.com")}, want: webauthn.ReasonWrongOrigin},
		{name: "origin_subdomain", mutate: webauthntest.Mutate{Origin: ptr("https://sub.gate.example.com")}, want: webauthn.ReasonWrongOrigin},
		{name: "origin_null", mutate: webauthntest.Mutate{Origin: ptr("null")}, want: webauthn.ReasonWrongOrigin},
		{name: "origin_empty", mutate: webauthntest.Mutate{Origin: ptr("")}, want: webauthn.ReasonWrongOrigin},

		{name: "cross_origin_true", mutate: webauthntest.Mutate{CrossOrigin: ptr(true)}, want: webauthn.ReasonCrossOrigin},
		{
			name: "cross_origin_non_boolean",
			mutate: webauthntest.Mutate{
				ClientDataJSON: rawClientData(t, "webauthn.get", chalStr, testOrigin, `"crossOrigin":"yes"`),
			},
			want: webauthn.ReasonMalformedClientData,
		},
		{name: "top_origin_present", mutate: webauthntest.Mutate{TopOrigin: ptr("https://top.example.com")}, want: webauthn.ReasonCrossOrigin},

		{name: "rp_id_other", mutate: webauthntest.Mutate{RPID: ptr("other.example.com")}, want: webauthn.ReasonRPIDMismatch},
		{name: "up_off", mutate: webauthntest.Mutate{UP: ptr(false)}, want: webauthn.ReasonUserNotPresent},
		{name: "uv_off", mutate: webauthntest.Mutate{UV: ptr(false)}, want: webauthn.ReasonUserNotVerified},

		{name: "challenge_other_digest", exp: func(e *webauthn.Expect) { e.Challenge[0] ^= 0xff }, want: webauthn.ReasonChallengeMismatch},
		{name: "challenge_padded", mutate: webauthntest.Mutate{ChallengeString: ptr(paddedStr)}, want: webauthn.ReasonChallengeMismatch},
		{
			name:         "challenge_standard_alphabet",
			exp:          func(e *webauthn.Expect) { e.Challenge = alphaChal },
			mutate:       webauthntest.Mutate{ChallengeString: ptr(stdAlpha)},
			useChallenge: alphaChal[:],
			want:         webauthn.ReasonChallengeMismatch,
		},
		{name: "challenge_31_bytes", mutate: webauthntest.Mutate{Challenge: chal[:31]}, want: webauthn.ReasonChallengeMismatch},
		{name: "challenge_33_bytes", mutate: webauthntest.Mutate{Challenge: append(append([]byte(nil), chal[:]...), 0)}, want: webauthn.ReasonChallengeMismatch},
		{name: "challenge_non_canonical_trailing_bits", mutate: webauthntest.Mutate{ChallengeString: ptr(nonCanonical)}, want: webauthn.ReasonChallengeMismatch},
		{name: "challenge_empty", mutate: webauthntest.Mutate{ChallengeString: ptr("")}, want: webauthn.ReasonChallengeMismatch},

		{name: "be_mismatch_enrolled_false", mutate: webauthntest.Mutate{BE: ptr(true)}, want: webauthn.ReasonBackupEligibleMismatch},
		{name: "be_mismatch_enrolled_true", cred: func(c *webauthn.Credential) { c.BackupEligible = true }, want: webauthn.ReasonBackupEligibleMismatch},

		{name: "signature_corrupt", mutate: webauthntest.Mutate{CorruptSignature: true}, want: webauthn.ReasonBadSignature},
		{name: "signature_wrong_key", mutate: webauthntest.Mutate{SignWithAnotherKey: true}, want: webauthn.ReasonBadSignature},
		{name: "credential_wrong_public_key", cred: func(c *webauthn.Credential) { c.PublicKey = other.reg.SPKI }, want: webauthn.ReasonBadSignature},
		{name: "signature_without_client_data_hash", mutate: webauthntest.Mutate{WrongPreimage: true}, want: webauthn.ReasonBadSignature},
		{
			name:      "credential_id_mismatch",
			assertion: func(a *webauthn.Assertion) { a.CredentialID = other.reg.CredentialID },
			want:      webauthn.ReasonCredentialMismatch,
		},
		{name: "credential_id_empty", cred: func(c *webauthn.Credential) { c.ID = nil }, want: webauthn.ReasonCredentialMismatch},

		{name: "expect_rp_id_empty", exp: func(e *webauthn.Expect) { e.RPID = "" }, want: webauthn.ReasonInvalidExpectation},
		{name: "expect_origin_empty", exp: func(e *webauthn.Expect) { e.Origin = "" }, want: webauthn.ReasonInvalidExpectation},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cred := f.cred
			cred.ID = append([]byte(nil), f.cred.ID...)
			cred.PublicKey = append([]byte(nil), f.cred.PublicKey...)
			exp := f.exp
			defaultChal := testChallenge()
			chalArg := defaultChal[:]
			if tc.useChallenge != nil {
				chalArg = tc.useChallenge
			}
			a := f.assertionWith(t, testRPID, testOrigin, chalArg, tc.mutate)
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

	// Supported legacy tokenBinding statuses other than present are accepted;
	// present is refused as unsupported_client_data.
	t.Run("token_binding_present", func(t *testing.T) {
		cred := f.cred
		exp := f.exp
		raw := rawClientData(t, "webauthn.get", chalStr, testOrigin, `"tokenBinding":{"status":"present"}`)
		a := f.assertion(t, webauthntest.Mutate{ClientDataJSON: raw})
		_, err := webauthn.VerifyAssertion(cred, exp, a)
		assertReason(t, err, webauthn.ReasonUnsupportedClientData)
	})
	t.Run("token_binding_not_supported_accepted", func(t *testing.T) {
		cred := f.cred
		exp := f.exp
		raw := rawClientData(t, "webauthn.get", chalStr, testOrigin, `"tokenBinding":{"status":"not-supported"}`)
		a := f.assertion(t, webauthntest.Mutate{ClientDataJSON: raw})
		if _, err := webauthn.VerifyAssertion(cred, exp, a); err != nil {
			t.Fatalf("tokenBinding not-supported rejected: %v", err)
		}
	})
}

func TestS_48_1_SignCounter(t *testing.T) {
	cases := []struct {
		name     string
		stored   uint32
		next     uint32
		want     webauthn.Reason
		wantNext uint32
	}{
		{name: "0_to_0_no_counter", stored: 0, next: 0, want: "", wantNext: 0},
		{name: "0_to_5", stored: 0, next: 5, want: "", wantNext: 5},
		{name: "5_to_6", stored: 5, next: 6, want: "", wantNext: 6},
		{name: "0_to_1", stored: 0, next: 1, want: "", wantNext: 1},
		{name: "5_to_5_regression", stored: 5, next: 5, want: webauthn.ReasonCounterRegression},
		{name: "5_to_3_regression", stored: 5, next: 3, want: webauthn.ReasonCounterRegression},
		{name: "5_to_0_regression", stored: 5, next: 0, want: webauthn.ReasonCounterRegression},
		{name: "1_to_0_regression", stored: 1, next: 0, want: webauthn.ReasonCounterRegression},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, baseOptions())
			cred := f.cred
			cred.SignCount = tc.stored
			a := f.assertion(t, webauthntest.Mutate{Counter: ptr(tc.next)})
			res, err := webauthn.VerifyAssertion(cred, f.exp, a)
			assertReason(t, err, tc.want)
			if tc.want == "" && res.SignCount != tc.wantNext {
				t.Errorf("Result.SignCount = %d, want %d", res.SignCount, tc.wantNext)
			}
		})
	}
}
