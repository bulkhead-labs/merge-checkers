package facts_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_57_1_AssertionDecodeStrict(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	valid := map[string]string{
		"credential_id":      b64([]byte{1}),
		"authenticator_data": b64(make([]byte, 37)),
		"client_data_json":   b64([]byte(`{"type":"webauthn.get"}`)),
		"signature":          b64([]byte{1, 2, 3}),
	}
	marshal := func(t *testing.T, m map[string]string) []byte {
		t.Helper()
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	validRaw := marshal(t, valid)
	if _, err := facts.DecodeReleaseAssertion(validRaw); err != nil {
		t.Fatalf("valid assertion failed decode: %v", err)
	}
	withEmptyHandle := map[string]string{"user_handle": ""}
	for k, v := range valid {
		withEmptyHandle[k] = v
	}
	if _, err := facts.DecodeReleaseAssertion(marshal(t, withEmptyHandle)); err != nil {
		t.Errorf("valid assertion with empty user_handle failed decode: %v", err)
	}
	withHandle := map[string]string{"user_handle": b64([]byte("user-1"))}
	for k, v := range valid {
		withHandle[k] = v
	}
	if _, err := facts.DecodeReleaseAssertion(marshal(t, withHandle)); err != nil {
		t.Errorf("valid assertion with user_handle failed decode: %v", err)
	}

	validJSON := string(validRaw)
	cases := []struct {
		name string
		raw  string
	}{
		{"empty raw", ""},
		{"invalid JSON", `{"credential_id":`},
		{"not object array", `[]`},
		{"not object string", `"x"`},
		{"trailing data", validJSON + ` {}`},
		{"unknown field", strings.TrimSuffix(validJSON, "}") + `,"extra":"x"}`},
		{"duplicate field", strings.TrimSuffix(validJSON, "}") + `,"credential_id":"AQ"}`},
		{"missing credential_id", func() string {
			m := map[string]string{"authenticator_data": valid["authenticator_data"], "client_data_json": valid["client_data_json"], "signature": valid["signature"]}
			return string(marshal(t, m))
		}()},
		{"null credential_id", strings.Replace(validJSON, `"credential_id":"AQ"`, `"credential_id":null`, 1)},
		{"number authenticator_data", strings.Replace(validJSON, `"authenticator_data":"`, `"authenticator_data":1,"x":"`, 1)},
		{"null signature", strings.Replace(validJSON, `"signature":"`, `"signature":null,"x":"`, 1)},
		{"empty credential_id", func() string {
			m := map[string]string{}
			for k, v := range valid {
				m[k] = v
			}
			m["credential_id"] = ""
			return string(marshal(t, m))
		}()},
		{"padded credential_id", func() string {
			m := map[string]string{}
			for k, v := range valid {
				m[k] = v
			}
			m["credential_id"] = "AQ=="
			return string(marshal(t, m))
		}()},
		{"standard alphabet", func() string {
			m := map[string]string{}
			for k, v := range valid {
				m[k] = v
			}
			m["signature"] = "+/8"
			return string(marshal(t, m))
		}()},
		{"noncanonical trailing bits", func() string {
			m := map[string]string{}
			for k, v := range valid {
				m[k] = v
			}
			m["signature"] = "AR"
			return string(marshal(t, m))
		}()},
		{"null user_handle", func() string {
			return strings.TrimSuffix(validJSON, "}") + `,"user_handle":null}`
		}()},
		{"oversized credential_id", func() string {
			m := map[string]string{}
			for k, v := range valid {
				m[k] = v
			}
			m["credential_id"] = b64(make([]byte, 1024))
			return string(marshal(t, m))
		}()},
		{"oversized authenticator_data", func() string {
			m := map[string]string{}
			for k, v := range valid {
				m[k] = v
			}
			m["authenticator_data"] = b64(make([]byte, 4097))
			return string(marshal(t, m))
		}()},
		{"oversized client_data_json", func() string {
			m := map[string]string{}
			for k, v := range valid {
				m[k] = v
			}
			m["client_data_json"] = b64(make([]byte, 8193))
			return string(marshal(t, m))
		}()},
		{"oversized signature", func() string {
			m := map[string]string{}
			for k, v := range valid {
				m[k] = v
			}
			m["signature"] = b64(make([]byte, 1025))
			return string(marshal(t, m))
		}()},
		{"oversized user_handle", func() string {
			m := map[string]string{}
			for k, v := range valid {
				m[k] = v
			}
			m["user_handle"] = b64(make([]byte, 1025))
			return string(marshal(t, m))
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := facts.DecodeReleaseAssertion([]byte(tc.raw)); err == nil {
				t.Errorf("DecodeReleaseAssertion(%s) succeeded, want error", tc.name)
			}
		})
	}
}
