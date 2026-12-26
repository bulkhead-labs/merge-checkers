package httpapi_test

import (
	"net/http"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
)

func responseCookie(t *testing.T, resp *http.Response, name string) *http.Cookie {
	t.Helper()
	var out *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == name {
			if out != nil {
				t.Fatalf("response set duplicate %s cookies", name)
			}
			out = c
		}
	}
	return out
}

func requireProofCookie(t *testing.T, resp *http.Response) *http.Cookie {
	t.Helper()
	c := responseCookie(t, resp, enroll.ProofCookieName)
	if c == nil || c.Value == "" {
		t.Fatalf("response did not set non-empty %s cookie; Set-Cookie=%v", enroll.ProofCookieName, resp.Header.Values("Set-Cookie"))
	}
	return c
}
