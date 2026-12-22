package s3fake_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
)

// S-111-8: fake loopback-only behavior, bounded/redacted capture.
func TestS_111_8_LoopbackAndRedactedBoundedCapture(t *testing.T) {
	t.Run("loopback only", func(t *testing.T) {
		srv := startFake(t, s3fake.Config{})
		u, err := url.Parse(srv.URL())
		if err != nil {
			t.Fatal(err)
		}
		host, port, err := net.SplitHostPort(u.Host)
		if err != nil || host != "127.0.0.1" || port == "0" || port == "" {
			t.Fatalf("fake URL = %q", srv.URL())
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/"+fakeBucket+"?versioning=", nil)
		req.RemoteAddr = "192.0.2.10:1234"
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("non-loopback status = %d", rec.Code)
		}
		if srv.RequestCount() != 0 {
			t.Fatalf("non-loopback request was captured: %d", srv.RequestCount())
		}
	})

	t.Run("capture redaction and no bodies", func(t *testing.T) {
		srv := startFake(t, s3fake.Config{
			Identities: []s3fake.Identity{{
				AccessKeyID: fakeAccess, SecretAccessKey: fakeSecret, SessionToken: fakeToken,
				Role: s3fake.RoleMirror, Prefix: fakePrefix,
			}, {
				AccessKeyID: fakeAdminAccess, SecretAccessKey: fakeAdminSecret,
				Role: s3fake.RoleAdmin,
			}},
		})
		ctx := context.Background()
		c := fakeClient(t, srv, fakeAccess, fakeSecret, fakeToken, fakeBucket, fakePrefix)
		bodySentinel := "CAPTURE_BODY_SENTINEL"
		key := fakePrefix + "/capture.txt"
		if _, err := c.PutObject(ctx, key, s3.BytesPayload([]byte(bodySentinel)), s3.PutOptions{}); err != nil {
			t.Fatalf("PutObject: %v", err)
		}
		recs := srv.Requests()
		if len(recs) != 1 {
			t.Fatalf("captures = %d", len(recs))
		}
		rec := recs[0]
		if rec.Method != http.MethodPut || rec.Operation != "PutObject" || rec.Status != 200 || rec.BodyBytes != len(bodySentinel) {
			t.Fatalf("capture record = %+v", rec)
		}
		if rec.Headers.Get("Authorization") != "[redacted]" || rec.Headers.Get("X-Amz-Security-Token") != "[redacted]" {
			t.Fatalf("capture headers = %+v", rec.Headers)
		}
		raw, _ := json.Marshal(recs)
		for _, sentinel := range []string{fakeAccess, fakeSecret, fakeToken, bodySentinel} {
			if strings.Contains(string(raw), sentinel) {
				t.Fatalf("capture JSON leaked %q: %s", sentinel, raw)
			}
		}

		// Raw request with Cookie and a custom header containing a credential value.
		cookieSentinel := "COOKIE_SENTINEL_VALUE"
		resp, _ := rawRequest(t, srv, http.MethodGet, "/"+fakeBucket+"/"+key, nil,
			map[string]string{
				"Cookie":  "session=" + cookieSentinel,
				"X-Debug": fakeSecret + " visible",
			}, rawSign{AccessKey: fakeAccess, SecretKey: fakeSecret, Token: fakeToken, Region: fakeRegion, Now: fakeNow})
		if resp.StatusCode != 200 {
			t.Fatalf("raw GET = %d", resp.StatusCode)
		}
		// Query credential parameters are redacted even on unsupported routes.
		resp, _ = rawRequest(t, srv, http.MethodGet,
			"/"+fakeBucket+"?X-Amz-Credential=QUERY_CRED_SENTINEL&X-Amz-Signature=QUERY_SIG_SENTINEL",
			nil, nil, rawSign{AccessKey: fakeAdminAccess, SecretKey: fakeAdminSecret, Region: fakeRegion, Now: fakeNow})
		if resp.StatusCode == 0 {
			t.Fatal("no response")
		}
		raw, _ = json.Marshal(srv.Requests())
		for _, sentinel := range []string{fakeSecret, cookieSentinel, "QUERY_CRED_SENTINEL", "QUERY_SIG_SENTINEL"} {
			if strings.Contains(string(raw), sentinel) {
				t.Fatalf("capture JSON leaked %q: %s", sentinel, raw)
			}
		}
		var foundCookie, foundCustom, foundQuery bool
		for _, r := range srv.Requests() {
			if r.Headers.Get("Cookie") == "[redacted]" {
				foundCookie = true
			}
			if strings.Contains(r.Headers.Get("X-Debug"), "[redacted]") && !strings.Contains(r.Headers.Get("X-Debug"), fakeSecret) {
				foundCustom = true
			}
			if strings.Contains(r.Query, "X-Amz-Credential=[redacted]") && strings.Contains(r.Query, "X-Amz-Signature=[redacted]") {
				foundQuery = true
			}
		}
		if !foundCookie || !foundCustom || !foundQuery {
			t.Fatalf("redaction flags cookie=%v custom=%v query=%v", foundCookie, foundCustom, foundQuery)
		}
	})

	t.Run("short credential values are redacted", func(t *testing.T) {
		const shortSecret = "Zq"
		srv := startFake(t, s3fake.Config{
			Identities: []s3fake.Identity{{
				AccessKeyID: fakeAccess, SecretAccessKey: shortSecret,
				Role: s3fake.RoleMirror, Prefix: fakePrefix,
			}},
		})
		resp, body := rawRequest(t, srv, http.MethodGet, "/"+fakeBucket+"/"+fakePrefix+"/missing.txt", nil,
			map[string]string{"X-Debug": "leaked " + shortSecret + " here"},
			rawSign{AccessKey: fakeAccess, SecretKey: shortSecret, Region: fakeRegion, Now: fakeNow})
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("raw GET = %d %s", resp.StatusCode, body)
		}
		resp, body = rawRequest(t, srv, http.MethodGet,
			"/"+fakeBucket+"?versioning=&X-Debug="+shortSecret, nil, nil,
			rawSign{AccessKey: fakeAccess, SecretKey: shortSecret, Region: fakeRegion, Now: fakeNow})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("raw versioning = %d %s", resp.StatusCode, body)
		}
		raw, _ := json.Marshal(srv.Requests())
		if strings.Contains(string(raw), shortSecret) {
			t.Fatalf("capture leaked short secret: %s", raw)
		}
	})

	t.Run("bounded capture and request body", func(t *testing.T) {
		srv := startFake(t, s3fake.Config{CaptureLimit: 2, MaxRequestBody: 8})
		count := 0
		for i := 0; i < 3; i++ {
			resp, body := rawRequest(t, srv, http.MethodGet, "/"+fakeBucket+"?versioning=", nil, nil,
				rawSign{AccessKey: fakeAdminAccess, SecretKey: fakeAdminSecret, Region: fakeRegion, Now: fakeNow})
			if resp.StatusCode != 200 {
				t.Fatalf("GetBucketVersioning = %d %s", resp.StatusCode, body)
			}
			count++
		}
		recs := srv.Requests()
		if len(recs) != 2 {
			t.Fatalf("capture not bounded: %d records", len(recs))
		}
		for _, r := range recs {
			if r.Operation != "GetBucketVersioning" || r.Status != 200 {
				t.Fatalf("retained capture = %+v", r)
			}
		}
		// A request body above MaxRequestBody is refused and not stored.
		key := fakePrefix + "/too-big.bin"
		resp, body := rawRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+key, []byte("123456789"),
			map[string]string{"Content-Type": "application/octet-stream"},
			rawSign{AccessKey: fakeAdminAccess, SecretKey: fakeAdminSecret, Region: fakeRegion, Now: fakeNow})
		if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(body), "EntityTooLarge") {
			t.Fatalf("oversized request body = %d %s", resp.StatusCode, body)
		}
		if _, ok := srv.Latest(key); ok {
			t.Fatal("oversized body was stored")
		}
	})
}
