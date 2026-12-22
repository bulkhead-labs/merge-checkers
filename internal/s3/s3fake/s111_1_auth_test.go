package s3fake_test

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
)

func rawSignedPut(t *testing.T, srv *s3fake.Server, key string, body []byte, spec rawSign) (*http.Response, []byte) {
	t.Helper()
	return rawRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+key, body,
		map[string]string{"Content-Type": "application/octet-stream"}, spec)
}

func rawMutatedRequest(t *testing.T, srv *s3fake.Server, method, pathAndQuery string, body []byte, headers map[string]string, spec rawSign, mutate func(*http.Request)) (*http.Response, []byte) {
	t.Helper()
	if spec.Region == "" {
		spec.Region = fakeRegion
	}
	if spec.Service == "" {
		spec.Service = "s3"
	}
	if spec.Term == "" {
		spec.Term = "aws4_request"
	}
	if spec.Now.IsZero() {
		spec.Now = fakeNow
	}
	req, err := http.NewRequest(method, srv.URL()+pathAndQuery, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	manualSign(req, body, spec)
	if mutate != nil {
		mutate(req)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, pathAndQuery, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

// S-111-1 (fake side): independent SigV4 verifier rejects tampered/unsigned/chunked requests.
func TestS_111_1_FakeSigV4VerifierRejectsBadRequests(t *testing.T) {
	srv := startFake(t, s3fake.Config{})
	goodSpec := rawSign{AccessKey: fakeAccess, SecretKey: fakeSecret, Region: fakeRegion, Now: fakeNow}
	key := fakePrefix + "/auth/object.txt"

	resp, body := rawSignedPut(t, srv, key, []byte("ok"), goodSpec)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid raw signed PUT = %d %s", resp.StatusCode, body)
	}
	resp, body = rawRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+fakePrefix+"/auth/meta-ok.txt",
		[]byte("meta"), map[string]string{"Content-Type": "application/octet-stream", "X-Amz-Meta-K": "v"}, goodSpec)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signed metadata PUT = %d %s", resp.StatusCode, body)
	}
	if v, ok := srv.Latest(fakePrefix + "/auth/meta-ok.txt"); !ok || v.Metadata["k"] != "v" {
		t.Fatalf("signed metadata not stored: %+v", v)
	}

	reject := func(name string, wantStatus int, wantCode string, resp *http.Response, body []byte) {
		t.Helper()
		if resp.StatusCode != wantStatus || !strings.Contains(string(body), "<Code>"+wantCode+"</Code>") {
			t.Fatalf("%s = %d %s, want %d %s", name, resp.StatusCode, body, wantStatus, wantCode)
		}
	}

	wrong := goodSpec
	wrong.SecretKey = "WRONG_SECRET"
	resp, body = rawSignedPut(t, srv, fakePrefix+"/auth/wrong-secret.txt", []byte("no"), wrong)
	reject("wrong secret", 403, "SignatureDoesNotMatch", resp, body)

	wrong = goodSpec
	wrong.AccessKey = "UNKNOWN_ACCESS_KEY"
	resp, body = rawSignedPut(t, srv, fakePrefix+"/auth/wrong-key.txt", []byte("no"), wrong)
	reject("wrong access key", 403, "InvalidAccessKeyId", resp, body)

	wrong = goodSpec
	wrong.Region = "eu-west-1"
	resp, body = rawSignedPut(t, srv, fakePrefix+"/auth/wrong-region.txt", []byte("no"), wrong)
	reject("wrong region", 403, "AuthorizationHeaderMalformed", resp, body)

	wrong = goodSpec
	wrong.Service = "iam"
	resp, body = rawSignedPut(t, srv, fakePrefix+"/auth/wrong-service.txt", []byte("no"), wrong)
	reject("wrong service", 403, "AuthorizationHeaderMalformed", resp, body)

	wrong = goodSpec
	wrong.Term = "aws4_request_other"
	resp, body = rawSignedPut(t, srv, fakePrefix+"/auth/wrong-term.txt", []byte("no"), wrong)
	reject("wrong terminator", 403, "AuthorizationHeaderMalformed", resp, body)

	wrong = goodSpec
	wrong.Now = fakeNow.Add(-time.Hour)
	resp, body = rawSignedPut(t, srv, fakePrefix+"/auth/old.txt", []byte("no"), wrong)
	reject("expired clock", 403, "RequestTimeTooSkewed", resp, body)

	wrong = goodSpec
	wrong.Now = fakeNow.Add(time.Hour)
	resp, body = rawSignedPut(t, srv, fakePrefix+"/auth/future.txt", []byte("no"), wrong)
	reject("future clock", 403, "RequestTimeTooSkewed", resp, body)

	resp, body = rawMutatedRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+fakePrefix+"/auth/tamper-header.txt",
		[]byte("no"), map[string]string{"Content-Type": "application/octet-stream"}, goodSpec,
		func(req *http.Request) { req.Header.Set("Content-Type", "text/plain") })
	reject("tampered signed header", 403, "SignatureDoesNotMatch", resp, body)

	resp, body = rawMutatedRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+fakePrefix+"/auth/tamper-path.txt",
		[]byte("no"), nil, goodSpec,
		func(req *http.Request) { req.URL.Path = "/" + fakeBucket + "/" + fakePrefix + "/auth/other.txt" })
	reject("tampered path", 403, "SignatureDoesNotMatch", resp, body)

	resp, body = rawMutatedRequest(t, srv, http.MethodGet, "/"+fakeBucket+"?list-type=2&prefix="+manualEncode(fakePrefix+"/", false), nil, nil,
		specAdmin(), func(req *http.Request) { req.URL.RawQuery += "&max-keys=1" })
	reject("tampered query", 403, "SignatureDoesNotMatch", resp, body)

	resp, body = rawMutatedRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+fakePrefix+"/auth/tamper-body.txt",
		[]byte("abc"), nil, goodSpec,
		func(req *http.Request) {
			req.Body = io.NopCloser(strings.NewReader("abd"))
			req.ContentLength = 3
		})
	reject("tampered body", 400, "XAmzContentSHA256Mismatch", resp, body)

	resp, body = rawMutatedRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+fakePrefix+"/auth/missing-sha.txt",
		[]byte("no"), nil, goodSpec,
		func(req *http.Request) { req.Header.Del("X-Amz-Content-Sha256") })
	reject("missing content-sha256", 400, "InvalidRequest", resp, body)

	resp, body = rawMutatedRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+fakePrefix+"/auth/unsigned.txt",
		[]byte("no"), nil, goodSpec,
		func(req *http.Request) { req.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD") })
	reject("unsigned payload", 400, "InvalidRequest", resp, body)

	resp, body = rawMutatedRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+fakePrefix+"/auth/streaming.txt",
		[]byte("no"), nil, goodSpec,
		func(req *http.Request) { req.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD") })
	reject("streaming payload", 400, "InvalidRequest", resp, body)

	resp, body = rawMutatedRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+fakePrefix+"/auth/chunked.txt",
		[]byte("no"), nil, goodSpec,
		func(req *http.Request) { req.Header.Set("Content-Encoding", "aws-chunked") })
	reject("aws-chunked content encoding", 400, "InvalidRequest", resp, body)

	resp, body = rawMutatedRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+fakePrefix+"/auth/no-auth.txt",
		[]byte("no"), nil, goodSpec,
		func(req *http.Request) { req.Header.Del("Authorization") })
	reject("missing authorization", 403, "AccessDenied", resp, body)

	resp, body = rawMutatedRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+fakePrefix+"/auth/unsigned-meta.txt",
		[]byte("no"), map[string]string{"Content-Type": "application/octet-stream"}, goodSpec,
		func(req *http.Request) { req.Header.Set("X-Amz-Meta-K", "v") })
	reject("unsigned metadata header", 403, "AuthorizationHeaderMalformed", resp, body)

	resp, body = rawMutatedRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+fakePrefix+"/auth/unsigned-xamz.txt",
		[]byte("no"), nil, goodSpec,
		func(req *http.Request) { req.Header.Set("X-Amz-Custom-Header", "v") })
	reject("unsigned x-amz header", 403, "AuthorizationHeaderMalformed", resp, body)

	// None of the rejected writes changed state.
	for _, badKey := range []string{"wrong-secret.txt", "wrong-key.txt", "wrong-region.txt", "wrong-service.txt", "wrong-term.txt", "old.txt", "future.txt", "tamper-header.txt", "tamper-path.txt", "tamper-body.txt", "missing-sha.txt", "unsigned.txt", "streaming.txt", "chunked.txt", "no-auth.txt", "unsigned-meta.txt", "unsigned-xamz.txt"} {
		if _, ok := srv.Latest(fakePrefix + "/auth/" + badKey); ok {
			t.Errorf("rejected request stored %s", badKey)
		}
	}
}

func specAdmin() rawSign {
	return rawSign{AccessKey: fakeAdminAccess, SecretKey: fakeAdminSecret, Region: fakeRegion, Now: fakeNow}
}

func TestS_111_1_FakeSessionTokenVerification(t *testing.T) {
	srv := startFake(t, s3fake.Config{
		Identities: []s3fake.Identity{{
			AccessKeyID: fakeAccess, SecretAccessKey: fakeSecret, SessionToken: fakeToken,
			Role: s3fake.RoleMirror, Prefix: fakePrefix,
		}},
	})
	key := fakePrefix + "/session.txt"
	good := rawSign{AccessKey: fakeAccess, SecretKey: fakeSecret, Token: fakeToken, Region: fakeRegion, Now: fakeNow}
	resp, body := rawSignedPut(t, srv, key, []byte("token"), good)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid session token PUT = %d %s", resp.StatusCode, body)
	}
	wrong := good
	wrong.Token = "WRONG_TOKEN"
	resp, body = rawSignedPut(t, srv, fakePrefix+"/session-bad.txt", []byte("no"), wrong)
	if resp.StatusCode != 403 || !strings.Contains(string(body), "InvalidToken") {
		t.Fatalf("wrong session token = %d %s", resp.StatusCode, body)
	}
	missing := good
	missing.Token = ""
	resp, body = rawSignedPut(t, srv, fakePrefix+"/session-missing.txt", []byte("no"), missing)
	if resp.StatusCode != 403 || !strings.Contains(string(body), "InvalidToken") {
		t.Fatalf("missing session token = %d %s", resp.StatusCode, body)
	}
	// Present token header that is not included in SignedHeaders is rejected.
	resp, body = rawMutatedRequest(t, srv, http.MethodPut, "/"+fakeBucket+"/"+fakePrefix+"/session-unsigned-token.txt",
		[]byte("no"), nil, rawSign{AccessKey: fakeAccess, SecretKey: fakeSecret, Region: fakeRegion, Now: fakeNow},
		func(req *http.Request) { req.Header.Set("X-Amz-Security-Token", fakeToken) })
	if resp.StatusCode != 403 || !strings.Contains(string(body), "AuthorizationHeaderMalformed") {
		t.Fatalf("unsigned session token = %d %s", resp.StatusCode, body)
	}
}
