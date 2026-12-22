package s3

import (
	"context"
	"crypto/md5"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
)

func requireS3Error(t *testing.T, err error, status int, code string, retryable bool) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error status=%d code=%s", status, code)
	}
	var se *Error
	if !errors.As(err, &se) {
		t.Fatalf("error type = %T (%v), want *s3.Error", err, err)
	}
	if se.Status != status || se.Code != code || se.Retryable != retryable {
		t.Fatalf("error = %+v, want status=%d code=%q retryable=%v", se, status, code, retryable)
	}
	return se
}

// S-111-7: failure injection and classification.
func TestS_111_7_FailureInjectionAndClassification(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	key := testPrefix + "/failures/object.bin"

	t.Run("retryable HTTP statuses and Retry-After hints", func(t *testing.T) {
		cases := []struct {
			status int
			code   string
		}{
			{http.StatusTooManyRequests, "SlowDown"},
			{http.StatusInternalServerError, "InternalError"},
			{http.StatusBadGateway, "BadGateway"},
			{http.StatusServiceUnavailable, "SlowDown"},
			{http.StatusGatewayTimeout, "GatewayTimeout"},
		}
		for _, tc := range cases {
			env.fake.Inject("PutObject", s3fake.Failure{Status: tc.status, Code: tc.code})
			_, err := env.mirror.PutObject(ctx, key, BytesPayload([]byte("x")), PutOptions{})
			se := requireS3Error(t, err, tc.status, tc.code, true)
			if se.IsConditional() || se.IsNotFound() {
				t.Fatalf("unexpected predicates on %+v", se)
			}
		}
		env.fake.Inject("PutObject", s3fake.Failure{Status: 503, Code: "SlowDown", RetryAfter: "2"})
		_, err := env.mirror.PutObject(ctx, key, BytesPayload([]byte("x")), PutOptions{})
		se := requireS3Error(t, err, 503, "SlowDown", true)
		if se.RetryAfter != 2*time.Second {
			t.Fatalf("Retry-After = %v, want 2s", se.RetryAfter)
		}
		env.fake.Inject("PutObject", s3fake.Failure{Status: 429, Code: "SlowDown", RetryAfter: "999999"})
		_, err = env.mirror.PutObject(ctx, key, BytesPayload([]byte("x")), PutOptions{})
		se = requireS3Error(t, err, 429, "SlowDown", true)
		if se.RetryAfter != MaxRetryAfter {
			t.Fatalf("clamped Retry-After = %v, want %v", se.RetryAfter, MaxRetryAfter)
		}
		future := env.fake.Now().Add(30 * time.Second).Format(http.TimeFormat)
		env.fake.Inject("PutObject", s3fake.Failure{Status: 503, Code: "SlowDown", RetryAfter: future})
		_, err = env.mirror.PutObject(ctx, key, BytesPayload([]byte("x")), PutOptions{})
		se = requireS3Error(t, err, 503, "SlowDown", true)
		if se.RetryAfter != 30*time.Second {
			t.Fatalf("date Retry-After = %v, want 30s", se.RetryAfter)
		}
		env.fake.Inject("PutObject", s3fake.Failure{Status: 503, Code: "SlowDown", RetryAfter: "not-a-date"})
		_, err = env.mirror.PutObject(ctx, key, BytesPayload([]byte("x")), PutOptions{})
		se = requireS3Error(t, err, 503, "SlowDown", true)
		if se.RetryAfter != 0 {
			t.Fatalf("invalid Retry-After = %v, want 0", se.RetryAfter)
		}
	})

	t.Run("non-retryable status and protocol errors", func(t *testing.T) {
		env.fake.Inject("PutObject", s3fake.Failure{Status: 403, Code: "AccessDenied"})
		_, err := env.mirror.PutObject(ctx, key, BytesPayload([]byte("x")), PutOptions{})
		requireS3Error(t, err, 403, "AccessDenied", false)

		env.fake.Inject("PutObject", s3fake.Failure{Status: 400, Code: "InvalidArgument"})
		_, err = env.mirror.PutObject(ctx, key, BytesPayload([]byte("x")), PutOptions{})
		requireS3Error(t, err, 400, "InvalidArgument", false)

		env.fake.Inject("GetObject", s3fake.Failure{Status: 404, Code: "NoSuchKey"})
		_, err = env.mirror.GetObject(ctx, key, 1024)
		se := requireS3Error(t, err, 404, "NoSuchKey", false)
		if !se.IsNotFound() {
			t.Fatalf("NoSuchKey not IsNotFound: %+v", se)
		}

		env.fake.Inject("AbortMultipartUpload", s3fake.Failure{Status: 404, Code: "NoSuchUpload"})
		err = env.mirror.AbortMultipartUpload(ctx, key, "upload-missing")
		se = requireS3Error(t, err, 404, "NoSuchUpload", false)
		if !se.IsNotFound() {
			t.Fatalf("NoSuchUpload not IsNotFound: %+v", se)
		}

		env.fake.Inject("PutObject", s3fake.Failure{Status: 412, Code: "PreconditionFailed"})
		_, err = env.mirror.PutObject(ctx, key, BytesPayload([]byte("x")), PutOptions{})
		se = requireS3Error(t, err, 412, "PreconditionFailed", false)
		if !se.IsConditional() {
			t.Fatalf("412 not conditional: %+v", se)
		}
		env.fake.Inject("PutObject", s3fake.Failure{Status: 409, Code: "ConditionalRequestConflict"})
		_, err = env.mirror.PutObject(ctx, key, BytesPayload([]byte("x")), PutOptions{})
		se = requireS3Error(t, err, 409, "ConditionalRequestConflict", false)
		if !se.IsConditional() {
			t.Fatalf("409 not conditional: %+v", se)
		}

		env.fake.Inject("ListObjectsV2", s3fake.Failure{MalformedXML: true})
		_, err = env.mirror.ListObjectsV2(ctx, ListObjectsV2Input{Prefix: testPrefix + "/"})
		if err == nil {
			t.Fatal("malformed XML accepted")
		} else {
			var pe *Error
			if !errors.As(err, &pe) || pe.Kind != KindProtocol || pe.Retryable {
				t.Fatalf("malformed XML error = %#v", err)
			}
		}

		env.fake.Inject("CompleteMultipartUpload", s3fake.Failure{EmbeddedError: true, Code: "AccessDenied"})
		_, err = env.mirror.CompleteMultipartUpload(ctx, key, "upload-x", []CompletedPart{{PartNumber: 1, ETag: `"etag"`}})
		se = requireS3Error(t, err, 200, "AccessDenied", false)
		if se.Status != 200 {
			t.Fatalf("embedded status = %d", se.Status)
		}
	})

	t.Run("truncated and slow bodies", func(t *testing.T) {
		env.fake.Inject("ListObjectsV2", s3fake.Failure{Truncated: true})
		_, err := env.mirror.ListObjectsV2(ctx, ListObjectsV2Input{Prefix: testPrefix + "/"})
		if err == nil {
			t.Fatal("truncated control response accepted")
		} else {
			var se *Error
			if !errors.As(err, &se) || !se.Retryable {
				t.Fatalf("truncated control error = %#v", err)
			}
		}

		env.fake.Inject("GetObject", s3fake.Failure{Truncated: true})
		obj, err := env.mirror.GetObject(ctx, key, 10000)
		if err == nil {
			_, err = io.ReadAll(obj.Body)
			_ = obj.Body.Close()
		}
		if err == nil {
			t.Fatal("truncated GetObject body accepted")
		} else {
			var se *Error
			if !errors.As(err, &se) || !se.Retryable {
				t.Fatalf("truncated body error = %#v", err)
			}
		}

		// Slow body hits the per-request timeout while reading.
		slowClient := newTestClient(t, env.fake.URL(), testRegion, testBucket, testPrefix, true, testAccessKey, testSecretKey, "",
			func(cfg *Config) { cfg.Timeout = 40 * time.Millisecond })
		slowClient.now = env.fake.Now
		env.fake.Inject("GetObject", s3fake.Failure{SlowBody: 300 * time.Millisecond})
		obj, err = slowClient.GetObject(ctx, key, 10000)
		if err == nil {
			_, err = io.ReadAll(obj.Body)
			_ = obj.Body.Close()
		}
		if err == nil {
			t.Fatal("slow body did not time out")
		} else {
			var se *Error
			if !errors.As(err, &se) || !se.Timeout || !se.Retryable {
				t.Fatalf("slow body error = %#v", err)
			}
		}
	})

	t.Run("timeout and hang are bounded and retryable", func(t *testing.T) {
		for _, f := range []s3fake.Failure{
			{Delay: 300 * time.Millisecond},
			{Hang: true},
		} {
			timeoutClient := newTestClient(t, env.fake.URL(), testRegion, testBucket, testPrefix, true, testAccessKey, testSecretKey, "",
				func(cfg *Config) { cfg.Timeout = 40 * time.Millisecond })
			timeoutClient.now = env.fake.Now
			env.fake.Inject("PutObject", f)
			start := time.Now()
			_, err := timeoutClient.PutObject(ctx, key, BytesPayload([]byte("x")), PutOptions{})
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("timeout took %v", elapsed)
			}
			var se *Error
			if !errors.As(err, &se) || !se.Timeout || !se.Retryable {
				t.Fatalf("timeout error = %#v", err)
			}
		}
		// Caller context shorter than the client timeout also bounds the call.
		timeoutClient := newTestClient(t, env.fake.URL(), testRegion, testBucket, testPrefix, true, testAccessKey, testSecretKey, "")
		timeoutClient.now = env.fake.Now
		env.fake.Inject("PutObject", s3fake.Failure{Delay: 300 * time.Millisecond})
		shortCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
		defer cancel()
		_, err := timeoutClient.PutObject(shortCtx, key, BytesPayload([]byte("x")), PutOptions{})
		var se *Error
		if !errors.As(err, &se) || !se.Timeout || !se.Retryable {
			t.Fatalf("caller context timeout error = %#v", err)
		}
		// A delay-only injection waits and then lets the normal handler run.
		delayedKey := key + "-delayed"
		env.fake.Inject("PutObject", s3fake.Failure{Delay: 10 * time.Millisecond})
		if _, err := timeoutClient.PutObject(ctx, delayedKey, BytesPayload([]byte("delayed")), PutOptions{}); err != nil {
			t.Fatalf("delay-only PutObject: %v", err)
		}
		if latest, ok := env.fake.Latest(delayedKey); !ok || string(latest.Data) != "delayed" {
			t.Fatalf("delay-only PutObject did not store object: %+v", latest)
		}
	})

	t.Run("corrupt object hook", func(t *testing.T) {
		keyCorrupt := testPrefix + "/failures/corrupt.bin"
		if _, err := env.mirror.PutObject(ctx, keyCorrupt, BytesPayload([]byte("good")), PutOptions{}); err != nil {
			t.Fatal(err)
		}
		if !env.fake.CorruptObject(keyCorrupt, func([]byte) []byte { return []byte("corrupted!") }) {
			t.Fatal("CorruptObject returned false")
		}
		obj, err := env.mirror.GetObject(ctx, keyCorrupt, 1024)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(obj.Body)
		_ = obj.Body.Close()
		if err != nil || string(data) != "corrupted!" {
			t.Fatalf("corrupted read = %q, %v", data, err)
		}
		latest, ok := env.fake.Latest(keyCorrupt)
		if !ok || latest.Size != 4 || latest.ETag != md5HexOf("good") {
			t.Fatalf("corruption hook changed stored metadata: %+v", latest)
		}
	})
}

func md5HexOf(s string) string {
	// Test helper computing the quoted MD5 ETag of a byte string.
	const hexdigits = "0123456789abcdef"
	sum := md5.Sum([]byte(s))
	out := make([]byte, 0, 34)
	out = append(out, '"')
	for _, b := range sum {
		out = append(out, hexdigits[b>>4], hexdigits[b&0x0f])
	}
	out = append(out, '"')
	return string(out)
}
