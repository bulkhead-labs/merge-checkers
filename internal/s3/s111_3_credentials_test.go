package s3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
)

// S-111-3: credentials/secret redaction, zeroing and sanitized errors/capture.
func TestS_111_3_CredentialsRedactionAndSanitizedErrors(t *testing.T) {
	const (
		accessSentinel = "S3ACCESS_SENTINEL_ALPHA"
		secretSentinel = "S3SECRET_SENTINEL_BETA"
		tokenSentinel  = "S3TOKEN_SENTINEL_GAMMA"
		bodySentinel   = "S3PROVIDER_BODY_SENTINEL_DELTA"
	)

	t.Run("Secret and Credentials formatting and Clear", func(t *testing.T) {
		rawSecret := []byte(secretSentinel)
		secret := NewSecret(rawSecret)
		creds := NewCredentials(accessSentinel, rawSecret, []byte(tokenSentinel))
		clear(rawSecret)
		values := []string{
			secret.String(), secret.GoString(), fmt.Sprint(secret), fmt.Sprintf("%v", secret),
			fmt.Sprintf("%+v", secret), fmt.Sprintf("%#v", secret), fmt.Sprintf("%q", secret),
			secret.LogValue().String(),
		}
		jsonSecret, _ := json.Marshal(secret)
		textSecret, _ := secret.MarshalText()
		credStrings := []string{
			creds.String(), creds.GoString(), fmt.Sprint(creds), fmt.Sprintf("%v", creds),
			fmt.Sprintf("%+v", creds), fmt.Sprintf("%#v", creds), fmt.Sprintf("%q", creds),
			creds.LogValue().String(),
		}
		jsonCreds, _ := json.Marshal(creds)
		textCreds, _ := creds.MarshalText()
		for _, got := range append(append(values, credStrings...), string(jsonSecret), string(textSecret), string(jsonCreds), string(textCreds)) {
			for _, sentinel := range []string{accessSentinel, secretSentinel, tokenSentinel} {
				if strings.Contains(got, sentinel) {
					t.Fatalf("redacted value %q leaked %q", got, sentinel)
				}
			}
			if !strings.Contains(got, "redacted") {
				t.Fatalf("redacted value %q does not say redacted", got)
			}
		}

		alias := secret.raw
		secret.Clear()
		if len(secret.raw) != 0 || secret.IsEmpty() != true {
			t.Fatal("Secret.Clear did not drop bytes")
		}
		for i, b := range alias {
			if b != 0 {
				t.Fatalf("alias byte %d not zeroed: %d", i, b)
			}
		}
		secret.Clear()

		credAlias := creds.secretKey.raw
		tokenAlias := creds.sessionToken.raw
		keyAlias := creds.accessKeyID.raw
		creds.Clear()
		if !creds.IsEmpty() {
			t.Fatal("Credentials.Clear did not empty credentials")
		}
		for _, buf := range [][]byte{credAlias, tokenAlias, keyAlias} {
			for i, b := range buf {
				if b != 0 {
					t.Fatalf("credential alias byte %d not zeroed: %d", i, b)
				}
			}
		}
		creds.Clear()

		// Structured logging uses LogValue and never logs sentinel bytes.
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
		logger.Info("creds", "secret", NewSecret([]byte(secretSentinel)), "creds", creds)
		if strings.Contains(logBuf.String(), secretSentinel) {
			t.Fatalf("slog output leaked secret: %s", logBuf.String())
		}
	})

	t.Run("source copy cleared on New and client copy cleared on Close", func(t *testing.T) {
		env := newTestEnv(t)
		creds := NewCredentials(accessSentinel, []byte(secretSentinel), []byte(tokenSentinel))
		secretAlias := creds.secretKey.raw
		tokenAlias := creds.sessionToken.raw
		accessAlias := creds.accessKeyID.raw
		c, err := New(Config{
			Endpoint:  env.fake.URL(),
			Region:    testRegion,
			Bucket:    testBucket,
			Prefix:    testPrefix,
			PathStyle: true,
			Credentials: CredentialsFunc(func() (Credentials, error) {
				return creds, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, buf := range [][]byte{secretAlias, tokenAlias, accessAlias} {
			for i, b := range buf {
				if b != 0 {
					t.Fatalf("source credential alias byte %d not zeroed on New: %d", i, b)
				}
			}
		}
		c.now = env.fake.Now
		clientSecretAlias := c.creds.secretKey.raw
		clientTokenAlias := c.creds.sessionToken.raw
		clientAccessAlias := c.creds.accessKeyID.raw
		if len(clientSecretAlias) == 0 {
			t.Fatal("client did not retain copied credentials")
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		for _, buf := range [][]byte{clientSecretAlias, clientTokenAlias, clientAccessAlias} {
			for i, b := range buf {
				if b != 0 {
					t.Fatalf("client credential byte %d not zeroed on Close: %d", i, b)
				}
			}
		}
		if _, err := c.GetBucketVersioning(context.Background()); err == nil {
			t.Fatal("request on closed client succeeded")
		} else {
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindConfig {
				t.Fatalf("closed client error = %#v", err)
			}
		}
		if err := c.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
	})

	t.Run("source error is redacted", func(t *testing.T) {
		_, err := New(Config{
			Endpoint:  "https://s3.example.com",
			Region:    testRegion,
			Bucket:    testBucket,
			PathStyle: true,
			Credentials: CredentialsFunc(func() (Credentials, error) {
				return Credentials{}, fmt.Errorf("read failed: %s %s", accessSentinel, secretSentinel)
			}),
		})
		if err == nil {
			t.Fatal("credentials source error was ignored")
		}
		if strings.Contains(err.Error(), accessSentinel) || strings.Contains(err.Error(), secretSentinel) {
			t.Fatalf("credential source error leaked sentinel: %v", err)
		}
	})

	t.Run("provider body, credential and capture redaction", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "" {
				t.Error("request was unsigned")
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `<Error><Code>AccessDenied</Code><Message>`+bodySentinel+`</Message><RequestId>req-keep-1</RequestId></Error>`)
		}))
		defer ts.Close()
		c := newTestClient(t, ts.URL, testRegion, testBucket, testPrefix, true, accessSentinel, secretSentinel, tokenSentinel)
		_, err := c.PutObject(context.Background(), testPrefix+"/x", BytesPayload([]byte("x")), PutOptions{})
		if err == nil {
			t.Fatal("expected 403 error")
		}
		var se *Error
		if !errors.As(err, &se) {
			t.Fatalf("error type %T", err)
		}
		if se.Kind != KindHTTP || se.Status != 403 || se.Code != "AccessDenied" || se.RequestID != "req-keep-1" || se.Retryable {
			t.Fatalf("error fields = %+v", se)
		}
		text := fmt.Sprintf("%v %+v %#v", err, err, se)
		for _, sentinel := range []string{accessSentinel, secretSentinel, tokenSentinel, bodySentinel} {
			if strings.Contains(text, sentinel) {
				t.Fatalf("error leaked %q: %s", sentinel, text)
			}
		}
		if strings.Contains(text, "Authorization") || strings.Contains(text, "AWS4-HMAC") {
			t.Fatalf("error leaked auth material: %s", text)
		}
	})

	t.Run("fake capture redacts all credential headers and values", func(t *testing.T) {
		fake := newFakeServer(t, s3fake.Config{
			Identities: []s3fake.Identity{{
				AccessKeyID: accessSentinel, SecretAccessKey: secretSentinel,
				SessionToken: tokenSentinel, Role: s3fake.RoleMirror, Prefix: testPrefix,
			}},
		})
		c := newTestClient(t, fake.URL(), testRegion, testBucket, testPrefix, true, accessSentinel, secretSentinel, tokenSentinel)
		c.now = fake.Now
		if _, err := c.PutObject(context.Background(), testPrefix+"/cap.txt", BytesPayload([]byte("captured")), PutOptions{}); err != nil {
			t.Fatalf("PutObject with session token: %v", err)
		}
		recs := fake.Requests()
		if len(recs) != 1 {
			t.Fatalf("captured %d requests", len(recs))
		}
		rec := recs[0]
		if rec.Headers.Get("Authorization") != "[redacted]" || rec.Headers.Get("X-Amz-Security-Token") != "[redacted]" {
			t.Fatalf("capture headers not redacted: %+v", rec.Headers)
		}
		if !rec.AuthorizationPresent || !rec.SecurityTokenPresent {
			t.Fatalf("capture presence flags = %+v", rec)
		}
		raw, err := json.Marshal(recs)
		if err != nil {
			t.Fatal(err)
		}
		for _, sentinel := range []string{accessSentinel, secretSentinel, tokenSentinel} {
			if strings.Contains(string(raw), sentinel) {
				t.Fatalf("captured JSON leaked %q: %s", sentinel, raw)
			}
		}
		if strings.Contains(string(raw), "captured") {
			t.Fatalf("captured JSON recorded request body: %s", raw)
		}
	})

	t.Run("error is bounded and sanitized on huge provider body", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `<Error><Code>InternalError</Code><RequestId>req-big</RequestId><Message>`+strings.Repeat(bodySentinel, 20000)+`</Message></Error>`)
		}))
		defer ts.Close()
		c := newTestClient(t, ts.URL, testRegion, testBucket, testPrefix, true, accessSentinel, secretSentinel, tokenSentinel)
		_, err := c.GetBucketVersioning(context.Background())
		if err == nil {
			t.Fatal("expected 500 error")
		}
		var se *Error
		if !errors.As(err, &se) || se.Status != 500 || se.Code != "InternalError" || !se.Retryable || se.RequestID != "req-big" {
			t.Fatalf("error = %#v", err)
		}
		if strings.Contains(err.Error(), bodySentinel) || len(err.Error()) > 512 {
			t.Fatalf("error leaked or was too long: %v", err)
		}
	})

	t.Run("timeout and redirect errors do not leak credentials", func(t *testing.T) {
		fake := newFakeServer(t, s3fake.Config{
			Identities: []s3fake.Identity{{
				AccessKeyID: accessSentinel, SecretAccessKey: secretSentinel,
				SessionToken: tokenSentinel, Role: s3fake.RoleMirror, Prefix: testPrefix,
			}},
		})
		assertRedacted := func(err error) {
			t.Helper()
			text := err.Error()
			for _, sentinel := range []string{accessSentinel, secretSentinel, tokenSentinel} {
				if strings.Contains(text, sentinel) {
					t.Fatalf("error leaked %q: %s", sentinel, text)
				}
			}
		}
		timeoutClient := newTestClient(t, fake.URL(), testRegion, testBucket, testPrefix, true, accessSentinel, secretSentinel, tokenSentinel,
			func(cfg *Config) { cfg.Timeout = 20 * time.Millisecond })
		timeoutClient.now = fake.Now
		fake.Inject("PutObject", s3fake.Failure{Delay: 200 * time.Millisecond})
		_, err := timeoutClient.PutObject(context.Background(), testPrefix+"/timeout", BytesPayload([]byte("x")), PutOptions{})
		if err == nil {
			t.Fatal("expected timeout")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindTransport || !se.Timeout || !se.Retryable {
			t.Fatalf("timeout error = %#v", err)
		}
		assertRedacted(err)

		redirectClient := newTestClient(t, fake.URL(), testRegion, testBucket, testPrefix, true, accessSentinel, secretSentinel, tokenSentinel)
		redirectClient.now = fake.Now
		fake.Inject("PutObject", FailureRedirect())
		_, err = redirectClient.PutObject(context.Background(), testPrefix+"/redirect", BytesPayload([]byte("x")), PutOptions{})
		if err == nil {
			t.Fatal("expected redirect error")
		}
		if !errors.As(err, &se) || se.Kind != KindRedirect || se.Retryable {
			t.Fatalf("redirect error = %#v", err)
		}
		assertRedacted(err)
		raw, _ := json.Marshal(fake.Requests())
		for _, sentinel := range []string{accessSentinel, secretSentinel, tokenSentinel} {
			if strings.Contains(string(raw), sentinel) {
				t.Fatalf("capture leaked %q: %s", sentinel, raw)
			}
		}
	})
}
