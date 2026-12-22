package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
)

func FailureRedirect() s3fake.Failure {
	return s3fake.Failure{RedirectLocation: "https://example.invalid/redirect"}
}

// S-111-2: endpoint and transport safety rules.
func TestS_111_2_EndpointAndTransportSafety(t *testing.T) {
	t.Run("endpoint validation", func(t *testing.T) {
		valid := []string{
			"https://s3.us-east-1.amazonaws.com",
			"https://example.com:8443",
			"https://10.0.0.1",
			"https://172.16.1.5:9000",
			"https://192.168.1.10",
			"http://localhost:9000",
			"http://127.0.0.1:9000",
			"http://[::1]:9000",
			"https://127.0.0.1:9000",
		}
		for _, raw := range valid {
			if _, err := validateEndpoint(raw); err != nil {
				t.Errorf("validateEndpoint(%q) = %v, want nil", raw, err)
			}
		}
		invalid := []string{
			"",
			"ftp://example.com",
			"http://example.com",
			"http://10.0.0.1",
			"https://user:pass@example.com",
			"https://example.com/?a=1",
			"https://example.com/#frag",
			"https://example.com/path",
			"https://example.com/",
			"https://metadata.google.internal",
			"https://metadata.goog",
			"https://metadata",
			"https://instance-data.ec2.internal",
			"https://169.254.169.254",
			"https://169.254.1.1",
			"https://[fe80::1]",
			"https://[::ffff:169.254.169.254]",
			"https://0.0.0.0",
			"https://[::]",
			"https://224.0.0.1",
			"https://[ff02::1]",
			"https://255.255.255.255",
			"https://example.com:",
			"https://example.com:0",
			"https://example.com:70000",
			"https://example.com%25eth0",
			"https://example.com.",
		}
		for _, raw := range invalid {
			if _, err := validateEndpoint(raw); err == nil {
				t.Errorf("validateEndpoint(%q) = nil, want error", raw)
			} else if strings.Contains(err.Error(), "pass@") {
				t.Errorf("endpoint error leaked userinfo for %q", raw)
			}
		}
	})

	t.Run("config validation and prefix scope", func(t *testing.T) {
		base := Config{
			Endpoint:  "https://s3.example.com",
			Region:    "us-east-1",
			Bucket:    "mirror-bucket",
			Prefix:    testPrefix,
			PathStyle: true,
			Credentials: CredentialsFunc(func() (Credentials, error) {
				return NewCredentials("TESTKEY", []byte("TESTSECRET"), nil), nil
			}),
		}
		if c, err := New(base); err != nil {
			t.Fatalf("base config rejected: %v", err)
		} else if c.timeout != DefaultTimeout {
			t.Fatalf("default timeout = %v, want %v", c.timeout, DefaultTimeout)
		}
		withTimeout := base
		withTimeout.Timeout = 30 * time.Second
		if c, err := New(withTimeout); err != nil {
			t.Fatalf("explicit timeout rejected: %v", err)
		} else if c.timeout != 30*time.Second {
			t.Fatalf("explicit timeout = %v", c.timeout)
		}
		maxTimeout := base
		maxTimeout.Timeout = MaxTimeout
		if _, err := New(maxTimeout); err != nil {
			t.Fatalf("max timeout rejected: %v", err)
		}
		bad := base
		bad.Timeout = MaxTimeout + time.Second
		if _, err := New(bad); err == nil {
			t.Error("timeout above ceiling accepted")
		}
		bad = base
		bad.Timeout = -time.Second
		if _, err := New(bad); err == nil {
			t.Error("negative timeout accepted")
		}
		bad = base
		bad.Region = "bad region"
		if _, err := New(bad); err == nil {
			t.Error("invalid region accepted")
		}
		bad = base
		bad.Bucket = "Bad_Bucket"
		if _, err := New(bad); err == nil {
			t.Error("invalid bucket accepted")
		}
		bad = base
		bad.Bucket = "192.168.1.1"
		if _, err := New(bad); err == nil {
			t.Error("IP bucket accepted")
		}
		bad = base
		bad.Prefix = "/leading"
		if _, err := New(bad); err == nil {
			t.Error("leading slash prefix accepted")
		}
		bad = base
		bad.Prefix = "trailing/"
		if _, err := New(bad); err == nil {
			t.Error("trailing slash prefix accepted")
		}
		bad = base
		bad.Prefix = "a/../b"
		if _, err := New(bad); err == nil {
			t.Error("traversal prefix accepted")
		}
		bad = base
		bad.Credentials = nil
		if _, err := New(bad); err == nil {
			t.Error("nil credentials source accepted")
		}
		bad = base
		bad.Credentials = CredentialsFunc(func() (Credentials, error) {
			return NewCredentials("BAD/KEY", []byte("TESTSECRET"), nil), nil
		})
		if _, err := New(bad); err == nil {
			t.Error("invalid access key id accepted")
		}
		bad = base
		bad.Endpoint = "https://127.0.0.1"
		bad.Bucket = "mirror-bucket"
		bad.PathStyle = false
		if _, err := New(bad); err == nil {
			t.Error("virtual-host style with IP endpoint accepted")
		}
		bad = base
		bad.Bucket = "mirror.bucket"
		bad.PathStyle = false
		if _, err := New(bad); err == nil {
			t.Error("virtual-host style with dotted bucket accepted")
		}
		bad = base
		bad.Bucket = "mirror.bucket"
		bad.PathStyle = true
		if _, err := New(bad); err != nil {
			t.Errorf("path-style dotted bucket rejected: %v", err)
		}

		c := newTestClient(t, "https://s3.example.com", "us-east-1", "mirror-bucket", testPrefix, true, "TESTKEY", "TESTSECRET", "")
		keys := []string{
			"",
			"/leading",
			"a//b",
			"a/./b",
			"a/../b",
			"a\\b",
			"a\x00b",
			"a\x7fb",
			strings.Repeat("a", 1025),
			string([]byte{0xff}),
			"v1/orgs/acme2/key",
			"v1/orgs",
			"other/key",
		}
		for _, key := range keys {
			if _, err := c.PutObject(context.Background(), key, BytesPayload([]byte("x")), PutOptions{}); err == nil {
				t.Errorf("PutObject(%q) accepted", key)
			}
		}
		if err := validatePrefixArgument("ListObjectsV2", "v1/orgs/acme2/", testPrefix); err == nil {
			t.Error("out-of-scope list prefix accepted")
		}
		if err := validatePrefixArgument("ListObjectsV2", "other/", testPrefix); err == nil {
			t.Error("other-prefix list accepted")
		}
		if err := validatePrefixArgument("ListObjectsV2", "v1/orgs/acme/", testPrefix); err != nil {
			t.Errorf("in-scope list prefix rejected: %v", err)
		}
		if err := validatePrefixArgument("ListObjectsV2", "v1/orgs/acme", testPrefix); err == nil {
			t.Error("exact configured prefix without trailing slash accepted")
		}
		if err := validatePrefixArgument("ListObjectsV2", "v1/orgs/acme/child", testPrefix); err != nil {
			t.Errorf("in-scope child prefix rejected: %v", err)
		}
		if err := validatePrefixArgument("ListObjectsV2", "v1/orgs/acme2", testPrefix); err == nil {
			t.Error("sibling prefix boundary accepted")
		}
	})

	t.Run("dial address checks literal and resolved", func(t *testing.T) {
		ep, err := validateEndpoint("https://s3.example.com")
		if err != nil {
			t.Fatal(err)
		}
		refused := []net.IP{
			net.ParseIP("169.254.169.254"),
			net.ParseIP("169.254.0.1"),
			net.ParseIP("fe80::1"),
			net.ParseIP("0.0.0.0"),
			net.ParseIP("::"),
			net.ParseIP("224.0.0.1"),
			net.ParseIP("ff02::1"),
			net.ParseIP("127.0.0.1"),
			net.ParseIP("::1"),
		}
		for _, ip := range refused {
			d := &safeDialer{
				endpoint: ep, bucket: "mirror-bucket", pathStyle: true,
				lookupIP: func(ctx context.Context, host string) ([]net.IPAddr, error) {
					return []net.IPAddr{{IP: ip}}, nil
				},
				dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					t.Fatalf("dial called for refused address %s", addr)
					return nil, nil
				},
			}
			_, err := d.DialContext(context.Background(), "tcp", "s3.example.com:443")
			if !errors.Is(err, errEgressRefused) {
				t.Errorf("resolved %s error = %v, want egress refusal", ip, err)
			}
		}
		allowed := []string{"10.0.0.5", "172.16.5.4", "192.168.5.6", "203.0.113.9"}
		for _, raw := range allowed {
			var dialed string
			d := &safeDialer{
				endpoint: ep, bucket: "mirror-bucket", pathStyle: true,
				lookupIP: func(ctx context.Context, host string) ([]net.IPAddr, error) {
					return []net.IPAddr{{IP: net.ParseIP(raw)}}, nil
				},
				dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					dialed = addr
					return nil, errors.New("stop after recording")
				},
			}
			if _, err := d.DialContext(context.Background(), "tcp", "s3.example.com:443"); err == nil {
				t.Errorf("dial %s succeeded unexpectedly", raw)
			}
			if dialed != raw+":443" {
				t.Errorf("dialed address = %q, want %q", dialed, raw+":443")
			}
		}
		// A loopback endpoint accepts only loopback resolved addresses.
		loopEp, err := validateEndpoint("http://localhost:9000")
		if err != nil {
			t.Fatal(err)
		}
		d := &safeDialer{
			endpoint: loopEp, bucket: "mirror-bucket", pathStyle: true,
			lookupIP: func(ctx context.Context, host string) ([]net.IPAddr, error) {
				return []net.IPAddr{{IP: net.ParseIP("10.0.0.1")}}, nil
			},
			dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				t.Fatalf("dial called for non-loopback address on loopback endpoint: %s", addr)
				return nil, nil
			},
		}
		if _, err := d.DialContext(context.Background(), "tcp", "localhost:9000"); !errors.Is(err, errEgressRefused) {
			t.Fatalf("loopback endpoint with private resolution error = %v", err)
		}
		// Wrong expected host or port is refused.
		d = &safeDialer{endpoint: ep, bucket: "mirror-bucket", pathStyle: true}
		if _, err := d.DialContext(context.Background(), "tcp", "other.example.com:443"); !errors.Is(err, errEgressRefused) {
			t.Fatalf("unexpected host error = %v", err)
		}
		if _, err := d.DialContext(context.Background(), "tcp", "s3.example.com:8443"); !errors.Is(err, errEgressRefused) {
			t.Fatalf("unexpected port error = %v", err)
		}
	})

	t.Run("client dial refusal is sanitized and makes no request", func(t *testing.T) {
		env := newTestEnv(t)
		ep := strings.Replace(env.fake.URL(), "127.0.0.1", "localhost", 1)
		c := newTestClient(t, ep, testRegion, testBucket, testPrefix, true, testReadAccess, testReadSecret, "")
		c.now = env.fake.Now
		c.lookupIP = func(ctx context.Context, host string) ([]net.IPAddr, error) {
			if host != "localhost" {
				t.Fatalf("lookup host = %q", host)
			}
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		}
		_, err := c.GetBucketVersioning(context.Background())
		if err == nil {
			t.Fatal("metadata resolution was allowed")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindTransport || se.Retryable || !strings.Contains(se.Message, "refused") {
			t.Fatalf("dial refusal error = %#v", err)
		}
		if env.fake.RequestCount() != 0 {
			t.Fatalf("fake received %d requests after refused dial", env.fake.RequestCount())
		}
	})

	t.Run("transport safety flags and env ignored", func(t *testing.T) {
		t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
		t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
		t.Setenv("AWS_ACCESS_KEY_ID", "ENV_DECOY_ACCESS_SENTINEL")
		t.Setenv("AWS_SECRET_ACCESS_KEY", "ENV_DECOY_SECRET_SENTINEL")
		t.Setenv("AWS_SESSION_TOKEN", "ENV_DECOY_TOKEN_SENTINEL")
		t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent")
		t.Setenv("AWS_CONFIG_FILE", "/nonexistent")

		var gotAuth, gotContentHash string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotContentHash = r.Header.Get("X-Amz-Content-Sha256")
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`)
		}))
		defer ts.Close()
		c := newTestClient(t, ts.URL, testRegion, testBucket, testPrefix, true, testAccessKey, testSecretKey, "")
		tr, ok := c.http.Transport.(*http.Transport)
		if !ok {
			t.Fatal("client transport is not *http.Transport")
		}
		if tr.Proxy != nil {
			t.Fatal("transport Proxy is not nil")
		}
		if !tr.DisableCompression {
			t.Fatal("transport DisableCompression is false")
		}
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.TLSClientConfig.InsecureSkipVerify {
			t.Fatalf("TLS config = %+v", tr.TLSClientConfig)
		}
		if tr.DialContext == nil {
			t.Fatal("transport has no custom DialContext")
		}
		if got := tr.TLSClientConfig.ServerName; got != "127.0.0.1" {
			t.Fatalf("TLS ServerName = %q, want endpoint host", got)
		}
		if _, err := c.GetBucketVersioning(context.Background()); err != nil {
			t.Fatalf("GetBucketVersioning via env-proxied environment: %v", err)
		}
		if strings.Contains(gotAuth, "ENV_DECOY") || !strings.Contains(gotAuth, testAccessKey) {
			t.Fatalf("Authorization header used env decoy or wrong key: %q", gotAuth)
		}
		if gotContentHash != emptyHex() {
			t.Fatalf("x-amz-content-sha256 = %q, want empty payload hash", gotContentHash)
		}
	})

	t.Run("TLS verification custom CA and TLS1.2 floor", func(t *testing.T) {
		env := newTestEnv(t)
		tlsServer := httptest.NewTLSServer(env.fake.Handler())
		defer tlsServer.Close()
		pool := x509.NewCertPool()
		pool.AddCert(tlsServer.Certificate())
		c := newTestClient(t, tlsServer.URL, testRegion, testBucket, testPrefix, true, testAccessKey, testSecretKey, "",
			func(cfg *Config) { cfg.RootCAs = pool })
		c.now = env.fake.Now
		if _, err := c.PutObject(context.Background(), testPrefix+"/tls.txt", BytesPayload([]byte("tls")), PutOptions{}); err != nil {
			t.Fatalf("TLS1.2 request with custom CA: %v", err)
		}
		// Without the custom CA, verification fails.
		cNoCA := newTestClient(t, tlsServer.URL, testRegion, testBucket, testPrefix, true, testAccessKey, testSecretKey, "")
		cNoCA.now = env.fake.Now
		if _, err := cNoCA.PutObject(context.Background(), testPrefix+"/tls2.txt", BytesPayload([]byte("tls")), PutOptions{}); err == nil {
			t.Fatal("TLS request without custom CA succeeded")
		}
		// Empty custom pool also fails (system roots are not added).
		cEmpty := newTestClient(t, tlsServer.URL, testRegion, testBucket, testPrefix, true, testAccessKey, testSecretKey, "",
			func(cfg *Config) { cfg.RootCAs = x509.NewCertPool() })
		cEmpty.now = env.fake.Now
		if _, err := cEmpty.PutObject(context.Background(), testPrefix+"/tls3.txt", BytesPayload([]byte("tls")), PutOptions{}); err == nil {
			t.Fatal("TLS request with empty RootCAs succeeded")
		}
		// TLS 1.1 server is refused by the TLS 1.2 floor.
		tls11 := httptest.NewUnstartedServer(env.fake.Handler())
		tls11.TLS = &tls.Config{MaxVersion: tls.VersionTLS11}
		tls11.StartTLS()
		defer tls11.Close()
		pool11 := x509.NewCertPool()
		pool11.AddCert(tls11.Certificate())
		c11 := newTestClient(t, tls11.URL, testRegion, testBucket, testPrefix, true, testAccessKey, testSecretKey, "",
			func(cfg *Config) { cfg.RootCAs = pool11 })
		c11.now = env.fake.Now
		if _, err := c11.PutObject(context.Background(), testPrefix+"/tls11.txt", BytesPayload([]byte("tls")), PutOptions{}); err == nil {
			t.Fatal("TLS1.1 connection succeeded")
		}
	})

	t.Run("redirects and content encoding refused", func(t *testing.T) {
		env := newTestEnv(t)
		before := env.fake.RequestCount()
		env.fake.Inject("PutObject", FailureRedirect())
		if _, err := env.mirror.PutObject(context.Background(), testPrefix+"/r.txt", BytesPayload([]byte("r")), PutOptions{}); err == nil {
			t.Fatal("redirect was followed")
		} else {
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindRedirect || se.Retryable {
				t.Fatalf("redirect error = %#v", err)
			}
		}
		if env.fake.RequestCount() != before+1 {
			t.Fatalf("redirect made %d requests, want 1", env.fake.RequestCount()-before)
		}

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = io.WriteString(w, "not gzip at all")
		}))
		defer ts.Close()
		c := newTestClient(t, ts.URL, testRegion, testBucket, testPrefix, true, "TESTKEY", "TESTSECRET", "")
		if _, err := c.GetBucketVersioning(context.Background()); err == nil {
			t.Fatal("gzip Content-Encoding was accepted")
		} else {
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindProtocol || se.Retryable {
				t.Fatalf("content-encoding error = %#v", err)
			}
		}
		tsChunked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "aws-chunked")
			w.WriteHeader(http.StatusOK)
		}))
		defer tsChunked.Close()
		c2 := newTestClient(t, tsChunked.URL, testRegion, testBucket, testPrefix, true, "TESTKEY", "TESTSECRET", "")
		if _, err := c2.GetBucketVersioning(context.Background()); err == nil {
			t.Fatal("aws-chunked Content-Encoding was accepted")
		}
	})

	t.Run("response caps and payload bounds", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, strings.Repeat("x", MaxControlBytes+1))
		}))
		defer ts.Close()
		c := newTestClient(t, ts.URL, testRegion, testBucket, testPrefix, true, "TESTKEY", "TESTSECRET", "")
		if _, err := c.GetBucketVersioning(context.Background()); err == nil {
			t.Fatal("oversized control XML accepted")
		} else {
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindTooLarge || se.Op != "GetBucketVersioning" || se.Retryable {
				t.Fatalf("oversized response error = %#v", err)
			}
		}
		if _, err := readLimitedBytes("ListObjectsV2", strings.NewReader(strings.Repeat("x", MaxErrorBytes+1)), MaxErrorBytes); err == nil {
			t.Fatal("oversized limited read accepted")
		} else {
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindTooLarge || se.Op != "ListObjectsV2" || se.Retryable {
				t.Fatalf("oversized limited read error = %#v", err)
			}
		}

		env := newTestEnv(t)
		big := Payload{Body: bytes.NewReader([]byte("x")), Size: MaxPutBytes + 1, SHA256: sha256.Sum256([]byte("x"))}
		if _, err := env.mirror.PutObject(context.Background(), testPrefix+"/big", big, PutOptions{}); err == nil {
			t.Fatal("oversized payload accepted")
		}
		cases := []Payload{
			{Body: strings.NewReader("x"), Size: -1, SHA256: sha256.Sum256([]byte("x"))},
			{Body: strings.NewReader("x"), Size: 1},
			{Size: 1, SHA256: sha256.Sum256([]byte("x"))},
			{Body: strings.NewReader(""), Size: 0, SHA256: sha256.Sum256([]byte("x"))},
			{Body: strings.NewReader("x"), Size: 0, SHA256: sha256.Sum256(nil)},
		}
		for i, p := range cases {
			if _, err := env.mirror.PutObject(context.Background(), testPrefix+"/bad", p, PutOptions{}); err == nil {
				t.Errorf("invalid payload case %d accepted", i)
			} else {
				var se *Error
				if !errors.As(err, &se) || se.Kind != KindInput || se.Retryable {
					t.Errorf("invalid payload case %d error = %#v", i, err)
				}
			}
		}
		if env.fake.RequestCount() != 0 {
			t.Fatalf("invalid payloads sent %d requests", env.fake.RequestCount())
		}
		// Streaming verification catches shorter, longer and hash-mismatched
		// bodies as input errors and never stores an object or part.
		good := []byte("exact payload")
		payloadCases := []struct {
			name string
			make func() Payload
		}{
			{"short", func() Payload {
				return Payload{Body: strings.NewReader("exact"), Size: int64(len(good)), SHA256: sha256.Sum256(good)}
			}},
			{"long", func() Payload {
				return Payload{Body: strings.NewReader("exact payload plus extra"), Size: int64(len(good)), SHA256: sha256.Sum256(good)}
			}},
			{"hash", func() Payload {
				return Payload{Body: strings.NewReader(string(good)), Size: int64(len(good)), SHA256: sha256.Sum256([]byte("different"))}
			}},
			{"single-byte-wrong-hash", func() Payload {
				return Payload{Body: strings.NewReader("x"), Size: 1, SHA256: sha256.Sum256([]byte("y"))}
			}},
		}
		type uploadRef struct{ key, id string }
		var uploads []uploadRef
		for _, tc := range payloadCases {
			key := testPrefix + "/payload/" + tc.name
			for attempt := 0; attempt < 2; attempt++ {
				if _, err := env.mirror.PutObject(context.Background(), key, tc.make(), PutOptions{}); err == nil {
					t.Fatalf("%s payload attempt %d accepted", tc.name, attempt)
				} else {
					var se *Error
					if !errors.As(err, &se) || se.Kind != KindInput || se.Retryable || se.Op != "PutObject" {
						t.Fatalf("%s payload attempt %d error = %#v", tc.name, attempt, err)
					}
				}
				if _, ok := env.fake.Latest(key); ok || len(env.fake.Versions(key)) != 0 {
					t.Fatalf("%s payload attempt %d was stored", tc.name, attempt)
				}
			}

			uploadKey := testPrefix + "/payload/upload-" + tc.name
			uploadID, err := env.mirror.CreateMultipartUpload(context.Background(), uploadKey, PutOptions{})
			if err != nil {
				t.Fatalf("%s CreateMultipartUpload: %v", tc.name, err)
			}
			uploads = append(uploads, uploadRef{uploadKey, uploadID})
			if _, err := env.mirror.UploadPart(context.Background(), uploadKey, uploadID, 1, tc.make()); err == nil {
				t.Fatalf("%s UploadPart payload accepted", tc.name)
			} else {
				var se *Error
				if !errors.As(err, &se) || se.Kind != KindInput || se.Retryable || se.Op != "UploadPart" {
					t.Fatalf("%s UploadPart payload error = %#v", tc.name, err)
				}
			}
			for _, up := range env.fake.Uploads() {
				if up.UploadID == uploadID && len(up.Parts) != 0 {
					t.Fatalf("%s UploadPart stored a part: %+v", tc.name, up)
				}
			}
			if _, ok := env.fake.Latest(uploadKey); ok {
				t.Fatalf("%s UploadPart stored an object", tc.name)
			}
		}
		for _, u := range uploads {
			if err := env.mirror.AbortMultipartUpload(context.Background(), u.key, u.id); err != nil {
				t.Fatalf("abort %s: %v", u.key, err)
			}
		}
	})

	t.Run("payload closers close on success and error", func(t *testing.T) {
		env := newTestEnv(t)
		ctx := context.Background()
		good := []byte("close me")
		hash := sha256.Sum256(good)
		makePayload := func() (*trackCloserReader, Payload) {
			tr := &trackCloserReader{Reader: bytes.NewReader(good)}
			return tr, Payload{Body: tr, Size: int64(len(good)), SHA256: hash}
		}
		tr, p := makePayload()
		if _, err := env.mirror.PutObject(ctx, testPrefix+"/close/ok.txt", p, PutOptions{}); err != nil {
			t.Fatalf("PutObject with closer: %v", err)
		}
		if tr.closes != 1 {
			t.Fatalf("successful PutObject closed payload %d times, want 1", tr.closes)
		}
		// Streaming verification error closes the payload once.
		tr, _ = makePayload()
		if _, err := env.mirror.PutObject(ctx, testPrefix+"/close/hash.txt",
			Payload{Body: tr, Size: int64(len(good)), SHA256: sha256.Sum256([]byte("wrong"))}, PutOptions{}); err == nil {
			t.Fatal("wrong-hash payload accepted")
		}
		if tr.closes != 1 {
			t.Fatalf("failed PutObject closed payload %d times, want 1", tr.closes)
		}
		// Validation error closes the payload once.
		tr, p = makePayload()
		p.Size = -1
		if _, err := env.mirror.PutObject(ctx, testPrefix+"/close/invalid.txt", p, PutOptions{}); err == nil {
			t.Fatal("invalid payload accepted")
		}
		if tr.closes != 1 {
			t.Fatalf("rejected PutObject closed payload %d times, want 1", tr.closes)
		}
		// Server error closes the payload once.
		env.fake.Inject("PutObject", s3fake.Failure{Status: http.StatusServiceUnavailable, Code: "SlowDown"})
		tr, p = makePayload()
		if _, err := env.mirror.PutObject(ctx, testPrefix+"/close/http.txt", p, PutOptions{}); err == nil {
			t.Fatal("injected 503 succeeded")
		}
		if tr.closes != 1 {
			t.Fatalf("HTTP-error PutObject closed payload %d times, want 1", tr.closes)
		}
		// UploadPart closes its payload on success and verification failure.
		uploadID, err := env.mirror.CreateMultipartUpload(ctx, testPrefix+"/close/part.bin", PutOptions{})
		if err != nil {
			t.Fatal(err)
		}
		tr, p = makePayload()
		if _, err := env.mirror.UploadPart(ctx, testPrefix+"/close/part.bin", uploadID, 1, p); err != nil {
			t.Fatalf("UploadPart with closer: %v", err)
		}
		if tr.closes != 1 {
			t.Fatalf("successful UploadPart closed payload %d times, want 1", tr.closes)
		}
		tr, _ = makePayload()
		if _, err := env.mirror.UploadPart(ctx, testPrefix+"/close/part.bin", uploadID, 2,
			Payload{Body: tr, Size: int64(len(good)), SHA256: sha256.Sum256([]byte("wrong"))}); err == nil {
			t.Fatal("wrong-hash UploadPart accepted")
		}
		if tr.closes != 1 {
			t.Fatalf("failed UploadPart closed payload %d times, want 1", tr.closes)
		}
		if err := env.mirror.AbortMultipartUpload(ctx, testPrefix+"/close/part.bin", uploadID); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("no aws-chunked or sdk checksum headers", func(t *testing.T) {
		env := newTestEnv(t)
		body := []byte("checksum-free")
		if _, err := env.mirror.PutObject(context.Background(), testPrefix+"/headers.txt", BytesPayload(body), PutOptions{Metadata: map[string]string{"k": "v"}}); err != nil {
			t.Fatal(err)
		}
		recs := env.fake.Requests()
		if len(recs) != 1 {
			t.Fatalf("captured %d requests", len(recs))
		}
		h := recs[0].Headers
		for name := range h {
			lower := strings.ToLower(name)
			if strings.HasPrefix(lower, "x-amz-checksum-") || lower == "x-amz-sdk-checksum-algorithm" ||
				lower == "content-encoding" || lower == "x-amz-decoded-content-length" {
				t.Errorf("unexpected header %s", name)
			}
		}
		if got := h.Get("X-Amz-Content-Sha256"); got != hexEncode(sha256Sum(body)) {
			t.Fatalf("x-amz-content-sha256 = %q, want exact payload hash", got)
		}
		if got := h.Get("Accept-Encoding"); got != "identity" {
			t.Fatalf("Accept-Encoding = %q", got)
		}
		req, err := env.mirror.newRequest(context.Background(), "PutObject", http.MethodPut, testPrefix+"/headers.txt", false, nil,
			requestHeaders("", "", map[string]string{"k": "v"}), nil, 0, sha256.Sum256(body))
		if err != nil {
			t.Fatal(err)
		}
		if auth := req.Header.Get("Authorization"); !strings.Contains(auth, "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-meta-k") {
			t.Fatalf("Authorization did not sign metadata header: %q", auth)
		}
	})
}

type trackCloserReader struct {
	io.Reader
	closes int
}

func (r *trackCloserReader) Close() error {
	r.closes++
	return nil
}

func sha256Sum(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func emptyHex() string {
	sum := sha256.Sum256(nil)
	return hexEncode(sum[:])
}
