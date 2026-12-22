package s3fake_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
)

const (
	fakeBucket      = "mirror-bucket"
	fakePrefix      = "v1/orgs/acme"
	fakeRegion      = "us-east-1"
	fakeAccess      = "FAKE_MIRROR_KEY"
	fakeSecret      = "FAKE_MIRROR_SECRET_VALUE"
	fakeReadAccess  = "FAKE_READ_KEY"
	fakeReadSecret  = "FAKE_READ_SECRET_VALUE"
	fakeAdminAccess = "FAKE_ADMIN_KEY"
	fakeAdminSecret = "FAKE_ADMIN_SECRET_VALUE"
	fakeToken       = "FAKE_SESSION_TOKEN_VALUE"
)

// fakeNow anchors the fake server clock close to wall time so the production
// client (which signs with time.Now) stays within the verifier's skew window
// while the fake clock remains frozen for deterministic retention assertions.
var fakeNow = time.Now().UTC()

func defaultFakeIdentities() []s3fake.Identity {
	return []s3fake.Identity{
		{AccessKeyID: fakeAccess, SecretAccessKey: fakeSecret, Role: s3fake.RoleMirror, Prefix: fakePrefix},
		{AccessKeyID: fakeReadAccess, SecretAccessKey: fakeReadSecret, Role: s3fake.RoleMirrorRead, Prefix: fakePrefix},
		{AccessKeyID: fakeAdminAccess, SecretAccessKey: fakeAdminSecret, Role: s3fake.RoleAdmin},
	}
}

func startFake(t *testing.T, cfg s3fake.Config) *s3fake.Server {
	t.Helper()
	if cfg.Region == "" {
		cfg.Region = fakeRegion
	}
	if cfg.Now.IsZero() {
		cfg.Now = fakeNow
	}
	if len(cfg.Buckets) == 0 {
		cfg.Buckets = []s3fake.Bucket{{
			Name: fakeBucket, Versioning: true, ObjectLock: true,
			DefaultRetention: &s3fake.Retention{Mode: "COMPLIANCE", Days: 365},
		}}
	}
	if len(cfg.Identities) == 0 {
		cfg.Identities = defaultFakeIdentities()
	}
	srv, err := s3fake.NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func fakeClient(t *testing.T, srv *s3fake.Server, access, secret, token, bucket, prefix string) *s3.Client {
	t.Helper()
	c, err := s3.New(s3.Config{
		Endpoint:  srv.URL(),
		Region:    fakeRegion,
		Bucket:    bucket,
		Prefix:    prefix,
		PathStyle: true,
		Credentials: s3.CredentialsFunc(func() (s3.Credentials, error) {
			var tok []byte
			if token != "" {
				tok = []byte(token)
			}
			return s3.NewCredentials(access, []byte(secret), tok), nil
		}),
	})
	if err != nil {
		t.Fatalf("s3.New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

type rawSign struct {
	AccessKey string
	SecretKey string
	Token     string
	Region    string
	Service   string
	Term      string
	Now       time.Time
}

func rawRequest(t *testing.T, srv *s3fake.Server, method, pathAndQuery string, body []byte, headers map[string]string, spec rawSign) (*http.Response, []byte) {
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
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, pathAndQuery, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func manualSign(req *http.Request, body []byte, spec rawSign) {
	req.Host = req.URL.Host
	amz := spec.Now.UTC().Format("20060102T150405Z")
	date := spec.Now.UTC().Format("20060102")
	hash := sha256.Sum256(body)
	payloadHex := hex.EncodeToString(hash[:])
	req.Header.Set("X-Amz-Date", amz)
	req.Header.Set("X-Amz-Content-Sha256", payloadHex)
	if spec.Token != "" {
		req.Header.Set("X-Amz-Security-Token", spec.Token)
	}
	signedNames := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	for _, name := range []string{"content-type", "x-amz-bypass-governance-retention", "x-amz-security-token"} {
		if len(req.Header.Values(name)) > 0 {
			signedNames = append(signedNames, name)
		}
	}
	sort.Strings(signedNames)
	var canonHeaders strings.Builder
	for _, name := range signedNames {
		var value string
		if name == "host" {
			value = req.Host
		} else {
			value = strings.Join(req.Header.Values(name), ",")
		}
		value = strings.TrimSpace(strings.Join(strings.Fields(value), " "))
		canonHeaders.WriteString(name + ":" + value + "\n")
	}
	canonQuery := manualCanonicalQuery(req.URL.RawQuery)
	canon := req.Method + "\n" + req.URL.EscapedPath() + "\n" + canonQuery + "\n" +
		canonHeaders.String() + "\n" + strings.Join(signedNames, ";") + "\n" + payloadHex
	canonSum := sha256.Sum256([]byte(canon))
	scope := date + "/" + spec.Region + "/" + spec.Service + "/" + spec.Term
	sts := "AWS4-HMAC-SHA256\n" + amz + "\n" + scope + "\n" + hex.EncodeToString(canonSum[:])
	key := manualHMAC([]byte("AWS4"+spec.SecretKey), date)
	key = manualHMAC(key, spec.Region)
	key = manualHMAC(key, spec.Service)
	key = manualHMAC(key, spec.Term)
	sig := hex.EncodeToString(manualHMAC(key, sts))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+spec.AccessKey+"/"+scope+
		", SignedHeaders="+strings.Join(signedNames, ";")+", Signature="+sig)
}

func manualHMAC(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func manualEncode(s string, slash bool) string {
	const upper = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		if c == '/' && slash {
			b.WriteByte('/')
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upper[c>>4])
		b.WriteByte(upper[c&0x0f])
	}
	return b.String()
}

func manualUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			var v byte
			_, err := fmt.Sscanf(s[i+1:i+3], "%02x", &v)
			if err == nil {
				b.WriteByte(v)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func manualCanonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	var pairs [][2]string
	for _, part := range strings.Split(raw, "&") {
		k, v, _ := strings.Cut(part, "=")
		pairs = append(pairs, [2]string{manualEncode(manualUnescape(k), false), manualEncode(manualUnescape(v), false)})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i][0] != pairs[j][0] {
			return pairs[i][0] < pairs[j][0]
		}
		return pairs[i][1] < pairs[j][1]
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p[0] + "=" + p[1])
	}
	return b.String()
}
