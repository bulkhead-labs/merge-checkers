package s3

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// S-111-1: AWS S3 SigV4 documentation vectors and deterministic signing.
func TestS_111_1_SigV4VectorsAndCanonicalization(t *testing.T) {
	data, err := os.ReadFile("testdata/sigv4_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name             string            `json:"name"`
			Method           string            `json:"method"`
			Scheme           string            `json:"scheme"`
			Host             string            `json:"host"`
			Bucket           string            `json:"bucket"`
			Key              string            `json:"key"`
			PathStyle        bool              `json:"pathStyle"`
			PathRaw          string            `json:"pathRaw"`
			Query            [][]string        `json:"query"`
			Headers          map[string]string `json:"headers"`
			Payload          string            `json:"payload"`
			PayloadHash      string            `json:"payloadHash"`
			AccessKey        string            `json:"accessKey"`
			SecretKey        string            `json:"secretKey"`
			SessionToken     string            `json:"sessionToken"`
			Region           string            `json:"region"`
			AmzDate          string            `json:"amzDate"`
			CanonicalRequest string            `json:"canonicalRequest"`
			CanonicalQuery   string            `json:"canonicalQuery"`
			CanonicalHeaders string            `json:"canonicalHeaders"`
			SignedHeaders    string            `json:"signedHeaders"`
			StringToSign     string            `json:"stringToSign"`
			Signature        string            `json:"signature"`
			Authorization    string            `json:"authorization"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) != 3 {
		t.Fatalf("vectors = %d, want 3", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			pairs := make([]queryPair, len(v.Query))
			for i, q := range v.Query {
				pairs[i] = queryPair{key: q[0], value: q[1]}
			}
			query := canonicalQueryFromPairs(pairs)
			if query != v.CanonicalQuery {
				t.Fatalf("canonical query = %q, want %q", query, v.CanonicalQuery)
			}
			signedPairs := []headerPair{{name: "host", value: v.Host}}
			for name, value := range v.Headers {
				signedPairs = append(signedPairs, headerPair{name: name, value: value})
			}
			// The client always sends x-amz-date and x-amz-content-sha256;
			// these are signed even when the JSON only lists operation headers.
			signedPairs = append(signedPairs,
				headerPair{name: "x-amz-date", value: v.AmzDate},
				headerPair{name: "x-amz-content-sha256", value: v.PayloadHash},
			)
			if v.SessionToken != "" {
				signedPairs = append(signedPairs, headerPair{name: "x-amz-security-token", value: v.SessionToken})
			}
			if v.Name == "aws-s3-docs-get-object-range" {
				// This published AWS example signs host;range;x-amz-content-sha256;x-amz-date.
				signedPairs = []headerPair{
					{name: "host", value: v.Host},
					{name: "range", value: v.Headers["range"]},
					{name: "x-amz-content-sha256", value: v.PayloadHash},
					{name: "x-amz-date", value: v.AmzDate},
				}
			}
			canonicalHeaders, signedHeaders, err := canonicalHeadersFromPairs(signedPairs)
			if err != nil {
				t.Fatal(err)
			}
			if canonicalHeaders != v.CanonicalHeaders || signedHeaders != v.SignedHeaders {
				t.Fatalf("canonical headers/signed = %q / %q, want %q / %q", canonicalHeaders, signedHeaders, v.CanonicalHeaders, v.SignedHeaders)
			}
			canonical := canonicalRequestFor(v.Method, v.PathRaw, query, canonicalHeaders, signedHeaders, v.PayloadHash)
			if canonical != v.CanonicalRequest {
				t.Fatalf("canonical request =\n%s\nwant\n%s", canonical, v.CanonicalRequest)
			}
			t0, _ := time.Parse("20060102T150405Z", v.AmzDate)
			date := t0.Format("20060102")
			scope := credentialScope(date, v.Region)
			sts := stringToSignFor(v.AmzDate, scope, canonical)
			if sts != v.StringToSign {
				t.Fatalf("string to sign =\n%s\nwant\n%s", sts, v.StringToSign)
			}
			key := deriveSigningKey([]byte(v.SecretKey), date, v.Region)
			if got := computeSignature(key, sts); got != v.Signature {
				t.Fatalf("signature = %s, want %s", got, v.Signature)
			}
			auth := sigV4Algorithm + " Credential=" + v.AccessKey + "/" + scope +
				", SignedHeaders=" + signedHeaders + ", Signature=" + v.Signature
			if auth != v.Authorization {
				t.Fatalf("authorization = %q, want %q", auth, v.Authorization)
			}
			if v.Name == "aws-s3-docs-get-object-range" {
				return
			}
			// Exercise the full request signer for the client-generated vectors.
			req, err := http.NewRequest(v.Method, v.Scheme+"://"+v.Host+v.PathRaw, bytes.NewReader([]byte(v.Payload)))
			if err != nil {
				t.Fatal(err)
			}
			req.URL.RawQuery = query
			req.Host = v.Host
			for name, value := range v.Headers {
				req.Header.Set(name, value)
			}
			var hash [32]byte
			if err := hexDecode32(v.PayloadHash, &hash); err != nil {
				t.Fatal(err)
			}
			token := []byte(nil)
			if v.SessionToken != "" {
				token = []byte(v.SessionToken)
			}
			creds := signCredentials{accessKeyID: []byte(v.AccessKey), secretKey: []byte(v.SecretKey), sessionToken: token}
			if err := signRequest(req, v.PayloadHash, creds, v.Region, t0); err != nil {
				t.Fatal(err)
			}
			if got := req.Header.Get("Authorization"); got != v.Authorization {
				t.Fatalf("signed Authorization = %q, want %q", got, v.Authorization)
			}
			if got := req.Header.Get("X-Amz-Content-Sha256"); got != v.PayloadHash {
				t.Fatalf("x-amz-content-sha256 = %q, want %q", got, v.PayloadHash)
			}
		})
	}

	t.Run("encoding, query sorting and header trimming", func(t *testing.T) {
		if got := awsURIEncode("a b+c~/%é", false); got != "a%20b%2Bc~/%25%C3%A9" {
			t.Fatalf("uri encode path = %q", got)
		}
		if got := awsURIEncode("a/b", true); got != "a%2Fb" {
			t.Fatalf("uri encode query = %q", got)
		}
		query := canonicalQueryFromPairs([]queryPair{
			{key: "prefix", value: "v1/orgs/a b"},
			{key: "continuation-token", value: "abc+/="},
			{key: "list-type", value: "2"},
			{key: "uploads", value: ""},
		})
		wantQuery := "continuation-token=abc%2B%2F%3D&list-type=2&prefix=v1%2Forgs%2Fa%20b&uploads="
		if query != wantQuery {
			t.Fatalf("query = %q, want %q", query, wantQuery)
		}
		headers, signed, err := canonicalHeadersFromPairs([]headerPair{
			{name: "X-Test", value: "  a   b\tc  "},
			{name: "host", value: "Example.COM:8443"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if headers != "host:Example.COM:8443\nx-test:a b c\n" || signed != "host;x-test" {
			t.Fatalf("headers = %q signed = %q", headers, signed)
		}
		if _, _, err := canonicalHeadersFromPairs([]headerPair{{name: "x-bad", value: "a\r\nb"}}); err == nil {
			t.Fatal("header with CRLF accepted")
		}
		if _, err := parseRawQuery("a=1&b"); err == nil {
			t.Fatal("query without value accepted")
		}
		if _, err := parseRawQuery("a=1&a%20b=2"); err != nil {
			t.Fatal(err)
		}
		if _, err := parseRawQuery("a=b+c"); err == nil {
			t.Fatal("raw plus accepted in canonical query")
		}
	})

	t.Run("empty body hash and no unsigned payload", func(t *testing.T) {
		hash := emptyPayloadHash()
		if got := hexEncode(hash[:]); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
			t.Fatalf("empty payload hash = %s", got)
		}
		req, _ := http.NewRequest(http.MethodGet, "https://example.invalid/", nil)
		req.Host = "example.invalid"
		creds := signCredentials{accessKeyID: []byte("AK"), secretKey: []byte("SECRET")}
		if err := signRequest(req, "UNSIGNED-PAYLOAD", creds, testRegion, testNow); err == nil {
			t.Fatal("UNSIGNED-PAYLOAD was accepted")
		}
		if err := signRequest(req, hexEncode(hash[:]), creds, testRegion, testNow); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(req.Header.Get("Authorization"), "UNSIGNED") {
			t.Fatal("authorization mentions unsigned payload")
		}
	})
}

func hexDecode32(s string, out *[32]byte) error {
	var b []byte
	if len(s) != 64 {
		return errors.New("bad hex length")
	}
	b = make([]byte, 32)
	for i := 0; i < 32; i++ {
		hi := fromHex(s[i*2])
		lo := fromHex(s[i*2+1])
		if hi < 0 || lo < 0 {
			return errors.New("bad hex")
		}
		b[i] = byte(hi<<4 | lo)
	}
	copy(out[:], b)
	return nil
}

func hexEncode(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = hexdigits[c>>4]
		out[i*2+1] = hexdigits[c&0x0f]
	}
	return string(out)
}
