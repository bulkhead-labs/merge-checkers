package s3

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	sigV4Algorithm = "AWS4-HMAC-SHA256"
	sigV4Service   = "s3"
	sigV4Term      = "aws4_request"
)

type queryPair struct {
	key   string
	value string
}

type headerPair struct {
	name  string
	value string
}

type signCredentials struct {
	accessKeyID  []byte
	secretKey    []byte
	sessionToken []byte
}

// awsURIEncode implements RFC 3986 percent encoding used by AWS SigV4:
// unreserved characters A-Z a-z 0-9 - . _ ~ are left as-is, everything else
// is percent-encoded with uppercase hex. Slashes are preserved only when
// encodeSlash is false (object key paths); spaces become %20, never '+'.
func awsURIEncode(value string, encodeSlash bool) string {
	const upperhex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		if c == '/' && !encodeSlash {
			b.WriteByte('/')
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperhex[c>>4])
		b.WriteByte(upperhex[c&0x0f])
	}
	return b.String()
}

func strictUnescape(value string) (string, error) {
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '%' {
			if i+2 >= len(value) {
				return "", fmt.Errorf("s3: invalid percent encoding")
			}
			hi := fromHex(value[i+1])
			lo := fromHex(value[i+2])
			if hi < 0 || lo < 0 {
				return "", fmt.Errorf("s3: invalid percent encoding")
			}
			b.WriteByte(byte(hi<<4 | lo))
			i += 2
			continue
		}
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		return "", fmt.Errorf("s3: unescaped query character")
	}
	return b.String(), nil
}

func fromHex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func parseRawQuery(raw string) ([]queryPair, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, "&")
	out := make([]queryPair, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return nil, fmt.Errorf("s3: empty query component")
		}
		keyRaw, valueRaw, hasValue := strings.Cut(part, "=")
		if !hasValue {
			return nil, fmt.Errorf("s3: query parameter missing value")
		}
		key, err := strictUnescape(keyRaw)
		if err != nil {
			return nil, err
		}
		value, err := strictUnescape(valueRaw)
		if err != nil {
			return nil, err
		}
		if key == "" {
			return nil, fmt.Errorf("s3: empty query key")
		}
		out = append(out, queryPair{key: key, value: value})
	}
	return out, nil
}

func canonicalQueryFromPairs(pairs []queryPair) string {
	encoded := make([]queryPair, len(pairs))
	for i, p := range pairs {
		encoded[i] = queryPair{
			key:   awsURIEncode(p.key, true),
			value: awsURIEncode(p.value, true),
		}
	}
	sort.Slice(encoded, func(i, j int) bool {
		if encoded[i].key != encoded[j].key {
			return encoded[i].key < encoded[j].key
		}
		return encoded[i].value < encoded[j].value
	})
	var b strings.Builder
	for i, p := range encoded {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.key)
		b.WriteByte('=')
		b.WriteString(p.value)
	}
	return b.String()
}

func canonicalQueryString(raw string) (string, error) {
	pairs, err := parseRawQuery(raw)
	if err != nil {
		return "", err
	}
	return canonicalQueryFromPairs(pairs), nil
}

func collapseHeaderValue(value string) (string, error) {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '\r' || c == '\n' || c == 0 || c < 0x20 && c != '\t' || c == 0x7f {
			return "", fmt.Errorf("s3: header value contains a control character")
		}
	}
	value = strings.Trim(value, " \t")
	var b strings.Builder
	b.Grow(len(value))
	space := false
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == ' ' || c == '\t' {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteByte(c)
	}
	return b.String(), nil
}

func canonicalHeadersFromPairs(pairs []headerPair) (string, string, error) {
	if len(pairs) == 0 {
		return "", "", fmt.Errorf("s3: no signed headers")
	}
	seen := make(map[string]bool, len(pairs))
	normalized := make([]headerPair, 0, len(pairs))
	for _, p := range pairs {
		name := strings.ToLower(strings.TrimSpace(p.name))
		if name == "" || strings.ContainsAny(name, "\r\n :") || seen[name] {
			return "", "", fmt.Errorf("s3: invalid or duplicate signed header")
		}
		seen[name] = true
		value, err := collapseHeaderValue(p.value)
		if err != nil {
			return "", "", err
		}
		normalized = append(normalized, headerPair{name: name, value: value})
	}
	sort.Slice(normalized, func(i, j int) bool { return normalized[i].name < normalized[j].name })
	var canonical strings.Builder
	names := make([]string, len(normalized))
	for i, p := range normalized {
		canonical.WriteString(p.name)
		canonical.WriteByte(':')
		canonical.WriteString(p.value)
		canonical.WriteByte('\n')
		names[i] = p.name
	}
	return canonical.String(), strings.Join(names, ";"), nil
}

func canonicalRequestFor(method, canonicalURI, canonicalQuery, canonicalHeaders, signedHeaders, payloadHash string) string {
	return method + "\n" +
		canonicalURI + "\n" +
		canonicalQuery + "\n" +
		canonicalHeaders + "\n" +
		signedHeaders + "\n" +
		payloadHash
}

func credentialScope(date, region string) string {
	return date + "/" + region + "/" + sigV4Service + "/" + sigV4Term
}

func stringToSignFor(amzDate, scope, canonicalRequest string) string {
	sum := sha256.Sum256([]byte(canonicalRequest))
	return sigV4Algorithm + "\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func deriveSigningKey(secretKey []byte, date, region string) []byte {
	// Build the AWS4 prefix in a zeroable byte slice rather than an immutable
	// string copy, and clear each intermediate key after deriving the next.
	prefixed := make([]byte, 0, len("AWS4")+len(secretKey))
	prefixed = append(prefixed, "AWS4"...)
	prefixed = append(prefixed, secretKey...)
	kDate := hmacSHA256(prefixed, []byte(date))
	clear(prefixed)
	kRegion := hmacSHA256(kDate, []byte(region))
	clear(kDate)
	kService := hmacSHA256(kRegion, []byte(sigV4Service))
	clear(kRegion)
	signingKey := hmacSHA256(kService, []byte(sigV4Term))
	clear(kService)
	return signingKey
}

func computeSignature(signingKey []byte, stringToSign string) string {
	return hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
}

// signedHeaderNames is the exact minimal header set this client signs.
func selectSignedHeaders(req *http.Request) ([]headerPair, error) {
	if req.Host == "" {
		return nil, fmt.Errorf("s3: request host is empty")
	}
	pairs := []headerPair{{name: "host", value: req.Host}}
	add := func(name string) error {
		values := req.Header.Values(name)
		if len(values) == 0 {
			return nil
		}
		if len(values) != 1 {
			return fmt.Errorf("s3: duplicate signed header %s", name)
		}
		pairs = append(pairs, headerPair{name: name, value: values[0]})
		return nil
	}
	for _, name := range []string{
		"X-Amz-Date",
		"X-Amz-Content-Sha256",
		"X-Amz-Security-Token",
		"If-None-Match",
		"Content-Type",
	} {
		if err := add(name); err != nil {
			return nil, err
		}
	}
	// AWS S3 and MinIO require every x-amz-* request header, including
	// x-amz-meta-* metadata, to be covered by SignedHeaders. Include all sent
	// metadata headers deterministically (canonicalHeadersFromPairs sorts).
	metaNames := make([]string, 0)
	for name := range req.Header {
		if strings.HasPrefix(strings.ToLower(name), "x-amz-meta-") {
			metaNames = append(metaNames, name)
		}
	}
	sort.Strings(metaNames)
	for _, name := range metaNames {
		if err := add(name); err != nil {
			return nil, err
		}
	}
	return pairs, nil
}

// signRequest signs req in place with AWS Signature Version 4. The payload
// hash hex is always the SHA-256 of the exact payload, never UNSIGNED-PAYLOAD.
func signRequest(req *http.Request, payloadHashHex string, creds signCredentials, region string, now time.Time) error {
	if len(payloadHashHex) != 64 {
		return fmt.Errorf("s3: payload hash must be 64 hex characters")
	}
	if _, err := hex.DecodeString(payloadHashHex); err != nil {
		return fmt.Errorf("s3: payload hash is not hex")
	}
	if len(creds.accessKeyID) == 0 || len(creds.secretKey) == 0 {
		return fmt.Errorf("s3: credentials are missing")
	}
	if err := validateRegion(region); err != nil {
		return err
	}
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", strings.ToLower(payloadHashHex))
	if len(creds.sessionToken) > 0 {
		req.Header.Set("X-Amz-Security-Token", string(creds.sessionToken))
	} else {
		req.Header.Del("X-Amz-Security-Token")
	}
	encodedPath := req.URL.EscapedPath()
	if encodedPath == "" {
		encodedPath = "/"
	}
	if !strings.HasPrefix(encodedPath, "/") {
		return fmt.Errorf("s3: request path must be absolute")
	}
	canonicalQuery, err := canonicalQueryString(req.URL.RawQuery)
	if err != nil {
		return err
	}
	pairs, err := selectSignedHeaders(req)
	if err != nil {
		return err
	}
	canonicalHeaders, signedHeaders, err := canonicalHeadersFromPairs(pairs)
	if err != nil {
		return err
	}
	canonical := canonicalRequestFor(req.Method, encodedPath, canonicalQuery, canonicalHeaders, signedHeaders, strings.ToLower(payloadHashHex))
	scope := credentialScope(date, region)
	sts := stringToSignFor(amzDate, scope, canonical)
	key := deriveSigningKey(creds.secretKey, date, region)
	signature := computeSignature(key, sts)
	clear(key)
	auth := sigV4Algorithm +
		" Credential=" + string(creds.accessKeyID) + "/" + scope +
		", SignedHeaders=" + signedHeaders +
		", Signature=" + signature
	req.Header.Set("Authorization", auth)
	return nil
}

func validateRegion(region string) error {
	if region == "" || len(region) > 64 {
		return fmt.Errorf("s3: region is empty or too long")
	}
	for i := 0; i < len(region); i++ {
		c := region[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return fmt.Errorf("s3: region contains invalid characters")
	}
	return nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
