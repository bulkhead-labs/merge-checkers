package s3fake

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type authFailure struct {
	status  int
	code    string
	message string
}

const defaultClockSkew = 15 * time.Minute

func authError(status int, code, message string) *authFailure {
	return &authFailure{status: status, code: code, message: message}
}

func (s *Server) verifyRequest(r *http.Request, body []byte, bucketRegion string) (*identityState, *authFailure) {
	if !identityContentEncoding(r.Header) {
		return nil, authError(http.StatusBadRequest, "InvalidRequest", "unsupported content encoding")
	}
	if len(r.Header.Values("X-Amz-Decoded-Content-Length")) > 0 || len(r.Header.Values("X-Amz-Trailer")) > 0 {
		return nil, authError(http.StatusBadRequest, "InvalidRequest", "streaming payloads are not supported")
	}
	contentHashValues := r.Header.Values("X-Amz-Content-Sha256")
	if len(contentHashValues) != 1 {
		return nil, authError(http.StatusBadRequest, "InvalidRequest", "missing x-amz-content-sha256")
	}
	contentHash := contentHashValues[0]
	if contentHash == "" || contentHash == "UNSIGNED-PAYLOAD" ||
		strings.HasPrefix(strings.ToUpper(contentHash), "STREAMING-") {
		return nil, authError(http.StatusBadRequest, "InvalidRequest", "unsigned or streaming payload is not allowed")
	}
	if len(contentHash) != 64 || !isLowerHex(contentHash) {
		return nil, authError(http.StatusBadRequest, "XAmzContentSHA256Mismatch", "invalid payload hash")
	}
	providedSum, err := hex.DecodeString(contentHash)
	if err != nil || len(providedSum) != 32 {
		return nil, authError(http.StatusBadRequest, "XAmzContentSHA256Mismatch", "invalid payload hash")
	}
	actualSum := sha256.Sum256(body)
	if subtle.ConstantTimeCompare(providedSum, actualSum[:]) != 1 {
		return nil, authError(http.StatusBadRequest, "XAmzContentSHA256Mismatch", "payload hash mismatch")
	}

	authValues := r.Header.Values("Authorization")
	if len(authValues) != 1 || authValues[0] == "" {
		return nil, authError(http.StatusForbidden, "AccessDenied", "missing authorization")
	}
	authHeader := authValues[0]
	const prefix = "AWS4-HMAC-SHA256 "
	if !strings.HasPrefix(authHeader, prefix) {
		return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "unsupported authorization scheme")
	}
	fields := splitAuthFields(strings.TrimPrefix(authHeader, prefix))
	if len(fields) != 3 {
		return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "malformed authorization header")
	}
	credential := fields["Credential"]
	signedHeadersValue := fields["SignedHeaders"]
	signatureValue := fields["Signature"]
	if credential == "" || signedHeadersValue == "" || signatureValue == "" {
		return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "malformed authorization header")
	}
	credParts := strings.Split(credential, "/")
	if len(credParts) != 5 {
		return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "malformed credential scope")
	}
	accessKeyID, date, region, service, term := credParts[0], credParts[1], credParts[2], credParts[3], credParts[4]
	if !validAccessKeyID(accessKeyID) || len(date) != 8 || !isDigits(date) {
		return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "malformed credential scope")
	}
	if service != "s3" || term != "aws4_request" {
		return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "malformed credential scope")
	}
	if bucketRegion != "" && region != bucketRegion {
		return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "credential scope region mismatch")
	}

	amzDates := r.Header.Values("X-Amz-Date")
	if len(amzDates) != 1 || len(amzDates[0]) != 16 {
		return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "missing or malformed x-amz-date")
	}
	amzDate := amzDates[0]
	reqTime, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil || date != amzDate[:8] {
		return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "x-amz-date does not match credential scope")
	}
	skew := s.cfg.ClockSkew
	if skew <= 0 {
		skew = defaultClockSkew
	}
	now := s.Now()
	diff := now.Sub(reqTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > skew {
		return nil, authError(http.StatusForbidden, "RequestTimeTooSkewed", "request time is outside the allowed skew")
	}

	id, ok := s.identities[accessKeyID]
	if !ok {
		return nil, authError(http.StatusForbidden, "InvalidAccessKeyId", "unknown access key")
	}
	tokenHeader := r.Header.Get("X-Amz-Security-Token")
	if id.SessionToken != "" {
		if tokenHeader == "" || subtle.ConstantTimeCompare([]byte(tokenHeader), []byte(id.SessionToken)) != 1 {
			return nil, authError(http.StatusForbidden, "InvalidToken", "invalid session token")
		}
	} else if tokenHeader != "" {
		return nil, authError(http.StatusForbidden, "InvalidToken", "unexpected session token")
	}

	signedHeaders := strings.Split(signedHeadersValue, ";")
	if len(signedHeaders) == 0 || len(signedHeaders) > 64 {
		return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "invalid signed headers")
	}
	seen := make(map[string]bool, len(signedHeaders))
	prev := ""
	for _, name := range signedHeaders {
		if name == "" || name != strings.ToLower(name) || strings.ContainsAny(name, " \t,;:") {
			return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "invalid signed headers")
		}
		if seen[name] || (prev != "" && name <= prev) {
			return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "signed headers must be sorted and unique")
		}
		seen[name] = true
		prev = name
	}
	for _, required := range []string{"host", "x-amz-date", "x-amz-content-sha256"} {
		if !seen[required] {
			return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "required header is not signed")
		}
	}
	if id.SessionToken != "" && !seen["x-amz-security-token"] {
		return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "session token is not signed")
	}
	for name := range r.Header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-amz-") && !seen[lower] {
			return nil, authError(http.StatusForbidden, "AuthorizationHeaderMalformed", "x-amz header is not signed")
		}
	}
	var headerLines strings.Builder
	for _, name := range signedHeaders {
		value, ok := signedHeaderValue(r, name)
		if !ok {
			return nil, authError(http.StatusForbidden, "SignatureDoesNotMatch", "signed header is missing")
		}
		normalized, ok := canonicalHeaderValue(value)
		if !ok {
			return nil, authError(http.StatusForbidden, "SignatureDoesNotMatch", "signed header is invalid")
		}
		headerLines.WriteString(name)
		headerLines.WriteByte(':')
		headerLines.WriteString(normalized)
		headerLines.WriteByte('\n')
	}

	rawPath, rawQuery := splitRequestURI(r.RequestURI)
	if !strings.HasPrefix(rawPath, "/") {
		return nil, authError(http.StatusBadRequest, "InvalidRequest", "invalid request path")
	}
	canonicalQuery, ok := fakeCanonicalQuery(rawQuery)
	if !ok {
		return nil, authError(http.StatusBadRequest, "InvalidRequest", "invalid query encoding")
	}
	canonicalRequest := r.Method + "\n" +
		rawPath + "\n" +
		canonicalQuery + "\n" +
		headerLines.String() + "\n" +
		signedHeadersValue + "\n" +
		contentHash
	canonicalSum := sha256.Sum256([]byte(canonicalRequest))
	scope := date + "/" + region + "/s3/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(canonicalSum[:])
	signingKey := fakeSigningKey([]byte(id.SecretAccessKey), date, region)
	mac := hmac.New(sha256.New, signingKey)
	_, _ = mac.Write([]byte(stringToSign))
	expected := hex.EncodeToString(mac.Sum(nil))
	clear(signingKey)
	expectedBytes, _ := hex.DecodeString(expected)
	if len(signatureValue) != 64 || !isLowerHex(signatureValue) {
		return nil, authError(http.StatusForbidden, "SignatureDoesNotMatch", "signature mismatch")
	}
	provided, err := hex.DecodeString(signatureValue)
	if err != nil || len(provided) != 32 || subtle.ConstantTimeCompare(provided, expectedBytes) != 1 {
		return nil, authError(http.StatusForbidden, "SignatureDoesNotMatch", "signature mismatch")
	}
	return id, nil
}

func splitAuthFields(rest string) map[string]string {
	out := make(map[string]string, 3)
	for _, part := range strings.Split(rest, ",") {
		part = strings.TrimSpace(part)
		key, value, ok := strings.Cut(part, "=")
		if !ok || key == "" || value == "" {
			return nil
		}
		if _, exists := out[key]; exists {
			return nil
		}
		out[key] = value
	}
	return out
}

func identityContentEncoding(header http.Header) bool {
	for _, value := range header.Values("Content-Encoding") {
		for _, part := range strings.Split(value, ",") {
			part = strings.ToLower(strings.TrimSpace(part))
			if part == "" || part == "identity" {
				continue
			}
			return false
		}
	}
	return true
}

func isLowerHex(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func isDigits(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return len(value) > 0
}

func signedHeaderValue(r *http.Request, lowerName string) (string, bool) {
	if lowerName == "host" {
		if r.Host == "" {
			return "", false
		}
		return r.Host, true
	}
	values := r.Header.Values(lowerName)
	if len(values) == 0 {
		return "", false
	}
	return strings.Join(values, ","), true
}

func canonicalHeaderValue(value string) (string, bool) {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '\r' || c == '\n' || c == 0 || c < 0x20 && c != '\t' || c == 0x7f {
			return "", false
		}
	}
	value = strings.Trim(value, " \t")
	var b strings.Builder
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
	return b.String(), true
}

func splitRequestURI(uri string) (path, query string) {
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		return uri[:i], uri[i+1:]
	}
	return uri, ""
}

func fakeURIEncode(value string, encodeSlash bool) string {
	const upperhex = "0123456789ABCDEF"
	var b strings.Builder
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

func fakeStrictUnescape(value string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '%' {
			if i+2 >= len(value) {
				return "", false
			}
			hi := fakeHex(value[i+1])
			lo := fakeHex(value[i+2])
			if hi < 0 || lo < 0 {
				return "", false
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
		return "", false
	}
	return b.String(), true
}

func fakeHex(c byte) int {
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

type fakeQueryPair struct {
	key, value string
}

func fakeCanonicalQuery(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	var pairs []fakeQueryPair
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			return "", false
		}
		keyRaw, valueRaw, ok := strings.Cut(part, "=")
		if !ok {
			return "", false
		}
		key, ok := fakeStrictUnescape(keyRaw)
		if !ok || key == "" {
			return "", false
		}
		value, ok := fakeStrictUnescape(valueRaw)
		if !ok {
			return "", false
		}
		pairs = append(pairs, fakeQueryPair{key: fakeURIEncode(key, true), value: fakeURIEncode(value, true)})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].key != pairs[j].key {
			return pairs[i].key < pairs[j].key
		}
		return pairs[i].value < pairs[j].value
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.key)
		b.WriteByte('=')
		b.WriteString(p.value)
	}
	return b.String(), true
}

func fakeSigningKey(secret []byte, date, region string) []byte {
	prefixed := make([]byte, 0, len("AWS4")+len(secret))
	prefixed = append(prefixed, "AWS4"...)
	prefixed = append(prefixed, secret...)
	kDate := fakeHMAC(prefixed, []byte(date))
	clear(prefixed)
	kRegion := fakeHMAC(kDate, []byte(region))
	clear(kDate)
	kService := fakeHMAC(kRegion, []byte("s3"))
	clear(kRegion)
	signingKey := fakeHMAC(kService, []byte("aws4_request"))
	clear(kService)
	return signingKey
}

func fakeHMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func parseIntQuery(value string, def int) (int, bool) {
	if value == "" {
		return def, true
	}
	if len(value) > 10 || !isDigits(value) {
		return 0, false
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return 0, false
	}
	return n, true
}
