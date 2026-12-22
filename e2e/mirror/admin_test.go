//go:build mirrore2e

package mirror

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// This file is a test-only HTTPS S3/Admin API helper for the mirror e2e. It
// is never linked by cmd/mc and adds no production dependency: standard
// library SigV4, S3 bucket/object calls and the Admin API calls needed to
// create bucket IAM users/policies against the pinned Silo store. It lives
// only in e2e/mirror behind the mirrore2e build tag.

type testCreds struct {
	access string
	secret string
}

type rawClient struct {
	scheme   string
	host     string
	region   string
	rootCAs  *x509.CertPool
	http     *http.Client
	endpoint string
}

func newRawClient(scheme, host, region string, rootCAs *x509.CertPool) *rawClient {
	tr := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    rootCAs,
		},
	}
	return &rawClient{
		scheme:   scheme,
		host:     host,
		region:   region,
		rootCAs:  rootCAs,
		endpoint: scheme + "://" + host,
		http: &http.Client{
			Transport: tr,
			Timeout:   60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

type rawResponse struct {
	status int
	header http.Header
	body   []byte
}

func (r rawResponse) errorCode() string {
	var doc struct {
		Code string `xml:"Code"`
	}
	if err := xml.Unmarshal(r.body, &doc); err != nil {
		return ""
	}
	return doc.Code
}

func awsURIEncodePath(value string) string {
	const upperhex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' || c == '/' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperhex[c>>4])
		b.WriteByte(upperhex[c&0x0f])
	}
	return b.String()
}

func awsURIEncodeQuery(value string) string {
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
		b.WriteByte('%')
		b.WriteByte(upperhex[c>>4])
		b.WriteByte(upperhex[c&0x0f])
	}
	return b.String()
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func deriveSigV4Key(secret, date, region string) []byte {
	prefix := append([]byte("AWS4"), []byte(secret)...)
	kDate := hmacSHA256(prefix, date)
	clear(prefix)
	kRegion := hmacSHA256(kDate, region)
	clear(kDate)
	kService := hmacSHA256(kRegion, "s3")
	clear(kRegion)
	key := hmacSHA256(kService, "aws4_request")
	clear(kService)
	return key
}

// do performs one SigV4-signed request. Every supplied header is signed.
func (c *rawClient) do(ctx context.Context, creds testCreds, method, path string, query map[string]string, body []byte, headers map[string]string) (rawResponse, error) {
	return c.doRequest(ctx, creds, true, method, path, query, body, headers)
}

// doUnsigned sends an anonymous request with no SigV4 Authorization header,
// used to assert anonymous/private bucket denial against the real store.
func (c *rawClient) doUnsigned(ctx context.Context, method, path string, query map[string]string, body []byte, headers map[string]string) (rawResponse, error) {
	return c.doRequest(ctx, testCreds{}, false, method, path, query, body, headers)
}

func (c *rawClient) doRequest(ctx context.Context, creds testCreds, sign bool, method, path string, query map[string]string, body []byte, headers map[string]string) (rawResponse, error) {
	var empty rawResponse
	if !strings.HasPrefix(path, "/") {
		return empty, errors.New("test helper path must be absolute")
	}
	qKeys := make([]string, 0, len(query))
	for k := range query {
		qKeys = append(qKeys, k)
	}
	sort.Strings(qKeys)
	var qParts []string
	for _, k := range qKeys {
		qParts = append(qParts, awsURIEncodeQuery(k)+"="+awsURIEncodeQuery(query[k]))
	}
	rawQuery := strings.Join(qParts, "&")
	encodedPath := awsURIEncodePath(path)
	u := &url.URL{
		Scheme:   c.scheme,
		Host:     c.host,
		Path:     path,
		RawPath:  encodedPath,
		RawQuery: rawQuery,
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+"/", nil)
	if err != nil {
		return empty, err
	}
	req.URL = u
	req.Host = c.host
	if body != nil {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if sign {
		sum := sha256.Sum256(body)
		amzDate := time.Now().UTC().Format("20060102T150405Z")
		date := amzDate[:8]
		req.Header.Set("X-Amz-Date", amzDate)
		req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
		headerNames := []string{"host"}
		for k := range req.Header {
			lower := strings.ToLower(k)
			if lower == "authorization" || lower == "host" {
				continue
			}
			headerNames = append(headerNames, lower)
		}
		sort.Strings(headerNames)
		uniq := headerNames[:0]
		for i, name := range headerNames {
			if i > 0 && name == headerNames[i-1] {
				continue
			}
			uniq = append(uniq, name)
		}
		headerNames = uniq
		var canonHeaders strings.Builder
		for _, name := range headerNames {
			var value string
			if name == "host" {
				value = c.host
			} else {
				value = strings.Join(req.Header.Values(name), ",")
			}
			value = strings.Join(strings.Fields(value), " ")
			canonHeaders.WriteString(name)
			canonHeaders.WriteByte(':')
			canonHeaders.WriteString(value)
			canonHeaders.WriteByte('\n')
		}
		signedHeaders := strings.Join(headerNames, ";")
		payloadHash := hex.EncodeToString(sum[:])
		canonicalRequest := strings.Join([]string{
			method,
			encodedPath,
			rawQuery,
			canonHeaders.String(),
			signedHeaders,
			payloadHash,
		}, "\n")
		scope := date + "/" + c.region + "/s3/aws4_request"
		reqSum := sha256.Sum256([]byte(canonicalRequest))
		stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(reqSum[:])
		signingKey := deriveSigV4Key(creds.secret, date, c.region)
		signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))
		clear(signingKey)
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+creds.access+"/"+scope+
			", SignedHeaders="+signedHeaders+", Signature="+signature)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return empty, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return empty, fmt.Errorf("%s %s: read response: %w", method, path, err)
	}
	return rawResponse{status: resp.StatusCode, header: resp.Header, body: data}, nil
}

func contentMD5(body []byte) string {
	sum := md5.Sum(body)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// pbkdf2SHA256 implements PBKDF2-HMAC-SHA256 with one output block (32 bytes).
func pbkdf2SHA256(password, salt []byte, iter int) []byte {
	mac := hmac.New(sha256.New, password)
	_, _ = mac.Write(salt)
	_, _ = mac.Write([]byte{0, 0, 0, 1})
	u := mac.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < iter; i++ {
		mac.Reset()
		_, _ = mac.Write(u)
		u = mac.Sum(nil)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

// madminEncrypt encodes plaintext the way MinIO madmin.EncryptData expects
// (salt || AEAD id 0x02 PBKDF2-AES-256-GCM || nonce || sio DARE stream). The
// pinned Silo store accepts the PBKDF2 id on the DecryptData path; using the
// stdlib implementation avoids adding madmin/sio-go dependencies to the repo.
func madminEncrypt(secretKey string, plaintext []byte) ([]byte, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key := pbkdf2SHA256([]byte(secretKey), salt, 8192)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	// sio DARE initial associated data: 0x00 || seal(empty, nonce(seq=0)).
	ad := make([]byte, 1+gcm.Overhead())
	ad[0] = 0x00
	nonce0 := make([]byte, gcm.NonceSize())
	copy(nonce0, nonce)
	ad = gcm.Seal(ad[:1], nonce0, nil, nil)
	// Final frame: ad[0] = 0x80, nonce(seq=1), with the small payload in one frame.
	ad[0] = 0x80
	nonce1 := make([]byte, gcm.NonceSize())
	copy(nonce1, nonce)
	binary.LittleEndian.PutUint32(nonce1[len(nonce1)-4:], 1)
	ciphertext := gcm.Seal(nil, nonce1, plaintext, ad)
	out := make([]byte, 0, len(salt)+1+len(nonce)+len(ciphertext))
	out = append(out, salt...)
	out = append(out, 0x02)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// bucketAdmin drives the real pinned store's S3 bucket/object-lock APIs and
// Admin API user/policy calls using ephemeral per-run credentials.
type bucketAdmin struct {
	raw  *rawClient
	root testCreds
}

func (a *bucketAdmin) createLockedBucket(ctx context.Context, bucket string, days int) error {
	resp, err := a.raw.do(ctx, a.root, http.MethodPut, "/"+bucket, nil, nil, map[string]string{
		"x-amz-bucket-object-lock-enabled": "true",
	})
	if err != nil {
		return err
	}
	if resp.status != http.StatusOK {
		return fmt.Errorf("CreateBucket status=%d code=%s body=%s", resp.status, resp.errorCode(), sanitizeBody(resp.body))
	}
	verBody := []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`)
	resp, err = a.raw.do(ctx, a.root, http.MethodPut, "/"+bucket, map[string]string{"versioning": ""}, verBody, map[string]string{
		"Content-Type": "application/xml",
		"Content-MD5":  contentMD5(verBody),
	})
	if err != nil {
		return err
	}
	if resp.status != http.StatusOK {
		return fmt.Errorf("PutBucketVersioning status=%d code=%s body=%s", resp.status, resp.errorCode(), sanitizeBody(resp.body))
	}
	lockBody := []byte(fmt.Sprintf(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>%d</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, days))
	resp, err = a.raw.do(ctx, a.root, http.MethodPut, "/"+bucket, map[string]string{"object-lock": ""}, lockBody, map[string]string{
		"Content-Type": "application/xml",
		"Content-MD5":  contentMD5(lockBody),
	})
	if err != nil {
		return err
	}
	if resp.status != http.StatusOK {
		return fmt.Errorf("PutBucketObjectLockConfiguration status=%d code=%s body=%s", resp.status, resp.errorCode(), sanitizeBody(resp.body))
	}
	return nil
}

func (a *bucketAdmin) putBucketPolicy(ctx context.Context, bucket string, policy []byte) error {
	resp, err := a.raw.do(ctx, a.root, http.MethodPut, "/"+bucket, map[string]string{"policy": ""}, policy, map[string]string{
		"Content-Type": "application/json",
		"Content-MD5":  contentMD5(policy),
	})
	if err != nil {
		return err
	}
	if resp.status != http.StatusOK && resp.status != http.StatusNoContent {
		return fmt.Errorf("PutBucketPolicy status=%d code=%s body=%s", resp.status, resp.errorCode(), sanitizeBody(resp.body))
	}
	return nil
}

func (a *bucketAdmin) getBucketPolicy(ctx context.Context, bucket string) (rawResponse, error) {
	return a.raw.do(ctx, a.root, http.MethodGet, "/"+bucket, map[string]string{"policy": ""}, nil, nil)
}

func (a *bucketAdmin) addCannedPolicy(ctx context.Context, name string, policy []byte) error {
	resp, err := a.raw.do(ctx, a.root, http.MethodPut, "/minio/admin/v3/add-canned-policy", map[string]string{"name": name}, policy, nil)
	if err != nil {
		return err
	}
	if resp.status != http.StatusOK {
		return fmt.Errorf("AddCannedPolicy %s status=%d code=%s body=%s", name, resp.status, resp.errorCode(), sanitizeBody(resp.body))
	}
	return nil
}

func (a *bucketAdmin) addUser(ctx context.Context, creds testCreds) error {
	payload := []byte(fmt.Sprintf(`{"secretKey":%q,"status":"enabled"}`, creds.secret))
	enc, err := madminEncrypt(a.root.secret, payload)
	if err != nil {
		return err
	}
	resp, err := a.raw.do(ctx, a.root, http.MethodPut, "/minio/admin/v3/add-user", map[string]string{"accessKey": creds.access}, enc, map[string]string{
		"Content-Type": "application/octet-stream",
	})
	if err != nil {
		return err
	}
	if resp.status != http.StatusOK {
		return fmt.Errorf("AddUser status=%d code=%s body=%s", resp.status, resp.errorCode(), sanitizeBody(resp.body))
	}
	return nil
}

func (a *bucketAdmin) setUserPolicy(ctx context.Context, user, policyName string) error {
	resp, err := a.raw.do(ctx, a.root, http.MethodPut, "/minio/admin/v3/set-user-or-group-policy", map[string]string{
		"isGroup":     "false",
		"policyName":  policyName,
		"userOrGroup": user,
	}, nil, nil)
	if err != nil {
		return err
	}
	if resp.status != http.StatusOK {
		return fmt.Errorf("SetUserPolicy status=%d code=%s body=%s", resp.status, resp.errorCode(), sanitizeBody(resp.body))
	}
	return nil
}

func (a *bucketAdmin) putOutsideObject(ctx context.Context, bucket, key string, body []byte) error {
	resp, err := a.raw.do(ctx, a.root, http.MethodPut, "/"+bucket+"/"+key, nil, body, nil)
	if err != nil {
		return err
	}
	if resp.status != http.StatusOK {
		return fmt.Errorf("root PutObject outside prefix status=%d code=%s", resp.status, resp.errorCode())
	}
	return nil
}

func (a *bucketAdmin) deleteObjectVersion(ctx context.Context, bucket, key, versionID string) (rawResponse, error) {
	return a.raw.do(ctx, a.root, http.MethodDelete, "/"+bucket+"/"+key, map[string]string{"versionId": versionID}, nil, nil)
}

func sanitizeBody(body []byte) string {
	trimmed := strings.TrimSpace(string(body))
	if len(trimmed) > 200 {
		trimmed = trimmed[:200] + "..."
	}
	return trimmed
}
