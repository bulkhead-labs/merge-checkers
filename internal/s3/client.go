package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultTimeout is the per-request timeout when Config.Timeout is zero.
	DefaultTimeout = 2 * time.Minute
	// MaxTimeout is the hard per-request timeout ceiling.
	MaxTimeout = 10 * time.Minute
)

// Config configures a Client. There is no default endpoint and no
// environment-derived configuration or credentials.
type Config struct {
	Endpoint    string
	Region      string
	Bucket      string
	Prefix      string
	PathStyle   bool
	Credentials CredentialsSource
	RootCAs     *x509.CertPool
	Timeout     time.Duration
}

// Client is a minimal S3 client with one signed attempt per operation.
type Client struct {
	endpoint  endpointInfo
	region    string
	bucket    string
	prefix    string
	pathStyle bool
	timeout   time.Duration
	http      *http.Client
	transport *http.Transport
	now       func() time.Time

	mu       sync.Mutex
	creds    Credentials
	closed   bool
	lookupIP func(context.Context, string) ([]net.IPAddr, error)
}

// New validates cfg, obtains credentials from cfg.Credentials (clearing the
// returned copy immediately), and builds a client with a safe transport.
func New(cfg Config) (*Client, error) {
	endpoint, err := validateEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	if err := validateRegion(cfg.Region); err != nil {
		return nil, configError("region is invalid")
	}
	if err := validateBucket(cfg.Bucket, cfg.PathStyle, endpoint); err != nil {
		return nil, err
	}
	if err := validateConfiguredPrefix(cfg.Prefix); err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 || timeout > MaxTimeout {
		return nil, configError("timeout must be between 0 and 10 minutes")
	}
	if cfg.Credentials == nil {
		return nil, configError("credentials source is required")
	}
	creds, err := cfg.Credentials.Credentials()
	if err != nil {
		creds.Clear()
		return nil, configError("credentials are unavailable")
	}
	if err := creds.validate(); err != nil {
		creds.Clear()
		return nil, configError("credentials are invalid")
	}
	owned := creds.copy()
	creds.Clear()

	c := &Client{
		endpoint:  endpoint,
		region:    cfg.Region,
		bucket:    cfg.Bucket,
		prefix:    cfg.Prefix,
		pathStyle: cfg.PathStyle,
		timeout:   timeout,
		now:       time.Now,
		creds:     owned,
	}
	lookup := func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if c.lookupIP != nil {
			return c.lookupIP(ctx, host)
		}
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
	c.http, c.transport = newHTTPClient(endpoint, cfg.Bucket, cfg.PathStyle, cfg.RootCAs, lookup)
	return c, nil
}

// Close zeroes the client's credential copy and closes idle connections. It
// is safe to call more than once and additional requests fail afterwards.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.creds.Clear()
	c.mu.Unlock()
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	return nil
}

// Payload is an upload body with a known size and SHA-256 of the exact bytes.
type Payload struct {
	Body   io.Reader
	Size   int64
	SHA256 [32]byte
}

// BytesPayload builds a Payload for a bounded in-memory buffer.
func BytesPayload(data []byte) Payload {
	return Payload{
		Body:   bytes.NewReader(data),
		Size:   int64(len(data)),
		SHA256: sha256.Sum256(data),
	}
}

func validatePayload(op string, p Payload) error {
	if p.Size < 0 || p.Size > MaxPutBytes {
		return inputError(op, "payload size is out of bounds")
	}
	if p.SHA256 == ([32]byte{}) {
		return inputError(op, "payload SHA-256 is required")
	}
	if p.Size == 0 {
		if p.SHA256 != sha256.Sum256(nil) {
			return inputError(op, "payload SHA-256 does not match size")
		}
		if p.Body != nil {
			var probe [1]byte
			n, err := p.Body.Read(probe[:])
			if n > 0 {
				return inputError(op, "payload is larger than declared size")
			}
			if err != nil && err != io.EOF {
				return inputError(op, "payload read failed")
			}
		}
		return nil
	}
	if p.Body == nil {
		return inputError(op, "payload body is required")
	}
	return nil
}

type verifyingBody struct {
	op        string
	r         io.Reader
	closer    io.Closer
	size      int64
	read      int64 // bytes consumed from r and hashed
	hash      hash.Hash
	expected  [32]byte
	pending   byte // withheld final payload byte, released only after verification
	haveLast  bool
	checked   bool
	done      bool
	failed    error
	closeOnce sync.Once
	closeErr  error
}

func newVerifyingBody(op string, p Payload) *verifyingBody {
	v := &verifyingBody{
		op:       op,
		r:        p.Body,
		size:     p.Size,
		hash:     sha256.New(),
		expected: p.SHA256,
	}
	if c, ok := p.Body.(io.Closer); ok {
		v.closer = c
	}
	return v
}

func (v *verifyingBody) fail(err error) error {
	if v.failed == nil {
		v.failed = err
	}
	return v.failed
}

func (v *verifyingBody) Read(p []byte) (int, error) {
	if v.failed != nil {
		return 0, v.failed
	}
	if v.done {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	if v.size == 0 {
		if !bytes.Equal(v.hash.Sum(nil), v.expected[:]) {
			return 0, v.fail(inputError(v.op, "payload SHA-256 does not match"))
		}
		v.done = true
		return 0, io.EOF
	}
	// Stream payload bytes but always withhold the final declared byte until
	// the trailing-data check and SHA-256 comparison succeed. An invalid
	// payload therefore never satisfies the declared Content-Length on the
	// wire, so the server cannot store bytes while the client reports an input
	// error.
	if !v.haveLast {
		limit := v.size - 1 - v.read
		if limit > 0 {
			if int64(len(p)) > limit {
				p = p[:limit]
			}
			n, err := v.r.Read(p)
			if n > 0 {
				v.read += int64(n)
				_, _ = v.hash.Write(p[:n])
			}
			if err != nil && err != io.EOF {
				return n, v.fail(inputError(v.op, "payload read failed"))
			}
			if n > 0 {
				if err == io.EOF {
					return n, v.fail(inputError(v.op, "payload is shorter than declared size"))
				}
				return n, nil
			}
			if err == io.EOF {
				return 0, v.fail(inputError(v.op, "payload is shorter than declared size"))
			}
			return 0, v.fail(inputError(v.op, "payload read made no progress"))
		}
		if v.read != v.size-1 {
			return 0, v.fail(inputError(v.op, "payload is shorter than declared size"))
		}
		var one [1]byte
		n, err := v.r.Read(one[:])
		if n > 0 {
			if err != nil && err != io.EOF {
				return 0, v.fail(inputError(v.op, "payload read failed"))
			}
			v.pending = one[0]
			v.haveLast = true
			v.read++
			_, _ = v.hash.Write(one[:1])
		} else if err == io.EOF {
			return 0, v.fail(inputError(v.op, "payload is shorter than declared size"))
		} else if err != nil {
			return 0, v.fail(inputError(v.op, "payload read failed"))
		} else {
			return 0, v.fail(inputError(v.op, "payload read made no progress"))
		}
	}
	if !v.checked {
		// Ensure no byte follows the declared payload size.
		var extra [1]byte
		en, eerr := v.r.Read(extra[:])
		if en > 0 {
			return 0, v.fail(inputError(v.op, "payload is larger than declared size"))
		}
		if eerr != nil && eerr != io.EOF {
			return 0, v.fail(inputError(v.op, "payload read failed"))
		}
		if eerr == nil {
			return 0, v.fail(inputError(v.op, "payload read made no progress"))
		}
		if !bytes.Equal(v.hash.Sum(nil), v.expected[:]) {
			return 0, v.fail(inputError(v.op, "payload SHA-256 does not match"))
		}
		v.checked = true
	}
	// Verification succeeded; release the withheld final byte.
	p[0] = v.pending
	v.done = true
	return 1, nil
}

func (v *verifyingBody) Close() error {
	v.closeOnce.Do(func() {
		if v.closer != nil {
			v.closeErr = v.closer.Close()
		}
	})
	return v.closeErr
}

func (c *Client) signRequest(req *http.Request, payloadHash [32]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return configError("client is closed")
	}
	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	creds := signCredentials{
		accessKeyID:  c.creds.accessKeyID.bytes(),
		secretKey:    c.creds.secretKey.bytes(),
		sessionToken: c.creds.sessionToken.bytes(),
	}
	return signRequest(req, hex.EncodeToString(payloadHash[:]), creds, c.region, now)
}

// newRequest builds a request for an object key (key != "") or a bucket
// operation (key == "", bucketOp true), sets headers and signs it.
func (c *Client) newRequest(ctx context.Context, op, method, key string, bucketOp bool, query []queryPair, headers map[string]string, body io.Reader, size int64, payloadHash [32]byte) (*http.Request, error) {
	var hostHeader, decodedPath, encodedPath string
	if bucketOp {
		if c.pathStyle {
			hostHeader = c.endpoint.urlHost
			decodedPath = "/" + c.bucket
			encodedPath = "/" + awsURIEncode(c.bucket, false)
		} else {
			hostHeader = c.bucket + "." + c.endpoint.urlHost
			decodedPath = "/"
			encodedPath = "/"
		}
	} else {
		if c.pathStyle {
			hostHeader = c.endpoint.urlHost
			decodedPath = "/" + c.bucket + "/" + key
			encodedPath = "/" + awsURIEncode(c.bucket, false) + "/" + awsURIEncode(key, false)
		} else {
			hostHeader = c.bucket + "." + c.endpoint.urlHost
			decodedPath = "/" + key
			encodedPath = "/" + awsURIEncode(key, false)
		}
	}
	u := &url.URL{
		Scheme:   c.endpoint.scheme,
		Host:     hostHeader,
		Path:     decodedPath,
		RawPath:  encodedPath,
		RawQuery: canonicalQueryFromPairs(query),
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint.scheme+"://"+hostHeader+"/", nil)
	if err != nil {
		return nil, inputError(op, "request could not be built")
	}
	req.URL = u
	req.Host = hostHeader
	if body != nil {
		if closer, ok := body.(io.Closer); ok {
			req.Body = &requestBody{Reader: body, Closer: closer}
		} else {
			req.Body = io.NopCloser(body)
		}
		req.ContentLength = size
	} else if size == 0 && (method == http.MethodPut || method == http.MethodPost) {
		req.Body = http.NoBody
		req.ContentLength = 0
	}
	req.Header.Set("Accept-Encoding", "identity")
	for name, value := range headers {
		if strings.EqualFold(name, "Host") {
			continue
		}
		req.Header.Set(name, value)
	}
	if err := c.signRequest(req, payloadHash); err != nil {
		return nil, err
	}
	return req, nil
}

func classifyTransportError(op string, parent context.Context, err error) *Error {
	if errors.Is(err, errEgressRefused) {
		return &Error{Op: op, Kind: KindTransport, Retryable: false, Message: "endpoint address refused"}
	}
	var inner *Error
	if errors.As(err, &inner) {
		cp := *inner
		if cp.Op == "" || cp.Op == "upload" {
			cp.Op = op
		}
		return &cp
	}
	if parent != nil && parent.Err() != nil {
		if errors.Is(parent.Err(), context.DeadlineExceeded) {
			return &Error{Op: op, Kind: KindTransport, Retryable: true, Timeout: true, Message: "request timed out"}
		}
		return &Error{Op: op, Kind: KindTransport, Retryable: false, Message: "request canceled"}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &Error{Op: op, Kind: KindTransport, Retryable: true, Timeout: true, Message: "request timed out"}
	}
	if errors.Is(err, context.Canceled) {
		return &Error{Op: op, Kind: KindTransport, Retryable: false, Message: "request canceled"}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &Error{Op: op, Kind: KindTransport, Retryable: true, Timeout: true, Message: "request timed out"}
	}
	return &Error{Op: op, Kind: KindTransport, Retryable: true, Message: "request failed"}
}

func (c *Client) do(op string, req *http.Request) (*http.Response, context.CancelFunc, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, nil, configError("client is closed")
	}
	parent := req.Context()
	if c.timeout > 0 {
		var cancel context.CancelFunc
		reqCtx, cancelTimeout := context.WithTimeout(parent, c.timeout)
		req = req.WithContext(reqCtx)
		cancel = func() {
			cancelTimeout()
		}
		resp, err := c.http.Do(req)
		if err != nil {
			cancel()
			return nil, nil, classifyTransportError(op, parent, err)
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			_ = resp.Body.Close()
			cancel()
			return nil, nil, &Error{Op: op, Kind: KindRedirect, Status: resp.StatusCode, Retryable: false, Message: "redirects are not allowed"}
		}
		if !identityContentEncoding(resp.Header) {
			_ = resp.Body.Close()
			cancel()
			return nil, nil, &Error{Op: op, Kind: KindProtocol, Status: resp.StatusCode, Retryable: false, Message: "unsupported content encoding"}
		}
		return resp, cancel, nil
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, classifyTransportError(op, parent, err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		return nil, nil, &Error{Op: op, Kind: KindRedirect, Status: resp.StatusCode, Retryable: false, Message: "redirects are not allowed"}
	}
	if !identityContentEncoding(resp.Header) {
		_ = resp.Body.Close()
		return nil, nil, &Error{Op: op, Kind: KindProtocol, Status: resp.StatusCode, Retryable: false, Message: "unsupported content encoding"}
	}
	return resp, func() {}, nil
}

func identityContentEncoding(header http.Header) bool {
	values := header.Values("Content-Encoding")
	for _, value := range values {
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

type requestBody struct {
	io.Reader
	io.Closer
}

func readLimitedBytes(op string, r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return data, err
	}
	if int64(len(data)) > limit {
		return data[:limit], tooLargeError(op, "response body too large")
	}
	return data, nil
}

func classifyBodyReadError(op string, status int, reqCtx context.Context, err error) *Error {
	if errors.Is(err, context.DeadlineExceeded) || (reqCtx != nil && errors.Is(reqCtx.Err(), context.DeadlineExceeded)) {
		return &Error{Op: op, Kind: KindTransport, Status: status, Retryable: true, Timeout: true, Message: "response body timed out"}
	}
	if errors.Is(err, context.Canceled) || (reqCtx != nil && errors.Is(reqCtx.Err(), context.Canceled)) {
		return &Error{Op: op, Kind: KindTransport, Status: status, Retryable: false, Message: "request canceled"}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &Error{Op: op, Kind: KindTransport, Status: status, Retryable: true, Timeout: true, Message: "response body timed out"}
	}
	return &Error{Op: op, Kind: KindTransport, Status: status, Retryable: true, Message: "response body read failed"}
}

func (c *Client) readControlBody(op string, resp *http.Response, cancel context.CancelFunc) ([]byte, error) {
	defer cancel()
	defer resp.Body.Close()
	if resp.ContentLength > MaxControlBytes {
		return nil, &Error{Op: op, Kind: KindTooLarge, Status: resp.StatusCode, Retryable: false, Message: "response body too large"}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxControlBytes+1))
	if err != nil {
		return nil, classifyBodyReadError(op, resp.StatusCode, resp.Request.Context(), err)
	}
	if len(data) > MaxControlBytes {
		return nil, &Error{Op: op, Kind: KindTooLarge, Status: resp.StatusCode, Retryable: false, Message: "response body too large"}
	}
	return data, nil
}

func (c *Client) readErrorBody(op string, resp *http.Response, cancel context.CancelFunc) error {
	defer cancel()
	defer resp.Body.Close()
	body, _ := readLimitedBytes(op, resp.Body, MaxErrorBytes)
	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	return errorFromResponse(op, resp.StatusCode, resp.Header, body, now)
}
