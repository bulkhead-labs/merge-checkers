package s3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// PutOptions controls optional headers on object and multipart creation.
type PutOptions struct {
	IfNoneMatch string
	ContentType string
	Metadata    map[string]string
}

// ObjectResult is returned by PutObject and CompleteMultipartUpload.
type ObjectResult struct {
	ETag      string
	VersionID string
}

// Object is a streaming GetObject response. Callers must close Body. Reading
// more than maxBytes fails with a typed *Error.
type Object struct {
	Body         io.ReadCloser
	Size         int64
	ETag         string
	VersionID    string
	LastModified time.Time
	Metadata     map[string]string
}

// ObjectInfo is returned by HeadObject.
type ObjectInfo struct {
	Size         int64
	ETag         string
	VersionID    string
	LastModified time.Time
	Metadata     map[string]string
}

func metadataHeaders(metadata map[string]string) map[string]string {
	if len(metadata) == 0 {
		return nil
	}
	headers := make(map[string]string, len(metadata))
	for key, value := range metadata {
		headers["x-amz-meta-"+strings.ToLower(key)] = value
	}
	return headers
}

func requestHeaders(contentType, ifNoneMatch string, metadata map[string]string) map[string]string {
	headers := metadataHeaders(metadata)
	if contentType != "" {
		if headers == nil {
			headers = make(map[string]string)
		}
		headers["Content-Type"] = contentType
	}
	if ifNoneMatch != "" {
		if headers == nil {
			headers = make(map[string]string)
		}
		headers["If-None-Match"] = ifNoneMatch
	}
	return headers
}

func cleanHeaderValue(value string, max int) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > max {
		return ""
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x20 || c > 0x7e || c == 0x7f {
			return ""
		}
	}
	return value
}

func parseHTTPTime(op, value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}
	t, err := http.ParseTime(value)
	if err != nil {
		return time.Time{}, protocolError(op, "invalid Last-Modified header")
	}
	return t.UTC(), nil
}

func extractMetadata(op string, header http.Header) (map[string]string, error) {
	var out map[string]string
	total := 0
	count := 0
	for name, values := range header {
		lower := strings.ToLower(name)
		if !strings.HasPrefix(lower, "x-amz-meta-") {
			continue
		}
		key := lower[len("x-amz-meta-"):]
		if key == "" || len(key) > 128 || len(values) != 1 {
			return nil, protocolError(op, "invalid metadata header")
		}
		value := values[0]
		if len(value) > 1024 {
			return nil, protocolError(op, "metadata header too large")
		}
		for i := 0; i < len(value); i++ {
			c := value[i]
			if c < 0x20 || c > 0x7e || c == 0x7f {
				return nil, protocolError(op, "invalid metadata header")
			}
		}
		count++
		total += len(key) + len(value)
		if count > 64 || total > 8192 {
			return nil, protocolError(op, "too many metadata headers")
		}
		if out == nil {
			out = make(map[string]string, len(header))
		}
		out[key] = value
	}
	return out, nil
}

// PutObject uploads one object with a known size and SHA-256. If
// opts.IfNoneMatch is "*", S3's conditional write refuses an existing key
// with 412 (or 409) without overwriting its bytes.
func (c *Client) PutObject(ctx context.Context, key string, p Payload, opts PutOptions) (ObjectResult, error) {
	const op = "PutObject"
	var res ObjectResult
	vb := newVerifyingBody(op, p)
	defer func() { _ = vb.Close() }()
	if err := validateKeyArgument(op, key, c.prefix); err != nil {
		return res, err
	}
	if err := validateIfNoneMatch(opts.IfNoneMatch); err != nil {
		return res, &Error{Op: op, Kind: KindInput, Message: "If-None-Match only supports *"}
	}
	if err := validateContentType(opts.ContentType); err != nil {
		return res, &Error{Op: op, Kind: KindInput, Message: "content type is invalid"}
	}
	if err := validateMetadata(opts.Metadata); err != nil {
		return res, &Error{Op: op, Kind: KindInput, Message: "metadata is invalid"}
	}
	if err := validatePayload(op, p); err != nil {
		return res, err
	}
	var body io.Reader
	if p.Size > 0 {
		body = vb
	}
	req, err := c.newRequest(ctx, op, http.MethodPut, key, false, nil,
		requestHeaders(opts.ContentType, opts.IfNoneMatch, opts.Metadata),
		body, p.Size, p.SHA256)
	if err != nil {
		return res, err
	}
	resp, cancel, err := c.do(op, req)
	if err != nil {
		return res, err
	}
	if resp.StatusCode != http.StatusOK {
		return res, c.readErrorBody(op, resp, cancel)
	}
	if _, err := c.readControlBody(op, resp, cancel); err != nil {
		return res, err
	}
	res.ETag = cleanHeaderValue(resp.Header.Get("ETag"), 512)
	res.VersionID = cleanHeaderValue(resp.Header.Get("X-Amz-Version-Id"), 1024)
	return res, nil
}

// GetObject starts a streaming GET. The response body is bounded by maxBytes
// (and a hard client cap); exceeding either fails with a typed *Error.
func (c *Client) GetObject(ctx context.Context, key string, maxBytes int64) (*Object, error) {
	const op = "GetObject"
	if err := validateKeyArgument(op, key, c.prefix); err != nil {
		return nil, err
	}
	if maxBytes <= 0 || maxBytes > MaxGetBytes {
		return nil, inputError(op, "max bytes is out of bounds")
	}
	req, err := c.newRequest(ctx, op, http.MethodGet, key, false, nil, nil, nil, 0, emptyPayloadHash())
	if err != nil {
		return nil, err
	}
	resp, cancel, err := c.do(op, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, c.readErrorBody(op, resp, cancel)
	}
	if resp.ContentLength > maxBytes || resp.ContentLength > MaxGetBytes {
		_ = resp.Body.Close()
		cancel()
		return nil, &Error{Op: op, Kind: KindTooLarge, Status: resp.StatusCode, Retryable: false, Message: "object exceeds max bytes"}
	}
	lastModified, err := parseHTTPTime(op, resp.Header.Get("Last-Modified"))
	if err != nil {
		_ = resp.Body.Close()
		cancel()
		return nil, err
	}
	metadata, err := extractMetadata(op, resp.Header)
	if err != nil {
		_ = resp.Body.Close()
		cancel()
		return nil, err
	}
	obj := &Object{
		Body:         newObjectBody(op, resp.Body, resp.Request.Context(), cancel, maxBytes),
		Size:         resp.ContentLength,
		ETag:         cleanHeaderValue(resp.Header.Get("ETag"), 512),
		VersionID:    cleanHeaderValue(resp.Header.Get("X-Amz-Version-Id"), 1024),
		LastModified: lastModified,
		Metadata:     metadata,
	}
	return obj, nil
}

// HeadObject returns object metadata without reading the body.
func (c *Client) HeadObject(ctx context.Context, key string) (ObjectInfo, error) {
	const op = "HeadObject"
	var info ObjectInfo
	if err := validateKeyArgument(op, key, c.prefix); err != nil {
		return info, err
	}
	req, err := c.newRequest(ctx, op, http.MethodHead, key, false, nil, nil, nil, 0, emptyPayloadHash())
	if err != nil {
		return info, err
	}
	resp, cancel, err := c.do(op, req)
	if err != nil {
		return info, err
	}
	if resp.StatusCode != http.StatusOK {
		return info, c.readErrorBody(op, resp, cancel)
	}
	defer cancel()
	_ = resp.Body.Close()
	size := resp.ContentLength
	if raw := resp.Header.Get("Content-Length"); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed >= 0 {
			size = parsed
		}
	}
	lastModified, err := parseHTTPTime(op, resp.Header.Get("Last-Modified"))
	if err != nil {
		return info, err
	}
	metadata, err := extractMetadata(op, resp.Header)
	if err != nil {
		return info, err
	}
	info = ObjectInfo{
		Size:         size,
		ETag:         cleanHeaderValue(resp.Header.Get("ETag"), 512),
		VersionID:    cleanHeaderValue(resp.Header.Get("X-Amz-Version-Id"), 1024),
		LastModified: lastModified,
		Metadata:     metadata,
	}
	return info, nil
}

type objectBody struct {
	op        string
	rc        io.ReadCloser
	reqCtx    context.Context
	cancel    context.CancelFunc
	remaining int64
	closed    bool
}

func newObjectBody(op string, rc io.ReadCloser, reqCtx context.Context, cancel context.CancelFunc, maxBytes int64) *objectBody {
	return &objectBody{op: op, rc: rc, reqCtx: reqCtx, cancel: cancel, remaining: maxBytes}
}

func (b *objectBody) Read(p []byte) (int, error) {
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	if b.remaining < 0 {
		return 0, &Error{Op: b.op, Kind: KindTooLarge, Retryable: false, Message: "object exceeds max bytes"}
	}
	if len(p) == 0 {
		return 0, nil
	}
	if int64(len(p)) > b.remaining+1 {
		p = p[:b.remaining+1]
	}
	n, err := b.rc.Read(p)
	if int64(n) > b.remaining {
		b.remaining = -1
		_ = b.rc.Close()
		b.closed = true
		b.cancel()
		return 0, &Error{Op: b.op, Kind: KindTooLarge, Retryable: false, Message: "object exceeds max bytes"}
	}
	b.remaining -= int64(n)
	if err != nil {
		if errors.Is(err, io.EOF) {
			b.cancel()
			return n, err
		}
		ce := classifyBodyReadError(b.op, http.StatusOK, b.reqCtx, err)
		_ = b.rc.Close()
		b.closed = true
		b.cancel()
		if n > 0 {
			n = 0
		}
		return n, ce
	}
	return n, nil
}

func (b *objectBody) Close() error {
	if b.closed {
		return nil
	}
	b.closed = true
	err := b.rc.Close()
	b.cancel()
	return err
}
