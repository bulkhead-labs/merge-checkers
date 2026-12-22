package s3

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ErrorKind classifies a sanitized client error without exposing response
// bodies, provider messages or credentials.
type ErrorKind string

const (
	KindConfig    ErrorKind = "config"
	KindInput     ErrorKind = "input"
	KindTransport ErrorKind = "transport"
	KindProtocol  ErrorKind = "protocol"
	KindHTTP      ErrorKind = "http"
	KindRedirect  ErrorKind = "redirect"
	KindTooLarge  ErrorKind = "too_large"
)

// MaxRetryAfter bounds the Retry-After hint carried on an Error.
const MaxRetryAfter = 5 * time.Minute

// Error is the sanitized error returned by every client operation. It carries
// the operation name, classification, HTTP status (when a response was
// received), the S3 error code (or a safe client code), request ID, retry
// hint and retryable flag. It never carries the Authorization header,
// credential material, session token, request body, raw response body or
// provider-supplied message text.
type Error struct {
	Op         string
	Kind       ErrorKind
	Status     int
	Code       string
	RequestID  string
	Retryable  bool
	Timeout    bool
	RetryAfter time.Duration
	Message    string
}

func (e *Error) Error() string {
	if e == nil {
		return "s3: <nil>"
	}
	var b strings.Builder
	b.WriteString("s3")
	if e.Op != "" {
		b.WriteString(" ")
		b.WriteString(e.Op)
	}
	b.WriteString(": ")
	msg := e.Message
	if msg == "" {
		msg = "request failed"
	}
	b.WriteString(msg)
	var details []string
	if e.Kind != "" {
		details = append(details, "kind="+string(e.Kind))
	}
	if e.Status != 0 {
		details = append(details, "status="+strconv.Itoa(e.Status))
	}
	if e.Code != "" {
		details = append(details, "code="+e.Code)
	}
	if e.RequestID != "" {
		details = append(details, "request_id="+e.RequestID)
	}
	if e.Retryable {
		details = append(details, "retryable=true")
	}
	if e.RetryAfter > 0 {
		details = append(details, "retry_after="+e.RetryAfter.String())
	}
	if len(details) > 0 {
		b.WriteString(" (")
		b.WriteString(strings.Join(details, ", "))
		b.WriteString(")")
	}
	return b.String()
}

// IsConditional reports whether the error is a conditional-write refusal
// (412 PreconditionFailed or 409 ConditionalRequestConflict).
func (e *Error) IsConditional() bool {
	if e == nil {
		return false
	}
	return e.Status == http.StatusPreconditionFailed ||
		e.Status == http.StatusConflict ||
		e.Code == "PreconditionFailed" ||
		e.Code == "ConditionalRequestConflict"
}

// IsNotFound reports whether the error is a missing object or upload
// (NoSuchKey, NoSuchUpload or a 404 response).
func (e *Error) IsNotFound() bool {
	if e == nil {
		return false
	}
	return e.Status == http.StatusNotFound ||
		e.Code == "NoSuchKey" ||
		e.Code == "NoSuchUpload" ||
		e.Code == "NoSuchBucket"
}

// IsRetryable reports whether the caller may retry the failed operation.
// The client itself never retries.
func (e *Error) IsRetryable() bool {
	return e != nil && e.Retryable
}

func newError(op string, kind ErrorKind, msg string) *Error {
	return &Error{Op: op, Kind: kind, Message: msg}
}

func sanitizeToken(value string, max int) string {
	if value == "" || len(value) > max {
		return ""
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':' {
			continue
		}
		return ""
	}
	return value
}

func sanitizeCode(code string) string {
	code = strings.TrimSpace(code)
	if code == "" || len(code) > 128 {
		return ""
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return ""
	}
	return code
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds <= 0 {
			return 0
		}
		if seconds > int64(MaxRetryAfter/time.Second) {
			return MaxRetryAfter
		}
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil {
		if now.IsZero() {
			now = time.Now()
		}
		d := when.Sub(now)
		if d <= 0 {
			return 0
		}
		if d > MaxRetryAfter {
			return MaxRetryAfter
		}
		return d
	}
	return 0
}

func retryableFor(status int, code string) bool {
	switch status {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	}
	switch code {
	case "SlowDown", "Throttling", "RequestTimeout", "InternalError", "ServiceUnavailable":
		return true
	}
	return false
}

func fallbackNotFoundCode(op string) string {
	switch op {
	case "UploadPart", "CompleteMultipartUpload", "AbortMultipartUpload", "ListParts", "CreateMultipartUpload":
		return "NoSuchUpload"
	case "GetObject", "HeadObject":
		return "NoSuchKey"
	case "ListObjectsV2", "ListMultipartUploads", "GetBucketVersioning", "GetBucketObjectLockConfiguration":
		return "NoSuchBucket"
	default:
		return ""
	}
}

// errorFromResponse builds a sanitized *Error from an S3 error response.
func errorFromResponse(op string, status int, header http.Header, body []byte, now time.Time) *Error {
	code, requestID := parseS3ErrorXML(body)
	if code == "" {
		code = fallbackNotFoundCode(op)
		if op == "CompleteMultipartUpload" && status == http.StatusOK {
			code = "InternalError"
		}
	}
	if requestID == "" {
		requestID = sanitizeToken(header.Get("X-Amz-Request-Id"), 256)
	}
	retryAfter := parseRetryAfter(header.Get("Retry-After"), now)
	return &Error{
		Op:         op,
		Kind:       KindHTTP,
		Status:     status,
		Code:       code,
		RequestID:  requestID,
		Retryable:  retryableFor(status, code),
		RetryAfter: retryAfter,
		Message:    "S3 request failed",
	}
}

func configError(msg string) error {
	return &Error{Kind: KindConfig, Message: msg}
}

func inputError(op, msg string) error {
	return &Error{Op: op, Kind: KindInput, Message: msg}
}

func protocolError(op, msg string) error {
	return &Error{Op: op, Kind: KindProtocol, Message: msg}
}

func tooLargeError(op, msg string) error {
	return &Error{Op: op, Kind: KindTooLarge, Message: msg}
}
