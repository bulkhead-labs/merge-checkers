package models

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxResponseBytes is the hard response body cap (1 MiB) enforced before
	// parsing any provider response.
	MaxResponseBytes = 1 << 20
	// MaxPromptBytes is the seam-level cap on system + user prompt content.
	// M3 policy MaxInputBytes is at most 4 MiB.
	MaxPromptBytes = 4 << 20
	// MaxRequestBytes bounds the serialized JSON request body before it is
	// sent, including JSON escaping overhead.
	MaxRequestBytes = 8 << 20
	// MaxSchemaBytes bounds a tier-1 JSON schema supplied by the caller.
	MaxSchemaBytes = 256 << 10

	maxBaseURLBytes = 2048
	maxModelIDBytes = 128

	defaultRetryBaseDelay = 250 * time.Millisecond
	defaultRetryMaxDelay  = 2 * time.Second
	maxRetryMaxDelay      = 5 * time.Second
)

var (
	errResponseTooLarge   = errors.New("models: response too large")
	errRedirectNotAllowed = errors.New("models: redirect not allowed")
	errRequestTooLarge    = errors.New("models: request too large")
	errBaseURLMismatch    = errors.New("models: request URL differs from base_url")
)

// AdapterOptions configures the M3 adapters. The zero value enables one
// infrastructure retry with bounded backoff (250ms base, 2s cap). Probe sets
// DisableRetry.
type AdapterOptions struct {
	DisableRetry   bool
	RetryBaseDelay time.Duration
	RetryMaxDelay  time.Duration
	// Sleep is a test hook; nil uses a context-aware timer.
	Sleep func(context.Context, time.Duration) error
}

func (o AdapterOptions) normalized() AdapterOptions {
	if o.RetryBaseDelay <= 0 {
		o.RetryBaseDelay = defaultRetryBaseDelay
	}
	if o.RetryMaxDelay <= 0 {
		o.RetryMaxDelay = defaultRetryMaxDelay
	}
	if o.RetryMaxDelay > maxRetryMaxDelay {
		o.RetryMaxDelay = maxRetryMaxDelay
	}
	if o.RetryBaseDelay > o.RetryMaxDelay {
		o.RetryBaseDelay = o.RetryMaxDelay
	}
	return o
}

func (o AdapterOptions) maxInfraRetries() int {
	if o.DisableRetry {
		return 0
	}
	return 1
}

func (o AdapterOptions) retryDelay(retryIndex int) time.Duration {
	d := o.RetryBaseDelay
	for i := 0; i < retryIndex; i++ {
		if d >= o.RetryMaxDelay/2 {
			return o.RetryMaxDelay
		}
		d *= 2
	}
	if d > o.RetryMaxDelay {
		d = o.RetryMaxDelay
	}
	if d < 0 {
		return 0
	}
	return d
}

func sleepContext(ctx context.Context, d time.Duration, hook func(context.Context, time.Duration) error) error {
	if d <= 0 {
		return nil
	}
	if hook != nil {
		return hook(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ValidateBaseURL enforces the endpoint rules for model providers: HTTPS
// only, with plain HTTP allowed only for localhost or a loopback IP literal.
// Userinfo, query strings, fragments, whitespace, control characters, empty
// hosts and link-local/metadata/unspecified literal hosts are refused.
func ValidateBaseURL(raw string) error {
	if raw == "" || len(raw) > maxBaseURLBytes {
		return fmt.Errorf("base_url is empty or too long")
	}
	if !utf8.ValidString(raw) {
		return fmt.Errorf("base_url is not valid UTF-8")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return fmt.Errorf("base_url contains whitespace or a control character")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("base_url is not a valid absolute URL")
	}
	if u.User != nil {
		return fmt.Errorf("base_url must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("base_url must not contain a query or fragment")
	}
	if u.Opaque != "" {
		return fmt.Errorf("base_url is not a valid absolute URL")
	}
	if err := validateHost(u.Hostname()); err != nil {
		return err
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("base_url must use https (plain http is allowed only for localhost or loopback)")
		}
	default:
		return fmt.Errorf("base_url scheme must be https")
	}
	if u.Path != "" && !strings.HasPrefix(u.Path, "/") {
		return fmt.Errorf("base_url path is invalid")
	}
	if !utf8.ValidString(u.Path) {
		return fmt.Errorf("base_url path is not valid UTF-8")
	}
	for _, r := range u.Path {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return fmt.Errorf("base_url path contains whitespace or a control character")
		}
	}
	if strings.Contains(u.Path, "\\") || strings.Contains(u.EscapedPath(), "%2f") || strings.Contains(u.EscapedPath(), "%2F") {
		return fmt.Errorf("base_url path is invalid")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("base_url path is invalid")
		}
	}
	return nil
}

// isASCII reports whether s contains only ASCII bytes. Host canonicalization
// for URL validation, binding matching and origin checks refuses non-ASCII
// hosts: Go's HTTP stack applies IDNA mapping to them (for example U+0130
// lowers to "i" with strings.ToLower but maps to "i" plus a combining dot
// under IDNA), so the binding check and the dialer could otherwise disagree.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// asciiLower lowercases ASCII letters only. Callers must ensure s is ASCII.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func validateHost(host string) error {
	if host == "" {
		return fmt.Errorf("base_url host is empty")
	}
	if !isASCII(host) {
		return fmt.Errorf("base_url host must be ASCII")
	}
	if strings.Contains(host, "%") {
		return fmt.Errorf("base_url host must not contain a zone")
	}
	lower := asciiLower(host)
	canonical := strings.TrimRight(lower, ".")
	if canonical == "" {
		return fmt.Errorf("base_url host is invalid")
	}
	switch canonical {
	case "metadata.google.internal", "metadata.goog", "metadata":
		return fmt.Errorf("base_url host is a metadata endpoint")
	}
	if strings.ContainsAny(host, "[]") {
		return fmt.Errorf("base_url host is invalid")
	}
	ip := net.ParseIP(canonical)
	if ip == nil {
		return nil
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4.IsLinkLocalUnicast() || ip4.Equal(net.IPv4zero) || ip4.Equal(net.IPv4bcast) || ip4.IsMulticast() {
			return fmt.Errorf("base_url host must not be link-local, metadata, unspecified or multicast")
		}
		return nil
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("base_url host must not be link-local, metadata, unspecified or multicast")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ValidateModelID checks a provider model identifier: 1..128 bytes, starting
// with an ASCII letter or digit, then letters/digits/`.`/`_`/`:`/`-` and `/`
// only as a non-empty segment separator (no leading/trailing `/` or `//`).
func ValidateModelID(id string) error {
	if len(id) == 0 || len(id) > maxModelIDBytes {
		return fmt.Errorf("model id is empty or too long")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !alnum {
				return fmt.Errorf("model id must start with a letter or digit")
			}
			continue
		}
		if alnum || c == '.' || c == '_' || c == ':' || c == '-' {
			continue
		}
		if c == '/' {
			if i == len(id)-1 || id[i+1] == '/' {
				return fmt.Errorf("model id contains an empty segment")
			}
			continue
		}
		return fmt.Errorf("model id contains an invalid character")
	}
	return nil
}

func validateSchema(req Request) (map[string]any, error) {
	if len(req.JSONSchema) == 0 {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	if len(req.JSONSchema) > MaxSchemaBytes || !utf8.Valid(req.JSONSchema) {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	trimmed := strings.TrimSpace(string(req.JSONSchema))
	if !strings.HasPrefix(trimmed, "{") || !json.Valid(req.JSONSchema) {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	var schema map[string]any
	if err := json.Unmarshal(req.JSONSchema, &schema); err != nil || schema == nil {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	return schema, nil
}

func validateSchemaName(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > 64 {
		return fmt.Errorf("schema name is too long")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return fmt.Errorf("schema name contains an invalid character")
	}
	return nil
}

func checkPromptContent(system, prompt string) error {
	if !utf8.ValidString(system) || !utf8.ValidString(prompt) {
		return &Error{Code: CodeInputInvalid}
	}
	if int64(len(system))+int64(len(prompt)) > MaxPromptBytes {
		return &Error{Code: CodeInputTooLarge}
	}
	return nil
}

func checkRequestBodySize(n int) error {
	if int64(n) > MaxRequestBytes {
		return &Error{Code: CodeInputTooLarge}
	}
	return nil
}

// validateOutgoingURL re-checks the final request URL right before sending.
func validateOutgoingURL(u *url.URL) error {
	if u == nil {
		return fmt.Errorf("request URL is missing")
	}
	if u.User != nil || u.Fragment != "" {
		return fmt.Errorf("request URL must not contain userinfo or a fragment")
	}
	if u.RawQuery != "" && u.RawQuery != "beta=true" {
		return fmt.Errorf("request URL has an unexpected query")
	}
	base := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	if err := ValidateBaseURL(base.String()); err != nil {
		return err
	}
	return nil
}

func newSafeHTTPTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

// urlOrigin is the exact scheme, canonical host and effective port of an
// adapter's base_url. Every outgoing request must match it.
type urlOrigin struct {
	scheme string
	host   string
	port   string
}

func parseURLOrigin(rawURL string) (urlOrigin, error) {
	if err := ValidateBaseURL(rawURL); err != nil {
		return urlOrigin{}, err
	}
	u, err := url.Parse(rawURL)
	if err != nil || u == nil || u.Scheme == "" || u.Host == "" {
		return urlOrigin{}, errors.New("base_url is invalid")
	}
	scheme := strings.ToLower(u.Scheme)
	host, ok := matchURLHost(u.Hostname())
	if !ok {
		return urlOrigin{}, errors.New("base_url host is invalid")
	}
	port, ok := urlPort(u, scheme)
	if !ok {
		return urlOrigin{}, errors.New("base_url port is invalid")
	}
	return urlOrigin{scheme: scheme, host: host, port: port}, nil
}

func (o urlOrigin) matches(u *url.URL) bool {
	if u == nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	host, ok := matchURLHost(u.Hostname())
	if !ok {
		return false
	}
	port, ok := urlPort(u, scheme)
	if !ok {
		return false
	}
	return o.scheme == scheme && o.host == host && o.port == port
}

// newSafeHTTPClient builds the shared safe HTTP client and pins it to the
// exact scheme, host and port of baseURL. Every request to any other origin
// is refused before any connection is opened.
func newSafeHTTPClient(baseURL string, rt http.RoundTripper) (*http.Client, error) {
	origin, err := parseURLOrigin(baseURL)
	if err != nil {
		return nil, err
	}
	if rt == nil {
		rt = newSafeHTTPTransport()
	}
	return &http.Client{
		Transport: &safeRoundTripper{rt: rt, origin: origin},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

type safeRoundTripper struct {
	rt     http.RoundTripper
	origin urlOrigin
}

func (t *safeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := validateOutgoingURL(req.URL); err != nil {
		return nil, fmt.Errorf("%w: %v", errRedirectNotAllowed, err)
	}
	if !t.origin.matches(req.URL) {
		return nil, errBaseURLMismatch
	}
	if req.Body != nil && req.ContentLength > MaxRequestBytes {
		return nil, errRequestTooLarge
	}
	resp, err := t.rt.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, errRedirectNotAllowed
	}
	if resp.ContentLength > MaxResponseBytes {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, errResponseTooLarge
	}
	if resp.Body != nil {
		resp.Body = &limitedBody{rc: resp.Body, remaining: MaxResponseBytes}
	}
	return resp, nil
}

type limitedBody struct {
	rc        io.ReadCloser
	remaining int64
	closed    bool
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	if b.remaining < 0 {
		return 0, errResponseTooLarge
	}
	if int64(len(p)) > b.remaining+1 {
		p = p[:b.remaining+1]
	}
	n, err := b.rc.Read(p)
	if int64(n) > b.remaining {
		b.remaining = -1
		_ = b.rc.Close()
		b.closed = true
		return 0, errResponseTooLarge
	}
	b.remaining -= int64(n)
	if err != nil && !errors.Is(err, io.EOF) {
		_ = b.rc.Close()
		b.closed = true
	}
	return n, err
}

func (b *limitedBody) Close() error {
	if b.closed {
		return nil
	}
	b.closed = true
	return b.rc.Close()
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// classifyTransportFailure maps a failed HTTP attempt to a stable error code
// and retry decision. parent is the caller context; a cancelled or expired
// caller context is never retried.
func classifyTransportFailure(parent context.Context, err error) (string, bool) {
	if parent != nil && parent.Err() != nil {
		if errors.Is(parent.Err(), context.DeadlineExceeded) {
			return CodeModelTimeout, false
		}
		return CodeCanceled, false
	}
	switch {
	case errors.Is(err, errResponseTooLarge):
		return CodeResponseTooLarge, false
	case errors.Is(err, errRequestTooLarge):
		return CodeInputTooLarge, false
	case errors.Is(err, errBaseURLMismatch):
		return CodeModelConfigInvalid, false
	case errors.Is(err, errRedirectNotAllowed):
		return CodeProviderFault, false
	case errors.Is(err, context.Canceled):
		return CodeCanceled, false
	case isTimeoutError(err):
		return CodeModelTimeout, true
	default:
		return CodeProviderFault, true
	}
}

func classifyHTTPStatus(status int) (string, bool) {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return CodeAuthFailed, false
	case status == http.StatusTooManyRequests || (status >= 500 && status <= 599):
		return CodeProviderFault, true
	default:
		return CodeProviderFault, false
	}
}

// classifyStructuredUnsupported inspects a bounded error body for an explicit
// unsupported structured-output signal. The text is never exposed in errors.
func classifyStructuredUnsupported(status int, body []byte) bool {
	if status != http.StatusBadRequest && status != http.StatusUnprocessableEntity {
		return false
	}
	text := strings.ToLower(string(body))
	if len(text) > 64<<10 {
		text = text[:64<<10]
	}
	keyword := strings.Contains(text, "response_format") ||
		strings.Contains(text, "json_schema") ||
		strings.Contains(text, "json schema") ||
		strings.Contains(text, "json_object") ||
		strings.Contains(text, "output_config") ||
		strings.Contains(text, "structured output")
	if !keyword {
		return false
	}
	for _, marker := range []string{
		"not supported", "unsupported", "does not support", "doesn't support",
		"not available", "is not enabled", "unrecognized", "unknown field",
	} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// SumUsage adds two usages with overflow checks.
func SumUsage(a, b Usage) (Usage, error) {
	if a.PromptTokens < 0 || a.CompletionTokens < 0 || b.PromptTokens < 0 || b.CompletionTokens < 0 {
		return Usage{}, fmt.Errorf("models: negative usage")
	}
	const maxSafe = int64(1) << 53
	if a.PromptTokens > maxSafe-b.PromptTokens || a.CompletionTokens > maxSafe-b.CompletionTokens {
		return Usage{}, fmt.Errorf("models: usage overflow")
	}
	return Usage{PromptTokens: a.PromptTokens + b.PromptTokens, CompletionTokens: a.CompletionTokens + b.CompletionTokens}, nil
}

func aggregateAttempts(attempts []Attempt) (Usage, error) {
	var total Usage
	for _, a := range attempts {
		var err error
		total, err = SumUsage(total, a.Usage)
		if err != nil {
			return Usage{}, err
		}
	}
	return total, nil
}

// attemptResult is one adapter attempt's classified result.
type attemptResult struct {
	resp    Response
	failure *attemptFailure
}

// attemptFailure classifies a non-OK attempt. code is the stable M3 error
// code; legacyCode is the #71 Generate code; isError marks errors that legacy
// Generate returns as *Error instead of a Response kind.
type attemptFailure struct {
	code                  string
	legacyCode            string
	isError               bool
	retryable             bool
	httpStatus            int
	structuredUnsupported bool
}

// runAttempts performs one adapter request with the bounded infrastructure
// retry policy and aggregates every attempt's usage and metadata.
func runAttempts(ctx context.Context, opts AdapterOptions, reqModel string, fn func() attemptResult) (Response, error) {
	maxRetries := opts.maxInfraRetries()
	var attempts []Attempt
	var final Response
	for attemptIndex := 0; attemptIndex <= maxRetries; attemptIndex++ {
		result := fn()
		resp := result.resp
		attemptCode := ""
		retryable := false
		httpStatus := 0
		var failureErr *Error
		if result.failure != nil {
			f := result.failure
			attemptCode = f.code
			if attemptCode == "" {
				attemptCode = CodeProviderFault
			}
			retryable = f.retryable
			httpStatus = f.httpStatus
			failureErr = &Error{
				Code:                  attemptCode,
				HTTPStatus:            f.httpStatus,
				structuredUnsupported: f.structuredUnsupported,
			}
		}
		att := attemptFromResponse(resp, attemptCode, retryable, httpStatus)
		if att.Model == "" {
			att.Model = reqModel
		}
		attempts = append(attempts, att)
		final = resp
		if result.failure == nil && resp.Kind == KindOK {
			return finishResponse(resp, attempts), nil
		}
		if failureErr == nil {
			failureErr = &Error{Code: CodeProviderFault}
			retryable = false
		}
		if retryable && attemptIndex < maxRetries {
			if err := sleepContext(ctx, opts.retryDelay(attemptIndex), opts.Sleep); err != nil {
				code := CodeCanceled
				if errors.Is(err, context.DeadlineExceeded) {
					code = CodeModelTimeout
				}
				return finishResponse(final, attempts), &Error{Code: code, HTTPStatus: httpStatus}
			}
			continue
		}
		return finishResponse(final, attempts), failureErr
	}
	return finishResponse(final, attempts), &Error{Code: CodeProviderFault}
}

func finishResponse(final Response, attempts []Attempt) Response {
	out := final
	out.Attempts = append([]Attempt(nil), attempts...)
	total, err := aggregateAttempts(attempts)
	if err == nil {
		out.Usage = total
	}
	for _, a := range attempts {
		if a.SawThinkTags {
			out.SawThinkTags = true
		}
		if a.SawReasoningContent {
			out.SawReasoningContent = true
		}
	}
	if out.Kind == "" {
		out.Kind = KindProviderError
	}
	return out
}
