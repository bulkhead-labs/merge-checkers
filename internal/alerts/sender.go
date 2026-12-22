package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Wire constants for the approved mirror lag alert format (v1).
const (
	EventMirrorLag = "mirror.lag"

	TriggerVerificationFailure = "verification_failure"
	TriggerConsecutiveFailures = "consecutive_failures"
	TriggerLag                 = "lag"

	MessageMirrorLag = "Mirror lag — the off-host event-log mirror is behind, unreachable, or failed verification."

	AtLayout         = "2006-01-02T15:04:05.000000Z"
	DefaultTimeout   = 10 * time.Second
	maxBodyBytes     = 64 * 1024
	maxResponseDrain = 4096
	maxSecretBytes   = 4096
	maxURLBytes      = 2048
)

// Payload is the strict v1 mirror.lag webhook JSON body. It carries only
// identifiers, counters, timestamps, the closed trigger/reason codes and the
// fixed message: never event bodies, hashes of bodies, credentials, raw
// last_error text or provider messages.
type Payload struct {
	V                   int     `json:"v"`
	Type                string  `json:"type"`
	AlertID             string  `json:"alert_id"`
	Org                 string  `json:"org"`
	OccurredAt          string  `json:"occurred_at"`
	Trigger             string  `json:"trigger"`
	VerificationFailure bool    `json:"verification_failure"`
	HeadSeq             int64   `json:"head_seq"`
	MirroredSeq         int64   `json:"mirrored_seq"`
	BehindBy            int64   `json:"behind_by"`
	LagSeconds          int64   `json:"lag_seconds"`
	ConsecutiveFailures int64   `json:"consecutive_failures"`
	LastSuccessAt       *string `json:"last_success_at"`
	VerifyReason        string  `json:"verify_reason,omitempty"`
	Message             string  `json:"message"`
}

var (
	alertIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
)
var closedVerifyReasons = map[string]bool{
	// Event/postgres verification reasons reported by the exporter.
	"seq_gap":                   true,
	"prev_hash_mismatch":        true,
	"hash_mismatch":             true,
	"not_canonical":             true,
	"invalid_body":              true,
	"column_mismatch":           true,
	"head_missing":              true,
	"tail_truncated":            true,
	"head_mismatch":             true,
	"mirror_state_inconsistent": true,
	// Mirror verification reason codes.
	"mirror_behind":               true,
	"mirror_ahead":                true,
	"head_diverged":               true,
	"mirror_gap":                  true,
	"mirror_truncated":            true,
	"mirror_reordered":            true,
	"mirror_missing_object":       true,
	"mirror_bucket_prerequisite":  true,
	"mirror_manifest_invalid":     true,
	"mirror_anchor_missing":       true,
	"mirror_anchor_invalid":       true,
	"mirror_object_hash_mismatch": true,
	"mirror_object_invalid":       true,
	"mirror_body_invalid":         true,
	"mirror_chain_mismatch":       true,
}

// IsClosedVerifyReason reports whether s belongs to the fixed closed set of
// reason codes permitted in a mirror.lag payload's verify_reason field.
func IsClosedVerifyReason(s string) bool { return closedVerifyReasons[s] }

// ValidatePayload strictly validates a mirror.lag payload before any network
// call. Errors name the field only and never echo field values.
func ValidatePayload(p Payload) error {
	if p.V != 1 {
		return errors.New("alerts: invalid payload field v")
	}
	if p.Type != EventMirrorLag {
		return errors.New("alerts: invalid payload field type")
	}
	if !alertIDPattern.MatchString(p.AlertID) {
		return errors.New("alerts: invalid payload field alert_id")
	}
	if !validOrg(p.Org) {
		return errors.New("alerts: invalid payload field org")
	}
	if !validAt(p.OccurredAt) {
		return errors.New("alerts: invalid payload field occurred_at")
	}
	switch p.Trigger {
	case TriggerVerificationFailure, TriggerConsecutiveFailures, TriggerLag:
	default:
		return errors.New("alerts: invalid payload field trigger")
	}
	if p.VerificationFailure != (p.Trigger == TriggerVerificationFailure) {
		return errors.New("alerts: invalid payload field verification_failure")
	}
	if p.HeadSeq < 0 || p.MirroredSeq < 0 || p.BehindBy < 0 || p.LagSeconds < 0 || p.ConsecutiveFailures < 0 {
		return errors.New("alerts: invalid payload sequence or counter")
	}
	if p.LastSuccessAt != nil && !validAt(*p.LastSuccessAt) {
		return errors.New("alerts: invalid payload field last_success_at")
	}
	if p.VerifyReason != "" {
		if p.Trigger != TriggerVerificationFailure || !IsClosedVerifyReason(p.VerifyReason) {
			return errors.New("alerts: invalid payload field verify_reason")
		}
	}
	if p.Message != MessageMirrorLag {
		return errors.New("alerts: invalid payload field message")
	}
	return nil
}

func validOrg(org string) bool {
	if !utf8.ValidString(org) {
		return false
	}
	if n := len(org); n < 1 || n > 255 {
		return false
	}
	for _, r := range org {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validAt(s string) bool {
	if len(s) != len(AtLayout) {
		return false
	}
	t, err := time.Parse(AtLayout, s)
	if err != nil {
		return false
	}
	return t.UTC().Format(AtLayout) == s
}

// Config configures a webhook Sender. Secret is copied into the sender and
// the sender clears its copy on Close. There is no environment/config-file
// fallback.
type Config struct {
	URL    string
	Secret []byte
}

// SendError is a sanitized delivery error. It never carries the webhook URL,
// secret, response body or provider text.
type SendError struct {
	Kind   string
	Status int
}

func (e *SendError) Error() string {
	if e == nil {
		return "alerts: delivery failed"
	}
	if e.Status != 0 {
		return fmt.Sprintf("alerts: delivery failed kind=%s status=%d", e.Kind, e.Status)
	}
	return "alerts: delivery failed kind=" + e.Kind
}

var errRedirectRefused = errors.New("alerts: redirect refused")

// Sender delivers strict signed mirror.lag webhooks.
type Sender struct {
	rawURL    string
	endpoint  webhookEndpoint
	client    *http.Client
	transport *http.Transport
	timeout   time.Duration

	mu     sync.RWMutex
	secret []byte
	closed bool
}

type webhookEndpoint struct {
	scheme       string
	hostname     string
	expectedPort string
	loopback     bool
	isIP         bool
}

// NewSender validates the webhook URL policy and copies the HMAC secret. It
// never logs or returns the URL or secret in an error.
func NewSender(cfg Config) (*Sender, error) {
	ep, err := parseWebhookURL(cfg.URL)
	if err != nil {
		return nil, err
	}
	if len(cfg.Secret) == 0 || len(cfg.Secret) > maxSecretBytes {
		return nil, errors.New("alerts: webhook secret is empty or too long")
	}
	secret := make([]byte, len(cfg.Secret))
	copy(secret, cfg.Secret)
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		clear(secret)
		return nil, errors.New("alerts: invalid webhook URL")
	}
	// Parse again only after validation accepted the URL; safeDialer checks
	// resolved addresses again at dial time to prevent DNS rebinding.
	rawHost := strings.ToLower(u.Hostname())
	if rawHost != ep.hostname && strings.TrimSuffix(rawHost, ".") != ep.hostname {
		clear(secret)
		return nil, errors.New("alerts: invalid webhook URL")
	}
	lookup := func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
	dialer := &safeDialer{endpoint: ep, lookupIP: lookup, base: net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: ep.hostname,
		},
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errRedirectRefused
		},
	}
	return &Sender{
		rawURL:    cfg.URL,
		endpoint:  ep,
		client:    client,
		transport: transport,
		timeout:   DefaultTimeout,
		secret:    secret,
	}, nil
}

// Close clears the sender's secret copy and closes idle connections. It is
// safe to call more than once; further Send calls fail closed.
func (s *Sender) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	clear(s.secret)
	s.secret = nil
	s.mu.Unlock()
	if s.transport != nil {
		s.transport.CloseIdleConnections()
	}
}

// Send validates p, marshals the exact body, signs it with HMAC-SHA256 and
// POSTs it once. Any non-2xx response, redirect, timeout or transport error is
// returned as a sanitized error; the caller retries with the same payload and
// alert_id.
func (s *Sender) Send(ctx context.Context, p Payload) error {
	if s == nil || s.client == nil {
		return &SendError{Kind: "unavailable"}
	}
	if err := ValidatePayload(p); err != nil {
		return &SendError{Kind: "invalid_payload"}
	}
	body, err := json.Marshal(p)
	if err != nil || len(body) == 0 || len(body) > maxBodyBytes {
		return &SendError{Kind: "invalid_payload"}
	}
	defer clear(body)
	s.mu.RLock()
	if s.closed || len(s.secret) == 0 {
		s.mu.RUnlock()
		return &SendError{Kind: "closed"}
	}
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write(body)
	signature := hex.EncodeToString(mac.Sum(nil))
	s.mu.RUnlock()

	timeout := s.timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, s.rawURL, bytes.NewReader(body))
	if err != nil {
		return &SendError{Kind: "request"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "mc alerts/1")
	req.Header.Set("X-MC-Event", EventMirrorLag)
	req.Header.Set("X-MC-Delivery", p.AlertID)
	req.Header.Set("X-MC-Signature-256", "sha256="+signature)
	req.ContentLength = int64(len(body))
	resp, err := s.client.Do(req)
	if err != nil {
		return classifySendError(reqCtx, ctx, err)
	}
	_, drainErr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrain))
	closeErr := resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &SendError{Kind: "status", Status: resp.StatusCode}
	}
	if drainErr != nil || closeErr != nil {
		return &SendError{Kind: "response"}
	}
	return nil
}

func classifySendError(reqCtx, parent context.Context, err error) error {
	if errors.Is(err, errRedirectRefused) {
		return &SendError{Kind: "redirect"}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) || errors.Is(parent.Err(), context.DeadlineExceeded) {
		return &SendError{Kind: "timeout"}
	}
	if errors.Is(err, context.Canceled) || errors.Is(parent.Err(), context.Canceled) {
		return &SendError{Kind: "canceled"}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &SendError{Kind: "timeout"}
	}
	if errors.Is(err, errEgressRefused) {
		return &SendError{Kind: "egress"}
	}
	return &SendError{Kind: "transport"}
}

func parseWebhookURL(raw string) (webhookEndpoint, error) {
	var ep webhookEndpoint
	if raw == "" || len(raw) > maxURLBytes || !utf8.ValidString(raw) {
		return ep, errors.New("alerts: invalid webhook URL")
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return ep, errors.New("alerts: invalid webhook URL")
		}
	}
	if strings.ContainsRune(raw, '\\') {
		return ep, errors.New("alerts: invalid webhook URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Opaque != "" {
		return ep, errors.New("alerts: invalid webhook URL")
	}
	if u.User != nil {
		return ep, errors.New("alerts: webhook URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return ep, errors.New("alerts: webhook URL must not contain a query or fragment")
	}
	if strings.Contains(u.Host, "%") || strings.HasSuffix(u.Host, ":") {
		return ep, errors.New("alerts: invalid webhook URL")
	}
	for _, r := range u.Path {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return ep, errors.New("alerts: invalid webhook URL")
		}
	}
	ep.scheme = strings.ToLower(u.Scheme)
	switch ep.scheme {
	case "https":
		ep.expectedPort = "443"
	case "http":
		ep.expectedPort = "80"
	default:
		return ep, errors.New("alerts: webhook URL scheme must be https")
	}
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" || strings.HasSuffix(hostname, ".") || len(hostname) > 253 {
		return ep, errors.New("alerts: invalid webhook URL host")
	}
	if isMetadataHost(hostname) {
		return ep, errors.New("alerts: webhook URL host is not allowed")
	}
	ip := net.ParseIP(hostname)
	ep.isIP = ip != nil
	ep.hostname = hostname
	ep.loopback = strings.EqualFold(hostname, "localhost") || (ip != nil && ip.IsLoopback())
	if !ep.isIP {
		if err := validateWebhookHostLabels(hostname); err != nil {
			return ep, err
		}
	}
	if ep.scheme == "http" && !ep.loopback {
		return ep, errors.New("alerts: webhook URL must use https (plain http only for localhost or loopback)")
	}
	if ip != nil {
		if err := validateAlertIP(ip, ep.loopback); err != nil {
			return ep, errors.New("alerts: webhook URL address is not permitted")
		}
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || port[0] == '0' {
			return ep, errors.New("alerts: invalid webhook URL port")
		}
		ep.expectedPort = strconv.Itoa(n)
	}
	return ep, nil
}

func isMetadataHost(host string) bool {
	switch host {
	case "metadata", "metadata.google.internal", "metadata.goog",
		"instance-data", "instance-data.ec2.internal", "metadata.azure.com":
		return true
	}
	return false
}

func validateWebhookHostLabels(host string) error {
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return errors.New("alerts: invalid webhook URL host")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("alerts: invalid webhook URL host")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return errors.New("alerts: invalid webhook URL host")
		}
	}
	return nil
}

// errEgressRefused mirrors the s3 client's stable refusal token for
// classification without importing the S3 package.
var errEgressRefused = errors.New("alerts: address refused")

func validateAlertIP(ip net.IP, loopbackEndpoint bool) error {
	if ip == nil {
		return errEgressRefused
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4.IsLinkLocalUnicast() || ip4.IsLinkLocalMulticast() ||
			ip4.Equal(net.IPv4zero) || ip4.Equal(net.IPv4bcast) || ip4.IsMulticast() {
			return errEgressRefused
		}
		if ip4.IsLoopback() {
			if !loopbackEndpoint {
				return errEgressRefused
			}
			return nil
		}
		if loopbackEndpoint {
			return errEgressRefused
		}
		return nil
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return errEgressRefused
	}
	// IPv6 unique-local (fc00::/7), including the AWS IPv6 metadata address
	// fd00:ec2::254, is not part of the approved webhook policy (matching the
	// S3 endpoint policy's IPv6 private refusal).
	if ip.IsPrivate() {
		return errEgressRefused
	}
	if ip.IsLoopback() {
		if !loopbackEndpoint {
			return errEgressRefused
		}
		return nil
	}
	if loopbackEndpoint {
		return errEgressRefused
	}
	return nil
}

type safeDialer struct {
	endpoint webhookEndpoint
	lookupIP func(context.Context, string) ([]net.IPAddr, error)
	base     net.Dialer
	dial     func(context.Context, string, string) (net.Conn, error)
}

func (d *safeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid dial address", errEgressRefused)
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host != d.endpoint.hostname || port != d.endpoint.expectedPort {
		return nil, fmt.Errorf("%w: unexpected dial host or port", errEgressRefused)
	}
	var resolved []net.IP
	if ip := net.ParseIP(host); ip != nil {
		resolved = []net.IP{ip}
	} else {
		lookup := d.lookupIP
		if lookup == nil {
			lookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
				return net.DefaultResolver.LookupIPAddr(ctx, host)
			}
		}
		addrs, err := lookup(ctx, host)
		if err != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("%w: host did not resolve", errEgressRefused)
		}
		resolved = make([]net.IP, 0, len(addrs))
		for _, a := range addrs {
			resolved = append(resolved, a.IP)
		}
	}
	for _, ip := range resolved {
		if err := validateAlertIP(ip, d.endpoint.loopback); err != nil {
			return nil, err
		}
	}
	dialFn := d.dial
	if dialFn == nil {
		base := d.base
		if base.Timeout == 0 {
			base.Timeout = 10 * time.Second
		}
		dialFn = base.DialContext
	}
	var lastErr error
	for _, ip := range resolved {
		conn, err := dialFn(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("dial failed")
	}
	return nil, fmt.Errorf("%w: dial failed", errEgressRefused)
}
