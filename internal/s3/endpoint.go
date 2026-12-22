package s3

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxEndpointBytes = 2048
	defaultPortHTTPS = "443"
	defaultPortHTTP  = "80"
)

var errEgressRefused = errors.New("s3: endpoint address refused")

type endpointInfo struct {
	scheme       string
	hostname     string // lowercase, no brackets, no port
	urlHost      string // host[:port] for URL.Host and Host header
	expectedPort string
	explicitPort bool
	loopback     bool
	isIP         bool
}

func validateEndpoint(raw string) (endpointInfo, error) {
	var info endpointInfo
	if raw == "" || len(raw) > maxEndpointBytes {
		return info, configError("endpoint is empty or too long")
	}
	if !utf8.ValidString(raw) {
		return info, configError("endpoint is not valid UTF-8")
	}
	for _, r := range raw {
		if r < 0x21 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return info, configError("endpoint contains whitespace or a control character")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Opaque != "" {
		return info, configError("endpoint is not a valid absolute URL")
	}
	if u.User != nil {
		return info, configError("endpoint must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return info, configError("endpoint must not contain a query or fragment")
	}
	if u.Path != "" || u.RawPath != "" {
		return info, configError("endpoint must not contain a path")
	}
	if strings.Contains(u.Host, "%") {
		return info, configError("endpoint host must not contain a zone")
	}
	if strings.HasSuffix(u.Host, ":") {
		return info, configError("endpoint port is empty")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		info.expectedPort = defaultPortHTTPS
	case "http":
		info.expectedPort = defaultPortHTTP
	default:
		return info, configError("endpoint scheme must be https")
	}

	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return info, configError("endpoint host is empty")
	}
	if strings.HasSuffix(hostname, ".") {
		return info, configError("endpoint host is invalid")
	}
	if err := validateEndpointHost(hostname); err != nil {
		return info, err
	}
	ip := net.ParseIP(hostname)
	info.isIP = ip != nil
	info.hostname = hostname
	info.loopback = strings.EqualFold(hostname, "localhost") || (ip != nil && ip.IsLoopback())
	if scheme == "http" && !info.loopback {
		return info, configError("endpoint must use https (plain http is allowed only for localhost or loopback)")
	}
	if ip != nil {
		if err := validateResolvedIP(ip, info.loopback); err != nil {
			return info, err
		}
	}

	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || port[0] == '0' {
			return info, configError("endpoint port is invalid")
		}
		info.explicitPort = true
		info.expectedPort = strconv.Itoa(n)
	}
	info.scheme = scheme
	if info.explicitPort {
		if info.isIP && strings.Contains(hostname, ":") {
			info.urlHost = net.JoinHostPort(hostname, info.expectedPort)
		} else {
			info.urlHost = hostname + ":" + info.expectedPort
		}
	} else if info.isIP && strings.Contains(hostname, ":") {
		info.urlHost = "[" + hostname + "]"
	} else {
		info.urlHost = hostname
	}
	return info, nil
}

// ValidateEndpoint validates an S3 endpoint URL policy and every resolved
// address using the same rules as the client's safe dialer, without opening a
// connection or reading environment configuration. It is used by host-side
// diagnostics (mc doctor --host) so egress findings match the client.
func ValidateEndpoint(ctx context.Context, raw string) error {
	return ValidateEndpointWithResolver(ctx, raw, nil)
}

// ValidateEndpointWithResolver is ValidateEndpoint with an injectable resolver
// for tests. A nil lookup uses net.DefaultResolver. Resolver error text is
// never returned.
func ValidateEndpointWithResolver(ctx context.Context, raw string, lookup func(context.Context, string) ([]net.IPAddr, error)) error {
	info, err := validateEndpoint(raw)
	if err != nil {
		return err
	}
	if info.isIP {
		// validateEndpoint already rejected refused literal addresses.
		return nil
	}
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return net.DefaultResolver.LookupIPAddr(ctx, host)
		}
	}
	addrs, err := lookup(ctx, info.hostname)
	if err != nil || len(addrs) == 0 {
		return configError("endpoint host did not resolve")
	}
	for _, addr := range addrs {
		if err := validateResolvedIP(addr.IP, info.loopback); err != nil {
			return configError("endpoint address is not permitted by egress policy")
		}
	}
	return nil
}

func validateEndpointHost(host string) error {
	canonical := strings.ToLower(strings.TrimRight(host, "."))
	switch canonical {
	case "metadata", "metadata.google.internal", "metadata.goog",
		"instance-data", "instance-data.ec2.internal", "metadata.azure.com":
		return configError("endpoint host is a metadata host")
	}
	if ip := net.ParseIP(host); ip != nil {
		return nil
	}
	if len(host) > 253 {
		return configError("endpoint host is invalid")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return configError("endpoint host is invalid")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return configError("endpoint host is invalid")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return configError("endpoint host is invalid")
		}
	}
	return nil
}

func validateResolvedIP(ip net.IP, loopbackEndpoint bool) error {
	if ip == nil {
		return fmt.Errorf("%w: empty address", errEgressRefused)
	}
	if ip4 := ip.To4(); ip4 != nil {
		// Never allow IPv4-mapped IPv6 or direct link-local/metadata,
		// unspecified, multicast or broadcast addresses.
		if ip4.IsLinkLocalUnicast() || ip4.IsLinkLocalMulticast() ||
			ip4.Equal(net.IPv4zero) || ip4.Equal(net.IPv4bcast) || ip4.IsMulticast() {
			return fmt.Errorf("%w: link-local, metadata, unspecified or multicast address", errEgressRefused)
		}
		if ip4.IsLoopback() {
			if !loopbackEndpoint {
				return fmt.Errorf("%w: loopback address for a non-loopback endpoint", errEgressRefused)
			}
			return nil
		}
		if loopbackEndpoint {
			return fmt.Errorf("%w: non-loopback address for a loopback endpoint", errEgressRefused)
		}
		return nil
	}
	// IPv6. Reject IPv4-mapped forms; ParseIP already folds ::ffff:a.b.c.d
	// into To4 above when applicable.
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%w: link-local, unspecified or multicast address", errEgressRefused)
	}
	// Allow IPv6 unique-local only if it is not one of the refused ranges;
	// RFC1918 is IPv4, and IPv6 private literals are not part of the
	// approved endpoint policy.
	if ip.IsPrivate() {
		return fmt.Errorf("%w: non-RFC1918 private address", errEgressRefused)
	}
	if ip.IsLoopback() {
		if !loopbackEndpoint {
			return fmt.Errorf("%w: loopback address for a non-loopback endpoint", errEgressRefused)
		}
		return nil
	}
	if loopbackEndpoint {
		return fmt.Errorf("%w: non-loopback address for a loopback endpoint", errEgressRefused)
	}
	return nil
}

// safeDialer resolves and checks every address before dialing the checked IP
// directly, preventing DNS rebinding and metadata/link-local access.
type safeDialer struct {
	endpoint  endpointInfo
	bucket    string
	pathStyle bool
	lookupIP  func(context.Context, string) ([]net.IPAddr, error)
	dialer    *net.Dialer
	dial      func(context.Context, string, string) (net.Conn, error)
}

func (d *safeDialer) expectedHost() string {
	if d.pathStyle {
		return d.endpoint.hostname
	}
	return d.bucket + "." + d.endpoint.hostname
}

func (d *safeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid dial address", errEgressRefused)
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host != d.expectedHost() {
		return nil, fmt.Errorf("%w: unexpected dial host", errEgressRefused)
	}
	if port != d.endpoint.expectedPort {
		return nil, fmt.Errorf("%w: unexpected dial port", errEgressRefused)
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
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("%w: host did not resolve", errEgressRefused)
		}
		resolved = make([]net.IP, 0, len(addrs))
		for _, a := range addrs {
			resolved = append(resolved, a.IP)
		}
	}
	for _, ip := range resolved {
		if err := validateResolvedIP(ip, d.endpoint.loopback); err != nil {
			return nil, err
		}
	}
	dialFn := d.dial
	if dialFn == nil {
		base := d.dialer
		if base == nil {
			base = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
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
	return nil, lastErr
}

func newHTTPClient(endpoint endpointInfo, bucket string, pathStyle bool, rootCAs *x509.CertPool, lookupIP func(context.Context, string) ([]net.IPAddr, error)) (*http.Client, *http.Transport) {
	dialer := &safeDialer{
		endpoint:  endpoint,
		bucket:    bucket,
		pathStyle: pathStyle,
		lookupIP:  lookupIP,
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    rootCAs,
		ServerName: endpoint.hostname,
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true,
		TLSClientConfig:       tlsConfig,
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client, transport
}
