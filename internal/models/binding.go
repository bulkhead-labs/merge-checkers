package models

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// HostBindingSuffix is the suffix of the sealed value that lists the
	// exact hosts a model key may be released to.
	HostBindingSuffix = "_hosts"
	// MaxHostBindingEntries bounds one host binding value.
	MaxHostBindingEntries = 16
	maxHostBindingBytes   = 4096
)

// HostBinding is a parsed, immutable list of exact host[:port] entries that a
// worker model key may be released to. Entries never contain schemes, paths,
// wildcards or user info; a missing port means 443 and loopback entries must
// name their port.
type HostBinding struct {
	entries []hostPort
}

type hostPort struct {
	host string
	port string
}

// ParseHostBinding parses a sealed `<key_name>_hosts` value: comma-separated
// exact hosts or host:port entries. Errors never include the value or any
// entry text.
func ParseHostBinding(value string) (HostBinding, error) {
	if value == "" || len(value) > maxHostBindingBytes {
		return HostBinding{}, errors.New("host binding is empty or too long")
	}
	if !utf8.ValidString(value) {
		return HostBinding{}, errors.New("host binding is not valid UTF-8")
	}
	parts := strings.Split(value, ",")
	if len(parts) > MaxHostBindingEntries {
		return HostBinding{}, fmt.Errorf("host binding has more than %d entries", MaxHostBindingEntries)
	}
	seen := make(map[hostPort]bool, len(parts))
	entries := make([]hostPort, 0, len(parts))
	for _, raw := range parts {
		entry := strings.Trim(raw, " \t\r\n")
		if entry == "" {
			return HostBinding{}, errors.New("host binding has an empty entry")
		}
		hp, err := parseHostBindingEntry(entry)
		if err != nil {
			return HostBinding{}, err
		}
		if seen[hp] {
			return HostBinding{}, errors.New("host binding has a duplicate entry")
		}
		seen[hp] = true
		if len(entries) >= MaxHostBindingEntries {
			return HostBinding{}, fmt.Errorf("host binding has more than %d entries", MaxHostBindingEntries)
		}
		entries = append(entries, hp)
	}
	return HostBinding{entries: entries}, nil
}

func parseHostBindingEntry(entry string) (hostPort, error) {
	if strings.ContainsAny(entry, "*\\/@?#%") || strings.Contains(entry, "://") || strings.Contains(entry, "/") {
		return hostPort{}, errors.New("host binding entry has a refused form")
	}
	for i := 0; i < len(entry); i++ {
		c := entry[i]
		if c < 0x21 || c > 0x7e {
			return hostPort{}, errors.New("host binding entry has a refused character")
		}
	}
	var hostRaw, portRaw string
	explicitPort := false
	switch {
	case strings.HasPrefix(entry, "["):
		end := strings.IndexByte(entry, ']')
		if end < 0 {
			return hostPort{}, errors.New("host binding entry has an invalid host")
		}
		hostRaw = entry[1:end]
		rest := entry[end+1:]
		switch {
		case rest == "":
		case strings.HasPrefix(rest, ":"):
			portRaw = rest[1:]
			explicitPort = true
		default:
			return hostPort{}, errors.New("host binding entry has an invalid port")
		}
		ip := net.ParseIP(hostRaw)
		if ip == nil || ip.To4() != nil {
			return hostPort{}, errors.New("host binding entry has an invalid address")
		}
	case strings.Count(entry, ":") == 1:
		idx := strings.IndexByte(entry, ':')
		hostRaw = entry[:idx]
		portRaw = entry[idx+1:]
		explicitPort = true
	case strings.Count(entry, ":") == 0:
		hostRaw = entry
	default:
		// A bare IPv6 literal without brackets or a port.
		ip := net.ParseIP(entry)
		if ip == nil || ip.To4() != nil {
			return hostPort{}, errors.New("host binding entry has an invalid address")
		}
		hostRaw = entry
	}
	host, err := canonicalBindHost(hostRaw)
	if err != nil {
		return hostPort{}, err
	}
	port := "443"
	if explicitPort {
		if portRaw == "" || len(portRaw) > 5 {
			return hostPort{}, errors.New("host binding entry has an invalid port")
		}
		for i := 0; i < len(portRaw); i++ {
			if portRaw[i] < '0' || portRaw[i] > '9' {
				return hostPort{}, errors.New("host binding entry has an invalid port")
			}
		}
		n, err := strconv.Atoi(portRaw)
		if err != nil || n < 1 || n > 65535 {
			return hostPort{}, errors.New("host binding entry has an invalid port")
		}
		port = strconv.Itoa(n)
	} else if isLoopbackHostName(host) {
		return hostPort{}, errors.New("loopback host binding entry must name its port")
	}
	return hostPort{host: host, port: port}, nil
}

func canonicalBindHost(raw string) (string, error) {
	if raw == "" || len(raw) > 255 {
		return "", errors.New("host binding entry has an invalid host")
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x21 || c > 0x7e {
			return "", errors.New("host binding entry has a refused character")
		}
	}
	if strings.HasSuffix(raw, ".") || strings.HasPrefix(raw, ".") {
		return "", errors.New("host binding entry has a trailing or leading dot")
	}
	lower := asciiLower(raw)
	if strings.Contains(lower, ":") {
		ip := net.ParseIP(lower)
		if ip == nil || ip.To4() != nil {
			return "", errors.New("host binding entry has an invalid address")
		}
		if err := checkBindingIPAllowed(ip); err != nil {
			return "", err
		}
		return ip.String(), nil
	}
	if ip := net.ParseIP(lower); ip != nil {
		if err := checkBindingIPAllowed(ip); err != nil {
			return "", err
		}
		return ip.String(), nil
	}
	if len(lower) > 253 || strings.Contains(lower, "..") {
		return "", errors.New("host binding entry has an invalid host")
	}
	labels := strings.Split(lower, ".")
	for i, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("host binding entry has an invalid host")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("host binding entry has an invalid host")
		}
		for j := 0; j < len(label); j++ {
			c := label[j]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return "", errors.New("host binding entry has an invalid host")
		}
		if i == len(labels)-1 && isAllDigits(label) {
			// Refuse numeric shorthand forms such as 127.1 or 2130706433
			// that some resolvers treat as IPv4 addresses.
			return "", errors.New("host binding entry has an invalid host")
		}
	}
	switch lower {
	case "metadata", "metadata.google.internal", "metadata.goog":
		return "", errors.New("host binding entry names a metadata endpoint")
	}
	return lower, nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func checkBindingIPAllowed(ip net.IP) error {
	if ip4 := ip.To4(); ip4 != nil {
		if ip4.IsLinkLocalUnicast() || ip4.IsLinkLocalMulticast() || ip4.IsUnspecified() || ip4.IsMulticast() || ip4.Equal(net.IPv4bcast) {
			return errors.New("host binding entry is link-local, unspecified or multicast")
		}
		return nil
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return errors.New("host binding entry is link-local, unspecified or multicast")
	}
	return nil
}

func isLoopbackHostName(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4[0] == 127
		}
		return ip.IsLoopback()
	}
	return false
}

// matchURLHost canonicalizes a URL host for exact comparison with binding
// entries and transport origins. ASCII case is ignored and IP literals are
// canonicalized; a trailing dot is preserved so it can never match a binding
// entry. Non-ASCII hosts are refused before comparing: Go lowercases some
// non-ASCII runes differently from IDNA when dialing, so a lookalike host
// must never match an ASCII binding.
func matchURLHost(raw string) (string, bool) {
	if raw == "" || !utf8.ValidString(raw) || strings.Contains(raw, "%") || !isASCII(raw) {
		return "", false
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String(), true
	}
	return asciiLower(raw), true
}

func urlPort(u *url.URL, scheme string) (string, bool) {
	if u == nil {
		return "", false
	}
	if raw := u.Port(); raw != "" {
		if len(raw) > 5 {
			return "", false
		}
		for i := 0; i < len(raw); i++ {
			if raw[i] < '0' || raw[i] > '9' {
				return "", false
			}
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
		return strconv.Itoa(n), true
	}
	switch scheme {
	case "https":
		return "443", true
	case "http":
		return "80", true
	default:
		return "", false
	}
}

// AllowsBaseURL reports whether rawURL's scheme, host and port are acceptable
// to the binding. Matching is exact on host and port (case-insensitive; IPs
// canonicalized) using the parsed URL the request will use; port defaults are
// 443 for https and 80 for http, and an entry without a port means 443.
func (b HostBinding) AllowsBaseURL(rawURL string) bool {
	if err := ValidateBaseURL(rawURL); err != nil {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return false
	}
	host, ok := matchURLHost(u.Hostname())
	if !ok {
		return false
	}
	port, ok := urlPort(u, scheme)
	if !ok {
		return false
	}
	for _, e := range b.entries {
		if e.host == host && e.port == port {
			return true
		}
	}
	return false
}

// HostEntryForURL returns the canonical `host:port` binding entry for a
// validated base URL (for example `127.0.0.1:8000` or `api.example.com:443`).
func HostEntryForURL(rawURL string) (string, error) {
	if err := ValidateBaseURL(rawURL); err != nil {
		return "", err
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", errors.New("base_url is invalid")
	}
	scheme := strings.ToLower(u.Scheme)
	host, err := canonicalBindHost(u.Hostname())
	if err != nil {
		return "", err
	}
	port, ok := urlPort(u, scheme)
	if !ok {
		return "", errors.New("base_url port is invalid")
	}
	return net.JoinHostPort(host, port), nil
}

// KeyLookupFunc returns a copy of the named raw key bytes. Callers clear the
// returned bytes after copying them into a Secret.
type KeyLookupFunc func(name string) ([]byte, error)

// HostBoundKeySource wraps a raw key lookup with worker key-to-host binding.
// It is the only KeySource used by the worker, mc eval and mc models probe:
// a key is released only for an exact listed host:port, a missing binding is
// model_host_not_allowed, and reserved `_hosts` names never resolve to a key.
type HostBoundKeySource struct {
	lookup   KeyLookupFunc
	bindings map[string]HostBinding
}

// NewHostBoundKeySource constructs a HostBoundKeySource. bindings maps a key
// name to its parsed `<key_name>_hosts` binding.
func NewHostBoundKeySource(lookup KeyLookupFunc, bindings map[string]HostBinding) *HostBoundKeySource {
	cp := make(map[string]HostBinding, len(bindings))
	for k, v := range bindings {
		cp[k] = v
	}
	return &HostBoundKeySource{lookup: lookup, bindings: cp}
}

// Key implements KeySource.
func (s *HostBoundKeySource) Key(name, baseURL string) (Secret, error) {
	if s == nil || s.lookup == nil {
		return Secret{}, &Error{Code: CodeModelKeyUnavailable}
	}
	if err := ValidateKeyName(name); err != nil {
		return Secret{}, &Error{Code: CodeModelKeyUnavailable}
	}
	raw, err := s.lookup(name)
	if err != nil {
		return Secret{}, &Error{Code: CodeModelKeyUnavailable}
	}
	if len(raw) == 0 || !validateKeyBytes(raw) {
		clear(raw)
		return Secret{}, &Error{Code: CodeModelKeyUnavailable}
	}
	binding, ok := s.bindings[name]
	if !ok || !binding.AllowsBaseURL(baseURL) {
		clear(raw)
		return Secret{}, &Error{Code: CodeModelHostNotAllowed}
	}
	secret := NewSecret(raw)
	clear(raw)
	return secret, nil
}
