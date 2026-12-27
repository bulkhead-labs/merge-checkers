package github

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

const (
	// ManifestName is the fixed GitHub App name requested by the manifest.
	ManifestName = "Merge Checkers"
	// ManifestCallbackPath is the OAuth callback path on the gate's origin.
	ManifestCallbackPath = "/enroll/github/callback"
	// ManifestHookPath is the webhook receiver path on the gate's origin.
	ManifestHookPath = "/webhooks/github"
	// ManifestRedirectPath is the loopback path GitHub redirects the browser
	// to once the App is created.
	ManifestRedirectPath = "/manifest/callback"

	maxManifestResponseBytes = 1 << 20
	maxManifestSecretLen     = 4096
	maxManifestOriginLen     = 512
	maxManifestURLs          = 10
)

var (
	manifestCodePattern = regexp.MustCompile(`^[A-Za-z0-9._~=-]{1,256}$`)
	manifestSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`)
	manifestOrgPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
)

// GateAppPermissions is the closed set of GitHub App permissions product.md
// fixes for Merge Checkers. Nothing else is ever requested.
var gateAppPermissions = map[string]string{
	"checks":                      "write",
	"pull_requests":               "write",
	"contents":                    "read",
	"members":                     "read",
	"administration":              "read",
	"organization_administration": "read",
	"organization_rulesets":       "read",
}

// GateAppEvents is the closed set of M1 events the App subscribes to.
var gateAppEvents = []string{
	"push",
	"pull_request",
	"pull_request_review",
	"check_run",
	"repository_ruleset",
}

// GateAppPermissions returns a copy of the exact product permission set.
func GateAppPermissions() map[string]string {
	out := make(map[string]string, len(gateAppPermissions))
	for k, v := range gateAppPermissions {
		out[k] = v
	}
	return out
}

// GateAppEvents returns a copy of the exact M1 event subscription list.
func GateAppEvents() []string {
	return append([]string(nil), gateAppEvents...)
}

// ManifestHook is the hook_attributes part of a GitHub App manifest.
type ManifestHook struct {
	URL    string `json:"url"`
	Active bool   `json:"active"`
}

// Manifest is the GitHub App manifest posted to the GitHub manifest form. It
// carries no secrets. URL is GitHub's required App homepage URL (the gate's
// origin).
type Manifest struct {
	Name                  string            `json:"name"`
	URL                   string            `json:"url"`
	HookAttributes        ManifestHook      `json:"hook_attributes"`
	RedirectURL           string            `json:"redirect_url"`
	CallbackURLs          []string          `json:"callback_urls"`
	Public                bool              `json:"public"`
	RequestOAuthOnInstall bool              `json:"request_oauth_on_install"`
	DefaultPermissions    map[string]string `json:"default_permissions"`
	DefaultEvents         []string          `json:"default_events"`
}

// BuildManifest builds the exact product manifest for org and origin. The
// origin must already have passed ValidateGateOrigin.
func BuildManifest(org, origin, redirectURL string) (Manifest, error) {
	if !manifestOrgPattern.MatchString(org) || org == "." || org == ".." {
		return Manifest{}, errors.New("github: invalid organization login")
	}
	if err := validateCanonicalOrigin(origin); err != nil {
		return Manifest{}, err
	}
	if err := validateLoopbackManifestURL(redirectURL, ManifestRedirectPath); err != nil {
		return Manifest{}, errors.New("github: manifest redirect URL must be a loopback http URL at /manifest/callback")
	}
	m := Manifest{
		Name: ManifestName,
		URL:  origin,
		HookAttributes: ManifestHook{
			URL:    origin + ManifestHookPath,
			Active: true,
		},
		RedirectURL:           redirectURL,
		CallbackURLs:          []string{origin + ManifestCallbackPath},
		Public:                false,
		RequestOAuthOnInstall: false,
		DefaultPermissions:    GateAppPermissions(),
		DefaultEvents:         GateAppEvents(),
	}
	if err := ValidateManifest(m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// ValidateManifest checks that m is exactly the product manifest shape:
// closed permissions and M1 events, public and request_oauth_on_install
// false, the required url set to the gate origin, a webhook URL, one OAuth
// callback and a loopback redirect URL.
func ValidateManifest(m Manifest) error {
	if strings.TrimSpace(m.Name) == "" || len(m.Name) > 100 || hasControlChar(m.Name) {
		return errors.New("github: manifest name is invalid")
	}
	if err := validateHTTPURL(m.URL, ""); err != nil {
		return errors.New("github: manifest url is invalid")
	}
	if !m.HookAttributes.Active {
		return errors.New("github: manifest webhook must be active")
	}
	if err := validateHTTPURL(m.HookAttributes.URL, ManifestHookPath); err != nil {
		return errors.New("github: manifest webhook URL is invalid")
	}
	if err := validateLoopbackManifestURL(m.RedirectURL, ManifestRedirectPath); err != nil {
		return errors.New("github: manifest redirect URL must be a loopback http URL at /manifest/callback")
	}
	if len(m.CallbackURLs) != 1 {
		return errors.New("github: manifest must have exactly one callback URL")
	}
	if err := validateHTTPURL(m.CallbackURLs[0], ManifestCallbackPath); err != nil {
		return errors.New("github: manifest callback URL is invalid")
	}
	urlParsed, _ := url.Parse(m.URL)
	hookURL, _ := url.Parse(m.HookAttributes.URL)
	callbackURL, _ := url.Parse(m.CallbackURLs[0])
	if urlParsed.Scheme != callbackURL.Scheme || urlParsed.Host != callbackURL.Host {
		return errors.New("github: manifest url must be on the gate origin")
	}
	if hookURL.Scheme != callbackURL.Scheme || hookURL.Host != callbackURL.Host {
		return errors.New("github: manifest callback URL must be on the gate origin")
	}
	if m.Public {
		return errors.New("github: manifest must not be public")
	}
	if m.RequestOAuthOnInstall {
		return errors.New("github: manifest must not request OAuth on install")
	}
	if len(m.DefaultPermissions) != len(gateAppPermissions) {
		return errors.New("github: manifest permissions must be exactly the product set")
	}
	for k, want := range gateAppPermissions {
		if got, ok := m.DefaultPermissions[k]; !ok || got != want {
			return errors.New("github: manifest permissions must be exactly the product set")
		}
	}
	if len(m.DefaultEvents) != len(gateAppEvents) {
		return errors.New("github: manifest events must be exactly the M1 event set")
	}
	for i, want := range gateAppEvents {
		if m.DefaultEvents[i] != want {
			return errors.New("github: manifest events must be exactly the M1 event set")
		}
	}
	return nil
}

// ValidateGateOrigin validates the gate's public origin against the GitHub
// endpoints. Real GitHub requires an https non-loopback origin; a plain http
// loopback origin is allowed only when both the GitHub API and web URLs are
// loopback (ghfake).
func ValidateGateOrigin(origin, apiBaseURL, webURL string) error {
	if err := validateCanonicalOrigin(origin); err != nil {
		return err
	}
	if _, err := New(apiBaseURL, nil); err != nil {
		return errors.New("github: invalid GitHub API URL")
	}
	if err := settings.ValidateGitHubWebURL(webURL); err != nil {
		return errors.New("github: invalid GitHub web URL")
	}
	apiHost, ok := urlHostname(apiBaseURL)
	if !ok {
		return errors.New("github: invalid GitHub API URL")
	}
	webHost, ok := urlHostname(webURL)
	if !ok {
		return errors.New("github: invalid GitHub web URL")
	}
	loopbackGitHub := isLoopbackHost(apiHost) && isLoopbackHost(webHost)
	u, _ := url.Parse(origin)
	originHost := u.Hostname()
	if loopbackGitHub {
		if !isLoopbackHost(originHost) {
			return errors.New("github: a loopback origin is required when the GitHub endpoints are loopback")
		}
		return nil
	}
	if u.Scheme != "https" {
		return errors.New("github: real GitHub requires an https origin")
	}
	if isLoopbackHost(originHost) {
		return errors.New("github: real GitHub requires a non-loopback origin")
	}
	return nil
}

func validateCanonicalOrigin(origin string) error {
	if origin == "" || len(origin) > maxManifestOriginLen || strings.TrimSpace(origin) != origin {
		return errors.New("github: origin is required")
	}
	if hasControlChar(origin) {
		return errors.New("github: origin contains an invalid character")
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return errors.New("github: origin must be an absolute http(s) origin")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("github: origin must use http or https")
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return errors.New("github: origin must not contain userinfo, path, query or fragment")
	}
	if origin != u.Scheme+"://"+u.Host {
		return errors.New("github: origin is not canonical (use lowercase scheme and host, no trailing slash)")
	}
	if strings.ToLower(u.Host) != u.Host {
		return errors.New("github: origin is not canonical (use lowercase scheme and host, no trailing slash)")
	}
	host := u.Hostname()
	if isLoopbackHost(host) && u.Scheme == "http" {
		// Allowed only by ValidateGateOrigin when the GitHub endpoints are loopback.
		return nil
	}
	return nil
}

func validateHTTPURL(raw, path string) error {
	if raw == "" || len(raw) > 2048 || hasControlChar(raw) || strings.TrimSpace(raw) != raw {
		return errors.New("invalid URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return errors.New("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("invalid URL")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return errors.New("invalid URL")
	}
	if u.Path != path {
		return errors.New("invalid URL path")
	}
	return nil
}

func validateLoopbackManifestURL(raw, wantPath string) error {
	if err := validateHTTPURL(raw, wantPath); err != nil {
		return err
	}
	u, _ := url.Parse(raw)
	if u.Scheme != "http" {
		return errors.New("invalid redirect URL scheme")
	}
	if !isLoopbackHost(u.Hostname()) {
		return errors.New("invalid redirect URL host")
	}
	return nil
}

func urlHostname(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	return u.Hostname(), true
}

func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// SecretBytes is a byte carrier for GitHub App secrets. It never reveals its
// value through fmt, slog, JSON or text marshaling. Call Clear when done.
// Clearing is best-effort: Go strings and copies created internally by
// libraries or the runtime cannot be reliably zeroed; this carrier avoids
// creating immutable intermediate copies itself.
type SecretBytes struct {
	data []byte
}

// UnmarshalJSON decodes a JSON string directly into the secret carrier. It
// avoids decoding through an immutable Go string so the carrier owns the only
// copy it controls.
func (s *SecretBytes) UnmarshalJSON(b []byte) error {
	data, err := decodeSecretJSONString(b)
	if err != nil {
		return err
	}
	clear(s.data)
	s.data = data
	return nil
}

func decodeSecretJSONString(b []byte) ([]byte, error) {
	b = bytes.TrimSpace(b)
	if !json.Valid(b) || len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return nil, errors.New("github: secret value must be a JSON string")
	}
	out := make([]byte, 0, len(b)-2)
	for i := 1; i < len(b)-1; i++ {
		c := b[i]
		if c == '\\' {
			i++
			if i >= len(b)-1 {
				clear(out)
				return nil, errors.New("github: secret value has an invalid escape")
			}
			switch b[i] {
			case '"', '\\', '/':
				out = append(out, b[i])
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				if i+4 >= len(b)-1 {
					clear(out)
					return nil, errors.New("github: secret value has an invalid escape")
				}
				r, ok := decodeJSONHex4(b[i+1 : i+5])
				if !ok {
					clear(out)
					return nil, errors.New("github: secret value has an invalid escape")
				}
				i += 4
				if r >= 0xD800 && r <= 0xDBFF {
					if i+6 < len(b)-1 && b[i+1] == '\\' && b[i+2] == 'u' {
						low, lowOK := decodeJSONHex4(b[i+3 : i+7])
						if lowOK && low >= 0xDC00 && low <= 0xDFFF {
							r = 0x10000 + ((r - 0xD800) << 10) + (low - 0xDC00)
							i += 6
						} else {
							r = utf8.RuneError
						}
					} else {
						r = utf8.RuneError
					}
				} else if r >= 0xDC00 && r <= 0xDFFF {
					r = utf8.RuneError
				}
				out = utf8.AppendRune(out, r)
			default:
				clear(out)
				return nil, errors.New("github: secret value has an invalid escape")
			}
			continue
		}
		if c < utf8.RuneSelf {
			out = append(out, c)
			continue
		}
		r, size := utf8.DecodeRune(b[i : len(b)-1])
		if r == utf8.RuneError && size == 1 {
			out = utf8.AppendRune(out, utf8.RuneError)
		} else {
			out = append(out, b[i:i+size]...)
		}
		i += size - 1
	}
	return out, nil
}

func decodeJSONHex4(b []byte) (rune, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var r rune
	for _, c := range b {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			r |= rune(c - 'A' + 10)
		default:
			return 0, false
		}
	}
	return r, true
}

// Bytes returns a copy of the secret bytes.
func (s SecretBytes) Bytes() []byte {
	return append([]byte(nil), s.data...)
}

// Len returns the secret length in bytes.
func (s SecretBytes) Len() int { return len(s.data) }

// Clear zeroes and drops the secret bytes.
func (s *SecretBytes) Clear() {
	for i := range s.data {
		s.data[i] = 0
	}
	s.data = nil
}

func (s SecretBytes) String() string   { return "[redacted]" }
func (s SecretBytes) GoString() string { return "github.SecretBytes([redacted])" }

// Format implements fmt.Formatter so every formatting verb stays redacted.
func (s SecretBytes) Format(state fmt.State, verb rune) {
	_, _ = state.Write([]byte("[redacted]"))
}

// LogValue implements slog.LogValuer.
func (s SecretBytes) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// MarshalJSON returns the redacted placeholder, never the secret.
func (s SecretBytes) MarshalJSON() ([]byte, error) {
	return []byte(`"[redacted]"`), nil
}

// MarshalText returns the redacted placeholder, never the secret.
func (s SecretBytes) MarshalText() ([]byte, error) {
	return []byte("[redacted]"), nil
}

// ManifestConversion is the validated response from GitHub's
// POST /app-manifests/{code}/conversions endpoint. Secret fields redact
// themselves when formatted. Call Clear when done.
type ManifestConversion struct {
	ID            int64
	Slug          string
	Name          string
	HTMLURL       string
	ClientID      string
	ClientSecret  SecretBytes
	WebhookSecret SecretBytes
	PEM           SecretBytes
	Permissions   map[string]string
	Events        []string
}

// Clear zeroes and drops the conversion's secret buffers.
func (c *ManifestConversion) Clear() {
	if c == nil {
		return
	}
	c.ClientSecret.Clear()
	c.WebhookSecret.Clear()
	c.PEM.Clear()
}

func (c ManifestConversion) String() string {
	return fmt.Sprintf("github.ManifestConversion(id=%d slug=%s secrets=[redacted])", c.ID, c.Slug)
}

func (c ManifestConversion) GoString() string { return c.String() }

// ConvertAppManifest exchanges the single-use manifest code for the App's
// configuration. The request is unauthenticated, refuses redirects, caps the
// response at 1 MiB, validates every required field before returning and
// never includes the code, key or secrets in an error.
func (c *Client) ConvertAppManifest(ctx context.Context, code string) (ManifestConversion, error) {
	var out ManifestConversion
	if c == nil {
		return out, errors.New("github: nil client")
	}
	if !manifestCodePattern.MatchString(code) {
		return out, errors.New("github: invalid app manifest code")
	}
	u := c.baseURL + "app-manifests/" + url.PathEscape(code) + "/conversions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return out, errors.New("github: app manifest conversion request failed")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "merge-checkers")
	resp, err := c.http.Do(req)
	if err != nil {
		return out, errors.New("github: app manifest conversion request failed")
	}
	body, readErr := readCapped(resp.Body, maxManifestResponseBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		if errors.Is(readErr, ErrResponseTooLarge) {
			return out, fmt.Errorf("github: app manifest conversion: %w", ErrResponseTooLarge)
		}
		return out, errors.New("github: app manifest conversion response failed")
	}
	defer clear(body)
	if resp.StatusCode != http.StatusCreated {
		return out, &StatusError{Status: resp.StatusCode, Message: "app manifest conversion failed"}
	}
	var raw rawManifestConversion
	ok := false
	defer func() {
		if !ok {
			raw.ClientSecret.Clear()
			raw.WebhookSecret.Clear()
			raw.PEM.Clear()
		}
	}()
	if err := json.Unmarshal(body, &raw); err != nil {
		return out, errors.New("github: app manifest conversion response is invalid")
	}
	if err := validateConversion(&raw); err != nil {
		return out, err
	}
	out = ManifestConversion{
		ID:            raw.ID,
		Slug:          raw.Slug,
		Name:          raw.Name,
		HTMLURL:       raw.HTMLURL,
		ClientID:      raw.ClientID,
		ClientSecret:  raw.ClientSecret,
		WebhookSecret: raw.WebhookSecret,
		PEM:           raw.PEM,
		Permissions:   copyStringMap(raw.Permissions),
		Events:        append([]string(nil), raw.Events...),
	}
	ok = true
	return out, nil
}

type rawManifestConversion struct {
	ID            int64             `json:"id"`
	Slug          string            `json:"slug"`
	Name          string            `json:"name"`
	HTMLURL       string            `json:"html_url"`
	ClientID      string            `json:"client_id"`
	ClientSecret  SecretBytes       `json:"client_secret"`
	WebhookSecret SecretBytes       `json:"webhook_secret"`
	PEM           SecretBytes       `json:"pem"`
	Permissions   map[string]string `json:"permissions"`
	Events        []string          `json:"events"`
}

func validateConversion(raw *rawManifestConversion) error {
	if raw.ID <= 0 {
		return errors.New("github: app manifest conversion response has no app id")
	}
	if !manifestSlugPattern.MatchString(raw.Slug) {
		return errors.New("github: app manifest conversion response has an invalid slug")
	}
	if strings.TrimSpace(raw.Name) == "" || len(raw.Name) > 100 || hasControlChar(raw.Name) {
		return errors.New("github: app manifest conversion response has an invalid name")
	}
	if !printableToken(raw.ClientID, 1, 200) {
		return errors.New("github: app manifest conversion response has an invalid client id")
	}
	if !printableSecretBytes(raw.ClientSecret, 1, maxManifestSecretLen) {
		return errors.New("github: app manifest conversion response has an invalid client secret")
	}
	if !printableSecretBytes(raw.WebhookSecret, 1, maxManifestSecretLen) {
		return errors.New("github: app manifest conversion response has an invalid webhook secret")
	}
	pemCopy := raw.PEM.Bytes()
	pemErr := validateRSAKeyPEM(pemCopy)
	clear(pemCopy)
	if pemErr != nil {
		return errors.New("github: app manifest conversion response has an invalid private key")
	}
	if !validConversionPermissions(raw.Permissions) {
		return errors.New("github: app manifest conversion response has unexpected permissions")
	}
	if !validConversionEvents(raw.Events) {
		return errors.New("github: app manifest conversion response has unexpected events")
	}
	return nil
}

func printableSecretBytes(s SecretBytes, minLen, maxLen int) bool {
	if s.Len() < minLen || s.Len() > maxLen {
		return false
	}
	for _, b := range s.data {
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

func printableToken(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validateRSAKeyPEM(pemBytes []byte) error {
	if len(pemBytes) == 0 || len(pemBytes) > 64<<10 || !utf8.Valid(pemBytes) {
		return errors.New("invalid PEM")
	}
	block, rest := pem.Decode(pemBytes)
	if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("invalid PEM")
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return errors.New("invalid RSA key")
		}
		key = parsed
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return errors.New("invalid RSA key")
		}
		rsaKey, isRSA := parsed.(*rsa.PrivateKey)
		if !isRSA {
			return errors.New("not an RSA key")
		}
		key = rsaKey
	default:
		return errors.New("unsupported PEM type")
	}
	if key == nil || key.N == nil || key.N.BitLen() < 2048 || key.Validate() != nil {
		return errors.New("invalid RSA key")
	}
	return nil
}

func validConversionPermissions(perms map[string]string) bool {
	if len(perms) < len(gateAppPermissions) {
		return false
	}
	seen := 0
	for k, v := range perms {
		if want, ok := gateAppPermissions[k]; ok {
			if v != want {
				return false
			}
			seen++
			continue
		}
		// GitHub implicitly reports metadata:read on every App.
		if k == "metadata" && v == "read" {
			continue
		}
		return false
	}
	return seen == len(gateAppPermissions)
}

func validConversionEvents(events []string) bool {
	if len(events) != len(gateAppEvents) {
		return false
	}
	want := map[string]bool{}
	for _, e := range gateAppEvents {
		want[e] = true
	}
	seen := map[string]bool{}
	for _, e := range events {
		if !want[e] || seen[e] {
			return false
		}
		seen[e] = true
	}
	return len(seen) == len(want)
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
