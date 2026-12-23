package github

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	gogithub "github.com/google/go-github/v93/github"
)

const (
	// MaxResponseBytes bounds every GitHub API response body.
	MaxResponseBytes int64 = 4 << 20
	defaultTimeout         = 30 * time.Second
)

// ErrResponseTooLarge means a GitHub response exceeded MaxResponseBytes.
var ErrResponseTooLarge = errors.New("github: response exceeds size limit")

// Client is a GitHub API client fixed to one explicit base URL.
type Client struct {
	baseURL string
	http    *http.Client
	goGH    *gogithub.Client
}

// New returns a client for baseURL. baseURL must be an absolute http(s) URL
// with no userinfo, query or fragment; it is normalized with a trailing slash.
// There is no default endpoint. Redirects are refused, timeouts are set and
// response bodies are capped at MaxResponseBytes.
func New(baseURL string, httpClient *http.Client) (*Client, error) {
	if baseURL == "" {
		return nil, errors.New("github: base URL is required")
	}
	if strings.TrimSpace(baseURL) != baseURL {
		return nil, errors.New("github: base URL has surrounding whitespace")
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("github: invalid base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("github: base URL must use http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("github: base URL has no host")
	}
	if u.User != nil {
		return nil, errors.New("github: base URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("github: base URL must not contain a query, fragment or opaque part")
	}
	if u.Path != "" {
		if !strings.HasSuffix(u.Path, "/") {
			u.Path += "/"
		}
	} else {
		u.Path = "/"
	}
	normalized := u.String()

	var hc http.Client
	if httpClient != nil {
		hc = *httpClient
	}
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return fmt.Errorf("github: redirects are refused (%s)", req.URL.Redacted())
	}
	if hc.Timeout <= 0 {
		hc.Timeout = defaultTimeout
	}
	transport := hc.Transport
	if transport == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		t.TLSHandshakeTimeout = 10 * time.Second
		t.ResponseHeaderTimeout = 15 * time.Second
		t.IdleConnTimeout = 30 * time.Second
		transport = t
	}
	hc.Transport = &limitTransport{base: transport, max: MaxResponseBytes}

	base := normalized
	gh, err := gogithub.NewClient(
		gogithub.WithHTTPClient(&hc),
		gogithub.WithURLs(&base, &base),
		gogithub.WithUserAgent("merge-checkers"),
	)
	if err != nil {
		return nil, fmt.Errorf("github: create client: %w", err)
	}
	return &Client{baseURL: normalized, http: &hc, goGH: gh}, nil
}

// BaseURL returns the normalized API base URL.
func (c *Client) BaseURL() string { return c.baseURL }

func (c *Client) withToken(token string) (*gogithub.Client, error) {
	if token == "" {
		return nil, errors.New("github: token is required")
	}
	base := c.baseURL
	return gogithub.NewClient(
		gogithub.WithHTTPClient(c.http),
		gogithub.WithURLs(&base, &base),
		gogithub.WithAuthToken(token),
		gogithub.WithUserAgent("merge-checkers"),
	)
}

// AppJWTSigner signs short-lived GitHub App JWTs. appkey.JWTSigner satisfies
// it; the seam lives here so this package does not import the secrets tree.
type AppJWTSigner interface {
	SignAppJWT(ctx context.Context, appID string, now time.Time) (string, error)
}

// AppClient authenticates as a GitHub App with short-lived RS256 JWTs signed
// through an AppJWTSigner.
type AppClient struct {
	client *Client
	signer AppJWTSigner
	appID  string
}

// NewAppClient returns an App client for appID using signer.
func (c *Client) NewAppClient(signer AppJWTSigner, appID string) (*AppClient, error) {
	if c == nil {
		return nil, errors.New("github: nil client")
	}
	if signer == nil {
		return nil, errors.New("github: App JWT signer is required")
	}
	if appID == "" {
		return nil, errors.New("github: App id is required")
	}
	return &AppClient{client: c, signer: signer, appID: appID}, nil
}

func (a *AppClient) gh(ctx context.Context) (*gogithub.Client, error) {
	jwt, err := a.signer.SignAppJWT(ctx, a.appID, time.Now())
	if err != nil {
		return nil, fmt.Errorf("github: sign App JWT: %w", err)
	}
	return a.client.withToken(jwt)
}

// InstallationClient authenticates as one installation with an installation
// token. Call Clear when done so the token is not retained in memory.
type InstallationClient struct {
	gh     *gogithub.Client
	client *Client
	token  []byte
}

// InstallationClient returns a client using token. The token is never logged.
func (c *Client) InstallationClient(token string) (*InstallationClient, error) {
	if c == nil {
		return nil, errors.New("github: nil client")
	}
	gh, err := c.withToken(token)
	if err != nil {
		return nil, err
	}
	return &InstallationClient{gh: gh, client: c, token: []byte(token)}, nil
}

// Clear removes the installation token from this client. The client cannot be
// used after Clear returns.
func (c *InstallationClient) Clear() {
	if c == nil {
		return
	}
	clear(c.token)
	c.token = nil
	c.gh = nil
}

// AdminClient is an explicit user/admin-token client. It exists for the one
// admin-token path (mc init plan/org inventory); doctor never constructs one.
// Call Clear when done.
type AdminClient struct {
	client *Client
	token  []byte
}

// AdminClient returns a client using an explicit admin/user token. The token
// is copied; the caller should clear its own copy.
func (c *Client) AdminClient(token []byte) (*AdminClient, error) {
	if c == nil {
		return nil, errors.New("github: nil client")
	}
	if len(token) == 0 {
		return nil, errors.New("github: token is required")
	}
	cp := append([]byte(nil), token...)
	return &AdminClient{client: c, token: cp}, nil
}

// Clear removes the admin token from this client.
func (a *AdminClient) Clear() {
	if a == nil {
		return
	}
	clear(a.token)
	a.token = nil
}

type limitTransport struct {
	base http.RoundTripper
	max  int64
}

func (t *limitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.ContentLength > t.max {
		_ = resp.Body.Close()
		return nil, ErrResponseTooLarge
	}
	resp.Body = &limitedBody{rc: resp.Body, left: t.max}
	return resp, nil
}

type limitedBody struct {
	rc   io.ReadCloser
	left int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		var one [1]byte
		n, err := b.rc.Read(one[:])
		if n > 0 {
			return 0, ErrResponseTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	if b.left < 0 {
		return 0, ErrResponseTooLarge
	}
	return n, err
}

func (b *limitedBody) Close() error { return b.rc.Close() }

// InstallationClient returns an installation client for the App client's
// configured endpoint and token.
func (a *AppClient) InstallationClient(token string) (*InstallationClient, error) {
	if a == nil || a.client == nil {
		return nil, errors.New("github: nil App client")
	}
	return a.client.InstallationClient(token)
}
