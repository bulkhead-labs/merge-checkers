package github

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

// ErrOAuth means a GitHub App user OAuth step failed. Its text never includes
// a token, code, verifier or client secret.
var ErrOAuth = errors.New("github: OAuth failed")

const maxOAuthResponseBytes = 1 << 20

// OAuth drives GitHub App user sign-in against one explicit web and API base
// URL. Tokens are used only to read GET /user and are then discarded and
// cleared; never stored, logged or refreshed.
type OAuth struct {
	api        *Client
	webBase    string
	clientID   string
	secret     []byte
	httpClient *http.Client
}

// NewOAuth returns a GitHub App user OAuth client. The web URL must pass
// settings.ValidateGitHubWebURL and the API URL follows github.New's rules.
func NewOAuth(apiBaseURL, webURL, clientID string, clientSecret []byte, httpClient *http.Client) (*OAuth, error) {
	if settings.ValidateGitHubWebURL(webURL) != nil {
		return nil, errors.New("github: invalid web URL")
	}
	if strings.TrimSpace(clientID) != clientID || clientID == "" || strings.ContainsAny(clientID, " \t\r\n") {
		return nil, errors.New("github: OAuth client id is required")
	}
	if len(clientSecret) == 0 {
		return nil, errors.New("github: OAuth client secret is required")
	}
	api, err := New(apiBaseURL, httpClient)
	if err != nil {
		return nil, err
	}
	web := strings.TrimRight(webURL, "/")
	hc := oauthHTTPClient(httpClient)
	secretCopy := append([]byte(nil), clientSecret...)
	return &OAuth{api: api, webBase: web, clientID: clientID, secret: secretCopy, httpClient: hc}, nil
}

func oauthHTTPClient(base *http.Client) *http.Client {
	var hc http.Client
	if base != nil {
		hc = *base
	}
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return errors.New("github: redirects are refused")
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
	hc.Transport = &limitTransport{base: transport, max: maxOAuthResponseBytes}
	return &hc
}

// ClientID returns the non-secret OAuth client id.
func (o *OAuth) ClientID() string { return o.clientID }

// DeriveKey returns a 32-byte key derived from the OAuth client secret and a
// domain-separation label. It is used to seal the short-lived OAuth cookie.
func (o *OAuth) DeriveKey(label string) []byte {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write([]byte{0})
	h.Write(o.secret)
	return h.Sum(nil)
}

// AuthorizeURL returns the GitHub App user authorize URL with state and PKCE
// S256 and no scopes. The redirect URI must be exact. It always asks GitHub to
// show the account picker, so a wrong account can be changed on a second try.
func (o *OAuth) AuthorizeURL(redirectURI, state, codeChallenge string) string {
	u, _ := url.Parse(o.webBase + "/login/oauth/authorize")
	q := url.Values{}
	q.Set("client_id", o.clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	q.Set("prompt", "select_account")
	u.RawQuery = q.Encode()
	return u.String()
}

// OAuthUser is the verified GitHub identity returned by GET /user.
type OAuthUser struct {
	ID    int64
	Login string
}

// ExchangeUser exchanges the authorization code with PKCE, reads GET /user
// and discards the access token. The token is never stored, returned or
// logged.
func (o *OAuth) ExchangeUser(ctx context.Context, code, verifier, redirectURI string) (OAuthUser, error) {
	if code == "" || verifier == "" || redirectURI == "" {
		return OAuthUser{}, fmt.Errorf("%w: missing exchange input", ErrOAuth)
	}
	form := url.Values{}
	form.Set("client_id", o.clientID)
	form.Set("client_secret", string(o.secret))
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", verifier)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.webBase+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return OAuthUser{}, fmt.Errorf("%w: token request", ErrOAuth)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "merge-checkers")
	resp, err := o.httpClient.Do(req)
	if err != nil {
		return OAuthUser{}, fmt.Errorf("%w: token request", ErrOAuth)
	}
	body, readErr := readCapped(resp.Body, maxOAuthResponseBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		return OAuthUser{}, fmt.Errorf("%w: token response", ErrOAuth)
	}
	defer clear(body)
	if resp.StatusCode != http.StatusOK {
		return OAuthUser{}, fmt.Errorf("%w: token status %d", ErrOAuth, resp.StatusCode)
	}
	var tokenResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		Error       string `json:"error"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return OAuthUser{}, fmt.Errorf("%w: token response", ErrOAuth)
	}
	if tokenResp.Error != "" || tokenResp.AccessToken == "" {
		return OAuthUser{}, fmt.Errorf("%w: token refused", ErrOAuth)
	}
	tokenBytes := []byte(tokenResp.AccessToken)
	tokenResp.AccessToken = ""
	defer clear(tokenBytes)

	userReq, err := http.NewRequestWithContext(ctx, http.MethodGet, o.api.baseURL+"user", nil)
	if err != nil {
		return OAuthUser{}, fmt.Errorf("%w: user request", ErrOAuth)
	}
	userReq.Header.Set("Authorization", "Bearer "+string(tokenBytes))
	userReq.Header.Set("Accept", "application/vnd.github+json")
	userReq.Header.Set("User-Agent", "merge-checkers")
	userResp, err := o.api.http.Do(userReq)
	if err != nil {
		return OAuthUser{}, fmt.Errorf("%w: user request", ErrOAuth)
	}
	userBody, readErr := readCapped(userResp.Body, maxOAuthResponseBytes)
	_ = userResp.Body.Close()
	if readErr != nil {
		return OAuthUser{}, fmt.Errorf("%w: user response", ErrOAuth)
	}
	defer clear(userBody)
	if userResp.StatusCode != http.StatusOK {
		return OAuthUser{}, fmt.Errorf("%w: user status %d", ErrOAuth, userResp.StatusCode)
	}
	var user struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
	}
	if err := json.Unmarshal(userBody, &user); err != nil || user.ID <= 0 || user.Login == "" {
		return OAuthUser{}, fmt.Errorf("%w: user response", ErrOAuth)
	}
	return OAuthUser{ID: user.ID, Login: user.Login}, nil
}

func readCapped(r io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		clear(data)
		return nil, err
	}
	if int64(len(data)) > max {
		clear(data)
		return nil, ErrResponseTooLarge
	}
	return data, nil
}
