package signer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client is the typed internal client the app uses for signer calls (#15 and
// #22). It is not part of the public /v1 API.
type Client struct {
	baseURL string
	http    *http.Client
}

// NewClient returns a client for a signer base URL such as
// http://127.0.0.1:20001. Redirects are refused.
func NewClient(baseURL string, httpClient *http.Client) (*Client, error) {
	if baseURL == "" {
		return nil, errors.New("signer client: base URL is required")
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("signer client: invalid base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("signer client: base URL must use http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("signer client: base URL has no host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("signer client: base URL must not contain userinfo, query or fragment")
	}
	base := strings.TrimRight(u.String(), "/") + "/"

	var hc http.Client
	if httpClient != nil {
		hc = *httpClient
	}
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return fmt.Errorf("signer client: redirects are refused (%s)", req.URL.Redacted())
	}
	if hc.Timeout <= 0 {
		hc.Timeout = 30 * time.Second
	}
	return &Client{baseURL: base, http: &hc}, nil
}

func (c *Client) do(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("signer client: encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("signer client: create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("signer client: request: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("signer client: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var pb problemBody
		_ = json.Unmarshal(data, &pb)
		code := pb.Code
		if code == "" {
			code = "invalid_response"
		}
		return &APIError{Status: resp.StatusCode, Code: code, Detail: pb.Detail}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("signer client: decode response: %w", err)
	}
	return nil
}

// MintReadToken calls POST /internal/v1/mint-read-token.
func (c *Client) MintReadToken(ctx context.Context, req MintRequest) (MintResponse, error) {
	var out MintResponse
	if err := c.do(ctx, "internal/v1/mint-read-token", req, &out); err != nil {
		return MintResponse{}, err
	}
	return out, nil
}

// Settle calls POST /internal/v1/settle.
func (c *Client) Settle(ctx context.Context, req SettleRequest) (SettleResponse, error) {
	var out SettleResponse
	if err := c.do(ctx, "internal/v1/settle", req, &out); err != nil {
		return SettleResponse{}, err
	}
	return out, nil
}
