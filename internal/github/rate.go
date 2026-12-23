package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Rate is the parsed rate-limit state from a GitHub response.
type Rate struct {
	Limit         int
	Remaining     int
	Reset         time.Time
	RetryAfter    time.Duration
	HasRetryAfter bool
	HasRemaining  bool
}

// RateLimitError is returned for a 403 or 429 rate-limit response.
type RateLimitError struct {
	Status        int
	Message       string
	Rate          Rate
	RetryAfter    time.Duration
	HasRetryAfter bool
}

func (e *RateLimitError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = "rate limit exceeded"
	}
	return fmt.Sprintf("github: rate limit (%d): %s", e.Status, msg)
}

// StatusError is a non-2xx GitHub API response that is not a rate limit.
type StatusError struct {
	Status  int
	Message string
}

func (e *StatusError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("github: status %d", e.Status)
	}
	return fmt.Sprintf("github: status %d: %s", e.Status, e.Message)
}

// ErrNotModified is returned internally for a 304 conditional response.
var ErrNotModified = errors.New("github: not modified")

// ErrDiffTooLarge marks a 406 or too_large diff response.
var ErrDiffTooLarge = errors.New("github: diff too large")

// RateError is a rate limit response from the API.
func parseRate(h http.Header) Rate {
	var r Rate
	if v := h.Get("X-RateLimit-Limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			r.Limit = n
		}
	}
	if v := h.Get("X-RateLimit-Remaining"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			r.Remaining = n
			r.HasRemaining = true
		}
	}
	if v := h.Get("X-RateLimit-Reset"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			r.Reset = time.Unix(n, 0).UTC()
		}
	}
	if v := h.Get("Retry-After"); v != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && secs >= 0 {
			r.RetryAfter = time.Duration(secs) * time.Second
			r.HasRetryAfter = true
		} else if t, err := http.ParseTime(v); err == nil {
			d := time.Until(t)
			if d < 0 {
				d = 0
			}
			r.RetryAfter = d
			r.HasRetryAfter = true
		}
	}
	return r
}

type rawResponse struct {
	Status int
	Header http.Header
	Body   []byte
	Rate   Rate
}

func (c *InstallationClient) request(ctx context.Context, method, path string, query map[string]string, headers map[string]string, accept string) (*rawResponse, error) {
	if c == nil || c.client == nil || len(c.token) == 0 {
		return nil, errors.New("github: nil installation client")
	}
	return c.client.doTokenRequest(ctx, c.token, method, path, query, headers, accept)
}

// doTokenRequest performs one explicit-base API request with token, no
// redirects (enforced by the client), capped response bodies and sorted query
// parameters for deterministic URLs. Error text never includes the token.
func (c *Client) doTokenRequest(ctx context.Context, token []byte, method, path string, query map[string]string, headers map[string]string, accept string) (*rawResponse, error) {
	if c == nil || len(token) == 0 {
		return nil, errors.New("github: token is required")
	}
	u := c.baseURL + strings.TrimPrefix(path, "/")
	if len(query) > 0 {
		var b strings.Builder
		b.WriteByte('?')
		first := true
		keys := make([]string, 0, len(query))
		for k := range query {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !first {
				b.WriteByte('&')
			}
			first = false
			b.WriteString(urlQueryEscape(k))
			b.WriteByte('=')
			b.WriteString(urlQueryEscape(query[k]))
		}
		u += b.String()
	}
	return c.doRawURL(ctx, token, method, u, headers, accept)
}

func (c *Client) doRawURL(ctx context.Context, token []byte, method, rawURL string, headers map[string]string, accept string) (*rawResponse, error) {
	if c == nil || len(token) == 0 {
		return nil, errors.New("github: token is required")
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("github: create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+string(token))
	req.Header.Set("User-Agent", "merge-checkers")
	if accept == "" {
		accept = "application/vnd.github+json"
	}
	req.Header.Set("Accept", accept)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	rate := parseRate(resp.Header)
	raw := &rawResponse{Status: resp.StatusCode, Header: resp.Header, Body: data, Rate: rate}
	if resp.StatusCode == http.StatusNotModified {
		return raw, ErrNotModified
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, nil
	}
	msg := githubErrorMessage(data)
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		isRate := resp.StatusCode == http.StatusTooManyRequests ||
			(rate.HasRemaining && rate.Remaining <= 0) || rate.HasRetryAfter ||
			strings.Contains(strings.ToLower(msg), "rate limit")
		if isRate {
			return raw, &RateLimitError{Status: resp.StatusCode, Message: msg, Rate: rate, RetryAfter: rate.RetryAfter, HasRetryAfter: rate.HasRetryAfter}
		}
	}
	if resp.StatusCode == http.StatusNotAcceptable ||
		strings.Contains(strings.ToLower(msg), "too_large") ||
		strings.Contains(strings.ToLower(msg), "too large") {
		if resp.StatusCode == http.StatusNotAcceptable || strings.Contains(strings.ToLower(msg), "too_large") {
			return raw, fmt.Errorf("%w: %s", ErrDiffTooLarge, msg)
		}
	}
	return raw, &StatusError{Status: resp.StatusCode, Message: msg}
}

func urlQueryEscape(s string) string {
	// GitHub query values here are small ASCII parameters; use the standard
	// library through net/url to avoid hand-rolling escapes.
	return queryEscape(s)
}

func githubErrorMessage(data []byte) string {
	var obj struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(data, &obj); err == nil && obj.Message != "" {
		return obj.Message
	}
	return strings.TrimSpace(string(bytes.TrimSpace(data)))
}
