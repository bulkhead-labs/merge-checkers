package models

import (
	"bytes"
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
	"unicode/utf8"
)

const (
	// MaxResponseBytes is the hard response body cap (1 MiB) enforced before
	// parsing any provider response.
	MaxResponseBytes = 1 << 20

	maxBaseURLBytes = 2048
	maxAPIKeyBytes  = 8192
)

// ValidateBaseURL enforces the endpoint rules for model providers: HTTPS
// only, with plain HTTP allowed only for localhost or a loopback IP literal.
// Userinfo, query strings, fragments, NUL/control characters and empty hosts
// are refused.
func ValidateBaseURL(raw string) error {
	if raw == "" || len(raw) > maxBaseURLBytes {
		return fmt.Errorf("base_url is empty or too long")
	}
	if !utf8.ValidString(raw) {
		return fmt.Errorf("base_url is not valid UTF-8")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || r == ' ' {
			return fmt.Errorf("base_url contains a control character or space")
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
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		host := u.Hostname()
		if !isLoopbackHost(host) {
			return fmt.Errorf("base_url must use https (plain http is allowed only for localhost or loopback)")
		}
	default:
		return fmt.Errorf("base_url scheme must be https")
	}
	if u.Opaque != "" {
		return fmt.Errorf("base_url is not a valid absolute URL")
	}
	if u.Path != "" && !strings.HasPrefix(u.Path, "/") {
		return fmt.Errorf("base_url path is invalid")
	}
	if strings.Contains(u.EscapedPath(), "%2f") || strings.Contains(u.EscapedPath(), "%2F") {
		return fmt.Errorf("base_url path is invalid")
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

// OpenAICompatible is the minimal OpenAI chat-completions client. It sends
// one unadorned user message containing the caller's rendered prompt, reads a
// bounded 1 MiB response, requires usage, classifies refusals and transport
// faults, never follows redirects and never reads environment variables.
type OpenAICompatible struct {
	baseURL string
	apiKey  []byte
	client  *http.Client
}

// NewOpenAICompatible constructs a client for baseURL with apiKey. The key is
// copied; the caller should clear its own copy and call Close when done.
// baseURL must already pass ValidateBaseURL and apiKey must be non-empty
// visible printable ASCII (no whitespace or control characters). Errors never
// include the key.
func NewOpenAICompatible(baseURL string, apiKey []byte) (*OpenAICompatible, error) {
	if err := ValidateBaseURL(baseURL); err != nil {
		return nil, &Error{Code: CodeInvalidBaseURL}
	}
	if err := validateAPIKey(apiKey); err != nil {
		return nil, err
	}
	keyCopy := append([]byte(nil), apiKey...)
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &OpenAICompatible{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  keyCopy,
		client: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func validateAPIKey(key []byte) error {
	if len(key) == 0 || len(key) > maxAPIKeyBytes {
		return &Error{Code: CodeInvalidAPIKey}
	}
	for _, b := range key {
		if b < 0x21 || b > 0x7e {
			return &Error{Code: CodeInvalidAPIKey}
		}
	}
	return nil
}

// Close clears the in-memory copy of the API key. It is safe to call more
// than once.
func (c *OpenAICompatible) Close() error {
	if c == nil {
		return nil
	}
	clear(c.apiKey)
	c.apiKey = nil
	return nil
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model     string        `json:"model"`
	Messages  []chatMessage `json:"messages"`
	MaxTokens int64         `json:"max_tokens"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content json.RawMessage `json:"content"`
			Refusal *string         `json:"refusal"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     *int64 `json:"prompt_tokens"`
		CompletionTokens *int64 `json:"completion_tokens"`
	} `json:"usage"`
}

// Generate performs one chat-completions call. The caller's context controls
// cancellation and timeout. Transport timeouts and provider faults are
// returned as classified Response kinds; malformed requests, missing or
// invalid usage, oversized responses and cancellation return *Error.
func (c *OpenAICompatible) Generate(ctx context.Context, req Request) (Response, error) {
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Response{Kind: KindTimeout}, nil
		}
		return Response{}, &Error{Code: CodeCanceled}
	}
	if c == nil || len(c.apiKey) == 0 {
		return Response{}, &Error{Code: CodeInvalidAPIKey}
	}
	if req.Model == "" || len(req.Model) > 64 || req.Prompt == "" || req.MaxOutputTokens <= 0 {
		return Response{}, &Error{Code: CodeInvalidRequest}
	}
	body, err := json.Marshal(chatRequest{
		Model:     req.Model,
		Messages:  []chatMessage{{Role: "user", Content: req.Prompt}},
		MaxTokens: req.MaxOutputTokens,
	})
	if err != nil {
		return Response{}, &Error{Code: CodeInvalidRequest}
	}
	defer clear(body)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Response{}, &Error{Code: CodeInvalidBaseURL}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+string(c.apiKey))
	resp, err := c.client.Do(httpReq)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
			return Response{Kind: KindTimeout}, nil
		}
		if ctx.Err() != nil {
			return Response{}, &Error{Code: CodeCanceled}
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return Response{Kind: KindTimeout}, nil
		}
		return Response{Kind: KindProviderError}, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Response{Kind: KindProviderError}, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Response{Kind: KindTimeout}, nil
		}
		if ctx.Err() != nil {
			return Response{}, &Error{Code: CodeCanceled}
		}
		return Response{Kind: KindProviderError}, nil
	}
	defer clear(data)
	if len(data) > MaxResponseBytes {
		return Response{}, &Error{Code: CodeResponseTooLarge}
	}
	var env chatResponse
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&env); err != nil {
		return Response{Kind: KindProviderError}, nil
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Response{Kind: KindProviderError}, nil
	}
	usage, err := decodeUsage(env.Usage)
	if err != nil {
		return Response{}, err
	}
	if len(env.Choices) != 1 {
		return Response{Kind: KindProviderError}, nil
	}
	choice := env.Choices[0]
	if choice.FinishReason == "content_filter" || choice.FinishReason == "refusal" ||
		(choice.Message.Refusal != nil && strings.TrimSpace(*choice.Message.Refusal) != "") {
		return Response{Kind: KindRefusal, Usage: usage}, nil
	}
	if len(choice.Message.Content) == 0 || string(choice.Message.Content) == "null" {
		return Response{Kind: KindProviderError}, nil
	}
	var content string
	if err := json.Unmarshal(choice.Message.Content, &content); err != nil {
		return Response{Kind: KindProviderError}, nil
	}
	return Response{Kind: KindOK, Text: content, Usage: usage}, nil
}

func decodeUsage(u *struct {
	PromptTokens     *int64 `json:"prompt_tokens"`
	CompletionTokens *int64 `json:"completion_tokens"`
}) (Usage, error) {
	const maxSafe = int64(1) << 53
	if u == nil || u.PromptTokens == nil || u.CompletionTokens == nil {
		return Usage{}, &Error{Code: CodeMissingUsage}
	}
	p, c := *u.PromptTokens, *u.CompletionTokens
	if p < 0 || c < 0 || p > maxSafe || c > maxSafe {
		return Usage{}, &Error{Code: CodeInvalidUsage}
	}
	return Usage{PromptTokens: p, CompletionTokens: c}, nil
}
