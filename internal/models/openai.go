package models

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

// OpenAICompatible is the OpenAI-compatible chat-completions adapter. It sends
// one user message (optionally preceded by a system message), never sends
// tools or a temperature, reads a bounded 1 MiB response, requires usage,
// strips reasoning before parsing, classifies refusals and transport faults,
// never follows redirects and never reads environment variables.
//
// Generate is the legacy #71 single-attempt seam used by mc eval real mode.
// Complete is the M3 adapter seam with structured-output tiers, reasoning
// extraction and one bounded infrastructure retry.
type OpenAICompatible struct {
	baseURL string
	client  *http.Client

	apiKey []byte // legacy fixed key copy; cleared on Close
	opts   AdapterOptions

	keySource KeySource
	keyName   string
}

// NewOpenAICompatible constructs the legacy #71 client for baseURL with
// apiKey. The key is copied; the caller should clear its own copy and call
// Close when done. baseURL must pass ValidateBaseURL and apiKey must be
// non-empty visible printable ASCII. Errors never include the key.
func NewOpenAICompatible(baseURL string, apiKey []byte) (*OpenAICompatible, error) {
	if err := ValidateBaseURL(baseURL); err != nil {
		return nil, &Error{Code: CodeInvalidBaseURL}
	}
	if !validateKeyBytes(apiKey) {
		return nil, &Error{Code: CodeInvalidAPIKey}
	}
	return &OpenAICompatible{
		baseURL: strings.TrimRight(baseURL, "/"),
		client:  newSafeHTTPClient(nil),
		apiKey:  append([]byte(nil), apiKey...),
		opts:    AdapterOptions{}.normalized(),
	}, nil
}

// NewOpenAIAdapter constructs the M3 adapter. Keys are resolved through
// source using keyName; no key is stored in the adapter between calls.
func NewOpenAIAdapter(baseURL, keyName string, source KeySource, opts AdapterOptions) (*OpenAICompatible, error) {
	if err := ValidateBaseURL(baseURL); err != nil {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	if err := ValidateKeyName(keyName); err != nil || source == nil {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	return &OpenAICompatible{
		baseURL:   strings.TrimRight(baseURL, "/"),
		client:    newSafeHTTPClient(nil),
		opts:      opts.normalized(),
		keySource: source,
		keyName:   keyName,
	}, nil
}

// Close clears any legacy in-memory key copy and closes idle connections. It
// is safe to call more than once.
func (c *OpenAICompatible) Close() error {
	if c == nil {
		return nil
	}
	clear(c.apiKey)
	c.apiKey = nil
	if c.client != nil {
		c.client.CloseIdleConnections()
	}
	return nil
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponseFormat struct {
	Type       string                `json:"type"`
	JSONSchema *chatJSONSchemaFormat `json:"json_schema,omitempty"`
}

type chatJSONSchemaFormat struct {
	Name   string          `json:"name"`
	Strict bool            `json:"strict"`
	Schema json.RawMessage `json:"schema"`
}

type chatRequest struct {
	Model          string              `json:"model"`
	Messages       []chatMessage       `json:"messages"`
	MaxTokens      int64               `json:"max_tokens"`
	ResponseFormat *chatResponseFormat `json:"response_format,omitempty"`
}

func buildChatRequest(req Request, legacy bool) ([]byte, int, error) {
	if legacy {
		if req.Model == "" || len(req.Model) > 64 || req.Prompt == "" || req.MaxOutputTokens <= 0 {
			return nil, 0, &Error{Code: CodeInvalidRequest}
		}
	} else {
		if err := ValidateModelID(req.Model); err != nil {
			return nil, 0, &Error{Code: CodeModelConfigInvalid}
		}
		if req.Prompt == "" || req.MaxOutputTokens <= 0 || req.MaxOutputTokens > 1_000_000 {
			return nil, 0, &Error{Code: CodeModelConfigInvalid}
		}
		if req.Fallback {
			return nil, 0, &Error{Code: CodeModelConfigInvalid}
		}
	}
	if err := checkPromptContent(req.System, req.Prompt); err != nil {
		return nil, 0, err
	}
	messages := make([]chatMessage, 0, 2)
	if req.System != "" {
		messages = append(messages, chatMessage{Role: "system", Content: req.System})
	}
	messages = append(messages, chatMessage{Role: "user", Content: req.Prompt})

	tier := req.StructuredOutputTier
	if tier != 0 && (tier < StructuredTierJSONSchema || tier > StructuredTierText) {
		return nil, 0, &Error{Code: CodeModelConfigInvalid}
	}
	if !legacy && (tier < StructuredTierJSONSchema || tier > StructuredTierText) {
		return nil, 0, &Error{Code: CodeModelConfigInvalid}
	}
	var rf *chatResponseFormat
	switch tier {
	case StructuredTierJSONSchema:
		if _, err := validateSchema(req); err != nil {
			return nil, 0, err
		}
		name := req.SchemaName
		if name == "" {
			name = "response"
		}
		if err := validateSchemaName(name); err != nil {
			return nil, 0, &Error{Code: CodeModelConfigInvalid}
		}
		rf = &chatResponseFormat{
			Type: "json_schema",
			JSONSchema: &chatJSONSchemaFormat{
				Name:   name,
				Strict: true,
				Schema: append(json.RawMessage(nil), req.JSONSchema...),
			},
		}
	case StructuredTierJSONObject:
		rf = &chatResponseFormat{Type: "json_object"}
	case StructuredTierText, 0:
		// plain text; no response_format
	}
	body, err := json.Marshal(chatRequest{
		Model:          req.Model,
		Messages:       messages,
		MaxTokens:      req.MaxOutputTokens,
		ResponseFormat: rf,
	})
	if err != nil {
		return nil, 0, &Error{Code: CodeInvalidRequest}
	}
	if err := checkRequestBodySize(len(body)); err != nil {
		return nil, 0, err
	}
	return body, tier, nil
}

type chatRawResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content          json.RawMessage `json:"content"`
			Refusal          json.RawMessage `json:"refusal"`
			ReasoningContent json.RawMessage `json:"reasoning_content"`
			Reasoning        json.RawMessage `json:"reasoning"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage json.RawMessage `json:"usage"`
}

func decodeRawJSONString(raw json.RawMessage) (string, bool, bool) {
	// returns value, present, valid. JSON null is treated as absent: for
	// content fields that is a malformed response (provider fault), while
	// optional refusal/reasoning fields commonly arrive as null and are valid.
	if len(raw) == 0 {
		return "", false, true
	}
	if strings.TrimSpace(string(raw)) == "null" {
		return "", false, true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", true, false
	}
	return s, true, true
}

// decodeOpenAIUsage classifies the raw response usage field. Absent, null or
// missing required token counts are usage_missing; a present malformed,
// negative or out-of-range value is usage_invalid.
func decodeOpenAIUsage(raw json.RawMessage) (Usage, string) {
	const maxSafe = int64(1) << 53
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return Usage{}, "usage_missing"
	}
	var u struct {
		PromptTokens     *int64 `json:"prompt_tokens"`
		CompletionTokens *int64 `json:"completion_tokens"`
	}
	if err := json.Unmarshal(raw, &u); err != nil {
		return Usage{}, "usage_invalid"
	}
	if u.PromptTokens == nil || u.CompletionTokens == nil {
		return Usage{}, "usage_missing"
	}
	p, c := *u.PromptTokens, *u.CompletionTokens
	if p < 0 || c < 0 || p > maxSafe || c > maxSafe {
		return Usage{}, "usage_invalid"
	}
	return Usage{PromptTokens: p, CompletionTokens: c}, ""
}

// decodeOpenAIUsageLoose decodes only the usage object from a response body,
// ignoring the rest of the envelope. It is used when the envelope or choices
// are type-malformed so valid decoded usage is still attached to the provider
// fault (#94).
func decodeOpenAIUsageLoose(data []byte) (Usage, bool) {
	var loose struct {
		Usage json.RawMessage `json:"usage"`
	}
	if err := json.Unmarshal(data, &loose); err != nil || len(loose.Usage) == 0 {
		return Usage{}, false
	}
	usage, issue := decodeOpenAIUsage(loose.Usage)
	if issue != "" {
		return Usage{}, false
	}
	return usage, true
}

func parseChatResponse(data []byte) attemptResult {
	var env chatRawResponse
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&env); err != nil {
		u, _ := decodeOpenAIUsageLoose(data)
		return attemptResult{resp: Response{Kind: KindProviderError, Usage: u}, failure: &attemptFailure{code: CodeProviderFault, legacyCode: CodeProviderFault}}
	}
	var extra any
	trailing := dec.Decode(&extra) != io.EOF
	if trailing {
		// Attach usage if it is valid even though the envelope is malformed.
		u, _ := decodeOpenAIUsage(env.Usage)
		resp := Response{Kind: KindProviderError, Usage: u}
		return attemptResult{resp: resp, failure: &attemptFailure{code: CodeProviderFault, legacyCode: CodeProviderFault}}
	}
	usage, usageIssue := decodeOpenAIUsage(env.Usage)
	if usageIssue == "usage_missing" {
		return attemptResult{
			resp: Response{Kind: KindProviderError},
			failure: &attemptFailure{
				code: CodeUsageMissing, legacyCode: CodeMissingUsage, isError: true,
			},
		}
	}
	if usageIssue == "usage_invalid" {
		return attemptResult{
			resp: Response{Kind: KindProviderError},
			failure: &attemptFailure{
				code: CodeInvalidUsage, legacyCode: CodeInvalidUsage, isError: true,
			},
		}
	}
	if len(env.Choices) != 1 {
		return attemptResult{
			resp:    Response{Kind: KindProviderError, Usage: usage},
			failure: &attemptFailure{code: CodeProviderFault, legacyCode: CodeProviderFault},
		}
	}
	choice := env.Choices[0]
	refusalText, _, refusalValid := decodeRawJSONString(choice.Message.Refusal)
	if !refusalValid {
		return attemptResult{
			resp:    Response{Kind: KindProviderError, Usage: usage},
			failure: &attemptFailure{code: CodeProviderFault, legacyCode: CodeProviderFault},
		}
	}
	finishLower := strings.ToLower(strings.TrimSpace(choice.FinishReason))
	refused := finishLower == "refusal" || finishLower == "content_filter" ||
		strings.Contains(finishLower, "refusal") || strings.TrimSpace(refusalText) != ""
	if refused {
		return attemptResult{
			resp: Response{
				Kind:         KindRefusal,
				Usage:        usage,
				Model:        env.Model,
				FinishReason: choice.FinishReason,
				Refused:      true,
			},
			failure: &attemptFailure{code: CodeRefusal},
		}
	}
	content, present, valid := decodeRawJSONString(choice.Message.Content)
	if !present || !valid {
		return attemptResult{
			resp:    Response{Kind: KindProviderError, Usage: usage},
			failure: &attemptFailure{code: CodeProviderFault, legacyCode: CodeProviderFault},
		}
	}
	reasoningContent, _, rcValid := decodeRawJSONString(choice.Message.ReasoningContent)
	if !rcValid {
		return attemptResult{
			resp:    Response{Kind: KindProviderError, Usage: usage},
			failure: &attemptFailure{code: CodeProviderFault, legacyCode: CodeProviderFault},
		}
	}
	if reasoningContent == "" {
		if alt, _, ok := decodeRawJSONString(choice.Message.Reasoning); !ok {
			return attemptResult{
				resp:    Response{Kind: KindProviderError, Usage: usage},
				failure: &attemptFailure{code: CodeProviderFault, legacyCode: CodeProviderFault},
			}
		} else {
			reasoningContent = alt
		}
	}
	text, reasoning, sawThink, sawReasoning := StripReasoning(content, reasoningContent)
	return attemptResult{
		resp: Response{
			Kind:                KindOK,
			Text:                text,
			RawText:             content,
			ReasoningText:       reasoning,
			Usage:               usage,
			Model:               env.Model,
			FinishReason:        choice.FinishReason,
			SawThinkTags:        sawThink,
			SawReasoningContent: sawReasoning,
		},
	}
}

func (c *OpenAICompatible) doChatAttempt(parent context.Context, req Request, secret Secret, body []byte, extract bool) attemptResult {
	attemptCtx := parent
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		attemptCtx, cancel = context.WithTimeout(parent, req.Timeout)
		defer cancel()
	}
	httpReq, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, c.baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return attemptResult{
			resp:    Response{Kind: KindProviderError},
			failure: &attemptFailure{code: CodeModelConfigInvalid, legacyCode: CodeInvalidBaseURL, isError: true},
		}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+string(secret.bytes()))
	resp, err := c.client.Do(httpReq)
	if err != nil {
		code, retryable := classifyTransportFailure(parent, err)
		if code == CodeInputTooLarge {
			return attemptResult{
				resp:    Response{Kind: KindProviderError},
				failure: &attemptFailure{code: code, legacyCode: code, isError: true},
			}
		}
		if code == CodeResponseTooLarge {
			return attemptResult{
				resp:    Response{Kind: KindProviderError},
				failure: &attemptFailure{code: code, legacyCode: code, isError: true},
			}
		}
		if code == CodeCanceled {
			return attemptResult{
				resp:    Response{Kind: KindProviderError},
				failure: &attemptFailure{code: code, legacyCode: code, isError: true},
			}
		}
		if code == CodeModelTimeout {
			return attemptResult{
				resp:    Response{Kind: KindTimeout},
				failure: &attemptFailure{code: CodeModelTimeout, retryable: retryable},
			}
		}
		return attemptResult{
			resp:    Response{Kind: KindProviderError},
			failure: &attemptFailure{code: CodeProviderFault, retryable: retryable},
		}
	}
	defer resp.Body.Close()
	requestID := resp.Header.Get("x-request-id")
	if requestID == "" {
		requestID = resp.Header.Get("request-id")
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		code, retryable := classifyTransportFailure(parent, err)
		switch code {
		case CodeResponseTooLarge:
			return attemptResult{
				resp:    Response{Kind: KindProviderError},
				failure: &attemptFailure{code: code, legacyCode: code, isError: true, httpStatus: resp.StatusCode},
			}
		case CodeCanceled:
			return attemptResult{
				resp:    Response{Kind: KindProviderError},
				failure: &attemptFailure{code: code, legacyCode: code, isError: true, httpStatus: resp.StatusCode},
			}
		case CodeModelTimeout:
			return attemptResult{
				resp:    Response{Kind: KindTimeout},
				failure: &attemptFailure{code: CodeModelTimeout, retryable: retryable, httpStatus: resp.StatusCode},
			}
		default:
			return attemptResult{
				resp:    Response{Kind: KindProviderError},
				failure: &attemptFailure{code: CodeProviderFault, retryable: retryable, httpStatus: resp.StatusCode},
			}
		}
	}
	defer clear(data)
	if resp.StatusCode != http.StatusOK {
		code, retryable := classifyHTTPStatus(resp.StatusCode)
		failure := &attemptFailure{
			code:                  code,
			retryable:             retryable,
			httpStatus:            resp.StatusCode,
			structuredUnsupported: classifyStructuredUnsupported(resp.StatusCode, data),
		}
		return attemptResult{
			resp:    Response{Kind: KindProviderError, RequestID: requestID, FinishReason: ""},
			failure: failure,
		}
	}
	result := parseChatResponse(data)
	result.resp.RequestID = requestID
	if result.resp.Model == "" {
		result.resp.Model = req.Model
	}
	if result.failure != nil && resp.StatusCode != http.StatusOK {
		result.failure.httpStatus = resp.StatusCode
	}
	if extract && result.failure == nil && result.resp.Kind == KindOK {
		result.resp.Text = ExtractStructuredText(result.resp.Text)
	}
	return result
}

// Generate performs one legacy #71 chat-completions attempt. The caller's
// context controls cancellation and timeout. Transport timeouts and provider
// faults are returned as classified Response kinds; malformed requests,
// missing or invalid usage, oversized responses and cancellation return
// *Error. It never retries.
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
	body, _, err := buildChatRequest(req, true)
	if err != nil {
		var me *Error
		if errors.As(err, &me) && me.Code != "" {
			return Response{}, me
		}
		return Response{}, &Error{Code: CodeInvalidRequest}
	}
	defer clear(body)
	secret := NewSecret(c.apiKey)
	defer secret.Clear()
	result := c.doChatAttempt(ctx, req, secret, body, false)
	if result.failure == nil {
		if len(result.resp.Attempts) == 0 {
			result.resp.Attempts = []Attempt{attemptFromResponse(result.resp, "", false, 0)}
		}
		return result.resp, nil
	}
	f := result.failure
	if f.isError {
		return Response{}, &Error{Code: f.legacyCode, HTTPStatus: f.httpStatus}
	}
	if result.resp.Kind == KindRefusal {
		result.resp.Attempts = []Attempt{attemptFromResponse(result.resp, CodeRefusal, false, f.httpStatus)}
		return result.resp, nil
	}
	if result.resp.Kind == KindTimeout || result.resp.Kind == KindProviderError {
		code := f.code
		if code == "" {
			code = CodeProviderFault
		}
		result.resp.Attempts = []Attempt{attemptFromResponse(result.resp, code, f.retryable, f.httpStatus)}
		return result.resp, nil
	}
	result.resp.Attempts = []Attempt{attemptFromResponse(result.resp, f.code, f.retryable, f.httpStatus)}
	return result.resp, nil
}

func attemptFromResponse(resp Response, code string, retryable bool, status int) Attempt {
	return Attempt{
		Kind:                resp.Kind,
		Usage:               resp.Usage,
		HTTPStatus:          status,
		ErrorCode:           code,
		Retryable:           retryable,
		Model:               resp.Model,
		FinishReason:        resp.FinishReason,
		Refused:             resp.Refused,
		SawThinkTags:        resp.SawThinkTags,
		SawReasoningContent: resp.SawReasoningContent,
	}
}

// Complete performs one M3 request with at most one infrastructure retry for
// timeout, network failures, HTTP 429 and HTTP 5xx. It never retries 400/401/
// 403/404, refusals, oversized responses, invalid usage or configuration
// errors.
func (c *OpenAICompatible) Complete(ctx context.Context, req Request) (Response, error) {
	body, tier, err := buildChatRequest(req, false)
	if err != nil {
		var me *Error
		if errors.As(err, &me) {
			return Response{}, me
		}
		return Response{}, &Error{Code: CodeModelConfigInvalid}
	}
	defer clear(body)
	var secret Secret
	if c.keySource != nil {
		secret, err = resolveSecret(c.keySource, c.keyName, nil)
	} else {
		secret, err = resolveSecret(nil, "", c.apiKey)
	}
	if err != nil {
		var me *Error
		if errors.As(err, &me) && me.Code != "" {
			return Response{}, me
		}
		return Response{}, &Error{Code: CodeModelKeyUnavailable}
	}
	defer secret.Clear()
	if c.client == nil {
		return Response{}, &Error{Code: CodeModelConfigInvalid}
	}
	return runAttempts(ctx, c.opts, req.Model, func() attemptResult {
		return c.doChatAttempt(ctx, req, secret, body, tier == StructuredTierText)
	})
}

var _ Client = (*OpenAICompatible)(nil)
var _ Adapter = (*OpenAICompatible)(nil)
