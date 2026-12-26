package models

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
)

const (
	anthropicMaxSafeTokens = int64(1) << 53
	// defaultAnthropicRequestTimeout is the SDK's documented non-streaming
	// timeout. Passing it explicitly when Request.Timeout is zero keeps the
	// SDK's local CalculateNonStreamingTimeout check from rejecting large
	// output budgets with "streaming is required" before any request is sent.
	defaultAnthropicRequestTimeout = 10 * time.Minute
)

// Anthropic is the Anthropic Messages API adapter, built on the official
// github.com/anthropics/anthropic-sdk-go. It uses output_config.format for
// structured output (tier 1), handles refusals as errors without retry, maps
// token usage (including cached and cache-creation tokens) and optionally
// enables server-side fallback while recording the model that actually
// answered. No tools are sent and no environment credentials are consulted.
type Anthropic struct {
	baseURL   string
	client    *http.Client
	keySource KeySource
	keyName   string
	opts      AdapterOptions
}

// NewAnthropic constructs the Anthropic adapter. baseURL is the API root
// (for example https://api.anthropic.com); the SDK appends /v1/messages. Keys
// are resolved through source using keyName and never stored between calls.
func NewAnthropic(baseURL, keyName string, source KeySource, opts AdapterOptions) (*Anthropic, error) {
	if err := ValidateBaseURL(baseURL); err != nil {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	if err := ValidateKeyName(keyName); err != nil || source == nil {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	baseURL = strings.TrimRight(baseURL, "/")
	client, err := newSafeHTTPClient(baseURL, nil)
	if err != nil {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	return &Anthropic{
		baseURL:   baseURL,
		client:    client,
		keySource: source,
		keyName:   keyName,
		opts:      opts.normalized(),
	}, nil
}

// Close closes idle connections. It is safe to call more than once.
func (a *Anthropic) Close() error {
	if a != nil && a.client != nil {
		a.client.CloseIdleConnections()
	}
	return nil
}

type anthropicPrepared struct {
	req        Request
	beta       bool
	tier       int
	params     anthropic.MessageNewParams
	betaParams anthropic.BetaMessageNewParams
}

func prepareAnthropicRequest(req Request) (*anthropicPrepared, error) {
	if err := ValidateModelID(req.Model); err != nil {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	if req.Prompt == "" || req.MaxOutputTokens <= 0 || req.MaxOutputTokens > 1_000_000 {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	if err := checkPromptContent(req.System, req.Prompt); err != nil {
		return nil, err
	}
	tier := req.StructuredOutputTier
	if tier < StructuredTierJSONSchema || tier > StructuredTierText {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	if tier == StructuredTierJSONObject {
		// Anthropic exposes structured output via output_config.format (tier 1)
		// and plain text (tier 3); there is no JSON-object mode.
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	var schema map[string]any
	if tier == StructuredTierJSONSchema {
		var err error
		schema, err = validateSchema(req)
		if err != nil {
			return nil, err
		}
	}
	if req.Fallback {
		p := anthropic.BetaMessageNewParams{
			Model:     anthropic.Model(req.Model),
			MaxTokens: req.MaxOutputTokens,
			Messages:  []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(req.Prompt))},
			Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
			Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
		}
		if req.System != "" {
			p.System = []anthropic.BetaTextBlockParam{{Text: req.System}}
		}
		if tier == StructuredTierJSONSchema {
			p.OutputConfig = anthropic.BetaOutputConfigParam{
				Format: anthropic.BetaJSONOutputFormatParam{Schema: schema},
			}
		}
		raw, err := json.Marshal(p)
		if err != nil {
			return nil, &Error{Code: CodeModelConfigInvalid}
		}
		if err := checkRequestBodySize(len(raw)); err != nil {
			return nil, err
		}
		return &anthropicPrepared{req: req, beta: true, tier: tier, betaParams: p}, nil
	}
	p := anthropic.MessageNewParams{
		Model:     anthropic.Model(req.Model),
		MaxTokens: req.MaxOutputTokens,
		Messages:  []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock(req.Prompt))},
	}
	if req.System != "" {
		p.System = []anthropic.TextBlockParam{{Text: req.System}}
	}
	if tier == StructuredTierJSONSchema {
		p.OutputConfig = anthropic.OutputConfigParam{
			Format: anthropic.JSONOutputFormatParam{Schema: schema},
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, &Error{Code: CodeModelConfigInvalid}
	}
	if err := checkRequestBodySize(len(raw)); err != nil {
		return nil, err
	}
	return &anthropicPrepared{req: req, tier: tier, params: p}, nil
}

// Generate implements the narrow Client seam by delegating to Complete.
func (a *Anthropic) Generate(ctx context.Context, req Request) (Response, error) {
	return a.Complete(ctx, req)
}

// Complete performs one Anthropic Messages request with at most one
// infrastructure retry for timeout, network failures, HTTP 429 and HTTP 5xx.
// It never retries 400/401/403/404, refusals, oversized responses, missing or
// invalid usage or configuration errors.
func (a *Anthropic) Complete(ctx context.Context, req Request) (Response, error) {
	prepared, err := prepareAnthropicRequest(req)
	if err != nil {
		return Response{}, err
	}
	secret, err := resolveSecret(a.keySource, a.keyName, a.baseURL)
	if err != nil {
		return Response{}, err
	}
	defer secret.Clear()
	if a.client == nil {
		return Response{}, &Error{Code: CodeModelConfigInvalid}
	}
	sdkClient := anthropic.NewClient(
		option.WithoutEnvironmentDefaults(),
		option.WithBaseURL(a.baseURL),
		option.WithAPIKey(string(secret.bytes())),
		option.WithHTTPClient(a.client),
		option.WithMaxRetries(0),
	)
	return runAttempts(ctx, a.opts, req.Model, func() attemptResult {
		return a.doAttempt(ctx, prepared, sdkClient)
	})
}

func (a *Anthropic) doAttempt(parent context.Context, prepared *anthropicPrepared, sdkClient anthropic.Client) attemptResult {
	req := prepared.req
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultAnthropicRequestTimeout
	}
	attemptCtx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	callOpts := []option.RequestOption{option.WithRequestTimeout(timeout)}
	if prepared.beta {
		res, err := sdkClient.Beta.Messages.New(attemptCtx, prepared.betaParams, callOpts...)
		if err != nil {
			return classifyAnthropicError(parent, err)
		}
		return parseBetaAnthropicMessage(req, prepared.tier, res)
	}
	res, err := sdkClient.Messages.New(attemptCtx, prepared.params, callOpts...)
	if err != nil {
		return classifyAnthropicError(parent, err)
	}
	return parseAnthropicMessage(req, prepared.tier, res)
}

func classifyAnthropicError(parent context.Context, err error) attemptResult {
	var apiErr *anthropic.Error
	if errors.As(err, &apiErr) {
		status := apiErr.StatusCode
		code, retryable := classifyHTTPStatus(status)
		structured := classifyStructuredUnsupported(status, []byte(apiErr.RawJSON()))
		return attemptResult{
			resp: Response{Kind: KindProviderError, RequestID: apiErr.RequestID},
			failure: &attemptFailure{
				code:                  code,
				retryable:             retryable,
				httpStatus:            status,
				structuredUnsupported: structured,
			},
		}
	}
	code, retryable := classifyTransportFailure(parent, err)
	switch code {
	case CodeResponseTooLarge, CodeInputTooLarge, CodeCanceled, CodeModelConfigInvalid:
		return attemptResult{
			resp:    Response{Kind: KindProviderError},
			failure: &attemptFailure{code: code, legacyCode: code, isError: true},
		}
	case CodeModelTimeout:
		return attemptResult{
			resp:    Response{Kind: KindTimeout},
			failure: &attemptFailure{code: CodeModelTimeout, retryable: retryable},
		}
	default:
		return attemptResult{
			resp:    Response{Kind: KindProviderError},
			failure: &attemptFailure{code: CodeProviderFault, retryable: retryable},
		}
	}
}

type anthropicUsageInput struct {
	input, output, cacheRead, cacheCreate             int64
	inputValid, outputValid, cacheReadValid           bool
	cacheCreateValid                                  bool
	inputRaw, outputRaw, cacheReadRaw, cacheCreateRaw string
}

func anthropicUsageAbsent(valid bool, raw string) bool {
	return !valid && (raw == "" || raw == "null")
}

func anthropicUsageIntegerRaw(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	i := 0
	if raw[0] == '-' {
		i = 1
		if len(raw) == 1 {
			return false
		}
	}
	for ; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}
	return true
}

func anthropicUsageValue(value int64, valid bool, raw string, required bool) (int64, string) {
	if !valid {
		if anthropicUsageAbsent(valid, raw) {
			if required {
				return 0, CodeUsageMissing
			}
			return 0, ""
		}
		return 0, CodeInvalidUsage
	}
	// The SDK leniently coerces numeric strings/floats into int64 fields, so
	// require the raw JSON token itself to be an integer literal.
	if !anthropicUsageIntegerRaw(raw) {
		return 0, CodeInvalidUsage
	}
	if value < 0 || value > anthropicMaxSafeTokens {
		return 0, CodeInvalidUsage
	}
	return value, ""
}

// mapAnthropicUsage maps required input/output tokens and optional cached
// token fields using the SDK respjson.Field metadata. Absent/null required
// fields are usage_missing; present malformed types, negative or >2^53 values,
// invalid cache fields and summed-input overflow are invalid_usage. Absent or
// null cache fields default to zero.
func mapAnthropicUsage(u anthropicUsageInput) (Usage, string) {
	if anthropicUsageAbsent(u.inputValid, u.inputRaw) || anthropicUsageAbsent(u.outputValid, u.outputRaw) {
		return Usage{}, CodeUsageMissing
	}
	input, issue := anthropicUsageValue(u.input, u.inputValid, u.inputRaw, true)
	if issue != "" {
		return Usage{}, issue
	}
	output, issue := anthropicUsageValue(u.output, u.outputValid, u.outputRaw, true)
	if issue != "" {
		return Usage{}, issue
	}
	cacheRead, issue := anthropicUsageValue(u.cacheRead, u.cacheReadValid, u.cacheReadRaw, false)
	if issue != "" {
		return Usage{}, issue
	}
	cacheCreate, issue := anthropicUsageValue(u.cacheCreate, u.cacheCreateValid, u.cacheCreateRaw, false)
	if issue != "" {
		return Usage{}, issue
	}
	totalIn := input
	if totalIn > anthropicMaxSafeTokens-cacheRead {
		return Usage{}, CodeInvalidUsage
	}
	totalIn += cacheRead
	if totalIn > anthropicMaxSafeTokens-cacheCreate {
		return Usage{}, CodeInvalidUsage
	}
	totalIn += cacheCreate
	return Usage{PromptTokens: totalIn, CompletionTokens: output}, ""
}

func extractAnthropicBlocks(blocks []anthropic.ContentBlockUnion) (text, thinking string, sawThinking, hasText bool) {
	var tb, rb strings.Builder
	for _, b := range blocks {
		switch b.Type {
		case "text":
			hasText = true
			tb.WriteString(b.Text)
		case "thinking":
			if strings.TrimSpace(b.Thinking) != "" {
				sawThinking = true
				if rb.Len() > 0 {
					rb.WriteByte('\n')
				}
				rb.WriteString(b.Thinking)
			}
		}
	}
	return tb.String(), rb.String(), sawThinking, hasText
}

func extractBetaAnthropicBlocks(blocks []anthropic.BetaContentBlockUnion) (text, thinking string, sawThinking, hasText bool) {
	var tb, rb strings.Builder
	for _, b := range blocks {
		switch b.Type {
		case "text":
			hasText = true
			tb.WriteString(b.Text)
		case "thinking":
			if strings.TrimSpace(b.Thinking) != "" {
				sawThinking = true
				if rb.Len() > 0 {
					rb.WriteByte('\n')
				}
				rb.WriteString(b.Thinking)
			}
		}
	}
	return tb.String(), rb.String(), sawThinking, hasText
}

func finishAnthropicResponse(req Request, tier int, model, stopReason string, refused bool, rawText, blockThinking string, sawThinking, hasText bool, usage Usage, usageIssue string) attemptResult {
	if usageIssue != "" {
		return attemptResult{
			resp:    Response{Kind: KindProviderError, Model: model, FinishReason: stopReason},
			failure: &attemptFailure{code: usageIssue, legacyCode: usageIssue, isError: true},
		}
	}
	answeredModel := strings.TrimSpace(model)
	if answeredModel != "" {
		if err := ValidateModelID(answeredModel); err != nil {
			return attemptResult{
				resp:    Response{Kind: KindProviderError, Usage: usage},
				failure: &attemptFailure{code: CodeProviderFault},
			}
		}
	} else if req.Fallback {
		return attemptResult{
			resp:    Response{Kind: KindProviderError, Usage: usage},
			failure: &attemptFailure{code: CodeProviderFault},
		}
	} else {
		answeredModel = req.Model
	}
	if refused {
		return attemptResult{
			resp: Response{
				Kind:         KindRefusal,
				Usage:        usage,
				Model:        answeredModel,
				FinishReason: stopReason,
				Refused:      true,
			},
			failure: &attemptFailure{code: CodeRefusal},
		}
	}
	if !hasText {
		return attemptResult{
			resp:    Response{Kind: KindProviderError, Usage: usage, Model: answeredModel},
			failure: &attemptFailure{code: CodeProviderFault},
		}
	}
	stripped, tagReasoning, sawThink, _ := StripReasoning(rawText, "")
	reasoning := blockThinking
	if tagReasoning != "" {
		if reasoning != "" {
			reasoning += "\n"
		}
		reasoning += tagReasoning
	}
	text := stripped
	if tier == StructuredTierText {
		text = ExtractStructuredText(text)
	}
	return attemptResult{
		resp: Response{
			Kind:                KindOK,
			Text:                text,
			RawText:             rawText,
			ReasoningText:       reasoning,
			Usage:               usage,
			Model:               answeredModel,
			FinishReason:        stopReason,
			SawThinkTags:        sawThink,
			SawReasoningContent: sawThinking,
		},
	}
}

func parseAnthropicMessage(req Request, tier int, res *anthropic.Message) attemptResult {
	if res == nil {
		return attemptResult{resp: Response{Kind: KindProviderError}, failure: &attemptFailure{code: CodeProviderFault}}
	}
	usage, usageIssue := mapAnthropicUsage(anthropicUsageInput{
		input: res.Usage.InputTokens, output: res.Usage.OutputTokens,
		cacheRead: res.Usage.CacheReadInputTokens, cacheCreate: res.Usage.CacheCreationInputTokens,
		inputValid:       res.Usage.JSON.InputTokens.Valid(),
		outputValid:      res.Usage.JSON.OutputTokens.Valid(),
		cacheReadValid:   res.Usage.JSON.CacheReadInputTokens.Valid(),
		cacheCreateValid: res.Usage.JSON.CacheCreationInputTokens.Valid(),
		inputRaw:         res.Usage.JSON.InputTokens.Raw(),
		outputRaw:        res.Usage.JSON.OutputTokens.Raw(),
		cacheReadRaw:     res.Usage.JSON.CacheReadInputTokens.Raw(),
		cacheCreateRaw:   res.Usage.JSON.CacheCreationInputTokens.Raw(),
	})
	stopReason := string(res.StopReason)
	refused := strings.EqualFold(stopReason, "refusal") || string(res.StopDetails.Category) != ""
	rawText, thinking, sawThinking, hasText := extractAnthropicBlocks(res.Content)
	return finishAnthropicResponse(req, tier, string(res.Model), stopReason, refused, rawText, thinking, sawThinking, hasText, usage, usageIssue)
}

func parseBetaAnthropicMessage(req Request, tier int, res *anthropic.BetaMessage) attemptResult {
	if res == nil {
		return attemptResult{resp: Response{Kind: KindProviderError}, failure: &attemptFailure{code: CodeProviderFault}}
	}
	usage, usageIssue := mapAnthropicUsage(anthropicUsageInput{
		input: res.Usage.InputTokens, output: res.Usage.OutputTokens,
		cacheRead: res.Usage.CacheReadInputTokens, cacheCreate: res.Usage.CacheCreationInputTokens,
		inputValid:       res.Usage.JSON.InputTokens.Valid(),
		outputValid:      res.Usage.JSON.OutputTokens.Valid(),
		cacheReadValid:   res.Usage.JSON.CacheReadInputTokens.Valid(),
		cacheCreateValid: res.Usage.JSON.CacheCreationInputTokens.Valid(),
		inputRaw:         res.Usage.JSON.InputTokens.Raw(),
		outputRaw:        res.Usage.JSON.OutputTokens.Raw(),
		cacheReadRaw:     res.Usage.JSON.CacheReadInputTokens.Raw(),
		cacheCreateRaw:   res.Usage.JSON.CacheCreationInputTokens.Raw(),
	})
	stopReason := string(res.StopReason)
	refused := strings.EqualFold(stopReason, "refusal") || string(res.StopDetails.Category) != ""
	rawText, thinking, sawThinking, hasText := extractBetaAnthropicBlocks(res.Content)
	return finishAnthropicResponse(req, tier, string(res.Model), stopReason, refused, rawText, thinking, sawThinking, hasText, usage, usageIssue)
}

var _ Client = (*Anthropic)(nil)
var _ Adapter = (*Anthropic)(nil)
