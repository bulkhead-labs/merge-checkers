package models

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// Response kinds returned by model calls. Only KindOK carries model text that
// a caller may parse; a caller must never treat any other kind (or an error)
// as a pass.
const (
	KindOK            = "ok"
	KindRefusal       = "refusal"
	KindTimeout       = "timeout"
	KindProviderError = "provider_error"
)

// Structured output tiers from docs/technical-design.md.
const (
	StructuredTierJSONSchema = 1 // server-enforced JSON schema
	StructuredTierJSONObject = 2 // JSON mode validated by the caller
	StructuredTierText       = 3 // plain text, extracted and validated
)

// Usage is the token usage reported by one model attempt. Both counts are
// non-negative integers; a response without usage is an error.
type Usage struct {
	PromptTokens     int64
	CompletionTokens int64
}

// Request is one model call. Model is the provider model identifier. Prompt is
// the user content (for #71 eval it is the complete rendered prompt); System
// is optional system/instruction text. StructuredOutputTier is 0 for the
// legacy #71 request shape (no response_format, raw content) or 1..3 to select
// the structured output tier. JSONSchema is the strict schema for tier 1 and
// must be a JSON object; SchemaName names it in OpenAI-compatible requests.
// Timeout bounds a single attempt when positive. Fallback requests Anthropic
// server-side fallback and is rejected by the OpenAI-compatible adapter.
type Request struct {
	Model           string
	Prompt          string
	MaxOutputTokens int64

	System               string
	StructuredOutputTier int
	JSONSchema           json.RawMessage
	SchemaName           string
	Timeout              time.Duration
	Fallback             bool
}

// Attempt records one model request attempt inside an adapter call, including
// attempts that failed and still carried usage. It never contains keys,
// headers or provider response bodies.
type Attempt struct {
	Kind                string
	Usage               Usage
	HTTPStatus          int
	ErrorCode           string
	Retryable           bool
	Model               string
	FinishReason        string
	Refused             bool
	SawThinkTags        bool
	SawReasoningContent bool
}

// Response is one classified model call result. For the legacy #71 Generate
// method it describes the single attempt. For the M3 Complete adapter method
// it describes the final attempt and Attempts lists every attempt made, while
// Usage is the sum across attempts (per-attempt usages are in Attempts for
// exact cost accounting).
type Response struct {
	Kind  string
	Text  string
	Usage Usage

	RawText             string
	ReasoningText       string
	Model               string
	FinishReason        string
	RequestID           string
	Refused             bool
	SawThinkTags        bool
	SawReasoningContent bool
	Attempts            []Attempt
}

// Client is the narrow model seam retained from #71 PR 3. OpenAICompatible
// implements it for mc eval real mode. Generate performs one attempt and does
// not retry, so callers keep their own retry budget.
type Client interface {
	Generate(ctx context.Context, req Request) (Response, error)
}

// Adapter is the full M3 provider adapter seam. Complete performs one model
// request with the adapter's bounded retry rule (one infrastructure retry for
// timeout/network/HTTP 5xx/429 unless disabled), structured-output tiers,
// reasoning extraction and refusal handling, and returns every attempt for
// usage/cost accounting. Implementations never put keys, headers or provider
// bodies into errors.
type Adapter interface {
	Complete(ctx context.Context, req Request) (Response, error)
	Close() error
}

// Price is the integer pricing used to compute call cost in micro-dollars
// (1 micro = 1e-6 of the currency unit) per million tokens.
type Price struct {
	InputMicrosPerMTok  int64 `json:"input_micros_per_mtok"`
	OutputMicrosPerMTok int64 `json:"output_micros_per_mtok"`
}

// Validate checks that price fields are non-negative and within ±2^53.
func (p Price) Validate() error {
	const maxSafe = int64(1) << 53
	if p.InputMicrosPerMTok < 0 || p.OutputMicrosPerMTok < 0 {
		return fmt.Errorf("models: price must be non-negative")
	}
	if p.InputMicrosPerMTok > maxSafe || p.OutputMicrosPerMTok > maxSafe {
		return fmt.Errorf("models: price exceeds the maximum")
	}
	return nil
}

// CostMicros computes the integer micro-dollar cost of one attempt from its
// token usage and price. The formula is shared by every real model path:
//
//	ceil((prompt_tokens * input_micros_per_mtok
//	      + completion_tokens * output_micros_per_mtok) / 1_000_000)
//
// Rounding up guarantees that any non-zero usage with a non-zero price costs
// at least one micro-dollar and can never undercount toward a cost cap. All
// arithmetic is checked for overflow.
func CostMicros(u Usage, p Price) (int64, error) {
	if err := p.Validate(); err != nil {
		return 0, err
	}
	if u.PromptTokens < 0 || u.CompletionTokens < 0 {
		return 0, fmt.Errorf("models: token counts must be non-negative")
	}
	const maxSafe = int64(1) << 53
	if u.PromptTokens > maxSafe || u.CompletionTokens > maxSafe {
		return 0, fmt.Errorf("models: token counts exceed the maximum")
	}
	in, err := mulCheck(u.PromptTokens, p.InputMicrosPerMTok)
	if err != nil {
		return 0, err
	}
	out, err := mulCheck(u.CompletionTokens, p.OutputMicrosPerMTok)
	if err != nil {
		return 0, err
	}
	total, err := addCheck(in, out)
	if err != nil {
		return 0, err
	}
	const perMillion = int64(1_000_000)
	cost := total / perMillion
	if total%perMillion != 0 {
		cost++
	}
	return cost, nil
}

func mulCheck(a, b int64) (int64, error) {
	if a == 0 || b == 0 {
		return 0, nil
	}
	if a < 0 || b < 0 {
		return 0, fmt.Errorf("models: negative cost input")
	}
	const maxInt64 = int64(^uint64(0) >> 1)
	if a > maxInt64/b {
		return 0, fmt.Errorf("models: cost overflow")
	}
	return a * b, nil
}

func addCheck(a, b int64) (int64, error) {
	const maxInt64 = int64(^uint64(0) >> 1)
	if a < 0 || b < 0 || a > maxInt64-b {
		return 0, fmt.Errorf("models: cost overflow")
	}
	return a + b, nil
}
