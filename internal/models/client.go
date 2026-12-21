package models

import (
	"context"
	"errors"
	"fmt"
)

// Response kinds returned by Client.Generate. Only KindOK carries model text
// that a caller may parse; a caller must never treat any other kind (or an
// error) as a pass.
const (
	KindOK            = "ok"
	KindRefusal       = "refusal"
	KindTimeout       = "timeout"
	KindProviderError = "provider_error"
)

// Stable model error codes returned in *Error. They never contain response
// bodies, request headers or API keys.
const (
	CodeMissingUsage     = "missing_usage"
	CodeInvalidUsage     = "invalid_usage"
	CodeResponseTooLarge = "response_too_large"
	CodeInvalidRequest   = "invalid_request"
	CodeInvalidBaseURL   = "invalid_base_url"
	CodeInvalidAPIKey    = "invalid_api_key"
	CodeCanceled         = "canceled"
)

// Usage is the token usage reported by one model call. Both counts are
// non-negative integers; a response without usage is an error.
type Usage struct {
	PromptTokens     int64
	CompletionTokens int64
}

// Request is one model call. Prompt is the complete rendered prompt
// (instructions plus the caller's bounded untrusted-data block for eval).
type Request struct {
	Model           string
	Prompt          string
	MaxOutputTokens int64
}

// Response is one classified model call result. Kind is KindOK, KindRefusal,
// KindTimeout or KindProviderError. Text is only populated for KindOK.
type Response struct {
	Kind  string
	Text  string
	Usage Usage
}

// Error is a classified client error that is not a model verdict. Code is one
// of the Code* constants above. Error() never includes secrets or response
// bodies.
type Error struct {
	Code string
}

func (e *Error) Error() string {
	if e == nil || e.Code == "" {
		return "models: model error"
	}
	return "models: " + e.Code
}

// Client is the narrow model seam. Implementations must be safe to call
// sequentially and must not include credentials in returned errors.
type Client interface {
	Generate(ctx context.Context, req Request) (Response, error)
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

// CostMicros computes the integer micro-dollar cost of one call from its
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

// AsError returns the *Error in err, if any.
func AsError(err error) (*Error, bool) {
	var me *Error
	if errors.As(err, &me) {
		return me, true
	}
	return nil, false
}
