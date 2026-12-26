package eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
)

// Real-mode defaults from the accepted #71 plan. Every real-mode cap is
// required to be positive; there is no unlimited setting.
const (
	DefaultRealMaxCases       = 20
	DefaultRealMaxModelCalls  = 25
	DefaultRealMaxCostMicros  = 500000
	DefaultRealRateLimitRPM   = 10
	DefaultRealCallTimeoutSec = 60
)

// Options configures capped real-model evaluation. Offline fake/fixture runs
// ignore it and need no caps or keys. When any selected check uses a real
// model (openai-compatible or anthropic), MaxModelCalls, MaxCostMicros,
// RateLimitRPM and CallTimeout must all be positive and KeySource must be
// able to release each model's api_key_name for its exact base_url host (the
// worker key-to-host binding).
//
// KeySource is built by cmd/mc from the worker SOPS bundle in production and
// enforces host binding, secret redaction and clearing; eval only requests a
// key for the configured base_url and never puts key material in a report,
// error or log. Clock and Sleep are test hooks for the rate limiter; nil uses
// the wall clock and a context-aware timer.
type Options struct {
	MaxModelCalls int64
	MaxCostMicros int64
	RateLimitRPM  int64
	CallTimeout   time.Duration
	KeySource     models.KeySource
	Clock         func() time.Time
	Sleep         func(context.Context, time.Duration) error
}

type sleepFunc func(context.Context, time.Duration) error

func defaultSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// rateLimiter spaces consecutive model requests by at least interval using an
// injectable clock and sleep so tests need not wait in real time.
type rateLimiter struct {
	interval time.Duration
	next     time.Time
	clock    func() time.Time
	sleep    sleepFunc
}

func newRateLimiter(rpm int64, clock func() time.Time, sleep sleepFunc) *rateLimiter {
	if clock == nil {
		clock = time.Now
	}
	if sleep == nil {
		sleep = defaultSleep
	}
	if rpm <= 0 {
		return &rateLimiter{clock: clock, sleep: sleep}
	}
	interval := time.Minute / time.Duration(rpm)
	if interval <= 0 {
		interval = time.Nanosecond
	}
	return &rateLimiter{interval: interval, clock: clock, sleep: sleep}
}

func (l *rateLimiter) wait(ctx context.Context) error {
	if l == nil || l.interval <= 0 {
		return nil
	}
	now := l.clock()
	if !l.next.IsZero() && now.Before(l.next) {
		if err := l.sleep(ctx, l.next.Sub(now)); err != nil {
			return err
		}
		now = l.clock()
		if now.Before(l.next) {
			// Guard against a sleep that returns early.
			if err := l.sleep(ctx, l.next.Sub(now)); err != nil {
				return err
			}
			now = l.clock()
		}
	}
	l.next = now.Add(l.interval)
	return nil
}

// runState holds the shared real-model call/cost budget and rate limiter for
// one evaluation. It is never shared between runs.
type runState struct {
	opts     Options
	maxCalls int64
	maxCost  int64
	calls    int64
	cost     int64
	capped   bool
	limiter  *rateLimiter
}

func newRunState(opts Options) *runState {
	return &runState{
		opts:     opts,
		maxCalls: opts.MaxModelCalls,
		maxCost:  opts.MaxCostMicros,
		limiter:  newRateLimiter(opts.RateLimitRPM, opts.Clock, opts.Sleep),
	}
}

// validateRealPreflight refuses a real run without positive caps/keys or when
// the minimum one call per case and real check already exceeds the call cap.
func validateRealPreflight(cfg *Config, cases int, opts Options) (*runState, error) {
	realChecks := cfg.SelectedRealCheckCount()
	if realChecks == 0 {
		return nil, nil
	}
	if opts.MaxModelCalls <= 0 {
		return nil, fmt.Errorf("eval: real mode requires a positive --max-model-calls")
	}
	if opts.MaxCostMicros <= 0 {
		return nil, fmt.Errorf("eval: real mode requires a positive --max-cost-micros")
	}
	if opts.RateLimitRPM <= 0 {
		return nil, fmt.Errorf("eval: real mode requires a positive --rate-limit-rpm")
	}
	if opts.CallTimeout <= 0 {
		return nil, fmt.Errorf("eval: real mode requires a positive --call-timeout")
	}
	llmChecks := cfg.SelectedLLMCheckCount()
	if cases > 0 && int64(llmChecks) > opts.MaxModelCalls/int64(cases) {
		return nil, fmt.Errorf("eval: real-mode preflight needs at least %d model calls (%d cases x %d LLM checks), over --max-model-calls %d",
			int64(cases)*int64(llmChecks), cases, llmChecks, opts.MaxModelCalls)
	}
	if opts.KeySource == nil {
		return nil, fmt.Errorf("eval: real mode requires a worker model key source")
	}
	for _, mc := range cfg.SelectedRealModels() {
		secret, err := opts.KeySource.Key(mc.APIKeyName, mc.BaseURL)
		if err != nil {
			if me, ok := models.AsError(err); ok {
				switch me.Code {
				case models.CodeModelHostNotAllowed:
					return nil, fmt.Errorf("eval: worker secret %q is not allowed for model %q host (model_host_not_allowed)", mc.APIKeyName, mc.Name)
				case models.CodeModelConfigInvalid:
					return nil, fmt.Errorf("eval: worker secret %q has an invalid host binding or configuration (model_config_invalid)", mc.APIKeyName)
				}
			}
			return nil, fmt.Errorf("eval: real mode requires worker secret %q", mc.APIKeyName)
		}
		empty := secret.IsEmpty()
		secret.Clear()
		if empty {
			return nil, fmt.Errorf("eval: real mode requires worker secret %q", mc.APIKeyName)
		}
	}
	return newRunState(opts), nil
}

// beforeCall checks both caps before waiting or sending anything. It returns
// a stable cap error code and false when a cap prevents the call, or an empty
// code and true after the rate limiter allowed and reserved the attempt.
func (s *runState) beforeCall(ctx context.Context, rateLimit bool) (string, bool) {
	if s == nil {
		return "", true
	}
	if s.calls >= s.maxCalls {
		s.capped = true
		return "call_cap", false
	}
	if s.cost >= s.maxCost {
		s.capped = true
		return "cost_cap", false
	}
	if rateLimit {
		if err := s.limiter.wait(ctx); err != nil {
			return "model_error", false
		}
	}
	if err := ctx.Err(); err != nil {
		return "model_error", false
	}
	s.calls++
	return "", true
}

// addCost accumulates one attempt's cost and marks the run capped if the
// accumulated cost exceeds the cap (an attempt can cross the cap because
// usage is only known after the response).
func (s *runState) addCost(cost int64) bool {
	if s == nil {
		return true
	}
	if cost < 0 {
		return false
	}
	const maxInt64 = int64(^uint64(0) >> 1)
	if s.cost > maxInt64-cost {
		return false
	}
	s.cost += cost
	if s.cost > s.maxCost {
		s.capped = true
	}
	return true
}

// verdictSchemaName is the tier-1 structured-output schema name for eval.
const verdictSchemaName = "verdict"

// evalErrorCode maps merged M3 adapter error codes to the stable eval report
// error codes from #71 (preserving provider_error, timeout and missing_usage)
// plus the new fail-closed seam codes.
func evalErrorCode(code string) string {
	switch code {
	case models.CodeProviderFault, models.CodeAuthFailed:
		return "provider_error"
	case models.CodeModelTimeout:
		return "timeout"
	case models.CodeUsageMissing, models.CodeMissingUsage:
		return "missing_usage"
	case models.CodeInvalidUsage:
		return "invalid_usage"
	case models.CodeRefusal:
		return "refusal"
	case models.CodeResponseTooLarge:
		return "response_too_large"
	case models.CodeCanceled:
		return "canceled"
	case models.CodeInputTooLarge:
		return "input_too_large"
	case models.CodeInputInvalid:
		return "input_invalid"
	case models.CodeModelKeyUnavailable:
		return "model_key_unavailable"
	case models.CodeModelHostNotAllowed:
		return "model_host_not_allowed"
	case models.CodeModelConfigInvalid:
		return "model_config_invalid"
	default:
		return "model_error"
	}
}

type realModel struct {
	cfg    ModelConfig
	client models.Adapter
}

func (m *realModel) isEvalModel() {}

func (m *realModel) close() {
	if m != nil && m.client != nil {
		_ = m.client.Close()
	}
}

func newRealModel(cfg ModelConfig, state *runState) (Model, error) {
	if state == nil || state.opts.KeySource == nil {
		return nil, fmt.Errorf("model %q requires real-mode options", cfg.Name)
	}
	source := state.opts.KeySource
	// Eval owns the call/repair retry budget, so the adapter must not retry.
	opts := models.AdapterOptions{DisableRetry: true}
	var client models.Adapter
	var err error
	switch cfg.Provider {
	case ModelProviderOpenAICompatible:
		client, err = models.NewOpenAIAdapter(cfg.BaseURL, cfg.APIKeyName, source, opts)
	case ModelProviderAnthropic:
		client, err = models.NewAnthropic(cfg.BaseURL, cfg.APIKeyName, source, opts)
	default:
		return nil, fmt.Errorf("model %q uses unsupported provider %q", cfg.Name, cfg.Provider)
	}
	if err != nil {
		var me *models.Error
		if errors.As(err, &me) && me.Code != "" {
			return nil, fmt.Errorf("model %q: invalid worker secret %q or base_url (%s)", cfg.Name, cfg.APIKeyName, me.Code)
		}
		return nil, fmt.Errorf("model %q: invalid model client", cfg.Name)
	}
	return &realModel{cfg: cfg, client: client}, nil
}

func (m *realModel) Generate(ctx context.Context, req ModelRequest) (ModelResponse, error) {
	if m == nil || m.client == nil {
		return ModelResponse{}, &ModelError{Code: "model_error", Detail: "real model is not configured"}
	}
	tier := m.cfg.StructuredOutputTier
	if tier < models.StructuredTierJSONSchema || tier > models.StructuredTierText {
		return ModelResponse{}, &ModelError{Code: "model_config_invalid"}
	}
	mreq := models.Request{
		Model:                m.cfg.Model,
		Prompt:               req.Prompt,
		MaxOutputTokens:      m.cfg.MaxOutputTokens,
		StructuredOutputTier: tier,
		SchemaName:           verdictSchemaName,
	}
	if tier == models.StructuredTierJSONSchema {
		mreq.JSONSchema = append(json.RawMessage(nil), llmcheck.VerdictSchema...)
	}
	res, err := m.client.Complete(ctx, mreq)
	usage := Usage{PromptTokens: res.Usage.PromptTokens, CompletionTokens: res.Usage.CompletionTokens}
	if err != nil {
		code := "model_error"
		var me *models.Error
		if errors.As(err, &me) && me.Code != "" {
			code = me.Code
		}
		// Preserve #71 retry/usage behavior: provider faults, timeouts and
		// refusals stay response kinds so the runner charges usage and applies
		// its own bounded retry budget. Fail-closed seam errors never retry.
		switch code {
		case models.CodeRefusal:
			return ModelResponse{Kind: ResponseRefusal, Usage: usage}, nil
		case models.CodeProviderFault, models.CodeAuthFailed:
			return ModelResponse{Kind: ResponseError, Usage: usage}, nil
		case models.CodeModelTimeout:
			return ModelResponse{Kind: ResponseTimeout, Usage: usage}, nil
		default:
			return ModelResponse{}, &ModelError{Code: evalErrorCode(code)}
		}
	}
	switch res.Kind {
	case models.KindOK:
		return ModelResponse{Kind: ResponseOK, Text: res.Text, Usage: usage}, nil
	case models.KindRefusal:
		return ModelResponse{Kind: ResponseRefusal, Usage: usage}, nil
	case models.KindTimeout:
		return ModelResponse{Kind: ResponseTimeout, Usage: usage}, nil
	case models.KindProviderError:
		return ModelResponse{Kind: ResponseError, Usage: usage}, nil
	default:
		return ModelResponse{Kind: ResponseError, Usage: usage}, nil
	}
}
