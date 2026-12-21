package eval

import (
	"context"
	"errors"
	"fmt"
	"time"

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
// ignore it and need no caps or keys. When any selected check uses an
// openai-compatible model, MaxModelCalls, MaxCostMicros, RateLimitRPM and
// CallTimeout must all be positive and APIKeys must hold the worker SOPS key
// named by each model's api_key_name.
//
// APIKeys carries raw key bytes copied by cmd/mc from the worker SOPS bundle;
// eval copies them into internal/models clients and never puts them in a
// report, error or log. The caller clears its own copies after the run.
// Clock and Sleep are test hooks for the rate limiter; nil uses the wall
// clock and a context-aware timer.
type Options struct {
	MaxModelCalls int64
	MaxCostMicros int64
	RateLimitRPM  int64
	CallTimeout   time.Duration
	APIKeys       map[string][]byte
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
	for _, name := range cfg.SelectedRealAPIKeyNames() {
		key := opts.APIKeys[name]
		if len(key) == 0 {
			return nil, fmt.Errorf("eval: real mode requires worker secret %q", name)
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

type openAIModel struct {
	cfg    ModelConfig
	client *models.OpenAICompatible
}

func (m *openAIModel) isEvalModel() {}

func (m *openAIModel) close() {
	if m != nil && m.client != nil {
		_ = m.client.Close()
	}
}

func newOpenAIModel(cfg ModelConfig, state *runState) (Model, error) {
	if state == nil {
		return nil, fmt.Errorf("model %q requires real-mode options", cfg.Name)
	}
	key := state.opts.APIKeys[cfg.APIKeyName]
	if len(key) == 0 {
		return nil, fmt.Errorf("model %q requires worker secret %q", cfg.Name, cfg.APIKeyName)
	}
	client, err := models.NewOpenAICompatible(cfg.BaseURL, key)
	if err != nil {
		var me *models.Error
		if errors.As(err, &me) && me.Code != "" {
			return nil, fmt.Errorf("model %q: invalid worker secret %q or base_url (%s)", cfg.Name, cfg.APIKeyName, me.Code)
		}
		return nil, fmt.Errorf("model %q: invalid model client", cfg.Name)
	}
	return &openAIModel{cfg: cfg, client: client}, nil
}

func (m *openAIModel) Generate(ctx context.Context, req ModelRequest) (ModelResponse, error) {
	if m == nil || m.client == nil {
		return ModelResponse{}, &ModelError{Code: "model_error", Detail: "real model is not configured"}
	}
	res, err := m.client.Generate(ctx, models.Request{
		Model:           m.cfg.Model,
		Prompt:          req.Prompt,
		MaxOutputTokens: m.cfg.MaxOutputTokens,
	})
	if err != nil {
		var me *models.Error
		if errors.As(err, &me) && me.Code != "" {
			return ModelResponse{}, &ModelError{Code: me.Code}
		}
		return ModelResponse{}, &ModelError{Code: "model_error"}
	}
	usage := Usage{PromptTokens: res.Usage.PromptTokens, CompletionTokens: res.Usage.CompletionTokens}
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
