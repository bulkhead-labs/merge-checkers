// Package modelcheck implements checks.ModelRunner for LLM checks: untrusted
// envelope rendering, fresh delimiter tags per attempt, one infrastructure
// retry plus one repair retry (max three model requests), strict verdict-v1
// decoding, per-run cost cap and the canonical llm-run-output-v1 record.
package modelcheck

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
)

const (
	maxModelRequests   = 3
	defaultBackoffBase = 250 * time.Millisecond
)

// Options configures a modelcheck Runner.
type Options struct {
	KeySource models.KeySource
	// Random is the delimiter tag random source; nil uses crypto/rand.Reader.
	Random io.Reader
	// Sleep is the infrastructure retry backoff hook; nil uses a context-aware
	// timer.
	Sleep func(context.Context, time.Duration) error
}

// Runner implements checks.ModelRunner.
type Runner struct {
	keySource models.KeySource
	random    io.Reader
	sleep     func(context.Context, time.Duration) error
}

// NewRunner constructs a modelcheck Runner.
func NewRunner(opts Options) *Runner {
	r := opts.Random
	if r == nil {
		r = rand.Reader
	}
	sleep := opts.Sleep
	if sleep == nil {
		sleep = func(ctx context.Context, d time.Duration) error {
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
	}
	ks := opts.KeySource
	if ks == nil {
		ks = models.KeySourceFunc(func(string, string) (models.Secret, error) {
			return models.Secret{}, errors.New("worker model key source is unavailable")
		})
	}
	return &Runner{keySource: ks, random: r, sleep: sleep}
}

func diagnosticOutput(code string) []byte {
	raw, err := json.Marshal(struct {
		Error   string `json:"error"`
		Outcome string `json:"outcome"`
	}{Error: code, Outcome: "error"})
	if err != nil {
		return []byte(`{"error":"provider_fault","outcome":"error"}`)
	}
	return raw
}

func outputRecordBytes(provider, model string, tier int, attempts int64, outcome string, verdict *llmcheck.Verdict, code, raw, reasoning string) []byte {
	rec := llmcheck.OutputRecord{
		V:              1,
		Schema:         llmcheck.VerdictSchemaV1,
		Outcome:        outcome,
		Verdict:        verdict,
		Error:          code,
		Provider:       provider,
		Model:          model,
		CapabilityTier: tier,
		Attempts:       attempts,
		RawText:        llmcheck.CapText(raw, llmcheck.MaxTextBytes),
		ReasoningText:  llmcheck.CapText(reasoning, llmcheck.MaxTextBytes),
	}
	out, err := llmcheck.EncodeOutputRecord(rec)
	if err != nil {
		return diagnosticOutput(code)
	}
	return out
}

func validOutputCode(code string) string {
	if llmcheck.ValidOutputErrorCode(code) {
		return code
	}
	if code == models.CodeProviderFault || code == "" {
		return "provider_fault"
	}
	return "provider_fault"
}

func errorCodeFromModels(err error) string {
	var me *models.Error
	if errors.As(err, &me) && me.Code != "" {
		return validOutputCode(me.Code)
	}
	return "provider_fault"
}

func noRetryCode(code string) bool {
	switch code {
	case "model_key_unavailable", "model_host_not_allowed", "model_config_invalid", "input_unreadable", "input_invalid",
		"input_too_large", "auth_failed", "refusal", "usage_missing", "invalid_usage",
		"response_too_large", "canceled":
		return true
	}
	return false
}

func buildAdapter(endpoint engine.ModelEndpoint, keySource models.KeySource) (models.Adapter, error) {
	opts := models.AdapterOptions{DisableRetry: true}
	switch endpoint.Provider {
	case engine.ProviderOpenAICompatible:
		return models.NewOpenAIAdapter(endpoint.BaseURL, endpoint.KeyName, keySource, opts)
	case engine.ProviderAnthropic:
		return models.NewAnthropic(endpoint.BaseURL, endpoint.KeyName, keySource, opts)
	default:
		return nil, &models.Error{Code: models.CodeModelConfigInvalid}
	}
}

func rawInputBytes(in checks.ModelInput) int64 {
	n := int64(len(in.Check.Prompt)) + int64(len(in.Title)) + int64(len(in.Body)) + int64(len(in.Diff))
	for _, f := range in.BaseFiles {
		n += int64(len(f.Path)) + int64(len(f.Content))
	}
	return n
}

func baseFiles(in checks.ModelInput) []llmcheck.BaseFile {
	out := make([]llmcheck.BaseFile, 0, len(in.BaseFiles))
	for _, f := range in.BaseFiles {
		out = append(out, llmcheck.BaseFile{Path: f.Path, Content: f.Content})
	}
	return out
}

// RunModel implements checks.ModelRunner. It never returns an error for a
// model, key, input or cap failure: every such failure is an error verdict in
// ModelResult with a canonical llm-run-output-v1 raw record.
func (r *Runner) RunModel(ctx context.Context, in checks.ModelInput) (checks.ModelResult, error) {
	cfg := in.Check
	endpoint := in.Model
	provider := endpoint.Provider
	modelID := endpoint.Model
	tier := endpoint.Capability.StructuredOutputTier
	attempts := int64(0)
	var tokensIn, tokensOut, costMicros int64
	var lastRaw, lastReasoning string
	answered := modelID

	recordedAttempts := func() int64 {
		if attempts < 1 {
			return 1
		}
		return attempts
	}
	fail := func(code string) (checks.ModelResult, error) {
		att := recordedAttempts()
		out := outputRecordBytes(provider, modelID, tier, att, "error", nil, code, lastRaw, lastReasoning)
		return checks.ModelResult{
			Outcome: engine.VerdictError, Error: code, Output: out,
			Provider: provider, Model: modelID,
			CostMicros: costMicros, TokensIn: tokensIn, TokensOut: tokensOut, Attempts: att,
		}, nil
	}

	if rawInputBytes(in) > cfg.MaxInputBytes {
		return fail("input_too_large")
	}
	payload, err := llmcheck.BuildUntrustedPayload(baseFiles(in), in.Diff, in.Title, in.Body)
	if err != nil {
		return fail("input_invalid")
	}
	if int64(len(cfg.Prompt))+int64(len(payload)) > cfg.MaxInputBytes {
		return fail("input_too_large")
	}
	adapter, err := buildAdapter(endpoint, r.keySource)
	if err != nil {
		return fail("model_config_invalid")
	}
	defer adapter.Close()

	infraRetried := false
	repairRetried := false
	system := cfg.Prompt
	price := models.Price{InputMicrosPerMTok: endpoint.Price.InputMicrosPerMTok, OutputMicrosPerMTok: endpoint.Price.OutputMicrosPerMTok}

	for requests := 0; requests < maxModelRequests; requests++ {
		block, _, err := llmcheck.RenderUntrustedBlockWithFreshTag(payload, r.random)
		if err != nil {
			// A NUL or malformed payload is invalid input; randomness failure is a
			// provider-neutral internal fault.
			if strings.Contains(err.Error(), "NUL") || strings.Contains(err.Error(), "collides") {
				return fail("input_invalid")
			}
			return fail("provider_fault")
		}
		if int64(len(system))+int64(len(block)) > cfg.MaxInputBytes {
			return fail("input_too_large")
		}
		req := models.Request{
			Model:                modelID,
			Prompt:               block,
			System:               system,
			MaxOutputTokens:      int64(cfg.MaxOutputTokens),
			StructuredOutputTier: tier,
			SchemaName:           "verdict",
			Timeout:              time.Duration(cfg.TimeoutSeconds) * time.Second,
			Fallback:             cfg.Fallback,
		}
		if tier == models.StructuredTierJSONSchema {
			req.JSONSchema = append(json.RawMessage(nil), llmcheck.VerdictSchema...)
		}
		resp, callErr := adapter.Complete(ctx, req)
		callAttempts := int64(len(resp.Attempts))
		if callAttempts == 0 && callErr == nil {
			callAttempts = 1
		}
		attempts += callAttempts
		for _, a := range resp.Attempts {
			if a.Usage.PromptTokens < 0 || a.Usage.CompletionTokens < 0 ||
				a.Usage.PromptTokens > 1<<53 || a.Usage.CompletionTokens > 1<<53 {
				return fail("invalid_usage")
			}
			tokensIn += a.Usage.PromptTokens
			tokensOut += a.Usage.CompletionTokens
			c, cerr := models.CostMicros(models.Usage{PromptTokens: a.Usage.PromptTokens, CompletionTokens: a.Usage.CompletionTokens}, price)
			if cerr != nil {
				return fail("invalid_usage")
			}
			costMicros += c
		}
		if resp.RawText != "" {
			lastRaw = resp.RawText
		}
		if resp.ReasoningText != "" {
			lastReasoning = resp.ReasoningText
		}
		if resp.Model != "" {
			if llmcheck.ValidModelID(resp.Model) == nil {
				answered = resp.Model
			}
		}
		if costMicros > cfg.MaxCostMicros {
			out := outputRecordBytes(provider, answered, tier, attempts, "error", nil, "spend_cap_exceeded", lastRaw, lastReasoning)
			return checks.ModelResult{
				Outcome: engine.VerdictError, Error: "spend_cap_exceeded", Output: out,
				Provider: provider, Model: answered,
				CostMicros: costMicros, TokensIn: tokensIn, TokensOut: tokensOut, Attempts: attempts,
			}, nil
		}
		if callErr != nil {
			code := errorCodeFromModels(callErr)
			if noRetryCode(code) {
				return fail(code)
			}
			retryable := false
			if n := len(resp.Attempts); n > 0 {
				last := resp.Attempts[n-1]
				retryable = last.Retryable || last.HTTPStatus == 429 || (last.HTTPStatus >= 500 && last.HTTPStatus <= 599)
			}
			if code == "model_timeout" {
				retryable = true
			}
			if retryable && !infraRetried && requests+1 < maxModelRequests && ctx.Err() == nil {
				infraRetried = true
				backoff := defaultBackoffBase
				if err := r.sleep(ctx, backoff); err != nil {
					if errors.Is(err, context.DeadlineExceeded) {
						return fail("model_timeout")
					}
					return fail("provider_fault")
				}
				continue
			}
			return fail(code)
		}
		if resp.Kind == models.KindRefusal || resp.Refused {
			return fail("refusal")
		}
		if resp.Kind != models.KindOK {
			return fail("provider_fault")
		}
		v, verr := llmcheck.ParseVerdict([]byte(resp.Text))
		if verr != nil {
			if !repairRetried && requests+1 < maxModelRequests {
				repairRetried = true
				system = llmcheck.WithRepair(cfg.Prompt)
				continue
			}
			return fail("invalid_output")
		}
		outcome, _ := checks.MapModelOutcome(v.Verdict)
		if outcome == engine.VerdictError {
			return fail("invalid_output")
		}
		out := outputRecordBytes(provider, answered, tier, attempts, v.Verdict, &v, "", lastRaw, lastReasoning)
		return checks.ModelResult{
			Outcome: outcome, Output: out,
			Provider: provider, Model: answered,
			CostMicros: costMicros, TokensIn: tokensIn, TokensOut: tokensOut, Attempts: attempts,
		}, nil
	}
	out := outputRecordBytes(provider, answered, tier, recordedAttempts(), "error", nil, "invalid_output", lastRaw, lastReasoning)
	return checks.ModelResult{
		Outcome: engine.VerdictError, Error: "invalid_output", Output: out,
		Provider: provider, Model: answered,
		CostMicros: costMicros, TokensIn: tokensIn, TokensOut: tokensOut, Attempts: recordedAttempts(),
	}, nil
}
