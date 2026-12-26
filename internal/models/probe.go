package models

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/models/strictjson"
)

const (
	// ProviderOpenAICompatible and ProviderAnthropic are the supported model
	// providers.
	ProviderOpenAICompatible = "openai-compatible"
	ProviderAnthropic        = "anthropic"

	// ProfileV and CapabilityV are the model-profile-v1 schema versions.
	ProfileV    = 1
	CapabilityV = 1

	// RefusalHandlingError is the fixed profile refusal contract.
	RefusalHandlingError = "error"

	// MaxContextTokens and MaxOutputTokensLimit match the M3 policy limits.
	MaxContextTokens     = 10_000_000
	MaxOutputTokensLimit = 1_000_000

	DefaultProbeTimeout  = 60 * time.Second
	MaxProbeTimeout      = 300 * time.Second
	probeMaxOutputTokens = 32
	maxProfileBytes      = 64 << 10
)

// ReasoningOutput records whether the probe observed reasoning output forms.
type ReasoningOutput struct {
	ThinkTags        bool `json:"think_tags"`
	ReasoningContent bool `json:"reasoning_content"`
}

// CapabilityProfile is the capability portion of model-profile-v1.
type CapabilityProfile struct {
	V                    int             `json:"v"`
	StructuredOutputTier int             `json:"structured_output_tier"`
	ReasoningOutput      ReasoningOutput `json:"reasoning_output"`
	Refusals             string          `json:"refusals"`
}

// Profile is the deterministic model-profile-v1 document emitted by
// mc models probe. It contains no timestamps, latency, token counts or costs.
type Profile struct {
	V               int               `json:"v"`
	Provider        string            `json:"provider"`
	Model           string            `json:"model"`
	BaseURL         string            `json:"base_url"`
	ContextTokens   int64             `json:"context_tokens"`
	MaxOutputTokens int64             `json:"max_output_tokens"`
	Capability      CapabilityProfile `json:"capability"`
}

// Validate checks the strict model-profile-v1 schema and value bounds.
func (p Profile) Validate() error {
	if p.V != ProfileV {
		return fmt.Errorf("profile version must be 1")
	}
	switch p.Provider {
	case ProviderOpenAICompatible, ProviderAnthropic:
	default:
		return fmt.Errorf("profile provider is invalid")
	}
	if err := ValidateModelID(p.Model); err != nil {
		return fmt.Errorf("profile model is invalid")
	}
	if err := ValidateBaseURL(p.BaseURL); err != nil {
		return fmt.Errorf("profile base_url is invalid")
	}
	if p.ContextTokens < 1 || p.ContextTokens > MaxContextTokens {
		return fmt.Errorf("profile context_tokens is out of range")
	}
	if p.MaxOutputTokens < 1 || p.MaxOutputTokens > MaxOutputTokensLimit {
		return fmt.Errorf("profile max_output_tokens is out of range")
	}
	if p.Capability.V != CapabilityV {
		return fmt.Errorf("profile capability version must be 1")
	}
	if p.Capability.StructuredOutputTier < StructuredTierJSONSchema ||
		p.Capability.StructuredOutputTier > StructuredTierText {
		return fmt.Errorf("profile structured_output_tier must be 1, 2 or 3")
	}
	if p.Capability.Refusals != RefusalHandlingError {
		return fmt.Errorf("profile refusals must be error")
	}
	return nil
}

// EncodeProfile renders deterministic pretty JSON for a validated profile,
// ending with a newline.
func EncodeProfile(p Profile) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode profile: %w", err)
	}
	return append(raw, '\n'), nil
}

// DecodeProfile strictly decodes a model-profile-v1 document (UTF-8 only,
// bounded size, no duplicate keys, unknown fields refused, no trailing data)
// and validates it.
func DecodeProfile(data []byte) (Profile, error) {
	var p Profile
	if err := strictjson.UnmarshalLimit(data, &p, maxProfileBytes); err != nil {
		return Profile{}, fmt.Errorf("model-profile-v1: %w", err)
	}
	if err := p.Validate(); err != nil {
		return Profile{}, fmt.Errorf("model-profile-v1: %w", err)
	}
	return p, nil
}

// ProbeOptions configures models.Probe.
type ProbeOptions struct {
	Provider        string
	BaseURL         string
	Model           string
	KeyName         string
	KeySource       KeySource
	ContextTokens   int64
	MaxOutputTokens int64
	Timeout         time.Duration
}

func validateProbeOptions(opts ProbeOptions) (time.Duration, error) {
	switch opts.Provider {
	case ProviderOpenAICompatible, ProviderAnthropic:
	default:
		return 0, &Error{Code: CodeModelConfigInvalid}
	}
	if err := ValidateBaseURL(opts.BaseURL); err != nil {
		return 0, &Error{Code: CodeModelConfigInvalid}
	}
	if err := ValidateModelID(opts.Model); err != nil {
		return 0, &Error{Code: CodeModelConfigInvalid}
	}
	if err := ValidateKeyName(opts.KeyName); err != nil {
		return 0, &Error{Code: CodeModelConfigInvalid}
	}
	if opts.KeySource == nil {
		return 0, &Error{Code: CodeModelKeyUnavailable}
	}
	if opts.ContextTokens < 1 || opts.ContextTokens > MaxContextTokens {
		return 0, &Error{Code: CodeModelConfigInvalid}
	}
	if opts.MaxOutputTokens < 1 || opts.MaxOutputTokens > MaxOutputTokensLimit {
		return 0, &Error{Code: CodeModelConfigInvalid}
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultProbeTimeout
	}
	if timeout <= 0 || timeout > MaxProbeTimeout {
		return 0, &Error{Code: CodeModelConfigInvalid}
	}
	return timeout, nil
}

const (
	probeSystemPrompt = "You are a capability probe for Merge Checkers. Reply with strictly one JSON object and no other text."
	probeUserPrompt   = `Return exactly {"ok":"probe-v1"} and nothing else.`
)

var probeSchemaRaw = json.RawMessage(`{"type":"object","properties":{"ok":{"const":"probe-v1"}},"required":["ok"],"additionalProperties":false}`)

type probeReply struct {
	Ok string `json:"ok"`
}

func validateProbeReply(text string) bool {
	var reply probeReply
	if err := strictjson.Unmarshal([]byte(text), &reply); err != nil {
		return false
	}
	return reply.Ok == "probe-v1"
}

// Probe performs the capability probe with benign fixed requests and returns
// a validated model-profile-v1. It never writes files, DB rows or policy.
// Tier fallback only occurs on an explicit unsupported-structured-output
// response; every other failure fails closed immediately. The adapter's
// infrastructure retry is disabled so a timeout or fault fails without a
// second request.
func Probe(ctx context.Context, opts ProbeOptions) (Profile, error) {
	timeout, err := validateProbeOptions(opts)
	if err != nil {
		return Profile{}, err
	}
	adapterOpts := AdapterOptions{DisableRetry: true}
	var adapter Adapter
	switch opts.Provider {
	case ProviderOpenAICompatible:
		adapter, err = NewOpenAIAdapter(opts.BaseURL, opts.KeyName, opts.KeySource, adapterOpts)
	case ProviderAnthropic:
		adapter, err = NewAnthropic(opts.BaseURL, opts.KeyName, opts.KeySource, adapterOpts)
	}
	if err != nil {
		return Profile{}, err
	}
	defer adapter.Close()
	tiers := []int{StructuredTierJSONSchema, StructuredTierJSONObject, StructuredTierText}
	if opts.Provider == ProviderAnthropic {
		// Anthropic has no JSON-object mode; tier 1 is output_config.format and
		// tier 3 is plain text.
		tiers = []int{StructuredTierJSONSchema, StructuredTierText}
	}
	budget := int64(probeMaxOutputTokens)
	if opts.MaxOutputTokens < budget {
		budget = opts.MaxOutputTokens
	}
	var reasoning ReasoningOutput
	var lastErr error
	for tierIndex, tier := range tiers {
		req := Request{
			Model:                opts.Model,
			Prompt:               probeUserPrompt,
			System:               probeSystemPrompt,
			MaxOutputTokens:      budget,
			StructuredOutputTier: tier,
			SchemaName:           "probe",
			Timeout:              timeout,
		}
		if tier == StructuredTierJSONSchema {
			req.JSONSchema = append(json.RawMessage(nil), probeSchemaRaw...)
		}
		resp, err := adapter.Complete(ctx, req)
		if resp.SawThinkTags {
			reasoning.ThinkTags = true
		}
		if resp.SawReasoningContent {
			reasoning.ReasoningContent = true
		}
		if err != nil {
			lastErr = err
			if IsStructuredUnsupported(err) && tierIndex < len(tiers)-1 {
				continue
			}
			var me *Error
			if errors.As(err, &me) && me.Code != "" {
				if IsStructuredUnsupported(err) {
					return Profile{}, &Error{Code: CodeProviderFault, HTTPStatus: me.HTTPStatus}
				}
				return Profile{}, &Error{Code: me.Code, HTTPStatus: me.HTTPStatus}
			}
			return Profile{}, &Error{Code: CodeProviderFault}
		}
		if resp.Kind != KindOK {
			return Profile{}, &Error{Code: CodeProviderFault}
		}
		if !validateProbeReply(strings.TrimSpace(resp.Text)) {
			return Profile{}, &Error{Code: CodeInvalidOutput}
		}
		profile := Profile{
			V:               ProfileV,
			Provider:        opts.Provider,
			Model:           opts.Model,
			BaseURL:         opts.BaseURL,
			ContextTokens:   opts.ContextTokens,
			MaxOutputTokens: opts.MaxOutputTokens,
			Capability: CapabilityProfile{
				V:                    CapabilityV,
				StructuredOutputTier: tier,
				ReasoningOutput:      reasoning,
				Refusals:             RefusalHandlingError,
			},
		}
		if err := profile.Validate(); err != nil {
			return Profile{}, &Error{Code: CodeModelConfigInvalid}
		}
		return profile, nil
	}
	if lastErr != nil {
		var me *Error
		if errors.As(lastErr, &me) && me.Code != "" {
			if IsStructuredUnsupported(lastErr) {
				return Profile{}, &Error{Code: CodeProviderFault, HTTPStatus: me.HTTPStatus}
			}
			return Profile{}, &Error{Code: me.Code, HTTPStatus: me.HTTPStatus}
		}
	}
	return Profile{}, &Error{Code: CodeProviderFault}
}

// ExplainErrorCode returns a fixed, safe explanation for a stable model error
// code. It never includes provider bodies, headers or keys.
func ExplainErrorCode(code string) string {
	switch code {
	case CodeModelKeyUnavailable:
		return "worker model key is missing or invalid"
	case CodeModelHostNotAllowed:
		return "worker model key is not allowed for this host"
	case CodeModelConfigInvalid:
		return "model configuration or flags are invalid"
	case CodeInputUnreadable:
		return "model input is unreadable"
	case CodeInputInvalid:
		return "model input is invalid"
	case CodeInputTooLarge:
		return "model input exceeded the size cap"
	case CodeRateLimited:
		return "model calls are rate limited"
	case CodeSpendCapExceeded:
		return "model spend cap was exceeded"
	case CodeModelTimeout:
		return "model request timed out"
	case CodeProviderFault:
		return "model provider request failed"
	case CodeAuthFailed:
		return "model provider rejected authentication"
	case CodeRefusal:
		return "model provider refused the request"
	case CodeInvalidOutput:
		return "model output did not match the required JSON schema"
	case CodeUsageMissing:
		return "model response had missing or invalid token usage"
	case CodeResponseTooLarge:
		return "model response exceeded the 1 MiB cap"
	case CodeCanceled:
		return "model request was canceled"
	case CodeMissingUsage:
		return "model response had missing token usage"
	case CodeInvalidUsage:
		return "model response had invalid token usage"
	case CodeInvalidRequest:
		return "model request is invalid"
	case CodeInvalidBaseURL:
		return "model base URL is invalid"
	case CodeInvalidAPIKey:
		return "model key is invalid"
	case CodeModelRunnerUnavailable:
		return "model runner is unavailable"
	default:
		return "model request failed"
	}
}
