package engine

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CheckKind distinguishes a rule check from a model (LLM) check. The zero
// value and "rule" are rule checks.
type CheckKind string

const (
	CheckKindRule CheckKind = "rule"
	CheckKindLLM  CheckKind = "llm"
)

// Model providers supported by the policy model map.
const (
	ProviderOpenAICompatible = "openai-compatible"
	ProviderAnthropic        = "anthropic"
)

// Policy size caps for LLM configuration.
const (
	MaxPolicyModels        = 64
	MaxPromptBytes         = 16 << 10
	MaxTotalPromptBytes    = 256 << 10
	MaxInputBytes          = 4 << 20
	MaxLLMOutputTokens     = 1_000_000
	MaxLLMCostMicros       = 1_000_000_000
	MaxLLMSpendCapMicros   = 1_000_000_000_000
	MaxPromptProviderBytes = 1024

	MinLLMTimeoutSeconds = 1
	MaxLLMTimeoutSeconds = 120
	MinRateLimitRuns     = 1
	MaxRateLimitRuns     = 1000
	MinRateWindowSeconds = 1
	MaxRateWindowSeconds = 7 * 24 * 60 * 60
	MinSpendCapMicros    = 1
	MinSpendWindowSecond = 1
	MaxSpendWindowSecond = 30 * 24 * 60 * 60
	MaxPriceMicros       = 1_000_000_000
	MaxContextTokens     = 10_000_000
	MaxOutputTokensLimit = 1_000_000
)

var (
	modelRefPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	keyNamePattern  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// RateLimit bounds how many runs one (repo, PR, check) may record in a rolling
// window.
type RateLimit struct {
	Runs          int   `json:"runs"`
	WindowSeconds int64 `json:"window_seconds"`
}

// SpendCap bounds the rolling spend of one (org, check) in micros.
type SpendCap struct {
	Micros        int64 `json:"micros"`
	WindowSeconds int64 `json:"window_seconds"`
}

// TokenPrice is integer micros per million tokens for input and output.
type TokenPrice struct {
	InputMicrosPerMTok  int64 `json:"input_micros_per_mtok"`
	OutputMicrosPerMTok int64 `json:"output_micros_per_mtok"`
}

// ModelLimits carries the endpoint's operator-declared token limits.
type ModelLimits struct {
	ContextTokens   int64 `json:"context_tokens"`
	MaxOutputTokens int64 `json:"max_output_tokens"`
}

// ReasoningOutput mirrors model-profile-v1 reasoning observations.
type ReasoningOutput struct {
	ThinkTags        bool `json:"think_tags"`
	ReasoningContent bool `json:"reasoning_content"`
}

// CapabilityProfile is the capability block copied from model-profile-v1 into
// the policy. Validation rejects any other version or refusal contract.
type CapabilityProfile struct {
	V                    int             `json:"v"`
	StructuredOutputTier int             `json:"structured_output_tier"`
	ReasoningOutput      ReasoningOutput `json:"reasoning_output"`
	Refusals             string          `json:"refusals"`
}

// ModelEndpoint is one entry in Policy.Models: the provider endpoint, worker
// key name (never the key), price, limits and capability profile.
type ModelEndpoint struct {
	Provider   string            `json:"provider"`
	Model      string            `json:"model"`
	BaseURL    string            `json:"base_url"`
	KeyName    string            `json:"key_name"`
	Price      TokenPrice        `json:"price"`
	Limits     ModelLimits       `json:"limits"`
	Capability CapabilityProfile `json:"capability"`
}

// LLMCheck is the model-check configuration attached to a Check with
// Kind == "llm".
type LLMCheck struct {
	Prompt          string    `json:"prompt"`
	Model           string    `json:"model"`
	MaxInputBytes   int64     `json:"max_input_bytes"`
	MaxOutputTokens int       `json:"max_output_tokens"`
	MaxCostMicros   int64     `json:"max_cost_micros"`
	TimeoutSeconds  int       `json:"timeout_seconds"`
	RateLimit       RateLimit `json:"rate_limit"`
	SpendCap        SpendCap  `json:"spend_cap"`
	Fallback        bool      `json:"fallback,omitempty"`
}

func validateModels(models map[string]ModelEndpoint) error {
	if len(models) == 0 {
		return nil
	}
	if len(models) > MaxPolicyModels {
		return fmt.Errorf("engine: policy has %d models, more than %d", len(models), MaxPolicyModels)
	}
	refs := make([]string, 0, len(models))
	for ref := range models {
		refs = append(refs, ref)
	}
	slices.Sort(refs)
	for _, ref := range refs {
		if !modelRefPattern.MatchString(ref) {
			return fmt.Errorf("engine: malformed model ref %q", ref)
		}
		if err := validateModelEndpoint(models[ref]); err != nil {
			return fmt.Errorf("engine: model %q: %w", ref, err)
		}
	}
	return nil
}

func validateModelEndpoint(m ModelEndpoint) error {
	switch m.Provider {
	case ProviderOpenAICompatible, ProviderAnthropic:
	default:
		return fmt.Errorf("invalid provider %q", m.Provider)
	}
	if err := validateModelID(m.Model); err != nil {
		return err
	}
	if err := validatePolicyBaseURL(m.BaseURL); err != nil {
		return err
	}
	if !keyNamePattern.MatchString(m.KeyName) {
		return errors.New("invalid key_name")
	}
	if m.Price.InputMicrosPerMTok < 0 || m.Price.InputMicrosPerMTok > MaxPriceMicros ||
		m.Price.OutputMicrosPerMTok < 0 || m.Price.OutputMicrosPerMTok > MaxPriceMicros {
		return errors.New("price out of range")
	}
	if m.Limits.ContextTokens < 1 || m.Limits.ContextTokens > MaxContextTokens {
		return errors.New("limits.context_tokens out of range")
	}
	if m.Limits.MaxOutputTokens < 1 || m.Limits.MaxOutputTokens > MaxOutputTokensLimit {
		return errors.New("limits.max_output_tokens out of range")
	}
	if m.Capability.V != 1 {
		return errors.New("capability.v must be 1")
	}
	if m.Capability.StructuredOutputTier < 1 || m.Capability.StructuredOutputTier > 3 {
		return errors.New("capability.structured_output_tier must be 1..3")
	}
	if m.Capability.Refusals != "error" {
		return errors.New("capability.refusals must be error")
	}
	return nil
}

func validateModelID(id string) error {
	if len(id) == 0 || len(id) > 128 {
		return errors.New("model id is empty or too long")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !alnum {
				return errors.New("model id must start with a letter or digit")
			}
			continue
		}
		if alnum || c == '.' || c == '_' || c == ':' || c == '-' {
			continue
		}
		if c == '/' {
			if i == len(id)-1 || id[i+1] == '/' {
				return errors.New("model id contains an empty segment")
			}
			continue
		}
		return errors.New("model id contains an invalid character")
	}
	return nil
}

// validatePolicyBaseURL validates ModelEndpoint.BaseURL with pure string
// checks (the engine imports no network packages): exactly the policy subset
// of the adapter URL rules.
func validatePolicyBaseURL(raw string) error {
	if raw == "" || len(raw) > MaxPromptProviderBytes {
		return errors.New("base_url is empty or too long")
	}
	if !utf8.ValidString(raw) {
		return errors.New("base_url is not valid UTF-8")
	}
	for _, r := range raw {
		if isURLSpaceOrControl(r) {
			return errors.New("base_url contains whitespace or a control character")
		}
	}
	if strings.ContainsAny(raw, "?#\\") {
		return errors.New("base_url must not contain a query, fragment or backslash")
	}
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok || scheme == "" || rest == "" {
		return errors.New("base_url is not an absolute URL")
	}
	scheme = strings.ToLower(scheme)
	if scheme != "https" && scheme != "http" {
		return errors.New("base_url scheme must be https")
	}
	authority := rest
	path := ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority = rest[:i]
		path = rest[i:]
	}
	if authority == "" || strings.Contains(authority, "@") {
		return errors.New("base_url must not contain userinfo or an empty host")
	}
	host := authority
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return errors.New("base_url has an invalid host")
		}
		host = authority[1:end]
		portPart := authority[end+1:]
		if portPart != "" {
			if !strings.HasPrefix(portPart, ":") || !validPort(portPart[1:]) {
				return errors.New("base_url has an invalid port")
			}
		}
	} else {
		if strings.Contains(authority, ":") {
			h, p, ok := strings.Cut(authority, ":")
			if !ok || strings.Contains(p, ":") || !validPort(p) {
				return errors.New("base_url has an invalid port")
			}
			host = h
		}
	}
	if host == "" {
		return errors.New("base_url host is empty")
	}
	canonical := strings.ToLower(strings.TrimRight(host, "."))
	if canonical == "" {
		return errors.New("base_url host is invalid")
	}
	switch canonical {
	case "metadata.google.internal", "metadata.goog", "metadata":
		return errors.New("base_url host is a metadata endpoint")
	}
	isIP := false
	if isIPv4(canonical) {
		isIP = true
		if v4LinkLocalOrUnspecified(canonical) {
			return errors.New("base_url host must not be link-local, metadata or unspecified")
		}
	} else if strings.Contains(canonical, ":") {
		isIP = true
		if v6Refused(canonical) {
			return errors.New("base_url host must not be link-local, metadata or unspecified")
		}
	}
	if scheme == "http" && !isLoopbackPolicyHost(canonical, isIP) {
		return errors.New("base_url must use https (plain http is allowed only for loopback)")
	}
	if path != "" {
		for _, r := range path {
			if isURLSpaceOrControl(r) {
				return errors.New("base_url path contains whitespace or a control character")
			}
		}
		for _, seg := range strings.Split(path, "/") {
			if seg == "." || seg == ".." {
				return errors.New("base_url path has a dot segment")
			}
		}
	}
	return nil
}

func isURLSpaceOrControl(r rune) bool {
	if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
		return true
	}
	switch r {
	case 0x20, 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

func validPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func isIPv4(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

func v4LinkLocalOrUnspecified(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return true
	}
	octets := [4]int{}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return true
		}
		octets[i] = n
	}
	switch {
	case octets[0] == 169 && octets[1] == 254:
		return true // link-local and metadata 169.254.169.254
	case octets[0] == 0 && octets[1] == 0 && octets[2] == 0 && octets[3] == 0:
		return true // unspecified
	case octets[0] == 255 && octets[1] == 255 && octets[2] == 255 && octets[3] == 255:
		return true // broadcast
	case octets[0] >= 224 && octets[0] <= 239:
		return true // multicast
	}
	return false
}

func v6Refused(host string) bool {
	h := strings.ToLower(host)
	if strings.Contains(h, "%") {
		return true // zone suffix
	}
	switch {
	case h == "::":
		return true
	case h == "0:0:0:0:0:0:0:0":
		return true
	case strings.HasPrefix(h, "::ffff:169.254."):
		return true
	case strings.HasPrefix(h, "::ffff:a9fe:"):
		return true
	case strings.HasPrefix(h, "fe8"), strings.HasPrefix(h, "fe9"),
		strings.HasPrefix(h, "fea"), strings.HasPrefix(h, "feb"):
		return true
	case strings.HasPrefix(h, "ff"):
		return true
	}
	return false
}

func isLoopbackPolicyHost(host string, isIP bool) bool {
	if !isIP {
		return strings.EqualFold(host, "localhost")
	}
	if host == "::1" || host == "0:0:0:0:0:0:0:1" {
		return true
	}
	if isIPv4(host) {
		parts := strings.Split(host, ".")
		n, err := strconv.Atoi(parts[0])
		return err == nil && n == 127
	}
	return false
}

func validateLLMConfig(p Policy) error {
	if err := validateModels(p.Models); err != nil {
		return err
	}
	totalPrompt := 0
	for _, c := range p.Checks {
		switch c.Kind {
		case "", CheckKindRule:
			if c.LLM != nil {
				return fmt.Errorf("engine: rule check %q must not have llm config", c.ID)
			}
		case CheckKindLLM:
			if c.LLM == nil {
				return fmt.Errorf("engine: llm check %q is missing llm config", c.ID)
			}
			if err := validateLLMCheck(c.ID, *c.LLM, p.Models); err != nil {
				return err
			}
			totalPrompt += len(c.LLM.Prompt)
			if totalPrompt > MaxTotalPromptBytes {
				return errors.New("engine: total policy prompt bytes exceed limit")
			}
		default:
			return fmt.Errorf("engine: check %q has invalid kind %q", c.ID, c.Kind)
		}
	}
	return nil
}

func validateLLMCheck(id string, l LLMCheck, models map[string]ModelEndpoint) error {
	if l.Prompt == "" {
		return fmt.Errorf("engine: llm check %q prompt is empty", id)
	}
	if len(l.Prompt) > MaxPromptBytes {
		return fmt.Errorf("engine: llm check %q prompt exceeds %d bytes", id, MaxPromptBytes)
	}
	if !utf8.ValidString(l.Prompt) || strings.ContainsRune(l.Prompt, 0) {
		return fmt.Errorf("engine: llm check %q prompt is not valid UTF-8 or contains NUL", id)
	}
	if !modelRefPattern.MatchString(l.Model) {
		return fmt.Errorf("engine: llm check %q uses malformed model ref", id)
	}
	endpoint, ok := models[l.Model]
	if !ok {
		return fmt.Errorf("engine: llm check %q references unknown model %q", id, l.Model)
	}
	if l.MaxInputBytes < 1 || l.MaxInputBytes > MaxInputBytes {
		return fmt.Errorf("engine: llm check %q max_input_bytes out of range", id)
	}
	if l.MaxOutputTokens < 1 || int64(l.MaxOutputTokens) > endpoint.Limits.MaxOutputTokens {
		return fmt.Errorf("engine: llm check %q max_output_tokens out of range", id)
	}
	if l.MaxCostMicros < 1 || l.MaxCostMicros > MaxLLMCostMicros {
		return fmt.Errorf("engine: llm check %q max_cost_micros out of range", id)
	}
	if l.TimeoutSeconds < MinLLMTimeoutSeconds || l.TimeoutSeconds > MaxLLMTimeoutSeconds {
		return fmt.Errorf("engine: llm check %q timeout_seconds out of range", id)
	}
	if l.RateLimit.Runs < MinRateLimitRuns || l.RateLimit.Runs > MaxRateLimitRuns {
		return fmt.Errorf("engine: llm check %q rate_limit.runs out of range", id)
	}
	if l.RateLimit.WindowSeconds < MinRateWindowSeconds || l.RateLimit.WindowSeconds > MaxRateWindowSeconds {
		return fmt.Errorf("engine: llm check %q rate_limit.window_seconds out of range", id)
	}
	if l.SpendCap.Micros < MinSpendCapMicros || l.SpendCap.Micros > MaxLLMSpendCapMicros {
		return fmt.Errorf("engine: llm check %q spend_cap.micros out of range", id)
	}
	if l.SpendCap.WindowSeconds < MinSpendWindowSecond || l.SpendCap.WindowSeconds > MaxSpendWindowSecond {
		return fmt.Errorf("engine: llm check %q spend_cap.window_seconds out of range", id)
	}
	if l.Fallback && endpoint.Provider == ProviderOpenAICompatible {
		return fmt.Errorf("engine: llm check %q fallback is not supported by openai-compatible", id)
	}
	return nil
}
