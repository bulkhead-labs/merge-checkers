package eval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
)

const (
	// ConfigV is the eval-config-v1 version.
	ConfigV = 1

	// Check kinds.
	CheckKindRule = "rule"
	CheckKindLLM  = "llm"

	// ModelProviderOpenAICompatible is the capped real-model OpenAI-compatible
	// provider.
	ModelProviderOpenAICompatible = "openai-compatible"
	// ModelProviderAnthropic is the capped real-model Anthropic provider.
	ModelProviderAnthropic = "anthropic"

	maxConfigBytes  = 1 << 20
	maxPromptBytes  = 64 << 10
	maxOutputTokens = 1 << 16
)

var (
	modelRefPattern   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`)
	secretNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// CheckConfig is one check runner entry in eval-config-v1.
type CheckConfig struct {
	ID          string
	Kind        string
	PromptRel   string
	PromptPath  string
	PromptBytes []byte
	PromptHash  string
	Schema      string
	ModelRef    string
}

// ModelConfig is one model entry in eval-config-v1.
type ModelConfig struct {
	Name            string
	Provider        string
	Model           string
	Default         FakeScript
	ByCase          map[string]FakeScript
	FixturesDir     string
	BaseURL         string
	APIKeyName      string
	Price           models.Price
	MaxOutputTokens int64
	// StructuredOutputTier is the real-model structured output tier (1..3);
	// omitted config entries default to tier 3.
	StructuredOutputTier int
}

// Config is a loaded and validated eval-config-v1 document.
type Config struct {
	Path       string
	Policy     engine.Policy
	PolicyHash string
	Checks     []CheckConfig
	Models     map[string]ModelConfig
}

// Check returns the check config for id, if present.
func (c *Config) Check(id string) (CheckConfig, bool) {
	for _, ch := range c.Checks {
		if ch.ID == id {
			return ch, true
		}
	}
	return CheckConfig{}, false
}

func isRealModelProvider(provider string) bool {
	return provider == ModelProviderOpenAICompatible || provider == ModelProviderAnthropic
}

func supportedModelProvider(provider string) bool {
	switch provider {
	case ModelProviderFake, ModelProviderFixture, ModelProviderOpenAICompatible, ModelProviderAnthropic:
		return true
	}
	return false
}

// SetModelRef overrides the model ref for every LLM check.
func (c *Config) SetModelRef(name string) error {
	model, ok := c.Models[name]
	if !ok {
		return fmt.Errorf("model ref %q is not in eval config", name)
	}
	if !supportedModelProvider(model.Provider) {
		return fmt.Errorf("model ref %q uses unsupported provider %q", name, model.Provider)
	}
	for i := range c.Checks {
		if c.Checks[i].Kind == CheckKindLLM {
			c.Checks[i].ModelRef = name
		}
	}
	return nil
}

// UsesRealModel reports whether any configured LLM check selects a real
// model provider (openai-compatible or anthropic), after any --model-ref
// override.
func (c *Config) UsesRealModel() bool {
	if c == nil {
		return false
	}
	for _, ch := range c.Checks {
		if ch.Kind != CheckKindLLM {
			continue
		}
		if mc, ok := c.Models[ch.ModelRef]; ok && isRealModelProvider(mc.Provider) {
			return true
		}
	}
	return false
}

// SelectedRealAPIKeyNames returns the sorted unique api_key_name values
// required by selected real-model checks.
func (c *Config) SelectedRealAPIKeyNames() []string {
	if c == nil {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	for _, ch := range c.Checks {
		if ch.Kind != CheckKindLLM {
			continue
		}
		mc, ok := c.Models[ch.ModelRef]
		if !ok || !isRealModelProvider(mc.Provider) || mc.APIKeyName == "" {
			continue
		}
		if !seen[mc.APIKeyName] {
			seen[mc.APIKeyName] = true
			names = append(names, mc.APIKeyName)
		}
	}
	sort.Strings(names)
	return names
}

// SelectedRealModels returns the sorted selected real-model entries by model
// name (deduplicated), for key/host binding preflight.
func (c *Config) SelectedRealModels() []ModelConfig {
	if c == nil {
		return nil
	}
	seen := map[string]bool{}
	var modelsOut []ModelConfig
	for _, ch := range c.Checks {
		if ch.Kind != CheckKindLLM {
			continue
		}
		mc, ok := c.Models[ch.ModelRef]
		if !ok || !isRealModelProvider(mc.Provider) || mc.APIKeyName == "" {
			continue
		}
		if !seen[mc.Name] {
			seen[mc.Name] = true
			modelsOut = append(modelsOut, mc)
		}
	}
	sort.Slice(modelsOut, func(i, j int) bool { return modelsOut[i].Name < modelsOut[j].Name })
	return modelsOut
}

// SelectedRealCheckCount returns how many selected LLM checks use a real
// model provider.
func (c *Config) SelectedRealCheckCount() int {
	if c == nil {
		return 0
	}
	n := 0
	for _, ch := range c.Checks {
		if ch.Kind != CheckKindLLM {
			continue
		}
		if mc, ok := c.Models[ch.ModelRef]; ok && isRealModelProvider(mc.Provider) {
			n++
		}
	}
	return n
}

// SelectedLLMCheckCount returns how many selected checks are LLM checks.
func (c *Config) SelectedLLMCheckCount() int {
	if c == nil {
		return 0
	}
	n := 0
	for _, ch := range c.Checks {
		if ch.Kind == CheckKindLLM {
			n++
		}
	}
	return n
}

// SetFixturesDir overrides the fixtures directory for every fixture model.
func (c *Config) SetFixturesDir(dir string) error {
	if dir == "" {
		return fmt.Errorf("fixtures directory is empty")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("fixtures directory: %w", err)
	}
	if err := lstatRegularDir("fixtures directory", abs); err != nil {
		return err
	}
	if _, err := os.ReadDir(abs); err != nil {
		return fmt.Errorf("fixtures directory is unreadable: %w", err)
	}
	for name, model := range c.Models {
		if model.Provider == ModelProviderFixture {
			model.FixturesDir = abs
			c.Models[name] = model
		}
	}
	return nil
}

func checkPromptText(raw []byte) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("prompt file is not valid UTF-8")
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return fmt.Errorf("prompt file contains NUL")
	}
	return nil
}

func decodePolicyObject(obj map[string]any) (engine.Policy, error) {
	raw, err := jcs.Marshal(obj)
	if err != nil {
		return engine.Policy{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p engine.Policy
	if err := dec.Decode(&p); err != nil {
		return engine.Policy{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return engine.Policy{}, fmt.Errorf("trailing data after policy")
		}
		return engine.Policy{}, err
	}
	return p, nil
}

func resolveConfigPath(configDir, what, rel string) (string, error) {
	if rel == "" {
		return "", fmt.Errorf("%s is empty", what)
	}
	if len(rel) > 4096 {
		return "", fmt.Errorf("%s exceeds the maximum path length", what)
	}
	if strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("%s contains NUL", what)
	}
	if strings.Contains(rel, "\\") {
		return "", fmt.Errorf("%s contains a backslash", what)
	}
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("%s must be relative to the config file", what)
	}
	return filepath.Join(configDir, filepath.FromSlash(rel)), nil
}

// LoadConfig strictly loads and validates an eval-config-v1 JSON file. All
// relative paths resolve against the config file's directory.
func LoadConfig(path string) (*Config, error) {
	if path == "" {
		return nil, fmt.Errorf("config path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("config path: %w", err)
	}
	raw, err := readRegularFile("config file", abs, maxConfigBytes, true)
	if err != nil {
		return nil, err
	}
	obj, err := parseStrictObject(raw, maxConfigBytes, "eval config")
	if err != nil {
		return nil, err
	}
	if err := exactKeys(obj, "v", "policy", "checks", "models"); err != nil {
		return nil, fmt.Errorf("eval config %w", err)
	}
	v, err := intField(obj, "v")
	if err != nil {
		return nil, fmt.Errorf("eval config: %w", err)
	}
	if v != ConfigV {
		return nil, fmt.Errorf("eval config: unsupported version %d", v)
	}
	policyObj, err := objectField(obj, "policy")
	if err != nil {
		return nil, fmt.Errorf("eval config: %w", err)
	}
	policy, err := decodePolicyObject(policyObj)
	if err != nil {
		return nil, fmt.Errorf("eval config policy: %w", err)
	}
	if err := engine.ValidatePolicy(policy); err != nil {
		return nil, fmt.Errorf("eval config policy: %w", err)
	}
	policyHash := engine.HashPolicy(policy)
	if policyHash == "" {
		return nil, fmt.Errorf("eval config policy cannot be hashed")
	}

	configDir := filepath.Dir(abs)
	checksArr, err := arrayField(obj, "checks")
	if err != nil {
		return nil, fmt.Errorf("eval config: %w", err)
	}
	if len(checksArr) == 0 {
		return nil, fmt.Errorf("eval config: checks must not be empty")
	}
	var checkConfigs []CheckConfig
	seenChecks := map[string]bool{}
	for i, rawCheck := range checksArr {
		chObj, ok := rawCheck.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("eval config: checks[%d] must be an object", i)
		}
		kind, err := stringField(chObj, "kind", 16)
		if err != nil {
			return nil, fmt.Errorf("eval config checks[%d]: %w", i, err)
		}
		switch kind {
		case CheckKindRule:
			if err := exactKeys(chObj, "id", "kind"); err != nil {
				return nil, fmt.Errorf("eval config checks[%d]: %w", i, err)
			}
		case CheckKindLLM:
			if err := exactKeys(chObj, "id", "kind", "prompt", "schema", "model"); err != nil {
				return nil, fmt.Errorf("eval config checks[%d]: %w", i, err)
			}
		default:
			return nil, fmt.Errorf("eval config checks[%d]: unknown kind %q", i, kind)
		}
		id, err := stringField(chObj, "id", 64)
		if err != nil {
			return nil, fmt.Errorf("eval config checks[%d]: %w", i, err)
		}
		if !validCheckID(id) {
			return nil, fmt.Errorf("eval config checks[%d]: malformed check id", i)
		}
		if seenChecks[id] {
			return nil, fmt.Errorf("eval config: duplicate check runner %q", id)
		}
		seenChecks[id] = true
		ch := CheckConfig{ID: id, Kind: kind}
		if kind == CheckKindLLM {
			if ch.PromptRel, err = stringField(chObj, "prompt", 4096); err != nil {
				return nil, fmt.Errorf("eval config check %q: %w", id, err)
			}
			if ch.Schema, err = stringField(chObj, "schema", 32); err != nil {
				return nil, fmt.Errorf("eval config check %q: %w", id, err)
			}
			if ch.Schema != VerdictSchemaV1 {
				return nil, fmt.Errorf("eval config check %q: unsupported schema %q", id, ch.Schema)
			}
			if ch.ModelRef, err = stringField(chObj, "model", 64); err != nil {
				return nil, fmt.Errorf("eval config check %q: %w", id, err)
			}
			if !modelRefPattern.MatchString(ch.ModelRef) {
				return nil, fmt.Errorf("eval config check %q: malformed model ref", id)
			}
			promptPath, err := resolveConfigPath(configDir, "prompt path", ch.PromptRel)
			if err != nil {
				return nil, fmt.Errorf("eval config check %q: %w", id, err)
			}
			promptBytes, err := readRegularFile("prompt file for check "+id, promptPath, maxPromptBytes, true)
			if err != nil {
				return nil, err
			}
			if err := checkPromptText(promptBytes); err != nil {
				return nil, fmt.Errorf("prompt file for check %s: %w", id, err)
			}
			if len(promptBytes) == 0 {
				return nil, fmt.Errorf("prompt file for check %s is empty", id)
			}
			ch.PromptPath = promptPath
			ch.PromptBytes = promptBytes
			ch.PromptHash = PromptHash(promptBytes)
		}
		checkConfigs = append(checkConfigs, ch)
	}
	sort.Slice(checkConfigs, func(i, j int) bool { return checkConfigs[i].ID < checkConfigs[j].ID })

	modelsObj, err := objectField(obj, "models")
	if err != nil {
		return nil, fmt.Errorf("eval config: %w", err)
	}
	models := make(map[string]ModelConfig, len(modelsObj))
	modelNames := make([]string, 0, len(modelsObj))
	for name := range modelsObj {
		modelNames = append(modelNames, name)
	}
	sort.Strings(modelNames)
	for _, name := range modelNames {
		if !modelRefPattern.MatchString(name) {
			return nil, fmt.Errorf("eval config: malformed model ref %q", name)
		}
		mObj, ok := modelsObj[name].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("eval config model %q must be an object", name)
		}
		mc, err := parseModelConfig(name, mObj, configDir)
		if err != nil {
			return nil, err
		}
		models[name] = mc
	}

	// Validate every policy check has exactly one runner and vice versa.
	policyIDs := map[string]bool{}
	policyByName := map[string]engine.Check{}
	for _, pc := range policy.Checks {
		policyIDs[pc.ID] = true
		policyByName[pc.ID] = pc
	}
	for _, pc := range policy.Checks {
		if !seenChecks[pc.ID] {
			return nil, fmt.Errorf("eval config: policy check %q has no runner", pc.ID)
		}
	}
	for _, ch := range checkConfigs {
		if !policyIDs[ch.ID] {
			return nil, fmt.Errorf("eval config: runner %q is not in the policy", ch.ID)
		}
		switch ch.Kind {
		case CheckKindRule:
			pc, ok := policyByName[ch.ID]
			if !ok || pc.Kind == engine.CheckKindLLM || !checks.DefaultRegistry().Supports(pc) {
				return nil, fmt.Errorf("eval config: rule check %q is not runnable (need legacy ci-workflow-edits or a registered rule type)", ch.ID)
			}
		case CheckKindLLM:
			model, ok := models[ch.ModelRef]
			if !ok {
				return nil, fmt.Errorf("eval config check %q references unknown model ref %q", ch.ID, ch.ModelRef)
			}
			if !supportedModelProvider(model.Provider) {
				return nil, fmt.Errorf("eval config check %q uses unsupported provider %q", ch.ID, model.Provider)
			}
		}
	}
	return &Config{
		Path:       abs,
		Policy:     policy,
		PolicyHash: policyHash,
		Checks:     checkConfigs,
		Models:     models,
	}, nil
}

func parseModelConfig(name string, obj map[string]any, configDir string) (ModelConfig, error) {
	provider, err := stringField(obj, "provider", 32)
	if err != nil {
		return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
	}
	switch provider {
	case ModelProviderFake:
		if err := allowedKeys(obj, "model "+name, []string{"provider", "model", "default"}, "provider", "model", "default", "by_case"); err != nil {
			return ModelConfig{}, fmt.Errorf("eval config: %w", err)
		}
		modelID, err := stringField(obj, "model", 128)
		if err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
		}
		if !validModelIdentifier(modelID) {
			return ModelConfig{}, fmt.Errorf("eval config model %q: malformed model identifier", name)
		}
		mc := ModelConfig{Name: name, Provider: provider, Model: modelID, ByCase: map[string]FakeScript{}}
		defRaw, ok := obj["default"]
		if !ok {
			return ModelConfig{}, fmt.Errorf("eval config model %q: missing field \"default\"", name)
		}
		if mc.Default, err = parseFakeScript(defRaw, fmt.Sprintf("model %s default", name)); err != nil {
			return ModelConfig{}, err
		}
		if bcRaw, has := obj["by_case"]; has {
			bcObj, ok := bcRaw.(map[string]any)
			if !ok {
				return ModelConfig{}, fmt.Errorf("eval config model %q: by_case must be a JSON object", name)
			}
			keys := make([]string, 0, len(bcObj))
			for k := range bcObj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, key := range keys {
				idx := strings.LastIndexByte(key, '/')
				if idx <= 0 || idx == len(key)-1 {
					return ModelConfig{}, fmt.Errorf("eval config model %q: by_case key %q must be case-id/check-id", name, key)
				}
				casePart, checkPart := key[:idx], key[idx+1:]
				if !validFixtureCaseID(casePart) || !validCheckID(checkPart) {
					return ModelConfig{}, fmt.Errorf("eval config model %q: by_case key %q must be case-id/check-id", name, key)
				}
				sc, err := parseFakeScript(bcObj[key], fmt.Sprintf("model %s by_case %s", name, key))
				if err != nil {
					return ModelConfig{}, err
				}
				mc.ByCase[key] = sc
			}
		}
		return mc, nil
	case ModelProviderFixture:
		if err := exactKeys(obj, "provider", "model", "fixtures_dir"); err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
		}
		modelID, err := stringField(obj, "model", 128)
		if err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
		}
		if !validModelIdentifier(modelID) {
			return ModelConfig{}, fmt.Errorf("eval config model %q: malformed model identifier", name)
		}
		dirRel, err := stringField(obj, "fixtures_dir", 4096)
		if err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
		}
		dir, err := resolveConfigPath(configDir, "fixtures_dir", dirRel)
		if err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
		}
		if err := lstatRegularDir("fixtures directory for model "+name, dir); err != nil {
			return ModelConfig{}, err
		}
		if _, err := os.ReadDir(dir); err != nil {
			return ModelConfig{}, fmt.Errorf("fixtures directory for model %s is unreadable: %w", name, err)
		}
		return ModelConfig{Name: name, Provider: provider, Model: modelID, FixturesDir: dir}, nil
	case ModelProviderOpenAICompatible, ModelProviderAnthropic:
		if err := allowedKeys(obj, "model "+name,
			[]string{"provider", "model", "base_url", "api_key_name", "price", "max_output_tokens"},
			"provider", "model", "base_url", "api_key_name", "price", "max_output_tokens", "structured_output_tier"); err != nil {
			return ModelConfig{}, fmt.Errorf("eval config: %w", err)
		}
		modelID, err := stringField(obj, "model", 128)
		if err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
		}
		if !validModelIdentifier(modelID) {
			return ModelConfig{}, fmt.Errorf("eval config model %q: malformed model identifier", name)
		}
		baseURL, err := stringField(obj, "base_url", 2048)
		if err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
		}
		if err := models.ValidateBaseURL(baseURL); err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
		}
		apiKeyName, err := stringField(obj, "api_key_name", 64)
		if err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
		}
		if !secretNamePattern.MatchString(apiKeyName) {
			return ModelConfig{}, fmt.Errorf("eval config model %q: malformed api_key_name", name)
		}
		if err := scanSecretLike("eval config model "+name+" base_url", baseURL); err != nil {
			return ModelConfig{}, err
		}
		priceObj, err := objectField(obj, "price")
		if err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
		}
		if err := exactKeys(priceObj, "input_micros_per_mtok", "output_micros_per_mtok"); err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q price %w", name, err)
		}
		inPrice, err := intField(priceObj, "input_micros_per_mtok")
		if err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q price: %w", name, err)
		}
		outPrice, err := intField(priceObj, "output_micros_per_mtok")
		if err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q price: %w", name, err)
		}
		price := models.Price{InputMicrosPerMTok: inPrice, OutputMicrosPerMTok: outPrice}
		if err := price.Validate(); err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q price: %w", name, err)
		}
		maxTokens, err := intField(obj, "max_output_tokens")
		if err != nil {
			return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
		}
		if maxTokens < 1 || maxTokens > maxOutputTokens {
			return ModelConfig{}, fmt.Errorf("eval config model %q: max_output_tokens must be between 1 and %d", name, maxOutputTokens)
		}
		tier := 3
		if _, has := obj["structured_output_tier"]; has {
			rawTier, err := intField(obj, "structured_output_tier")
			if err != nil {
				return ModelConfig{}, fmt.Errorf("eval config model %q: %w", name, err)
			}
			if rawTier < 1 || rawTier > 3 {
				return ModelConfig{}, fmt.Errorf("eval config model %q: structured_output_tier must be 1, 2 or 3", name)
			}
			tier = int(rawTier)
		}
		if provider == ModelProviderAnthropic && tier == 2 {
			return ModelConfig{}, fmt.Errorf("eval config model %q: anthropic does not support structured_output_tier 2", name)
		}
		return ModelConfig{
			Name:                 name,
			Provider:             provider,
			Model:                modelID,
			BaseURL:              baseURL,
			APIKeyName:           apiKeyName,
			Price:                price,
			MaxOutputTokens:      maxTokens,
			StructuredOutputTier: tier,
		}, nil
	default:
		return ModelConfig{}, fmt.Errorf("eval config model %q: unsupported provider %q", name, provider)
	}
}

func parseFakeScript(v any, what string) (FakeScript, error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return FakeScript{}, fmt.Errorf("eval config %s: script must be a JSON object", what)
	}
	if err := allowedKeys(obj, what, nil, "kind", "text", "verdict", "findings", "usage"); err != nil {
		return FakeScript{}, fmt.Errorf("eval config: %w", err)
	}
	script := FakeScript{Kind: ResponseOK, Findings: []Finding{}}
	var err error
	if _, has := obj["kind"]; has {
		if script.Kind, err = stringField(obj, "kind", 16); err != nil {
			return FakeScript{}, fmt.Errorf("eval config %s: %w", what, err)
		}
	}
	if !isValidResponseKind(script.Kind) {
		return FakeScript{}, fmt.Errorf("eval config %s: invalid kind %q", what, script.Kind)
	}
	hasVerdict := false
	if _, has := obj["verdict"]; has {
		if script.Verdict, err = stringField(obj, "verdict", 16); err != nil {
			return FakeScript{}, fmt.Errorf("eval config %s: %w", what, err)
		}
		hasVerdict = true
		switch script.Verdict {
		case "pass", "deny", "grey":
		default:
			return FakeScript{}, fmt.Errorf("eval config %s: verdict must be pass, deny or grey", what)
		}
	}
	hasFindings := false
	if _, has := obj["findings"]; has {
		arr, err := arrayField(obj, "findings")
		if err != nil {
			return FakeScript{}, fmt.Errorf("eval config %s: %w", what, err)
		}
		if script.Findings, err = parseFindingsArray(arr, what+" findings"); err != nil {
			return FakeScript{}, err
		}
		hasFindings = true
	}
	if script.Text, script.HasText, err = optStringField(obj, "text", maxModelOutputBytes); err != nil {
		return FakeScript{}, fmt.Errorf("eval config %s: %w", what, err)
	}
	if script.HasText {
		if err := checkNoNUL(what+" text", script.Text); err != nil {
			return FakeScript{}, err
		}
	}
	if _, has := obj["usage"]; has {
		if script.Usage, err = parseUsageValue(obj["usage"], what+" usage"); err != nil {
			return FakeScript{}, fmt.Errorf("eval config %s: %w", what, err)
		}
	}
	if script.Kind == ResponseOK {
		if script.HasText {
			if hasVerdict || hasFindings {
				return FakeScript{}, fmt.Errorf("eval config %s: ok script must use either text or verdict/findings, not both", what)
			}
		} else {
			if !hasVerdict {
				return FakeScript{}, fmt.Errorf("eval config %s: ok script needs verdict or text", what)
			}
		}
	} else if hasVerdict || hasFindings {
		return FakeScript{}, fmt.Errorf("eval config %s: %s script must not set verdict or findings", what, script.Kind)
	}
	return script, nil
}
