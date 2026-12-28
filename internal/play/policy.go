package play

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

const (
	// Org, Repo, OwnerLogin, AuthorLogin and SecondReviewerLogin are the
	// ghfake playground world.
	Org                 = "acme"
	Repo                = "storefront"
	OwnerLogin          = "alice"
	AuthorLogin         = "bob"
	SecondReviewerLogin = "carol"

	// ModelRef is the policy model ref, ModelName the fake model id the
	// loopback dev model serves, and ModelKeyName the sealed worker SOPS key
	// name the policy references (never the key value).
	ModelRef     = "play-model"
	ModelName    = "fake-model"
	ModelKeyName = "model_api_key"

	// ModelScriptFileName is written under the stack directory (mode 0600)
	// and passed to the dev fake model as its script. Its default response is
	// a valid pass verdict with no findings and a match entry denies PR #3.
	ModelScriptFileName = "play-model-script.json"
)

// ModelBaseURL validates the dev fake model URL from stack.json and returns
// the loopback OpenAI-compatible base URL (with /v1).
func ModelBaseURL(modelURL string) (string, error) {
	raw := strings.TrimSpace(modelURL)
	if raw == "" {
		return "", errors.New("play: stack has no fake model URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return "", fmt.Errorf("play: invalid fake model URL %q", modelURL)
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" {
		return "", fmt.Errorf("play: fake model URL %q is not loopback", modelURL)
	}
	if u.Port() == "" {
		return "", fmt.Errorf("play: fake model URL %q has no port", modelURL)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("play: fake model URL %q has query, fragment or userinfo", modelURL)
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("play: fake model URL %q has an unexpected path", modelURL)
	}
	return "http://127.0.0.1:" + u.Port() + "/v1", nil
}

// BuildAICheckPolicy derives the AI review check change from the current
// verified policy. It clones the current policy and changes only the checks
// (appending first-check, an LLM check on the loopback fake model with the
// production prompt), the models map (adding that model), and the pass
// threshold (set to 2). Repos, release rules, approvers, governance and every
// other field stay exactly as they were.
func BuildAICheckPolicy(current engine.Policy, modelBaseURL string) (engine.Policy, error) {
	if strings.TrimSpace(modelBaseURL) == "" {
		return engine.Policy{}, errors.New("play: fake model base URL is required")
	}
	if policyHasCheck(current, firstcheck.CheckID) {
		return engine.Policy{}, errors.New("play: policy already has first-check")
	}
	raw, err := json.Marshal(current)
	if err != nil {
		return engine.Policy{}, fmt.Errorf("play: clone current policy: %w", err)
	}
	var p engine.Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return engine.Policy{}, fmt.Errorf("play: clone current policy: %w", err)
	}
	first := firstcheck.FirstCheck(ModelRef)
	first.Mode = engine.ModeRequired
	first.Weight = 1
	p.Checks = append(p.Checks, first)
	if p.Thresholds == nil {
		p.Thresholds = map[engine.ChangeClass]engine.Thresholds{}
	}
	for _, class := range []engine.ChangeClass{engine.ClassOrdinary, engine.ClassSensitive, engine.ClassPrivileged} {
		th := p.Thresholds[class]
		th.Pass = 2
		p.Thresholds[class] = th
	}
	if p.Models == nil {
		p.Models = map[string]engine.ModelEndpoint{}
	}
	p.Models[ModelRef] = engine.ModelEndpoint{
		Provider: engine.ProviderOpenAICompatible,
		Model:    ModelName,
		BaseURL:  modelBaseURL,
		KeyName:  ModelKeyName,
		Price:    engine.TokenPrice{},
		Limits: engine.ModelLimits{
			ContextTokens:   128000,
			MaxOutputTokens: 4096,
		},
		Capability: engine.CapabilityProfile{
			V:                    1,
			StructuredOutputTier: 1,
			Refusals:             "error",
		},
	}
	if err := engine.ValidatePolicy(p); err != nil {
		return engine.Policy{}, fmt.Errorf("play: AI check policy is invalid: %w", err)
	}
	if baseHash, newHash := engine.HashPolicy(current), engine.HashPolicy(p); baseHash == "" || newHash == "" {
		return engine.Policy{}, errors.New("play: AI check policy could not be hashed")
	} else if baseHash == newHash {
		return engine.Policy{}, errors.New("play: AI check policy does not differ from the current policy")
	}
	return p, nil
}

// ModelScriptPath returns the model script path under stackDir.
func ModelScriptPath(stackDir string) string {
	return filepath.Join(stackDir, ModelScriptFileName)
}

// WriteModelScript writes the non-secret play model script (mode 0600) into
// stackDir and returns its path. The stack directory is created mode 0700 when
// missing.
func WriteModelScript(stackDir string) (string, error) {
	if strings.TrimSpace(stackDir) == "" {
		return "", errors.New("play: stack directory is required")
	}
	if err := os.MkdirAll(stackDir, 0o700); err != nil {
		return "", fmt.Errorf("create stack directory: %w", err)
	}
	if err := os.Chmod(stackDir, 0o700); err != nil {
		return "", fmt.Errorf("set stack directory mode: %w", err)
	}
	path := ModelScriptPath(stackDir)
	if err := writeFileAtomic(path, []byte(ModelScript()+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write model script: %w", err)
	}
	return path, nil
}
