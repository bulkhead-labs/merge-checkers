package play

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

const (
	// Org, Repo, OwnerLogin and AuthorLogin are the ghfake playground world.
	Org         = "local"
	Repo        = "app"
	OwnerLogin  = "alice"
	AuthorLogin = "bob"

	// ModelRef is the policy model ref, ModelName the fake model id the
	// loopback dev model serves, and ModelKeyName the sealed worker SOPS key
	// name the policy references (never the key value).
	ModelRef     = "play-model"
	ModelName    = "fake-model"
	ModelKeyName = "model_api_key"

	// ModelScriptFileName is written under the stack directory (mode 0600)
	// and passed to the dev fake model as its script. Its default response is
	// a valid pass verdict with no findings.
	ModelScriptFileName = "play-model-script.json"
	// ModelScriptJSON is the scripted fakemodel-script-v1 document.
	ModelScriptJSON = `{"v":1,"default":{"kind":"ok","verdict":"pass","findings":[]}}`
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

// BuildSetupPolicy derives the playground setup policy from the latest
// verified bootstrap policy.version document. It adds the first-check LLM
// check on the loopback fake model with the production prompt, gates local/app,
// allows synced passkeys after setup, and sets governance delay 0 so the
// proposal applies immediately once alice approves it.
func BuildSetupPolicy(base engine.Policy, modelBaseURL, alicePersonID string) (engine.Policy, error) {
	if strings.TrimSpace(alicePersonID) == "" {
		return engine.Policy{}, errors.New("play: alice person id is required")
	}
	if strings.TrimSpace(modelBaseURL) == "" {
		return engine.Policy{}, errors.New("play: fake model base URL is required")
	}
	p := base
	first := firstcheck.FirstCheck(ModelRef)
	first.Mode = engine.ModeRequired
	first.Weight = 1
	p.Checks = []engine.Check{
		{ID: pathrule.CheckName, Mode: engine.ModeRequired, Weight: 1},
		first,
	}
	p.Thresholds = map[engine.ChangeClass]engine.Thresholds{
		engine.ClassOrdinary:   {Hold: 1, Pass: 2},
		engine.ClassSensitive:  {Hold: 1, Pass: 2},
		engine.ClassPrivileged: {Hold: 1, Pass: 2},
	}
	p.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {".github/workflows"},
	}
	p.Repos = []string{Org + "/" + Repo}
	p.Release = engine.ReleaseRule{
		Required:            1,
		Approvers:           []string{alicePersonID},
		AllowInitiators:     false,
		AllowSyncedPasskeys: true,
		AAGUIDs:             []string{},
	}
	quorum := 1
	enrollDelay := 0
	changeDelay := 0
	p.Governance = &engine.Governance{
		Admins:                 []string{alicePersonID},
		AdminQuorum:            &quorum,
		EnrollmentDelaySeconds: &enrollDelay,
		ChangeDelaySeconds:     &changeDelay,
	}
	p.Models = map[string]engine.ModelEndpoint{
		ModelRef: {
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
		},
	}
	if err := engine.ValidatePolicy(p); err != nil {
		return engine.Policy{}, fmt.Errorf("play: setup policy is invalid: %w", err)
	}
	if baseHash, newHash := engine.HashPolicy(base), engine.HashPolicy(p); baseHash == "" || newHash == "" {
		return engine.Policy{}, errors.New("play: setup policy could not be hashed")
	} else if baseHash == newHash {
		return engine.Policy{}, errors.New("play: setup policy does not differ from the base policy")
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
	if err := writeFileAtomic(path, []byte(ModelScriptJSON+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write model script: %w", err)
	}
	return path, nil
}
