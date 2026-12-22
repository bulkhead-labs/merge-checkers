// Package firstcheck holds the production first LLM check prompt and the
// policy check constructor for it.
package firstcheck

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// CheckID is the policy check id of the first LLM check.
const CheckID = "first-check"

// MaxInputBytes, MaxOutputTokens, MaxCostMicros and TimeoutSeconds are the
// default caps of the first LLM check.
const (
	DefaultMaxInputBytes   int64 = 1 << 20
	DefaultMaxOutputTokens       = 1024
	DefaultMaxCostMicros   int64 = 500_000
	DefaultTimeoutSeconds        = 60
	DefaultRateLimitRuns         = 10
	DefaultRateWindowSecs  int64 = 60 * 60
	DefaultSpendCapMicros  int64 = 5_000_000
	DefaultSpendWindowSecs int64 = 24 * 60 * 60
)

//go:embed prompt.md
var promptBytes []byte

// Prompt returns a copy of the canonical production prompt bytes.
func Prompt() []byte { return append([]byte(nil), promptBytes...) }

// PromptText returns the production prompt text.
func PromptText() string { return string(promptBytes) }

// PromptHash returns the hex SHA-256 of the prompt file bytes.
func PromptHash() string {
	sum := sha256.Sum256(promptBytes)
	return hex.EncodeToString(sum[:])
}

// SchemaName is the tier-1 JSON schema name sent to providers.
const SchemaName = "verdict"

// VerdictSchema is the strict verdict-v1 JSON schema for tier-1 structured
// output. The local strict decoder always validates the answer regardless.
var VerdictSchema = json.RawMessage(`{"type":"object","properties":{"verdict":{"type":"string","enum":["pass","deny","grey"]},"findings":{"type":"array","maxItems":50,"items":{"type":"object","properties":{"path":{"type":"string"},"line":{"type":"integer","minimum":0},"message":{"type":"string"}},"required":["path","line","message"],"additionalProperties":false}}},"required":["verdict","findings"],"additionalProperties":false}`)

// FirstCheck returns the engine.Check for the production first LLM check using
// the named policy model entry.
func FirstCheck(modelRef string) engine.Check {
	return engine.Check{
		ID:     CheckID,
		Mode:   engine.ModeRequired,
		Weight: 1,
		Kind:   engine.CheckKindLLM,
		LLM: &engine.LLMCheck{
			Prompt:          PromptText(),
			Model:           modelRef,
			MaxInputBytes:   DefaultMaxInputBytes,
			MaxOutputTokens: DefaultMaxOutputTokens,
			MaxCostMicros:   DefaultMaxCostMicros,
			TimeoutSeconds:  DefaultTimeoutSeconds,
			RateLimit: engine.RateLimit{
				Runs:          DefaultRateLimitRuns,
				WindowSeconds: DefaultRateWindowSecs,
			},
			SpendCap: engine.SpendCap{
				Micros:        DefaultSpendCapMicros,
				WindowSeconds: DefaultSpendWindowSecs,
			},
		},
	}
}

// FirstCheckPolicy returns an opt-in policy with the M1 ci-workflow-edits rule
// and the first LLM check, both required weight 1, hold=1, pass=2. It is used
// by tests and docs; bootstrap and M1 installs stay rule-only until a team
// enables first-check through policy.change.
func FirstCheckPolicy(modelRef string, approvers, repos []string) engine.Policy {
	p := engine.DefaultPolicy([]engine.Check{
		{ID: pathrule.CheckName, Mode: engine.ModeRequired},
		FirstCheck(modelRef),
	})
	p.Release.Approvers = append([]string(nil), approvers...)
	p.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {".github/workflows"},
	}
	if len(repos) > 0 {
		p.Repos = append([]string(nil), repos...)
	}
	return p
}
