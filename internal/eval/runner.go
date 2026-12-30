package eval

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/models"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

// CheckResult is one check execution's eval outcome, including model
// accounting. Outcome is the effective verdict kind fed to engine.Decide.
type CheckResult struct {
	Outcome    engine.VerdictKind
	Verdict    string
	Provider   string
	Model      string
	Findings   []Finding
	Summary    string
	Error      string
	CostMicros int64
	TokensIn   int64
	TokensOut  int64
	ModelCalls int64
}

// CheckInput is the read-only input for one check execution.
type CheckInput struct {
	Case       Case
	Snapshot   facts.PRSnapshot
	Manifest   prinput.Manifest
	InputHash  string
	ManifestJS []byte
}

// CheckRunner is the one sealed check execution seam. Only implementations in
// this package can satisfy it; eval is read-only and never writes events or
// touches the enforcement path.
type CheckRunner interface {
	Run(ctx context.Context, in CheckInput) (CheckResult, error)
	evalCheckRunner()
}

type ruleRunner struct {
	registry *checks.Registry
	check    engine.Check
	policy   engine.Policy
}

func newRuleRunner(registry *checks.Registry, check engine.Check, policy engine.Policy) *ruleRunner {
	return &ruleRunner{registry: registry, check: check, policy: policy}
}

func (r *ruleRunner) evalCheckRunner() {}

func runRuleSafely(ctx context.Context, runner checks.Runner, snap facts.PRSnapshot) (res checks.RunResult, infra error, panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
			res = checks.RunResult{}
			infra = nil
		}
	}()
	res, infra = runner.Run(ctx, snap)
	return res, infra, false
}

func (r *ruleRunner) Run(ctx context.Context, in CheckInput) (CheckResult, error) {
	if r.registry == nil {
		return CheckResult{}, errors.New("eval: nil rule registry")
	}
	runner, ok := r.registry.Lookup(r.check, r.policy)
	if !ok {
		return CheckResult{}, fmt.Errorf("eval: rule check %q has no implementation", r.check.ID)
	}
	res, infra, panicked := runRuleSafely(ctx, runner, in.Snapshot)
	if panicked {
		return CheckResult{
			Outcome:  engine.VerdictError,
			Error:    "check_panic",
			Findings: []Finding{},
		}, nil
	}
	if infra != nil {
		return CheckResult{}, infra
	}
	kind, code := checks.MapOutcome(res.Outcome)
	if kind == engine.VerdictError && code == "" && res.Error != "" {
		code = res.Error
	}
	out := CheckResult{
		Outcome:  kind,
		Verdict:  "",
		Provider: "",
		Model:    "",
		Findings: []Finding{},
		Error:    code,
	}
	if findings, ok := prinput.DecodePathruleOutput(res.Output); ok {
		out.Findings = make([]Finding, 0, len(findings))
		for _, f := range findings {
			out.Findings = append(out.Findings, Finding{Path: f.Path, Line: f.Line, Message: f.Message})
		}
	}
	return out, nil
}

type llmRunner struct {
	check    CheckConfig
	modelCfg ModelConfig
	model    Model
	real     bool
	state    *runState
	rng      io.Reader
}

func newLLMRunner(check CheckConfig, modelCfg ModelConfig, model Model, state *runState) *llmRunner {
	return &llmRunner{
		check:    check,
		modelCfg: modelCfg,
		model:    model,
		real:     isRealModelProvider(modelCfg.Provider),
		state:    state,
		rng:      rand.Reader,
	}
}

func (l *llmRunner) evalCheckRunner() {}

func verdictKind(v string) engine.VerdictKind {
	switch v {
	case "pass":
		return engine.VerdictPass
	case "deny":
		return engine.VerdictDeny
	case "grey":
		return engine.VerdictGrey
	default:
		return engine.VerdictError
	}
}

func errorCheckResult(res CheckResult, code string) CheckResult {
	res.Outcome = engine.VerdictError
	res.Verdict = ""
	res.Findings = []Finding{}
	res.Error = code
	return res
}

func (l *llmRunner) Run(ctx context.Context, in CheckInput) (CheckResult, error) {
	if l.model == nil {
		return CheckResult{}, fmt.Errorf("eval: check %q has no model", l.check.ID)
	}
	payload, err := BuildUntrustedPayload(in.Case)
	if err != nil {
		return CheckResult{}, err
	}
	requestKey := RequestKey(l.check.ID, in.Case.ID, l.modelCfg.Model, l.check.PromptHash, in.InputHash)
	var rendered string
	if !l.real {
		rendered, _, err = RenderPrompt(l.check.PromptBytes, payload, requestKey)
		if err != nil {
			return CheckResult{}, err
		}
	}
	result := CheckResult{
		Provider: l.modelCfg.Provider,
		Model:    l.modelCfg.Model,
		Findings: []Finding{},
	}
	infraRetried := false
	repairRetried := false
	repair := false
	for attempts := 0; attempts < 4; attempts++ {
		var currentPrompt string
		if l.real {
			// Real mode uses a fresh random 16-byte delimiter tag for every
			// request, including infrastructure and repair retries.
			rendered, _, err = RenderPromptRandom(l.check.PromptBytes, payload, l.rng)
			if err != nil {
				return errorCheckResult(result, "model_error"), nil
			}
			currentPrompt = rendered
			if repair {
				currentPrompt = repairPrompt(rendered)
			}
			if l.state == nil {
				return errorCheckResult(result, "model_error"), nil
			}
		} else {
			currentPrompt = rendered
			if repair {
				currentPrompt = repairPrompt(rendered)
			}
		}
		if l.state != nil {
			if code, ok := l.state.beforeCall(ctx, l.real); !ok {
				return errorCheckResult(result, code), nil
			}
		}
		result.ModelCalls++
		callCtx := ctx
		var cancel context.CancelFunc
		if l.real && l.state != nil && l.state.opts.CallTimeout > 0 {
			callCtx, cancel = context.WithTimeout(ctx, l.state.opts.CallTimeout)
		}
		resp, err := l.model.Generate(callCtx, ModelRequest{
			Check:      l.check.ID,
			Case:       in.Case.ID,
			Model:      l.modelCfg.Model,
			PromptHash: l.check.PromptHash,
			InputHash:  in.InputHash,
			Prompt:     currentPrompt,
			Repair:     repair,
		})
		if cancel != nil {
			cancel()
		}
		if err != nil {
			var me *ModelError
			if errors.As(err, &me) && me.Code != "" {
				return errorCheckResult(result, me.Code), nil
			}
			return errorCheckResult(result, "model_error"), nil
		}
		if resp.Usage.PromptTokens < 0 || resp.Usage.CompletionTokens < 0 ||
			resp.Usage.PromptTokens > 1<<53 || resp.Usage.CompletionTokens > 1<<53 {
			return errorCheckResult(result, "invalid_usage"), nil
		}
		result.TokensIn += resp.Usage.PromptTokens
		result.TokensOut += resp.Usage.CompletionTokens
		if l.real {
			cost, costErr := models.CostMicros(models.Usage{
				PromptTokens:     resp.Usage.PromptTokens,
				CompletionTokens: resp.Usage.CompletionTokens,
			}, l.modelCfg.Price)
			if costErr != nil {
				return errorCheckResult(result, "invalid_usage"), nil
			}
			if l.state == nil || !l.state.addCost(cost) {
				return errorCheckResult(result, "invalid_usage"), nil
			}
			result.CostMicros += cost
		}

		switch resp.Kind {
		case ResponseOK:
			v, decodeErr := ParseVerdict([]byte(resp.Text))
			if decodeErr == nil {
				result.Outcome = verdictKind(v.Verdict)
				result.Verdict = v.Verdict
				result.Findings = v.Findings
				result.Summary = v.Summary
				result.Error = ""
				return result, nil
			}
			if !repairRetried {
				repairRetried = true
				repair = true
				continue
			}
			return errorCheckResult(result, "invalid_output"), nil
		case ResponseMalformed:
			if !repairRetried {
				repairRetried = true
				repair = true
				continue
			}
			return errorCheckResult(result, "invalid_output"), nil
		case ResponseError:
			if !infraRetried {
				infraRetried = true
				continue
			}
			return errorCheckResult(result, "provider_error"), nil
		case ResponseTimeout:
			if !infraRetried {
				infraRetried = true
				continue
			}
			return errorCheckResult(result, "timeout"), nil
		case ResponseRefusal:
			return errorCheckResult(result, "refusal"), nil
		default:
			if !repairRetried {
				repairRetried = true
				repair = true
				continue
			}
			return errorCheckResult(result, "invalid_output"), nil
		}
	}
	return errorCheckResult(result, "invalid_output"), nil
}
