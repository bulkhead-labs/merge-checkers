package checks

import (
	"context"
	"slices"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// Reason codes a run records for a non-pass/deny result.
const (
	ReasonRuleError      = "rule_error"
	ReasonInvalidOutcome = "invalid_outcome"
)

// RunResult is one check execution's raw answer. Error is a stable reason code
// for an error outcome; an infrastructure fault is returned as the second
// return value of Runner.Run instead. Rule checks leave the model accounting
// fields zero and empty.
type RunResult struct {
	Outcome    pathrule.Outcome
	Output     []byte
	Error      string
	Provider   string
	Model      string
	CostMicros int64
	TokensIn   int64
	TokensOut  int64
	Attempts   int64
}

// BaseFile is one changed file at the base commit sent to a model check.
type BaseFile struct {
	Path    string
	Content string
}

// ModelInput is the verified, readable input for one model check run.
type ModelInput struct {
	CheckID    string
	Check      engine.LLMCheck
	ModelRef   string
	Model      engine.ModelEndpoint
	DecisionID string
	Repo       string
	PR         int64
	Head       string
	Base       string
	InputHash  string
	Title      string
	Body       string
	Diff       string
	BaseFiles  []BaseFile
}

// ModelResult is one model check execution's outcome, raw llm-run-output-v1
// record and accounting. Error is a stable code when Outcome is error.
type ModelResult struct {
	Outcome    engine.VerdictKind
	Error      string
	Output     []byte
	Provider   string
	Model      string
	CostMicros int64
	TokensIn   int64
	TokensOut  int64
	Attempts   int64
}

// ModelRunner runs one LLM check against verified model input. It is wired in
// cmd/mc (internal/checks/modelcheck). It returns an error only for an
// internal infrastructure fault; every model or input failure is an error
// verdict in ModelResult, never pass.
type ModelRunner interface {
	RunModel(ctx context.Context, in ModelInput) (ModelResult, error)
}

// MapModelOutcome maps a verdict-v1 answer to its verdict kind, exhaustively.
// Anything other than pass, deny or grey maps to error invalid_outcome.
func MapModelOutcome(outcome string) (engine.VerdictKind, string) {
	switch outcome {
	case "pass":
		return engine.VerdictPass, ""
	case "deny":
		return engine.VerdictDeny, ""
	case "grey":
		return engine.VerdictGrey, ""
	default:
		return engine.VerdictError, ReasonModelInvalidOutcome
	}
}

// Model reason codes.
const (
	ReasonModelInvalidOutcome = "invalid_outcome"
)

// Runner executes one policy check over a PR snapshot. It returns an error
// only for an infrastructure fault (never for the rule's own error outcome).
type Runner interface {
	Run(ctx context.Context, snapshot facts.PRSnapshot) (RunResult, error)
}

type runnerFactory func(check engine.Check, policy engine.Policy) (Runner, bool)

// Registry maps policy rule types (and legacy check ids) to their runners.
// A check with a rule resolves by rule type; a check without a rule resolves
// by its check id so legacy policies and injected test runners keep working.
type Registry struct {
	byRule  map[string]runnerFactory
	byCheck map[string]runnerFactory
}

// NewRegistry builds a registry over a copy of check-id runners. Custom
// registries keyed by check id resolve rule checks without a rule.
func NewRegistry(runners map[string]Runner) *Registry {
	cp := make(map[string]runnerFactory, len(runners))
	for k, v := range runners {
		if v != nil {
			runner := v
			cp[k] = func(engine.Check, engine.Policy) (Runner, bool) {
				return runner, true
			}
		}
	}
	return &Registry{byCheck: cp}
}

// DefaultRegistry registers rule runners by rule type and the legacy
// ci-workflow-edits check id without a rule.
func DefaultRegistry() *Registry {
	return &Registry{
		byRule: map[string]runnerFactory{
			engine.RuleTypeProtectedPaths: func(check engine.Check, policy engine.Policy) (Runner, bool) {
				rule, ok := pathruleRuleForCheck(check, policy)
				if !ok {
					return nil, false
				}
				return pathruleRunner{rule: rule}, true
			},
		},
		byCheck: map[string]runnerFactory{
			pathrule.CheckName: func(check engine.Check, _ engine.Policy) (Runner, bool) {
				return pathruleRunner{rule: pathrule.Rule{
					Check:     check.ID,
					Protected: append([]string(nil), pathrule.Workflows().Protected...),
				}}, true
			},
		},
	}
}

// Lookup returns the runner for check under policy, if registered. Rule
// checks dispatch by rule type; checks without a rule dispatch by check id.
func (r *Registry) Lookup(check engine.Check, policy engine.Policy) (Runner, bool) {
	if r == nil {
		return nil, false
	}
	if check.Rule != nil {
		factory, ok := r.byRule[check.Rule.Type]
		if !ok {
			return nil, false
		}
		return factory(check, policy)
	}
	factory, ok := r.byCheck[check.ID]
	if !ok {
		return nil, false
	}
	return factory(check, policy)
}

// Supports reports whether the registry can execute check.
func (r *Registry) Supports(check engine.Check) bool {
	if r == nil {
		return false
	}
	if check.Rule != nil {
		_, ok := r.byRule[check.Rule.Type]
		return ok
	}
	_, ok := r.byCheck[check.ID]
	return ok
}

func pathruleRuleForCheck(check engine.Check, policy engine.Policy) (pathrule.Rule, bool) {
	if check.Rule == nil || check.Rule.Type != engine.RuleTypeProtectedPaths {
		return pathrule.Rule{}, false
	}
	seen := map[string]struct{}{}
	protected := make([]string, 0)
	for _, class := range check.Rule.Classes {
		for _, path := range policy.ClassPaths[class] {
			if _, ok := seen[path]; ok {
				continue
			}
			seen[path] = struct{}{}
			protected = append(protected, path)
		}
	}
	slices.Sort(protected)
	return pathrule.Rule{Check: check.ID, Protected: protected}, true
}

// MapOutcome maps a rule outcome to a verdict kind, exhaustively. Any value
// other than pass, deny or error (including the empty string) maps to an error
// verdict with invalid_outcome.
func MapOutcome(outcome pathrule.Outcome) (engine.VerdictKind, string) {
	switch outcome {
	case pathrule.Pass:
		return engine.VerdictPass, ""
	case pathrule.Deny:
		return engine.VerdictDeny, ""
	case pathrule.Error:
		return engine.VerdictError, ReasonRuleError
	default:
		return engine.VerdictError, ReasonInvalidOutcome
	}
}

type pathruleRunner struct {
	rule pathrule.Rule
}

func (r pathruleRunner) Run(_ context.Context, snapshot facts.PRSnapshot) (RunResult, error) {
	in := pathrule.Input{
		Entries:  make([]pathrule.Entry, 0, len(snapshot.Entries)),
		Links:    make([]pathrule.Link, 0, len(snapshot.Links)),
		Complete: snapshot.Complete,
	}
	for _, e := range snapshot.Entries {
		in.Entries = append(in.Entries, pathrule.Entry{
			Status:       e.Status,
			Path:         e.Path,
			PreviousPath: e.PreviousPath,
		})
	}
	for _, l := range snapshot.Links {
		in.Links = append(in.Links, pathrule.Link{Path: l.Path, Target: l.Target})
	}
	res := r.rule.Evaluate(in)
	raw, err := marshalResult(res)
	if err != nil {
		return RunResult{}, err
	}
	out := RunResult{Outcome: res.Outcome, Output: raw}
	if res.Outcome == pathrule.Error {
		out.Error = ReasonRuleError
	}
	return out, nil
}
