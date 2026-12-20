package checks

import (
	"context"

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
// return value of Runner.Run instead.
type RunResult struct {
	Outcome pathrule.Outcome
	Output  []byte
	Error   string
}

// Runner executes one policy check over a PR snapshot. It returns an error
// only for an infrastructure fault (never for the rule's own error outcome).
type Runner interface {
	Run(ctx context.Context, snapshot facts.PRSnapshot) (RunResult, error)
}

// Registry maps policy check ids to their runners.
type Registry struct {
	runners map[string]Runner
}

// NewRegistry builds a registry over a copy of runners.
func NewRegistry(runners map[string]Runner) *Registry {
	cp := make(map[string]Runner, len(runners))
	for k, v := range runners {
		if v != nil {
			cp[k] = v
		}
	}
	return &Registry{runners: cp}
}

// DefaultRegistry is the M1 registry: ci-workflow-edits -> pathrule.Workflows().
func DefaultRegistry() *Registry {
	return NewRegistry(map[string]Runner{
		pathrule.CheckName: pathruleRunner{},
	})
}

// Lookup returns the runner for checkID, if registered.
func (r *Registry) Lookup(checkID string) (Runner, bool) {
	if r == nil {
		return nil, false
	}
	run, ok := r.runners[checkID]
	return run, ok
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

type pathruleRunner struct{}

func (pathruleRunner) Run(_ context.Context, snapshot facts.PRSnapshot) (RunResult, error) {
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
	res := pathrule.Workflows().Evaluate(in)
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
