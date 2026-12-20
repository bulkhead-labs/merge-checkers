// Package changeclass maps a policy's path classes and a PR snapshot to one
// change class. It is a pure function over engine.Policy and facts.PRSnapshot
// and reuses the path rule evaluator from #21, including its path
// normalization, old and new sides, and symlink following. Every error or
// incomplete input is privileged, never ordinary or sensitive.
package changeclass

import (
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

const checkName = "change-class"

// Classify returns the change class for snapshot under policy.
//
// Rules, in order:
//   - incomplete snapshot or any invalid class-path prefix is privileged;
//   - a privileged path deny or error is privileged;
//   - a sensitive path deny or error is sensitive;
//   - otherwise ordinary.
func Classify(policy engine.Policy, snapshot facts.PRSnapshot) engine.ChangeClass {
	if !snapshot.Complete {
		return engine.ClassPrivileged
	}
	privPaths := policy.ClassPaths[engine.ClassPrivileged]
	sensPaths := policy.ClassPaths[engine.ClassSensitive]

	privRule := pathrule.Rule{Check: checkName, Protected: privPaths}
	sensRule := pathrule.Rule{Check: checkName, Protected: sensPaths}
	if len(privPaths) > 0 {
		if err := privRule.Validate(); err != nil {
			return engine.ClassPrivileged
		}
	}
	if len(sensPaths) > 0 {
		if err := sensRule.Validate(); err != nil {
			return engine.ClassPrivileged
		}
	}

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

	if len(privPaths) > 0 {
		if res := privRule.Evaluate(in); res.Outcome != pathrule.Pass {
			return engine.ClassPrivileged
		}
	}
	if len(sensPaths) > 0 {
		if res := sensRule.Evaluate(in); res.Outcome != pathrule.Pass {
			return engine.ClassSensitive
		}
	}
	return engine.ClassOrdinary
}
