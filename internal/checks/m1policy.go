package checks

import (
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// marshalResult canonicalizes a path rule result with JCS for raw output
// storage. It is a variable so tests can inject a marshal failure if needed.
var marshalResult = func(res pathrule.Result) ([]byte, error) {
	return jcs.Marshal(res)
}

// M1Policy returns the M1 first policy version: one required check
// ci-workflow-edits, privileged paths .github/workflows, the given approvers
// and the gated repositories. The repo list is part of the policy and policy
// hash.
func M1Policy(approvers []string, repos []string) engine.Policy {
	p := engine.DefaultPolicy([]engine.Check{
		{ID: pathrule.CheckName, Mode: engine.ModeRequired},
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
