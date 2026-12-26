package checks

import (
	"fmt"
	"slices"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// MaxClassPaths bounds the total number of sensitive and privileged class
// paths in a newly proposed or first-seeded policy. Ingest looks each path up
// in two git trees per PR.
const MaxClassPaths = 256

// ValidateNewPolicy is the strict validation run only when a policy is
// proposed (API and MCP) or first seeded. Stored policies keep loading through
// engine.ValidatePolicy alone so an older policy stays valid with identical
// bytes, hash and behavior.
//
// It rejects class paths the path matcher would refuse (for example entries
// ending in a dot or whose NFKC/case fold changes them, which would otherwise
// make every PR privileged), rule checks with no registered implementation,
// and class path lists over MaxClassPaths.
func ValidateNewPolicy(p engine.Policy) error {
	if err := engine.ValidatePolicy(p); err != nil {
		return err
	}
	registry := DefaultRegistry()
	for _, c := range p.Checks {
		if c.Kind == engine.CheckKindLLM {
			continue
		}
		if !registry.Supports(c) {
			return fmt.Errorf("checks: rule check %q has no implementation", c.ID)
		}
	}
	total := 0
	for _, class := range []engine.ChangeClass{engine.ClassSensitive, engine.ClassPrivileged} {
		for _, path := range p.ClassPaths[class] {
			if err := pathrule.ValidateProtectedPrefix(path); err != nil {
				return fmt.Errorf("checks: %s class path %q is rejected by the path matcher: %v", class, path, err)
			}
			total++
		}
	}
	if total > MaxClassPaths {
		return fmt.Errorf("checks: policy has %d class paths, more than %d", total, MaxClassPaths)
	}
	return nil
}

// ProtectedPrefixes returns the sorted union of every class_paths entry plus
// the legacy .github/workflows prefix when the policy contains a legacy
// ci-workflow-edits rule check without rule. Rule protected_paths checks
// protect subsets of class_paths, which is already included; ingest and eval
// walk symlinks under all of these prefixes.
func ProtectedPrefixes(policy engine.Policy) []string {
	set := map[string]struct{}{}
	for _, c := range policy.Checks {
		if c.Kind == engine.CheckKindLLM || c.Rule != nil {
			continue
		}
		if c.ID == pathrule.CheckName {
			for _, p := range pathrule.Workflows().Protected {
				if p != "" {
					set[p] = struct{}{}
				}
			}
		}
	}
	for _, paths := range policy.ClassPaths {
		for _, p := range paths {
			if p != "" {
				set[p] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}
