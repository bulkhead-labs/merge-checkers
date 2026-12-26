package policydiff

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

const ruleTypeProtectedPaths = "protected_paths"

// ruleView is the policydiff view of the optional H4 rule configuration on a
// check, read directly from engine.Check.Rule. agentAccounts is reserved for
// the H4 PR4 field, which the engine does not carry yet; tests exercise it
// through this view.
type ruleView struct {
	present       bool
	typeVal       string
	classes       []string
	agentAccounts []int64
}

func ruleSummary(r ruleView) string {
	parts := []string{
		"type=" + quoteStr(r.typeVal),
		"classes=" + listStr(r.classes),
	}
	if len(r.agentAccounts) > 0 {
		parts = append(parts, "agent_accounts="+int64ListStr(r.agentAccounts))
	}
	return strings.Join(parts, " ")
}

func int64ListStr(items []int64) string {
	if len(items) == 0 {
		return "[]"
	}
	var b strings.Builder
	b.WriteByte('[')
	for i, it := range items {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.FormatInt(it, 10))
	}
	b.WriteByte(']')
	return b.String()
}

func ruleViews(p engine.Policy) map[string]ruleView {
	out := make(map[string]ruleView, len(p.Checks))
	for _, c := range p.Checks {
		out[c.ID] = ruleViewOf(c)
	}
	return out
}

// ruleViewOf reads the optional rule field from one check. A nil rule yields
// present=false; a rule with no classes/type has the zero rule values.
func ruleViewOf(c engine.Check) ruleView {
	if c.Rule == nil {
		return ruleView{}
	}
	classes := make([]string, 0, len(c.Rule.Classes))
	for _, class := range c.Rule.Classes {
		classes = append(classes, string(class))
	}
	return ruleView{present: true, typeVal: c.Rule.Type, classes: classes}
}

// ruleProtectedPrefixes returns the sorted unique class_paths prefixes that a
// protected_paths rule protects. The registry unions class_paths for each
// chosen class without applying effective-class shadowing.
func ruleProtectedPrefixes(p engine.Policy, r ruleView) []string {
	seen := map[string]bool{}
	for _, raw := range r.classes {
		for _, prefix := range p.ClassPaths[engine.ChangeClass(raw)] {
			seen[prefix] = true
		}
	}
	out := make([]string, 0, len(seen))
	for prefix := range seen {
		out = append(out, prefix)
	}
	sort.Strings(out)
	return out
}

// prefixCoveredBy reports whether target is protected by some prefix in set.
// A path is protected when it equals a listed prefix or is an ancestor or
// descendant of one (pathrule's symmetric matchPrefix).
func prefixCoveredBy(set []string, target string) bool {
	for _, prefix := range set {
		if prefix == target || strings.HasPrefix(target, prefix+"/") {
			return true
		}
	}
	return false
}

// coverageDiff returns prefixes lost from and gained by oldSet -> newSet.
// Coverage(oldSet) contains every path comparable to an old prefix; oldSet is
// covered by newSet only when every old prefix has an ancestor-or-equal in
// newSet, since a finite set of descendants cannot cover all sibling paths.
func coverageDiff(oldSet, newSet []string) (lost, gained []string) {
	for _, prefix := range oldSet {
		if !prefixCoveredBy(newSet, prefix) {
			lost = append(lost, prefix)
		}
	}
	for _, prefix := range newSet {
		if !prefixCoveredBy(oldSet, prefix) {
			gained = append(gained, prefix)
		}
	}
	sort.Strings(lost)
	sort.Strings(gained)
	return lost, gained
}

// compareRuleCoverage reports changes in the paths a protected_paths rule
// protects. Losing any protected path is loosening; only adding coverage is
// tightening.
func compareRuleCoverage(id string, oldSet, newSet []string) []Change {
	lost, gained := coverageDiff(oldSet, newSet)
	if len(lost) == 0 && len(gained) == 0 {
		return nil
	}
	eff := EffectTightening
	summary := "add protected paths to rule of check " + quoteStr(id) + ": " + listStr(gained)
	if len(lost) > 0 {
		eff = EffectLoosening
		summary = "remove protected paths from rule of check " + quoteStr(id) + ": " + listStr(lost)
		if len(gained) > 0 {
			summary += " (adds " + listStr(gained) + ")"
		}
	}
	return []Change{change("checks."+id+".rule.protected_paths", "checks", summary,
		listStr(oldSet), listStr(newSet), eff, false)}
}

func isLegacyWorkflowCheck(c engine.Check) bool {
	return kindNormalized(c.Kind) == "rule" && c.ID == "ci-workflow-edits"
}

// prefixCoversWorkflows reports whether prefix keeps the legacy
// ci-workflow-edits protection of .github/workflows and everything under it.
func prefixCoversWorkflows(prefix string) bool {
	const workflows = ".github/workflows"
	return prefix == workflows || strings.HasPrefix(workflows, prefix+"/")
}

func classPathsCoverWorkflows(p engine.Policy, classes []string) bool {
	for _, raw := range classes {
		class := engine.ChangeClass(raw)
		for _, prefix := range p.ClassPaths[class] {
			if prefixCoversWorkflows(prefix) {
				return true
			}
		}
	}
	return false
}

func stringSetDiff(oldList, newList []string) (added, removed []string) {
	oldSet, newSet := map[string]bool{}, map[string]bool{}
	for _, s := range oldList {
		oldSet[s] = true
	}
	for _, s := range newList {
		newSet[s] = true
	}
	for s := range newSet {
		if !oldSet[s] {
			added = append(added, s)
		}
	}
	for s := range oldSet {
		if !newSet[s] {
			removed = append(removed, s)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func int64SetDiff(oldList, newList []int64) (added, removed []int64) {
	oldSet, newSet := map[int64]bool{}, map[int64]bool{}
	for _, n := range oldList {
		oldSet[n] = true
	}
	for _, n := range newList {
		newSet[n] = true
	}
	for n := range newSet {
		if !oldSet[n] {
			added = append(added, n)
		}
	}
	for n := range oldSet {
		if !newSet[n] {
			removed = append(removed, n)
		}
	}
	sort.Slice(added, func(i, j int) bool { return added[i] < added[j] })
	sort.Slice(removed, func(i, j int) bool { return removed[i] < removed[j] })
	return added, removed
}

// compareRules compares the H4 rule configuration on checks present in both
// policies. Paths live in class_paths and are compared by compareClassPaths;
// a path or class removed from a rule is loosening, one added is tightening,
// a legacy ci-workflow-edits check gaining protected_paths tightens only if
// the new paths still cover .github/workflows, and rule type changes, rule
// removal and agent-account removal are loosening.
func compareRules(base, next engine.Policy) []Change {
	return compareRuleViews(ruleViews(base), ruleViews(next), base, next)
}

func compareRuleViews(bv, nv map[string]ruleView, base, next engine.Policy) []Change {
	ids := map[string]bool{}
	for id := range bv {
		ids[id] = true
	}
	for id := range nv {
		ids[id] = true
	}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)

	bChecks, nChecks := checkMap(base), checkMap(next)
	var out []Change
	for _, id := range sorted {
		bc, okB := bChecks[id]
		_, okN := nChecks[id]
		if !okB || !okN {
			// Check addition/removal already covers its own effect; a rule on
			// a check that is not in both policies has no common subject.
			continue
		}
		br, nr := bv[id], nv[id]
		path := "checks." + id + ".rule"
		switch {
		case !br.present && !nr.present:
			continue
		case br.present && !nr.present:
			out = append(out, change(path, "checks",
				"remove rule config from check "+quoteStr(id),
				ruleSummary(br), "", EffectLoosening, false))
		case !br.present && nr.present:
			if isLegacyWorkflowCheck(bc) && nr.typeVal == ruleTypeProtectedPaths {
				legacy := "legacy protected paths: [\".github/workflows\"]"
				if classPathsCoverWorkflows(next, nr.classes) {
					out = append(out, change(path, "checks",
						"legacy ci-workflow-edits check "+quoteStr(id)+" gains protected_paths rule covering .github/workflows",
						legacy, ruleSummary(nr), EffectTightening, false))
				} else {
					out = append(out, change(path, "checks",
						"legacy ci-workflow-edits check "+quoteStr(id)+" gains protected_paths rule that does not cover .github/workflows",
						legacy, ruleSummary(nr), EffectLoosening, false))
				}
			} else {
				// A non-legacy rule check had no registered runner and held
				// the PR on error; gaining a rule is not provably stricter.
				out = append(out, change(path, "checks",
					"add rule config to check "+quoteStr(id),
					"", ruleSummary(nr), EffectLoosening, false))
			}
		default:
			// Both checks have a rule.
			if br.typeVal != nr.typeVal {
				out = append(out, change(path+".type", "checks",
					"change rule type of check "+quoteStr(id),
					quoteStr(br.typeVal), quoteStr(nr.typeVal), EffectLoosening, false))
			}
			if br.typeVal == ruleTypeProtectedPaths && nr.typeVal == ruleTypeProtectedPaths {
				out = append(out, compareRuleCoverage(id,
					ruleProtectedPrefixes(base, br), ruleProtectedPrefixes(next, nr))...)
			}

			if !slices.Equal(br.classes, nr.classes) {
				added, removed := stringSetDiff(br.classes, nr.classes)
				eff := EffectNeutral
				summary := "reorder rule classes of check " + quoteStr(id)
				switch {
				case len(removed) > 0:
					eff = EffectLoosening
					summary = "remove rule classes of check " + quoteStr(id) + ": " + listStr(removed)
				case len(added) > 0:
					eff = EffectTightening
					summary = "add rule classes to check " + quoteStr(id) + ": " + listStr(added)
				}
				out = append(out, change(path+".classes", "checks", summary,
					listStr(br.classes), listStr(nr.classes), eff, false))
			}

			if !slices.Equal(br.agentAccounts, nr.agentAccounts) {
				added, removed := int64SetDiff(br.agentAccounts, nr.agentAccounts)
				eff := EffectNeutral
				summary := "reorder rule agent accounts of check " + quoteStr(id)
				switch {
				case len(removed) > 0:
					eff = EffectLoosening
					summary = "remove rule agent accounts of check " + quoteStr(id) + ": " + int64ListStr(removed)
				case len(added) > 0:
					eff = EffectTightening
					summary = "add rule agent accounts to check " + quoteStr(id) + ": " + int64ListStr(added)
				}
				out = append(out, change(path+".agent_accounts", "checks", summary,
					int64ListStr(br.agentAccounts), int64ListStr(nr.agentAccounts), eff, false))
			}
		}
	}
	return out
}
