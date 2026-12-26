package policydiff

import (
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

const ruleTypeProtectedPaths = "protected_paths"

// ruleView is the policydiff view of the optional H4 rule configuration on a
// check. The engine policy shape gains Check.Rule (RuleCheck: type, classes,
// agent_accounts) in #197 PR1/#197 PR4; the classifier reads it through
// reflection so it registers the fields now without depending on the engine
// change landing first, and picks them up automatically when it does.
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
		out[c.ID] = extractRuleView(reflect.ValueOf(c))
	}
	return out
}

// fieldByJSONName returns the struct field whose json tag (or Go name) is name.
func fieldByJSONName(v reflect.Value, name string) (reflect.Value, bool) {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return reflect.Value{}, false
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return reflect.Value{}, false
	}
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" {
			continue
		}
		jsonName, ok := jsonFieldName(f)
		if !ok {
			continue
		}
		if jsonName == name || f.Name == name {
			return v.Field(i), true
		}
	}
	return reflect.Value{}, false
}

func scalarString(v reflect.Value) (string, bool) {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return "", false
		}
		v = v.Elem()
	}
	switch v.Kind() {
	case reflect.String:
		return v.String(), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(v.Int(), 10), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(v.Uint(), 10), true
	case reflect.Bool:
		return strconv.FormatBool(v.Bool()), true
	default:
		return "", false
	}
}

func scalarInt64(v reflect.Value) (int64, bool) {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return 0, false
		}
		v = v.Elem()
	}
	switch v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int(), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		u := v.Uint()
		if u > 1<<63-1 {
			return 0, false
		}
		return int64(u), true
	default:
		return 0, false
	}
}

func stringSlice(v reflect.Value) []string {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Slice && v.Kind() != reflect.Array {
		return nil
	}
	out := make([]string, 0, v.Len())
	for i := 0; i < v.Len(); i++ {
		if s, ok := scalarString(v.Index(i)); ok {
			out = append(out, s)
		}
	}
	return out
}

func int64Slice(v reflect.Value) []int64 {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Slice && v.Kind() != reflect.Array {
		return nil
	}
	out := make([]int64, 0, v.Len())
	for i := 0; i < v.Len(); i++ {
		if n, ok := scalarInt64(v.Index(i)); ok {
			out = append(out, n)
		}
	}
	return out
}

// extractRuleView reads the optional rule field from one check value. It
// returns present=false when the check has no rule field or the field is nil.
func extractRuleView(cv reflect.Value) ruleView {
	rf, ok := fieldByJSONName(cv, "rule")
	if !ok {
		return ruleView{}
	}
	for rf.Kind() == reflect.Pointer || rf.Kind() == reflect.Interface {
		if rf.IsNil() {
			return ruleView{}
		}
		rf = rf.Elem()
	}
	if rf.Kind() != reflect.Struct {
		return ruleView{}
	}
	v := ruleView{present: true}
	if tf, ok := fieldByJSONName(rf, "type"); ok {
		v.typeVal, _ = scalarString(tf)
	}
	if cf, ok := fieldByJSONName(rf, "classes"); ok {
		v.classes = stringSlice(cf)
	}
	if af, ok := fieldByJSONName(rf, "agent_accounts"); ok {
		v.agentAccounts = int64Slice(af)
	}
	return v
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

// anywherePattern reports whether prefix uses the H4 `**/name` form: a
// leading `**/` plus one file name and no other path separator or wildcard.
func anywherePattern(prefix string) bool {
	const lead = "**/"
	if !strings.HasPrefix(prefix, lead) {
		return false
	}
	name := prefix[len(lead):]
	if name == "" || name == "." || name == ".." {
		return false
	}
	return !strings.ContainsAny(name, "/*\\")
}
