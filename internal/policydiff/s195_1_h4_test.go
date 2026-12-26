package policydiff

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func h4Policy(t *testing.T, ids []string, cp map[engine.ChangeClass][]string) engine.Policy {
	t.Helper()
	p := basePolicy()
	p.Checks = make([]engine.Check, 0, len(ids))
	for _, id := range ids {
		p.Checks = append(p.Checks, engine.Check{ID: id, Mode: engine.ModeRequired, Weight: 1})
	}
	p.Thresholds = defaultThresholds(1, len(ids))
	p.Models = nil
	p.ClassPaths = cp
	return validPolicy(t, p)
}

func h4RuleChanges(t *testing.T, ids []string, baseCP, nextCP map[engine.ChangeClass][]string, bv, nv map[string]ruleView) Diff {
	t.Helper()
	base := h4Policy(t, ids, baseCP)
	next := h4Policy(t, ids, nextCP)
	return finalize(compareRuleViews(bv, nv, base, next))
}

func TestS_195_1_H4RuleFields(t *testing.T) {
	const id = "ci-workflow-edits"
	wfCP := map[engine.ChangeClass][]string{engine.ClassSensitive: {".github/workflows"}}
	parentCP := map[engine.ChangeClass][]string{engine.ClassSensitive: {".github"}}
	privCP := map[engine.ChangeClass][]string{engine.ClassPrivileged: {".github"}}
	otherCP := map[engine.ChangeClass][]string{engine.ClassPrivileged: {"other"}}
	fileCP := map[engine.ChangeClass][]string{engine.ClassSensitive: {".github/workflows/ci.yml"}}

	protected := func(classes []string, agents []int64) ruleView {
		return ruleView{present: true, typeVal: "protected_paths", classes: classes, agentAccounts: agents}
	}
	bot := func(classes []string, agents []int64) ruleView {
		return ruleView{present: true, typeVal: "bot_author", classes: classes, agentAccounts: agents}
	}

	cases := []struct {
		name       string
		ids        []string
		baseCP     map[engine.ChangeClass][]string
		nextCP     map[engine.ChangeClass][]string
		bv, nv     map[string]ruleView
		wantEffect Effect
		wantPath   string
		wantChange Effect
	}{
		{
			name: "rule removed loosens", ids: []string{id},
			bv:         map[string]ruleView{id: protected([]string{"sensitive"}, nil)},
			nv:         map[string]ruleView{},
			wantEffect: EffectLoosening, wantPath: "checks." + id + ".rule", wantChange: EffectLoosening,
		},
		{
			name: "rule type changed loosens", ids: []string{id},
			bv:         map[string]ruleView{id: protected([]string{"sensitive"}, nil)},
			nv:         map[string]ruleView{id: bot([]string{"sensitive"}, []int64{100})},
			wantEffect: EffectLoosening, wantPath: "checks." + id + ".rule.type", wantChange: EffectLoosening,
		},
		{
			name: "rule class added tightens", ids: []string{id},
			bv:         map[string]ruleView{id: protected([]string{"sensitive"}, nil)},
			nv:         map[string]ruleView{id: protected([]string{"sensitive", "privileged"}, nil)},
			wantEffect: EffectTightening, wantPath: "checks." + id + ".rule.classes", wantChange: EffectTightening,
		},
		{
			name: "rule class removed loosens", ids: []string{id},
			bv:         map[string]ruleView{id: protected([]string{"sensitive", "privileged"}, nil)},
			nv:         map[string]ruleView{id: protected([]string{"sensitive"}, nil)},
			wantEffect: EffectLoosening, wantPath: "checks." + id + ".rule.classes", wantChange: EffectLoosening,
		},
		{
			name: "rule class moved keeps loosening", ids: []string{id},
			bv:         map[string]ruleView{id: protected([]string{"sensitive"}, nil)},
			nv:         map[string]ruleView{id: protected([]string{"privileged"}, nil)},
			wantEffect: EffectLoosening, wantPath: "checks." + id + ".rule.classes", wantChange: EffectLoosening,
		},
		{
			name: "rule class reorder neutral", ids: []string{id},
			bv:         map[string]ruleView{id: protected([]string{"sensitive", "privileged"}, nil)},
			nv:         map[string]ruleView{id: protected([]string{"privileged", "sensitive"}, nil)},
			wantEffect: EffectNeutral, wantPath: "checks." + id + ".rule.classes", wantChange: EffectNeutral,
		},
		{
			name: "agent account added tightens", ids: []string{id},
			bv:         map[string]ruleView{id: bot([]string{"sensitive"}, []int64{100})},
			nv:         map[string]ruleView{id: bot([]string{"sensitive"}, []int64{100, 200})},
			wantEffect: EffectTightening, wantPath: "checks." + id + ".rule.agent_accounts", wantChange: EffectTightening,
		},
		{
			name: "agent account removed loosens", ids: []string{id},
			bv:         map[string]ruleView{id: bot([]string{"sensitive"}, []int64{100, 200})},
			nv:         map[string]ruleView{id: bot([]string{"sensitive"}, []int64{100})},
			wantEffect: EffectLoosening, wantPath: "checks." + id + ".rule.agent_accounts", wantChange: EffectLoosening,
		},
		{
			name: "agent account replaced loosens", ids: []string{id},
			bv:         map[string]ruleView{id: bot([]string{"sensitive"}, []int64{100})},
			nv:         map[string]ruleView{id: bot([]string{"sensitive"}, []int64{200})},
			wantEffect: EffectLoosening, wantPath: "checks." + id + ".rule.agent_accounts", wantChange: EffectLoosening,
		},
		{
			name: "agent account reorder neutral", ids: []string{id},
			bv:         map[string]ruleView{id: bot([]string{"sensitive"}, []int64{100, 200})},
			nv:         map[string]ruleView{id: bot([]string{"sensitive"}, []int64{200, 100})},
			wantEffect: EffectNeutral, wantPath: "checks." + id + ".rule.agent_accounts", wantChange: EffectNeutral,
		},
		{
			name: "legacy gains protected_paths covering workflows tightens", ids: []string{id},
			baseCP: wfCP, nextCP: wfCP,
			bv: map[string]ruleView{}, nv: map[string]ruleView{id: protected([]string{"sensitive"}, nil)},
			wantEffect: EffectTightening, wantPath: "checks." + id + ".rule", wantChange: EffectTightening,
		},
		{
			name: "legacy gains protected_paths covering via parent tightens", ids: []string{id},
			baseCP: parentCP, nextCP: parentCP,
			bv: map[string]ruleView{}, nv: map[string]ruleView{id: protected([]string{"sensitive"}, nil)},
			wantEffect: EffectTightening, wantPath: "checks." + id + ".rule", wantChange: EffectTightening,
		},
		{
			name: "legacy gains protected_paths via privileged class tightens", ids: []string{id},
			baseCP: privCP, nextCP: privCP,
			bv: map[string]ruleView{}, nv: map[string]ruleView{id: protected([]string{"privileged"}, nil)},
			wantEffect: EffectTightening, wantPath: "checks." + id + ".rule", wantChange: EffectTightening,
		},
		{
			name: "legacy gains protected_paths not covering workflows loosens", ids: []string{id},
			baseCP: otherCP, nextCP: otherCP,
			bv: map[string]ruleView{}, nv: map[string]ruleView{id: protected([]string{"privileged"}, nil)},
			wantEffect: EffectLoosening, wantPath: "checks." + id + ".rule", wantChange: EffectLoosening,
		},
		{
			name: "legacy gains protected_paths covering only a file loosens", ids: []string{id},
			baseCP: fileCP, nextCP: fileCP,
			bv: map[string]ruleView{}, nv: map[string]ruleView{id: protected([]string{"sensitive"}, nil)},
			wantEffect: EffectLoosening, wantPath: "checks." + id + ".rule", wantChange: EffectLoosening,
		},
		{
			name: "legacy gains bot rule loosens", ids: []string{id},
			baseCP: wfCP, nextCP: wfCP,
			bv: map[string]ruleView{}, nv: map[string]ruleView{id: bot([]string{"sensitive"}, []int64{100})},
			wantEffect: EffectLoosening, wantPath: "checks." + id + ".rule", wantChange: EffectLoosening,
		},
		{
			name: "non-legacy check gains rule loosens", ids: []string{"protected-paths"},
			baseCP: wfCP, nextCP: wfCP,
			bv: map[string]ruleView{}, nv: map[string]ruleView{"protected-paths": protected([]string{"sensitive"}, nil)},
			wantEffect: EffectLoosening, wantPath: "checks.protected-paths.rule", wantChange: EffectLoosening,
		},
		{
			name: "identical rule neutral", ids: []string{id},
			bv:         map[string]ruleView{id: protected([]string{"sensitive"}, []int64{100})},
			nv:         map[string]ruleView{id: protected([]string{"sensitive"}, []int64{100})},
			wantEffect: EffectNeutral,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diff := h4RuleChanges(t, tc.ids, tc.baseCP, tc.nextCP, tc.bv, tc.nv)
			if diff.Effect != tc.wantEffect {
				t.Fatalf("Effect = %s, want %s; changes=%+v", diff.Effect, tc.wantEffect, diff.Changes)
			}
			if tc.wantPath != "" {
				if _, ok := findChange(diff, tc.wantPath, tc.wantChange); !ok {
					t.Fatalf("missing change path=%s effect=%s in %+v", tc.wantPath, tc.wantChange, diff.Changes)
				}
			}
			if tc.wantEffect == EffectNeutral && len(diff.Changes) == 0 && tc.wantPath != "" {
				t.Fatalf("expected neutral record %s, got none", tc.wantPath)
			}
		})
	}
}

func TestS_195_1_H4RuleFieldExtraction(t *testing.T) {
	cv := reflect.ValueOf(plannedCheck{Rule: &plannedRuleCheck{
		Type:          "protected_paths",
		Classes:       []engine.ChangeClass{engine.ClassSensitive, engine.ClassPrivileged},
		AgentAccounts: []int64{7, 9},
	}})
	rv := extractRuleView(cv)
	if !rv.present || rv.typeVal != "protected_paths" ||
		!reflect.DeepEqual(rv.classes, []string{"sensitive", "privileged"}) ||
		!reflect.DeepEqual(rv.agentAccounts, []int64{7, 9}) {
		t.Fatalf("extractRuleView planned check = %+v", rv)
	}
	if rv := extractRuleView(reflect.ValueOf(plannedCheck{})); rv.present {
		t.Fatalf("nil rule pointer extracted as present: %+v", rv)
	}
	if rv := extractRuleView(reflect.ValueOf(engine.Check{ID: "review", Mode: engine.ModeRequired})); rv.present {
		t.Fatalf("engine check without rule field extracted as present: %+v", rv)
	}
	// A real engine policy without rule fields produces no rule changes.
	base := basePolicy()
	base.Thresholds = defaultThresholds(1, 1)
	base = validPolicy(t, base)
	next := clonePolicy(t, base)
	next.Release.AllowInitiators = true
	if cs := compareRules(base, next); len(cs) != 0 {
		t.Fatalf("rule-less policies produced rule changes: %+v", cs)
	}
}

func TestS_195_1_H4GoldenRules(t *testing.T) {
	ids := []string{"added-nonlegacy", "agent-check", "ci-workflow-edits", "removed-rule", "type-change"}
	cp := map[engine.ChangeClass][]string{
		engine.ClassSensitive:  {".github/workflows"},
		engine.ClassPrivileged: {"other"},
	}
	protected := func(classes []string, agents []int64) ruleView {
		return ruleView{present: true, typeVal: "protected_paths", classes: classes, agentAccounts: agents}
	}
	bot := func(classes []string, agents []int64) ruleView {
		return ruleView{present: true, typeVal: "bot_author", classes: classes, agentAccounts: agents}
	}
	bv := map[string]ruleView{
		"agent-check":  protected([]string{"sensitive", "privileged"}, []int64{100}),
		"removed-rule": protected([]string{"sensitive"}, nil),
		"type-change":  bot([]string{"sensitive"}, []int64{100}),
	}
	nv := map[string]ruleView{
		"added-nonlegacy":   protected([]string{"sensitive"}, nil),
		"agent-check":       protected([]string{"sensitive"}, []int64{100, 300}),
		"ci-workflow-edits": protected([]string{"sensitive"}, nil),
		"type-change":       protected([]string{"sensitive"}, nil),
	}
	diff := h4RuleChanges(t, ids, cp, cp, bv, nv)
	if diff.Effect != EffectLoosening || diff.Egress {
		t.Fatalf("golden H4 diff header = %+v", diff)
	}
	raw, err := json.MarshalIndent(diff, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	path := filepath.Join("testdata", "golden_h4_rules.json")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden H4 rules: %v (run UPDATE_GOLDEN=1 go test -run TestS_195_1_H4GoldenRules)", err)
	}
	if string(raw) != string(want) {
		t.Fatalf("golden H4 rules mismatch:\n--- got ---\n%s\n--- want ---\n%s", raw, want)
	}
}

func TestS_195_1_H4ClassPathPrecedenceAndAnywherePatterns(t *testing.T) {
	var cases []diffCase
	base := basePolicy()
	base.Thresholds = defaultThresholds(1, 1)
	base = validPolicy(t, base)

	// Privileged always wins over a deeper sensitive prefix.
	privParent := clonePolicy(t, base)
	privParent.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {"src"},
		engine.ClassSensitive:  {"src/docs"},
	}
	withoutSensitive := clonePolicy(t, base)
	withoutSensitive.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {"src"},
	}
	cases = append(cases, diffCase{
		"remove sensitive path shadowed by privileged parent neutral",
		privParent, withoutSensitive, EffectNeutral, false, "class_paths", EffectNeutral,
	})

	privOnly := clonePolicy(t, base)
	privOnly.ClassPaths = map[engine.ChangeClass][]string{engine.ClassPrivileged: {"src"}}
	sensChild := clonePolicy(t, privOnly)
	sensChild.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {"src"},
		engine.ClassSensitive:  {"src/docs"},
	}
	cases = append(cases, diffCase{
		"add sensitive path under privileged parent neutral",
		privOnly, sensChild, EffectNeutral, false, "class_paths", EffectNeutral,
	})

	onlySensitive := clonePolicy(t, base)
	onlySensitive.ClassPaths = map[engine.ChangeClass][]string{engine.ClassSensitive: {"src/docs"}}
	cases = append(cases, diffCase{
		"remove privileged parent while sensitive child remains loosens",
		privParent, onlySensitive, EffectLoosening, false, "class_paths", EffectLoosening,
	})

	// **/name entries are their own kind and err towards loosening when unsure.
	noPaths := clonePolicy(t, base)
	anywhere := clonePolicy(t, base)
	anywhere.ClassPaths = map[engine.ChangeClass][]string{engine.ClassSensitive: {"**/action.yml"}}
	cases = append(cases, diffCase{
		"add anywhere pattern tightens", noPaths, anywhere, EffectTightening, false, "class_paths", EffectTightening,
	})
	cases = append(cases, diffCase{
		"remove anywhere pattern loosens", anywhere, noPaths, EffectLoosening, false, "class_paths", EffectLoosening,
	})
	literal := clonePolicy(t, base)
	literal.ClassPaths = map[engine.ChangeClass][]string{engine.ClassSensitive: {"action.yml"}}
	cases = append(cases, diffCase{
		"replace literal path with anywhere pattern is loosening",
		literal, anywhere, EffectLoosening, false, "class_paths", EffectLoosening,
	})
	cases = append(cases, diffCase{
		"replace anywhere pattern with literal path is loosening",
		anywhere, literal, EffectLoosening, false, "class_paths", EffectLoosening,
	})
	both := clonePolicy(t, literal)
	both.ClassPaths = map[engine.ChangeClass][]string{engine.ClassSensitive: {"action.yml", "**/action.yml"}}
	cases = append(cases, diffCase{
		"add anywhere pattern next to literal path tightens",
		literal, both, EffectTightening, false, "class_paths", EffectTightening,
	})
	// **/name compared in a higher class with looser rules defaults to loosening.
	strict := basePolicy()
	strict.Checks = []engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
	}
	strict.Thresholds = defaultThresholds(1, 2)
	strict.ClassPaths = nil
	strictPriv := clonePolicy(t, strict)
	strictPriv.Thresholds = map[engine.ChangeClass]engine.Thresholds{
		engine.ClassOrdinary:   {Hold: 1, Pass: 2},
		engine.ClassSensitive:  {Hold: 1, Pass: 2},
		engine.ClassPrivileged: {Hold: 1, Pass: 1},
	}
	strictPriv.ClassPaths = map[engine.ChangeClass][]string{engine.ClassPrivileged: {"**/action.yml"}}
	cases = append(cases, diffCase{
		"anywhere pattern into looser privileged class loosens",
		strict, strictPriv, EffectLoosening, false, "class_paths", EffectLoosening,
	})

	checkDiffCases(t, cases)

	for _, tc := range []struct {
		prefix string
		want   bool
	}{
		{"**/action.yml", true},
		{"**/CODEOWNERS", true},
		{"action.yml", false},
		{"a/**/b", false},
		{"**/a/b", false},
		{"**/", false},
		{"**/..", false},
		{"**/a*", false},
	} {
		if got := anywherePattern(tc.prefix); got != tc.want {
			t.Errorf("anywherePattern(%q) = %v, want %v", tc.prefix, got, tc.want)
		}
	}
}
