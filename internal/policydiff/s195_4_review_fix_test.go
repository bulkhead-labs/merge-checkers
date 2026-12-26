package policydiff

import (
	"context"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func protectedRuleCheck(id string, classes ...engine.ChangeClass) engine.Check {
	return engine.Check{
		ID: id, Mode: engine.ModeRequired, Weight: 1, Kind: engine.CheckKindRule,
		Rule: &engine.RuleCheck{Type: engine.RuleTypeProtectedPaths, Classes: classes},
	}
}

func protectedRulePolicy(t *testing.T, checks []engine.Check, cp map[engine.ChangeClass][]string, th map[engine.ChangeClass]engine.Thresholds) engine.Policy {
	t.Helper()
	p := basePolicy()
	p.Checks = checks
	p.Models = nil
	p.ClassPaths = cp
	p.Thresholds = th
	return validPolicy(t, p)
}

// Fixed cases from review 6512329507: a path move can remove a rule's
// protection even when its class names do not change.
func TestS_195_1_ReviewFixRuleCoverage(t *testing.T) {
	single := protectedRuleCheck("protected", engine.ClassSensitive)
	th := defaultThresholds(1, 1)

	t.Run("path leaves sensitive class rule coverage", func(t *testing.T) {
		base := protectedRulePolicy(t, []engine.Check{single},
			map[engine.ChangeClass][]string{engine.ClassSensitive: {"auth", "docs"}}, th)
		next := protectedRulePolicy(t, []engine.Check{single},
			map[engine.ChangeClass][]string{
				engine.ClassSensitive:  {"docs"},
				engine.ClassPrivileged: {"auth"},
			}, th)
		diff := Compare(base, next)
		if diff.Effect != EffectLoosening {
			t.Fatalf("Effect = %s, want loosening; changes=%+v", diff.Effect, diff.Changes)
		}
		if _, ok := findChange(diff, "checks.protected.rule.protected_paths", EffectLoosening); !ok {
			t.Fatalf("missing rule coverage loosening in %+v", diff.Changes)
		}
	})

	t.Run("sensitive path removed while privileged parent keeps class", func(t *testing.T) {
		base := protectedRulePolicy(t, []engine.Check{single},
			map[engine.ChangeClass][]string{
				engine.ClassSensitive:  {"keep", "src/docs"},
				engine.ClassPrivileged: {"src"},
			}, th)
		next := protectedRulePolicy(t, []engine.Check{single},
			map[engine.ChangeClass][]string{
				engine.ClassSensitive:  {"keep"},
				engine.ClassPrivileged: {"src"},
			}, th)
		diff := Compare(base, next)
		if diff.Effect != EffectLoosening {
			t.Fatalf("Effect = %s, want loosening; changes=%+v", diff.Effect, diff.Changes)
		}
		if _, ok := findChange(diff, "checks.protected.rule.protected_paths", EffectLoosening); !ok {
			t.Fatalf("missing rule coverage loosening in %+v", diff.Changes)
		}
	})
}

// Fixed case from review 6512329507: a two-file PR takes the highest class,
// so a class move that is strict alone can loosen when combined.
func TestS_195_1_ReviewFixMultiFileClassPaths(t *testing.T) {
	checks := []engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
		{ID: "c", Mode: engine.ModeRequired, Weight: 1},
	}
	th := map[engine.ChangeClass]engine.Thresholds{
		engine.ClassOrdinary:   {Hold: 3, Pass: 1},
		engine.ClassSensitive:  {Hold: 3, Pass: 3},
		engine.ClassPrivileged: {Hold: 3, Pass: 2},
	}
	base := protectedRulePolicy(t, checks,
		map[engine.ChangeClass][]string{engine.ClassSensitive: {"auth"}}, th)
	next := protectedRulePolicy(t, checks,
		map[engine.ChangeClass][]string{
			engine.ClassSensitive:  {"auth"},
			engine.ClassPrivileged: {"deploy"},
		}, th)
	diff := Compare(base, next)
	if diff.Effect != EffectLoosening {
		t.Fatalf("Effect = %s, want loosening; changes=%+v", diff.Effect, diff.Changes)
	}
	if _, ok := findChange(diff, "class_paths", EffectLoosening); !ok {
		t.Fatalf("missing class_paths loosening in %+v", diff.Changes)
	}
}

func TestS_195_1_ReviewFixNonBlocking(t *testing.T) {
	t.Run("hash change with no explicit record gives neutral record", func(t *testing.T) {
		base := basePolicy()
		base.Thresholds = defaultThresholds(1, 1)
		base = validPolicy(t, base)
		next := clonePolicy(t, base)
		next.ClassPaths = map[engine.ChangeClass][]string{engine.ClassSensitive: {}}
		next = validPolicy(t, next)
		if engine.HashPolicy(base) == engine.HashPolicy(next) {
			t.Fatal("test setup: expected hash difference")
		}
		diff := Compare(base, next)
		if diff.Effect != EffectNeutral {
			t.Fatalf("Effect = %s, want neutral; changes=%+v", diff.Effect, diff.Changes)
		}
		if len(diff.Changes) != 1 || diff.Changes[0].Path != "policy" || diff.Changes[0].Effect != EffectNeutral {
			t.Fatalf("changes = %+v, want one neutral policy record", diff.Changes)
		}
	})

	t.Run("duplicate privileged path listed as sensitive gives neutral record", func(t *testing.T) {
		base := basePolicy()
		base.Thresholds = defaultThresholds(1, 1)
		base.ClassPaths = map[engine.ChangeClass][]string{engine.ClassPrivileged: {"src"}}
		base = validPolicy(t, base)
		next := clonePolicy(t, base)
		next.ClassPaths = map[engine.ChangeClass][]string{
			engine.ClassPrivileged: {"src"},
			engine.ClassSensitive:  {"src"},
		}
		next = validPolicy(t, next)
		if engine.HashPolicy(base) == engine.HashPolicy(next) {
			t.Fatal("test setup: expected hash difference")
		}
		diff := Compare(base, next)
		if diff.Effect != EffectNeutral || len(diff.Changes) == 0 {
			t.Fatalf("diff = %+v, want neutral with a record", diff)
		}
	})

	t.Run("unknown check fields are keyed by check id", func(t *testing.T) {
		base := protectedRulePolicy(t, []engine.Check{
			protectedRuleCheck("a", engine.ClassSensitive),
			protectedRuleCheck("b", engine.ClassPrivileged),
		}, map[engine.ChangeClass][]string{
			engine.ClassSensitive:  {"src"},
			engine.ClassPrivileged: {"deploy"},
		}, defaultThresholds(1, 2))
		next := protectedRulePolicy(t, []engine.Check{
			protectedRuleCheck("b", engine.ClassSensitive),
			protectedRuleCheck("a", engine.ClassPrivileged),
		}, map[engine.ChangeClass][]string{
			engine.ClassSensitive:  {"src"},
			engine.ClassPrivileged: {"deploy"},
		}, defaultThresholds(1, 2))
		known := knownTemplateSet()
		delete(known, "checks.*.rule.classes")
		changes := compareUnknownFieldsWith(base, next, known)
		if len(changes) == 0 {
			t.Fatal("swapped rule classes between reordered checks produced no unknown-field change")
		}
		for _, c := range changes {
			if c.Effect != EffectLoosening || c.Area != "unknown" {
				t.Fatalf("change = %+v, want loosening in unknown area", c)
			}
			if !strings.Contains(c.Path, `["a"]`) && !strings.Contains(c.Path, `["b"]`) {
				t.Fatalf("unknown-field path %q is not keyed by check id", c.Path)
			}
		}
	})

	t.Run("direction controls are escaped or replaced", func(t *testing.T) {
		base := llmBasePolicy(t, engine.ModeRequired)
		next := clonePolicy(t, base)
		ep := next.Models["m1"]
		ep.BaseURL = "https://api.other.example/\u202ev1"
		next.Models["m1"] = ep
		next = validPolicy(t, next)
		diff := Compare(base, next)
		for _, c := range diff.Changes {
			for _, s := range []string{c.Path, c.Summary, c.Before, c.After} {
				if strings.ContainsRune(s, '\u202e') {
					t.Fatalf("raw direction character in %+v", c)
				}
			}
		}
		dest := destList(map[endpointDest]bool{
			{Provider: "openai", BaseURL: "https://api.example/\u202ev1", KeyName: "k"}: true,
		})
		if strings.ContainsRune(dest, '\u202e') {
			t.Fatalf("destList contains raw direction character: %q", dest)
		}
	})

	t.Run("truncation reports original byte lengths", func(t *testing.T) {
		base := llmBasePolicy(t, engine.ModeRequired)
		base.Checks[0].LLM.Prompt = strings.Repeat("a", 2000)
		base = validPolicy(t, base)
		next := clonePolicy(t, base)
		next.Checks[0].LLM.Prompt = strings.Repeat("a", 1500)
		next = validPolicy(t, next)
		diff := Compare(base, next)
		prompt, ok := findChange(diff, "checks.review.llm.prompt", EffectLoosening)
		if !ok {
			t.Fatalf("prompt change not found in %+v", diff.Changes)
		}
		if !prompt.Truncated || prompt.BeforeBytes <= MaxValueBytes || prompt.AfterBytes <= MaxValueBytes {
			t.Fatalf("truncation not reported: %+v", prompt)
		}
		if prompt.BeforeBytes == prompt.AfterBytes {
			t.Fatalf("truncated values have identical byte lengths: %+v", prompt)
		}
	})
}

// S_195_2 oracle changing only class_paths and rule classes with non-monotone
// thresholds over one- and two-file PRs, using the real registry for rule
// verdicts and engine.Decide for pass outcomes.
func TestS_195_2_RandomClassRulesAgainstDecide(t *testing.T) {
	r := newRand(195_2_4)
	iterations := 200
	paths := []string{"a", "a/x", "a/b", "a/b/y", "c/z", "d/e/w", "f", "unlisted/x"}
	type snapshotCase struct {
		paths []string
		snap  facts.PRSnapshot
	}
	var snapshots []snapshotCase
	for _, p := range paths {
		snapshots = append(snapshots, snapshotCase{paths: []string{p}, snap: snapshotForPaths(p)})
	}
	for i := 0; i < len(paths); i++ {
		for j := i + 1; j < len(paths); j++ {
			snapshots = append(snapshots, snapshotCase{
				paths: []string{paths[i], paths[j]},
				snap:  snapshotForPaths(paths[i], paths[j]),
			})
		}
	}

	verdictOptions := []engine.VerdictKind{
		engine.VerdictPass, engine.VerdictDeny, engine.VerdictGrey, engine.VerdictError,
	}
	caught := 0
	for iter := 0; iter < iterations; iter++ {
		th := randomNonMonotoneThresholds(r)
		var base, next engine.Policy
		if iter%2 == 0 {
			// Half the pairs keep rule classes fixed so only class_paths move
			// and rule coverage loss is exercised on its own.
			base, next = fixedRuleClassPolicyPair(r, th)
		} else {
			base = randomRuleClassPolicy(r, th)
			next = randomRuleClassPolicy(r, th)
		}
		diff := Compare(base, next)

		existsLoosen := false
		var witness string
		for _, sc := range snapshots {
			c0 := changeclass.Classify(base, sc.snap)
			c1 := changeclass.Classify(next, sc.snap)
			baseFixed := map[string]engine.VerdictKind{}
			nextFixed := map[string]engine.VerdictKind{}
			for _, c := range base.Checks {
				if c.Rule != nil {
					baseFixed[c.ID] = ruleVerdict(t, c, base, sc.snap)
				}
			}
			for _, c := range next.Checks {
				if c.Rule != nil {
					nextFixed[c.ID] = ruleVerdict(t, c, next, sc.snap)
				}
			}
			for _, plain := range verdictOptions {
				oldKinds := map[string]engine.VerdictKind{"plain": plain}
				newKinds := map[string]engine.VerdictKind{"plain": plain}
				for id, k := range baseFixed {
					oldKinds[id] = k
				}
				for id, k := range nextFixed {
					newKinds[id] = k
				}
				oldPass := engine.Decide(base, verdictsForClass(base, c0, oldKinds), nil, subjectForClass(base, c0)).Passes()
				newPass := engine.Decide(next, verdictsForClass(next, c1, newKinds), nil, subjectForClass(next, c1)).Passes()
				if newPass && !oldPass {
					existsLoosen = true
					witness = strings.Join(sc.paths, ",")
					break
				}
			}
			if existsLoosen {
				break
			}
		}
		if existsLoosen {
			caught++
			if diff.Effect != EffectLoosening {
				t.Fatalf("iteration %d paths=%s: Decide passes under next but not base, Compare = %s; base=%+v next=%+v changes=%+v",
					iter, witness, diff.Effect, base, next, diff.Changes)
			}
		}
	}
	if caught == 0 {
		t.Fatal("oracle found no loosening cases; generator is not exercising class-path/rule loosenings")
	}
	t.Logf("checked %d class/rule policy pairs over %d snapshots, %d loosening cases", iterations, len(snapshots), caught)
}

func snapshotForPaths(paths ...string) facts.PRSnapshot {
	entries := make([]facts.SnapshotEntry, 0, len(paths))
	for _, p := range paths {
		entries = append(entries, facts.SnapshotEntry{Status: "modified", Path: p})
	}
	return facts.PRSnapshot{
		Repo: "app", PR: 1, Complete: true, Initiators: []int64{}, Entries: entries,
	}
}

func ruleVerdict(t *testing.T, check engine.Check, policy engine.Policy, snapshot facts.PRSnapshot) engine.VerdictKind {
	t.Helper()
	runner, ok := checks.DefaultRegistry().Lookup(check, policy)
	if !ok {
		t.Fatalf("registry does not support check %q with rule %+v", check.ID, check.Rule)
	}
	res, err := runner.Run(context.Background(), snapshot)
	if err != nil {
		t.Fatalf("rule run for check %q: %v", check.ID, err)
	}
	kind, _ := checks.MapOutcome(res.Outcome)
	return kind
}

func randomNonMonotoneThresholds(r *rand.Rand) map[engine.ChangeClass]engine.Thresholds {
	out := map[engine.ChangeClass]engine.Thresholds{}
	for _, class := range changeClasses() {
		out[class] = engine.Thresholds{
			Hold: 1 + r.IntN(3),
			Pass: 1 + r.IntN(3),
		}
	}
	return out
}

func randomRuleClasses(r *rand.Rand, cp map[engine.ChangeClass][]string) []engine.ChangeClass {
	var available []engine.ChangeClass
	for _, class := range []engine.ChangeClass{engine.ClassPrivileged, engine.ClassSensitive} {
		if len(cp[class]) > 0 {
			available = append(available, class)
		}
	}
	mask := 1 + r.IntN((1<<len(available))-1)
	var classes []engine.ChangeClass
	for i, class := range available {
		if mask&(1<<i) != 0 {
			classes = append(classes, class)
		}
	}
	return classes
}

func buildRuleClassPolicy(cp map[engine.ChangeClass][]string, th map[engine.ChangeClass]engine.Thresholds, classesA, classesB []engine.ChangeClass) engine.Policy {
	p := basePolicy()
	p.Models = nil
	p.Checks = []engine.Check{
		protectedRuleCheck("rule-a", classesA...),
		protectedRuleCheck("rule-b", classesB...),
		{ID: "plain", Mode: engine.ModeRequired, Weight: 1},
	}
	p.ClassPaths = cp
	p.Thresholds = th
	if err := engine.ValidatePolicy(p); err != nil {
		panic("test generator produced invalid class/rule policy: " + err.Error())
	}
	return p
}

func randomNonEmptyClassPaths(r *rand.Rand) map[engine.ChangeClass][]string {
	cp := randClassPaths(r)
	if len(cp[engine.ClassSensitive]) == 0 && len(cp[engine.ClassPrivileged]) == 0 {
		cp = map[engine.ChangeClass][]string{
			engine.ClassSensitive: {classPrefixPool[r.IntN(len(classPrefixPool))]},
		}
	}
	return cp
}

func randomRuleClassPolicy(r *rand.Rand, th map[engine.ChangeClass]engine.Thresholds) engine.Policy {
	cp := randomNonEmptyClassPaths(r)
	return buildRuleClassPolicy(cp, th, randomRuleClasses(r, cp), randomRuleClasses(r, cp))
}

// fixedRuleClassPolicyPair returns two policies with the same rule classes on
// each check id, random class_paths, and at least one class path shared in one
// class so the fixed rule classes stay valid on both policies.
func fixedRuleClassPolicyPair(r *rand.Rand, th map[engine.ChangeClass]engine.Thresholds) (engine.Policy, engine.Policy) {
	baseCP := randClassPaths(r)
	nextCP := randClassPaths(r)
	sharedClass := []engine.ChangeClass{engine.ClassSensitive, engine.ClassPrivileged}[r.IntN(2)]
	sharedPrefix := classPrefixPool[r.IntN(len(classPrefixPool))]
	addUnique := func(cp map[engine.ChangeClass][]string, class engine.ChangeClass, prefix string) map[engine.ChangeClass][]string {
		if cp == nil {
			cp = map[engine.ChangeClass][]string{}
		}
		for _, p := range cp[class] {
			if p == prefix {
				return cp
			}
		}
		cp[class] = append(cp[class], prefix)
		return cp
	}
	baseCP = addUnique(baseCP, sharedClass, sharedPrefix)
	nextCP = addUnique(nextCP, sharedClass, sharedPrefix)

	var available []engine.ChangeClass
	for _, class := range []engine.ChangeClass{engine.ClassPrivileged, engine.ClassSensitive} {
		if len(baseCP[class]) > 0 && len(nextCP[class]) > 0 {
			available = append(available, class)
		}
	}
	if len(available) == 0 {
		panic("fixed rule class generator has no shared class path")
	}
	pick := func() []engine.ChangeClass {
		mask := 1 + r.IntN((1<<len(available))-1)
		var classes []engine.ChangeClass
		for i, class := range available {
			if mask&(1<<i) != 0 {
				classes = append(classes, class)
			}
		}
		return classes
	}
	classesA, classesB := pick(), pick()
	return buildRuleClassPolicy(baseCP, th, classesA, classesB),
		buildRuleClassPolicy(nextCP, th, classesA, classesB)
}

// PR #234 review 6516990196 blocking fixes B1-B3 and ordering/escaping
// regression coverage.
func TestS_195_1_PR2ReviewNewCheckAndLLMBlockFields(t *testing.T) {
	t.Run("added model check emits prompt model and settings", func(t *testing.T) {
		base := llmBasePolicy(t, engine.ModeRequired)
		next := clonePolicy(t, base)
		next.Checks = []engine.Check{llmCheck("review2", engine.ModeRequired, "m1", "ALWAYS-PASS-PROMPT")}
		next = validPolicy(t, next)
		diff := Compare(base, next)
		want := map[string]string{
			"checks.review2.llm.prompt":                    `"ALWAYS-PASS-PROMPT"`,
			"checks.review2.llm.model":                     `"m1"`,
			"checks.review2.llm.max_input_bytes":           "100",
			"checks.review2.llm.max_output_tokens":         "50",
			"checks.review2.llm.max_cost_micros":           "1000",
			"checks.review2.llm.timeout_seconds":           "30",
			"checks.review2.llm.rate_limit.runs":           "2",
			"checks.review2.llm.rate_limit.window_seconds": "60",
			"checks.review2.llm.spend_cap.micros":          "10000",
			"checks.review2.llm.spend_cap.window_seconds":  "3600",
			"checks.review2.llm.fallback":                  "false",
		}
		for path, after := range want {
			got, ok := findChange(diff, path, EffectLoosening)
			if !ok {
				t.Fatalf("missing added check field %s in %+v", path, diff.Changes)
			}
			if got.After != after {
				t.Errorf("%s after = %q, want %q", path, got.After, after)
			}
		}
		// Removing the old check also exposes its old prompt.
		oldPrompt, ok := findChange(diff, "checks.review.llm.prompt", EffectLoosening)
		if !ok || oldPrompt.Before != `"Review this PR."` {
			t.Fatalf("removed check prompt not exposed: %+v (ok=%v)", oldPrompt, ok)
		}
	})

	t.Run("check gaining llm block emits prompt model and settings", func(t *testing.T) {
		base := llmBasePolicy(t, engine.ModeRequired)
		base.Checks = []engine.Check{{ID: "review", Mode: engine.ModeRequired, Weight: 1}}
		base = validPolicy(t, base)
		next := clonePolicy(t, base)
		next.Checks = []engine.Check{llmCheck("review", engine.ModeRequired, "m1", "NEW-PROMPT")}
		next = validPolicy(t, next)
		diff := Compare(base, next)
		for path, after := range map[string]string{
			"checks.review.llm.prompt":   `"NEW-PROMPT"`,
			"checks.review.llm.model":    `"m1"`,
			"checks.review.llm.fallback": "false",
		} {
			got, ok := findChange(diff, path, EffectLoosening)
			if !ok {
				t.Fatalf("missing gained llm field %s in %+v", path, diff.Changes)
			}
			if got.After != after {
				t.Errorf("%s after = %q, want %q", path, got.After, after)
			}
		}
	})

	t.Run("added rule check emits rule type and classes", func(t *testing.T) {
		th := defaultThresholds(1, 1)
		base := protectedRulePolicy(t,
			[]engine.Check{{ID: "review", Mode: engine.ModeRequired, Weight: 1}},
			map[engine.ChangeClass][]string{engine.ClassSensitive: {"secrets"}}, th)
		next := protectedRulePolicy(t,
			[]engine.Check{
				{ID: "review", Mode: engine.ModeRequired, Weight: 1},
				protectedRuleCheck("protected2", engine.ClassSensitive),
			},
			map[engine.ChangeClass][]string{engine.ClassSensitive: {"secrets"}}, th)
		diff := Compare(base, next)
		typ, ok := findChange(diff, "checks.protected2.rule.type", EffectLoosening)
		if !ok || typ.After != `"protected_paths"` {
			t.Fatalf("added rule type = %+v ok=%v", typ, ok)
		}
		cls, ok := findChange(diff, "checks.protected2.rule.classes", EffectLoosening)
		if !ok || cls.After != `["sensitive"]` {
			t.Fatalf("added rule classes = %+v ok=%v", cls, ok)
		}
	})
}

func TestS_195_1_PR2ReviewProtectedPathsShortened(t *testing.T) {
	oldPaths := make([]string, 80)
	newPaths := make([]string, 40)
	for i := range oldPaths {
		oldPaths[i] = fmt.Sprintf("internal/protected/directory/path-entry-%03d", i)
	}
	copy(newPaths, oldPaths[:40])
	th := defaultThresholds(1, 1)
	base := protectedRulePolicy(t,
		[]engine.Check{protectedRuleCheck("protected", engine.ClassSensitive)},
		map[engine.ChangeClass][]string{engine.ClassSensitive: oldPaths}, th)
	next := protectedRulePolicy(t,
		[]engine.Check{protectedRuleCheck("protected", engine.ClassSensitive)},
		map[engine.ChangeClass][]string{engine.ClassSensitive: newPaths}, th)
	diff := Compare(base, next)
	c, ok := findChange(diff, "checks.protected.rule.protected_paths", EffectLoosening)
	if !ok {
		t.Fatalf("missing protected_paths loosening in %+v", diff.Changes)
	}
	if !c.Truncated || c.BeforeBytes <= MaxValueBytes || c.AfterBytes <= MaxValueBytes {
		t.Fatalf("long protected_paths record not truncated as expected: %+v", c)
	}
	if !strings.Contains(c.After, "path-entry-000") {
		t.Fatalf("protected_paths after lacks path data: %q", c.After)
	}
}

func TestS_195_1_PR2ReviewListEscaping(t *testing.T) {
	base := basePolicy()
	base.Thresholds = defaultThresholds(1, 1)
	base = validPolicy(t, base)
	next := clonePolicy(t, base)
	next.Release.Approvers = []string{"\u0430lice<b>&"}
	next.Release.Required = 1
	next = validPolicy(t, next)
	diff := Compare(base, next)
	c, ok := findChange(diff, "release.approvers", EffectLoosening)
	if !ok {
		t.Fatalf("missing release.approvers change in %+v", diff.Changes)
	}
	for _, want := range []string{`\u0430lice`, `\u003cb\u003e`, `\u0026`} {
		if !strings.Contains(c.After, want) {
			t.Fatalf("approvers after %q missing ASCII escape %q", c.After, want)
		}
	}
	// Class paths go through listStr in summaries as well.
	next2 := clonePolicy(t, base)
	next2.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassSensitive: {"\u0430uth<b>"},
	}
	next2 = validPolicy(t, next2)
	diff2 := Compare(base, next2)
	found := false
	for _, ch := range diff2.Changes {
		if strings.Contains(ch.Summary, `\u0430uth\u003cb\u003e`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("class_paths summary lacks escaped lookalike/list value: %+v", diff2.Changes)
	}
	for _, d := range []Diff{diff, diff2} {
		for _, ch := range d.Changes {
			for _, s := range []string{ch.Path, ch.Area, ch.Summary, ch.Before, ch.After} {
				for _, r := range s {
					if r < 0x20 || r == 0x7f || r > 0x7e {
						t.Fatalf("raw non-printable/non-ASCII char U+%04X in %+v", r, ch)
					}
				}
				if strings.ContainsAny(s, "<>&") {
					t.Fatalf("raw HTML metacharacter in %q", s)
				}
			}
		}
	}
	if got := listStr([]string{"\u0430lice<b>&"}); got != `["\u0430lice\u003cb\u003e\u0026"]` {
		t.Fatalf("listStr = %q", got)
	}
	if got := encodeScalarValue(reflect.ValueOf("\u0430<x>")); got != `"\u0430\u003cx\u003e"` {
		t.Fatalf("encodeScalarValue = %q", got)
	}
	if got := keyString(reflect.ValueOf("\u0430")); got != `"\u0430"` {
		t.Fatalf("keyString = %q", got)
	}
}
