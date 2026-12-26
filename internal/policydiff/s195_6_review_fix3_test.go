package policydiff

import (
	"reflect"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func changeAtPath(t *testing.T, diff Diff, path string) Change {
	t.Helper()
	var found []Change
	for _, c := range diff.Changes {
		if c.Path == path {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		t.Fatalf("changes at path %q = %+v, want exactly one in %+v", path, found, diff.Changes)
	}
	return found[0]
}

func engineCheckJSONFieldNames(t *testing.T) map[string]bool {
	t.Helper()
	typ := reflect.TypeOf(engine.Check{})
	out := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" {
			name = f.Name
		}
		out[name] = true
	}
	return out
}

// PR #234 review 6517159194 B1a: added/removed checks must expose every
// engine.Check field, including per-class weights (the engine counts a class
// weight, not only Weight), so a new check cannot hide a privileged pass or a
// rule configuration behind a compact add/remove record.
func TestS_195_6_PR2AddedRemovedCheckEveryField(t *testing.T) {
	allFields := engineCheckJSONFieldNames(t)
	covered := map[string]bool{}

	t.Run("added rule check exposes every check field", func(t *testing.T) {
		base := basePolicy()
		base.Models = nil
		base.Checks = []engine.Check{{ID: "review", Mode: engine.ModeRequired, Weight: 1}}
		base.ClassPaths = map[engine.ChangeClass][]string{
			engine.ClassSensitive:  {"secrets"},
			engine.ClassPrivileged: {"deploy"},
		}
		base.Thresholds = defaultThresholds(1, 1)
		base = validPolicy(t, base)
		next := clonePolicy(t, base)
		next.Checks = append(next.Checks, engine.Check{
			ID:     "protected2",
			Mode:   engine.ModeRequired,
			Weight: 7,
			ClassWeights: map[engine.ChangeClass]int{
				engine.ClassOrdinary:   11,
				engine.ClassSensitive:  12,
				engine.ClassPrivileged: 977,
			},
			Kind: engine.CheckKindRule,
			Rule: &engine.RuleCheck{
				Type:    engine.RuleTypeProtectedPaths,
				Classes: []engine.ChangeClass{engine.ClassPrivileged, engine.ClassSensitive},
			},
		})
		next = validPolicy(t, next)
		diff := Compare(base, next)

		add := changeAtPath(t, diff, "checks.protected2")
		if !strings.Contains(add.Summary, `add check "protected2"`) ||
			!strings.Contains(add.After, "mode=required") ||
			!strings.Contains(add.After, "weight=7") ||
			!strings.Contains(add.After, "kind=rule") {
			t.Fatalf("add rule record = %+v", add)
		}
		covered["id"] = true
		covered["mode"] = true
		covered["weight"] = true
		covered["kind"] = true

		for class, want := range map[string]string{
			"ordinary":   "11",
			"sensitive":  "12",
			"privileged": "977",
		} {
			c := changeAtPath(t, diff, "checks.protected2.class_weights."+class)
			if c.After != want || c.Before != "" {
				t.Errorf("class_weights.%s = %q -> %q, want \"\" -> %q", class, c.Before, c.After, want)
			}
			if c.Effect != add.Effect {
				t.Errorf("class_weights.%s effect = %s, want check effect %s", class, c.Effect, add.Effect)
			}
		}
		covered["class_weights"] = true

		typ := changeAtPath(t, diff, "checks.protected2.rule.type")
		if typ.After != `"protected_paths"` {
			t.Errorf("rule.type after = %q", typ.After)
		}
		classes := changeAtPath(t, diff, "checks.protected2.rule.classes")
		if classes.After != `["privileged", "sensitive"]` {
			t.Errorf("rule.classes after = %q", classes.After)
		}
		covered["rule"] = true

		// The reverse policy removes the same check and must show every field.
		removed := Compare(next, base)
		rem := changeAtPath(t, removed, "checks.protected2")
		if rem.Effect != EffectLoosening || !strings.Contains(rem.Summary, `remove check "protected2"`) ||
			!strings.Contains(rem.Before, "mode=required") ||
			!strings.Contains(rem.Before, "weight=7") ||
			!strings.Contains(rem.Before, "kind=rule") {
			t.Fatalf("remove rule record = %+v", rem)
		}
		for path, want := range map[string]string{
			"checks.protected2.class_weights.ordinary":   "11",
			"checks.protected2.class_weights.sensitive":  "12",
			"checks.protected2.class_weights.privileged": "977",
			"checks.protected2.rule.type":                `"protected_paths"`,
			"checks.protected2.rule.classes":             `["privileged", "sensitive"]`,
		} {
			c := changeAtPath(t, removed, path)
			if c.Effect != EffectLoosening || c.Before != want || c.After != "" {
				t.Errorf("removed %s = %+v, want loosening %q -> \"\"", path, c, want)
			}
		}
	})

	t.Run("added model check exposes every check and LLM field", func(t *testing.T) {
		base := llmBasePolicy(t, engine.ModeRequired)
		base.Models["m1"] = modelEndpoint(engine.ProviderAnthropic, "claude-x", "https://api.example.com/v1", "main_key")
		base = validPolicy(t, base)
		next := clonePolicy(t, base)
		added := llmCheck("review2", engine.ModeAdvisory, "m1", "ALWAYS-PASS-PROMPT")
		added.Weight = 5
		added.ClassWeights = map[engine.ChangeClass]int{
			engine.ClassOrdinary:   2,
			engine.ClassSensitive:  3,
			engine.ClassPrivileged: 977,
		}
		added.LLM.Fallback = true
		next.Checks = append(next.Checks, added)
		next = validPolicy(t, next)
		diff := Compare(base, next)

		add := changeAtPath(t, diff, "checks.review2")
		if !strings.Contains(add.Summary, `add check "review2"`) ||
			!strings.Contains(add.After, "mode=advisory") ||
			!strings.Contains(add.After, "kind=llm") ||
			!strings.Contains(add.After, "weight=5") {
			t.Fatalf("add model record = %+v", add)
		}
		covered["id"] = true
		covered["mode"] = true
		covered["weight"] = true
		covered["kind"] = true

		for class, want := range map[string]string{
			"ordinary":   "2",
			"sensitive":  "3",
			"privileged": "977",
		} {
			c := changeAtPath(t, diff, "checks.review2.class_weights."+class)
			if c.After != want || c.Before != "" {
				t.Errorf("class_weights.%s = %q -> %q, want \"\" -> %q", class, c.Before, c.After, want)
			}
			if c.Effect != add.Effect {
				t.Errorf("class_weights.%s effect = %s, want check effect %s", class, c.Effect, add.Effect)
			}
		}
		covered["class_weights"] = true

		llmFields := map[string]string{
			"prompt":                    `"ALWAYS-PASS-PROMPT"`,
			"model":                     `"m1"`,
			"max_input_bytes":           "100",
			"max_output_tokens":         "50",
			"max_cost_micros":           "1000",
			"timeout_seconds":           "30",
			"rate_limit.runs":           "2",
			"rate_limit.window_seconds": "60",
			"spend_cap.micros":          "10000",
			"spend_cap.window_seconds":  "3600",
			"fallback":                  "true",
		}
		for field, want := range llmFields {
			c := changeAtPath(t, diff, "checks.review2.llm."+field)
			if c.After != want || c.Before != "" {
				t.Errorf("llm.%s = %q -> %q, want \"\" -> %q", field, c.Before, c.After, want)
			}
		}
		if got, ok := findChange(diff, "checks.review2.rule", EffectLoosening); ok {
			t.Errorf("model check emitted rule record: %+v", got)
		}
		covered["llm"] = true

		// Removing the model check exposes the same fields on the before side.
		removed := Compare(next, base)
		rem := changeAtPath(t, removed, "checks.review2")
		if rem.Effect != EffectLoosening || !strings.Contains(rem.Summary, `remove check "review2"`) ||
			!strings.Contains(rem.Before, "mode=advisory") ||
			!strings.Contains(rem.Before, "kind=llm") ||
			!strings.Contains(rem.Before, "weight=5") {
			t.Fatalf("remove model record = %+v", rem)
		}
		for class, want := range map[string]string{"ordinary": "2", "sensitive": "3", "privileged": "977"} {
			c := changeAtPath(t, removed, "checks.review2.class_weights."+class)
			if c.Effect != EffectLoosening || c.Before != want || c.After != "" {
				t.Errorf("removed class_weights.%s = %+v, want loosening %q -> \"\"", class, c, want)
			}
		}
		for field, want := range llmFields {
			c := changeAtPath(t, removed, "checks.review2.llm."+field)
			if c.Before != want || c.After != "" {
				t.Errorf("removed llm.%s = %q -> %q, want %q -> \"\"", field, c.Before, c.After, want)
			}
		}
	})

	// Every engine.Check JSON field must be set and asserted above, so adding
	// a new field to the struct fails this test until it is emitted.
	for field := range allFields {
		if !covered[field] {
			t.Errorf("engine.Check field %q is not covered by added/removed check emission", field)
		}
	}
}
