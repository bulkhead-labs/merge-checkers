package policydiff

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

var updateWeb = flag.Bool("update-web", false, "rewrite web/src/testing/ruleChanges.json")

const webRuleChanges = "../../web/src/testing/ruleChanges.json"

// ruleChange is one change to the full rules and the records Compare gives for it.
type ruleChange struct {
	Name string `json:"name"`
	// Set has the new value of each top-level field that differs; null removes it.
	Set     map[string]any `json:"set"`
	Changes []Change       `json:"changes"`
}

// everyFieldPolicy sets every field of engine.Policy, each number to its own
// value, so a test can tell which ones a page shows. It isn't a valid policy.
func everyFieldPolicy() engine.Policy {
	p := engine.Policy{
		Checks: []engine.Check{
			{
				ID: "paths", Weight: 1011,
				ClassWeights: map[engine.ChangeClass]int{engine.ClassSensitive: 1012, engine.ClassPrivileged: 1013},
				Kind:         engine.CheckKindRule,
				Rule:         &engine.RuleCheck{Type: engine.RuleTypeProtectedPaths, Classes: []engine.ChangeClass{engine.ClassSensitive, engine.ClassPrivileged}},
			},
			{
				ID: "review", Mode: engine.ModeAdvisory, Weight: 1021, Kind: engine.CheckKindLLM,
				LLM: &engine.LLMCheck{
					Prompt: "Look for mistakes.", Model: "main",
					MaxInputBytes: 1022, MaxOutputTokens: 1023, MaxCostMicros: 1024, TimeoutSeconds: 1025,
					RateLimit: engine.RateLimit{Runs: 1026, WindowSeconds: 1027},
					SpendCap:  engine.SpendCap{Micros: 1028, WindowSeconds: 1029},
					Fallback:  true,
				},
			},
		},
		Thresholds: map[engine.ChangeClass]engine.Thresholds{
			engine.ClassOrdinary:   {Hold: 1031, Pass: 1032},
			engine.ClassSensitive:  {Hold: 1033, Pass: 1034},
			engine.ClassPrivileged: {Hold: 1035, Pass: 1036},
		},
		Release: engine.ReleaseRule{
			Required: 1041, Approvers: []string{"per_one", "per_two"}, AllowInitiators: true, AllowSyncedPasskeys: true,
			AAGUIDs: []string{"aa01", "aa02"}, RequestTTLSeconds: 1042, DeniesRequired: 1043,
		},
		ClassPaths: map[engine.ChangeClass][]string{
			engine.ClassSensitive: {"docs", "src/auth"}, engine.ClassPrivileged: {".github/workflows", "deploy"},
		},
		Repos: []string{"acme/app", "acme/shop"},
		Governance: &engine.Governance{
			Admins: []string{"per_one", "per_three"}, AdminQuorum: intPtr(1051), EnrollmentDelaySeconds: intPtr(1052),
			ChangeDelaySeconds: intPtr(1053), PersonAddRounds: intPtr(1054),
		},
		Models: map[string]engine.ModelEndpoint{},
	}
	for i, ref := range []string{"main", "spare"} {
		n := 1060 + 10*i
		p.Models[ref] = engine.ModelEndpoint{
			Provider: "provider-" + ref, Model: "model-" + ref, BaseURL: "https://" + ref + ".example.com/v1", KeyName: "key-" + ref,
			Price:  engine.TokenPrice{InputMicrosPerMTok: int64(n + 1), OutputMicrosPerMTok: int64(n + 2)},
			Limits: engine.ModelLimits{ContextTokens: int64(n + 3), MaxOutputTokens: int64(n + 4)},
			Capability: engine.CapabilityProfile{
				V: n + 5, StructuredOutputTier: n + 6,
				ReasoningOutput: engine.ReasoningOutput{ThinkTags: true, ReasoningContent: true},
				Refusals:        "error",
			},
		}
	}
	return p
}

func toDoc(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	doc := map[string]any{}
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// otherValues are the values a field is changed to.
func otherValues(t *testing.T, path string, value any) []any {
	switch v := value.(type) {
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			t.Fatal(err)
		}
		return []any{n + 5000}
	case bool:
		return []any{!v}
	case string:
		if v == "required" || v == "advisory" {
			return []any{map[string]string{"required": "advisory", "advisory": "required"}[v]}
		}
		return []any{v + "-new"}
	case []any:
		added := append(append([]any{}, v...), "added-item")
		return []any{added, v[1:], []any{v[1], v[0]}}
	}
	t.Fatalf("%s: no other value for %T", path, value)
	return nil
}

// ruleChanges changes each field of the full rules in turn, and adds and removes
// each entry. It also returns the templates of the fields it changed.
func ruleChanges(t *testing.T) (map[string]any, []ruleChange, map[string]bool) {
	base := everyFieldPolicy()
	var cases []ruleChange
	templates := map[string]bool{}
	doc := toDoc(t, base)

	// record stores the change that doc now holds.
	record := func(name, template string) {
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		var next engine.Policy
		if err := json.Unmarshal(raw, &next); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// As the server sends it: with the zero values that Go writes.
		before, after := toDoc(t, base), toDoc(t, next)
		set := map[string]any{}
		for key := range before {
			if !reflect.DeepEqual(before[key], after[key]) {
				set[key] = after[key]
			}
		}
		if len(set) == 0 && strings.HasPrefix(name, "remove ") {
			return // It had the zero value, which is what leaving it out means.
		}
		if len(set) == 0 {
			t.Fatalf("%s changes nothing", name)
		}
		templates[template] = true
		cases = append(cases, ruleChange{Name: name, Set: set, Changes: Compare(base, next).Changes})
	}

	var walk func(value any, path, template string, set func(any))
	walk = func(value any, path, template string, set func(any)) {
		switch v := value.(type) {
		case nil: // An empty list or map; the other check has it filled.
		case map[string]any:
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			isMap := template == "models" || template == "thresholds" || template == "class_paths" || strings.HasSuffix(template, ".class_weights")
			for _, key := range keys {
				inner := joinTpl(template, key)
				if isMap {
					inner = template + ".*"
				}
				old := v[key]
				walk(old, joinPath(path, key), inner, func(next any) { v[key] = next })
				delete(v, key)
				record("remove "+joinPath(path, key), inner)
				v[key] = old
			}
			if template == "models" {
				v["added"] = v[keys[0]]
				record("add "+path+".added", template+".*")
				delete(v, "added")
			}
		case []any:
			if _, entries := v[0].(map[string]any); !entries {
				for i, next := range otherValues(t, path, value) {
					set(next)
					record(fmt.Sprintf("change %s %d", path, i+1), template)
				}
				set(value)
				return
			}
			for i, item := range v {
				walk(item, fmt.Sprintf("%s.%d", path, i), template+".*", func(next any) { v[i] = next })
			}
			set(v[1:])
			record("remove "+path+".0", template+".*")
			set([]any{v[1], v[0]})
			record("reorder "+path, template+".*")
			for i, item := range v {
				added := map[string]any{}
				for key, field := range item.(map[string]any) {
					added[key] = field
				}
				added["id"] = "added"
				set(append(append([]any{}, v...), added))
				record(fmt.Sprintf("add %s like %d", path, i), template+".*")
			}
			set(value)
		default:
			set(otherValues(t, path, value)[0])
			record("change "+path, template)
			set(value)
		}
	}
	walk(doc, "", "", func(any) {})
	return toDoc(t, base), cases, templates
}

// TestS_367_2_WebRuleChanges writes the changes that the web test of the approval
// page shows (web/src/s367_leaves.test.tsx), with Compare's real records. A new
// policy field fails here until it is in everyFieldPolicy, and then the web test
// fails if the page would leave it out.
func TestS_367_2_WebRuleChanges(t *testing.T) {
	base, cases, templates := ruleChanges(t)
	for _, want := range policyTemplates() {
		if !templates[want] && !templates[want+".*"] {
			t.Errorf("no change of %q: set it in everyFieldPolicy", want)
		}
	}
	var out bytes.Buffer
	line := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	fmt.Fprintf(&out, "{\n\"base\": %s,\n\"cases\": [\n", line(base))
	for i, one := range cases {
		end := ","
		if i == len(cases)-1 {
			end = ""
		}
		fmt.Fprintf(&out, "%s%s\n", line(one), end)
	}
	out.WriteString("]\n}\n")
	if *updateWeb {
		if err := os.WriteFile(webRuleChanges, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	have, err := os.ReadFile(webRuleChanges)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(have, out.Bytes()) {
		t.Errorf("%s is out of date. Run: go test ./internal/policydiff -run TestS_367_2 -update-web", webRuleChanges)
	}
}
