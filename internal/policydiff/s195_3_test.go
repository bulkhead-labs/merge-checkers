package policydiff

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

type plannedRuleCheck struct {
	Type          string               `json:"type"`
	Classes       []engine.ChangeClass `json:"classes"`
	AgentAccounts []int64              `json:"agent_accounts,omitempty"`
}

type plannedCheck struct {
	ID           string                     `json:"id"`
	Mode         engine.CheckMode           `json:"mode"`
	Weight       int                        `json:"weight"`
	ClassWeights map[engine.ChangeClass]int `json:"class_weights"`
	Kind         engine.CheckKind           `json:"kind,omitempty"`
	Rule         *plannedRuleCheck          `json:"rule,omitempty"`
	LLM          *engine.LLMCheck           `json:"llm,omitempty"`
}

func TestS_195_3_EveryPolicyFieldHasARule(t *testing.T) {
	templates := policyTemplates()
	known := knownTemplateSet()
	registered := registeredTemplateSet()
	for _, tpl := range templates {
		if !registered[tpl] {
			t.Errorf("engine.Policy field template %q has no policydiff rule", tpl)
		}
	}
	tplSet := map[string]bool{}
	for _, tpl := range templates {
		tplSet[tpl] = true
	}
	for tpl := range known {
		if !tplSet[tpl] {
			t.Errorf("policydiff rule %q does not match any engine.Policy field", tpl)
		}
	}
	if len(templates) < 40 {
		t.Fatalf("policyTemplates returned only %d templates; reflection walker is incomplete", len(templates))
	}

	// The forward H4 rule templates must match the planned engine Check shape
	// exactly, so #197 PR1/#197 PR4 fields are already registered.
	planned := templatesForType(reflect.TypeOf(plannedCheck{}), "checks.*")
	plannedSet := map[string]bool{}
	for _, tpl := range planned {
		plannedSet[tpl] = true
	}
	for tpl := range forwardRuleTemplates() {
		if !plannedSet[tpl] {
			t.Errorf("forward rule template %q does not match the planned Check/RuleCheck shape", tpl)
		}
	}
	engineCheck := map[string]bool{}
	for _, tpl := range templatesForType(reflect.TypeOf(engine.Check{}), "checks.*") {
		engineCheck[tpl] = true
	}
	for tpl := range plannedSet {
		if !engineCheck[tpl] && !forwardRuleTemplates()[tpl] {
			t.Errorf("planned Check template %q is neither an engine.Check field nor a registered forward rule template", tpl)
		}
	}
	for tpl := range engineCheck {
		if !plannedSet[tpl] {
			t.Errorf("engine.Check template %q is missing from the planned Check shape", tpl)
		}
	}
}

func TestS_195_3_UnknownFieldChangeIsLoosening(t *testing.T) {
	base := basePolicy()
	base.Thresholds = defaultThresholds(1, 1)
	base = validPolicy(t, base)
	next := clonePolicy(t, base)
	next.Release.AllowInitiators = true

	known := knownTemplateSet()
	if changes := compareUnknownFieldsWith(base, next, known); len(changes) != 0 {
		t.Fatalf("known field produced unknown-field changes: %+v", changes)
	}
	delete(known, "release.allow_initiators")
	changes := compareUnknownFieldsWith(base, next, known)
	if len(changes) == 0 {
		t.Fatal("unknown field difference produced no change")
	}
	for _, c := range changes {
		if c.Effect != EffectLoosening || c.Area != "unknown" {
			t.Fatalf("unknown field change = %+v, want loosening in unknown area", c)
		}
	}
	// An unexplained difference with an invalid effect also fails closed in
	// finalization.
	d := finalize([]Change{{Path: "x", Area: "unknown", Effect: Effect("weird")}})
	if d.Effect != EffectLoosening || d.Changes[0].Effect != EffectLoosening {
		t.Fatalf("invalid effect was not treated as loosening: %+v", d)
	}
}

func TestS_195_3_PackagePurity(t *testing.T) {
	allowed := map[string]bool{
		"errors":       true,
		"fmt":          true,
		"reflect":      true,
		"slices":       true,
		"sort":         true,
		"strconv":      true,
		"strings":      true,
		"unicode/utf8": true,
		"github.com/bulkhead-labs/merge-checkers/internal/engine": true,
	}
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatalf("parse package: %v", err)
	}
	pkg, ok := pkgs["policydiff"]
	if !ok {
		t.Fatal("package policydiff not found")
	}
	parsed := 0
	for filename, file := range pkg.Files {
		if strings.HasSuffix(filename, "_test.go") {
			continue
		}
		parsed++
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Errorf("%s: bad import path %s", filename, imp.Path.Value)
				continue
			}
			if !allowed[path] {
				t.Errorf("%s: forbidden import %q", filename, path)
			}
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name.Name == "init" {
					t.Errorf("%s: init function is forbidden", filename)
				}
			case *ast.GenDecl:
				if d.Tok == token.VAR {
					t.Errorf("%s: package-level var is forbidden (keep the package stateless)", filename)
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if _, isGo := n.(*ast.GoStmt); isGo {
				t.Errorf("%s: go statement is forbidden", filename)
			}
			return true
		})
	}
	if parsed == 0 {
		t.Fatal("no source files parsed")
	}
}

func TestS_195_3_DeterministicOutput(t *testing.T) {
	base := basePolicy()
	base.Checks = []engine.Check{
		llmCheck("review", engine.ModeRequired, "m1", "Review."),
		{ID: "lint", Mode: engine.ModeRequired, Weight: 1},
	}
	base.Models = map[string]engine.ModelEndpoint{
		"m1": modelEndpoint(engine.ProviderOpenAICompatible, "gpt-x", "https://api.example.com/v1", "main_key"),
		"m2": modelEndpoint(engine.ProviderAnthropic, "claude-x", "https://api.other.example/v1", "other_key"),
	}
	base.Thresholds = defaultThresholds(1, 2)
	base.Governance = &engine.Governance{
		Admins: []string{"per_" + "0123456789abcdef0123456789abcdef"}, AdminQuorum: intPtr(1),
		EnrollmentDelaySeconds: intPtr(3600), ChangeDelaySeconds: intPtr(3600),
	}
	base.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassSensitive:  {"auth", "payments"},
		engine.ClassPrivileged: {"deploy"},
	}
	base.Release.AAGUIDs = []string{"01234567-89ab-cdef-0123-456789abcdef"}
	base = validPolicy(t, base)

	next := clonePolicy(t, base)
	next.Checks[0].LLM.Prompt = "Review carefully."
	next.Checks[0].LLM.Model = "m2"
	next.Checks[1].Weight = 2
	next.Thresholds = defaultThresholds(1, 2)
	next.Release.AllowInitiators = true
	next.Release.RequestTTLSeconds = 7200
	next.Repos = []string{"acme/app", "acme/other"}
	next.Governance.ChangeDelaySeconds = intPtr(0)
	next.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassSensitive:  {"payments"},
		engine.ClassPrivileged: {"deploy", "auth"},
	}
	next = validPolicy(t, next)

	first := Compare(base, next)
	full, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		again := Compare(base, next)
		raw, err := json.Marshal(again)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != string(full) {
			t.Fatalf("run %d differs:\n%s\nwant\n%s", i, raw, full)
		}
	}

	// Map insertion order must not matter.
	base2 := clonePolicy(t, base)
	base2.Models = map[string]engine.ModelEndpoint{}
	base2.Models["m2"] = base.Models["m2"]
	base2.Models["m1"] = base.Models["m1"]
	next2 := clonePolicy(t, next)
	next2.Models = map[string]engine.ModelEndpoint{}
	next2.Models["m2"] = next.Models["m2"]
	next2.Models["m1"] = next.Models["m1"]
	if got := Compare(base2, next2); !equalDiff(first, got) {
		t.Fatalf("map insertion order changed the diff:\n%+v\nwant\n%+v", got, first)
	}

	// Compare(base, base) has no records.
	self := Compare(base, clonePolicy(t, base))
	if self.Effect != EffectNeutral || self.Egress || len(self.Changes) != 0 {
		t.Fatalf("self diff = %+v, want neutral empty", self)
	}
	if first.Version != Version || len(first.Changes) == 0 {
		t.Fatalf("unexpected diff header: %+v", first)
	}
}

func TestS_195_3_256CheckPolicyStaysFast(t *testing.T) {
	checks := make([]engine.Check, 0, 256)
	for i := 0; i < 256; i++ {
		checks = append(checks, engine.Check{
			ID:     fmt.Sprintf("c%03d", i),
			Mode:   engine.ModeRequired,
			Weight: 1 + (i*37)%1000,
		})
	}
	total := 0
	for _, c := range checks {
		total += c.Weight
	}
	p := basePolicy()
	p.Checks = checks
	p.Models = nil
	p.Thresholds = defaultThresholds(1, total-1)
	p = validPolicy(t, p)
	next := clonePolicy(t, p)
	nextTotal := 0
	for i := range next.Checks {
		next.Checks[i].Weight = 1 + (i*53+7)%1000
		nextTotal += next.Checks[i].Weight
	}
	next.Thresholds = defaultThresholds(2, nextTotal-100)
	next = validPolicy(t, next)

	start := time.Now()
	var last Diff
	for i := 0; i < 20; i++ {
		last = Compare(p, next)
	}
	elapsed := time.Since(start)
	if len(last.Changes) == 0 {
		t.Fatal("256-check diff has no changes")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("20 x 256-check Compare took %v; want O(n log n) fast", elapsed)
	}
}

func TestS_195_1_GoldenDiff(t *testing.T) {
	base := basePolicy()
	base.Checks = []engine.Check{
		llmCheck("review", engine.ModeRequired, "m1", "Review."),
		{ID: "lint", Mode: engine.ModeRequired, Weight: 1},
	}
	base.Models = map[string]engine.ModelEndpoint{
		"m1": modelEndpoint(engine.ProviderOpenAICompatible, "gpt-x", "https://api.example.com/v1", "main_key"),
	}
	base.Thresholds = defaultThresholds(1, 2)
	base.Governance = &engine.Governance{
		EnrollmentDelaySeconds: intPtr(3600),
		ChangeDelaySeconds:     intPtr(3600),
	}
	base.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassSensitive: {"auth"},
	}
	base = validPolicy(t, base)

	next := clonePolicy(t, base)
	next.Checks[0].LLM.Prompt = "Review carefully."
	next.Models["m2"] = modelEndpoint(engine.ProviderAnthropic, "claude-x", "https://api.other.example/v1", "other_key")
	next.Checks[1].Weight = 2
	next.Checks[1].Mode = engine.ModeAdvisory
	next.Thresholds = defaultThresholds(1, 1)
	next.Checks[0].LLM.Model = "m2"
	next.Release.AllowInitiators = true
	next.Release.RequestTTLSeconds = 7200
	next.Repos = []string{"acme/app", "acme/other"}
	next.Governance.ChangeDelaySeconds = intPtr(0)
	next.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {"auth"},
	}
	next = validPolicy(t, next)

	diff := Compare(base, next)
	raw, err := json.MarshalIndent(diff, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	path := filepath.Join("testdata", "golden_diff.json")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden diff: %v (run UPDATE_GOLDEN=1 go test -run TestS_195_1_GoldenDiff to create)", err)
	}
	if string(raw) != string(want) {
		t.Fatalf("golden diff mismatch:\n--- got ---\n%s\n--- want ---\n%s", raw, want)
	}
	// Golden ordering must follow the risk ordering rule.
	ranks := make([]int, 0, len(diff.Changes))
	for _, c := range diff.Changes {
		ranks = append(ranks, changeRank(c))
	}
	if !slices.IsSorted(ranks) {
		t.Fatalf("changes are not ordered by rank: %v", ranks)
	}
}

func TestS_195_3_BoundedPlainValues(t *testing.T) {
	base := llmBasePolicy(t, engine.ModeRequired)
	next := clonePolicy(t, base)
	next.Checks[0].LLM.Prompt = strings.Repeat("x", 4096) + "\n\t<script>&\u202e"
	next = validPolicy(t, next)
	diff := Compare(base, next)
	var prompt Change
	found := false
	for _, c := range diff.Changes {
		if c.Path == "checks.review.llm.prompt" {
			prompt, found = c, true
		}
	}
	if !found {
		t.Fatalf("prompt change not found in %+v", diff.Changes)
	}
	for _, s := range []string{prompt.Path, prompt.Summary, prompt.Before, prompt.After} {
		if len(s) > MaxValueBytes {
			t.Fatalf("record field exceeds bound: %d > %d", len(s), MaxValueBytes)
		}
	}
	if len(prompt.After) > MaxValueBytes || !strings.Contains(prompt.After, "truncated") {
		t.Fatalf("long prompt after value not bounded/truncated: len=%d %q", len(prompt.After), prompt.After)
	}
	for _, s := range []string{prompt.Path, prompt.Summary, prompt.Before, prompt.After} {
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("raw control character in record field: %q", s)
			}
		}
	}

	// Finalization bounds every field even if a future rule passes long or
	// hostile strings directly.
	huge := finalize([]Change{{
		Path: strings.Repeat("p", 2000), Summary: strings.Repeat("s", 2000),
		Before: strings.Repeat("b", 5000), After: "\x00<>\n&", Effect: EffectNeutral,
	}})
	c := huge.Changes[0]
	if len(c.Path) > MaxPathBytes || len(c.Summary) > MaxSummaryBytes ||
		len(c.Before) > MaxValueBytes || len(c.After) > MaxValueBytes {
		t.Fatalf("finalize did not bound fields: %+v", c)
	}
	for _, s := range []string{c.Path, c.Summary, c.Before, c.After} {
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("raw control character after finalize: %q", s)
			}
		}
	}
}
