package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/policydiff"
)

func s195PolicyForEscaping(t *testing.T, prompt string) engine.Policy {
	t.Helper()
	p := engine.DefaultPolicy([]engine.Check{
		{
			ID: "review", Mode: engine.ModeRequired, Weight: 1, Kind: engine.CheckKindLLM,
			LLM: &engine.LLMCheck{
				Prompt: prompt, Model: "m1", MaxInputBytes: 4096, MaxOutputTokens: 512,
				MaxCostMicros: 5000, TimeoutSeconds: 30,
				RateLimit: engine.RateLimit{Runs: 2, WindowSeconds: 60},
				SpendCap:  engine.SpendCap{Micros: 100000, WindowSeconds: 3600},
			},
		},
	})
	p.Release.Approvers = []string{"per_" + strings.Repeat("a", 32)}
	p.Thresholds[engine.ClassOrdinary] = engine.Thresholds{Hold: 1, Pass: 1}
	p.Thresholds[engine.ClassSensitive] = engine.Thresholds{Hold: 1, Pass: 1}
	p.Thresholds[engine.ClassPrivileged] = engine.Thresholds{Hold: 1, Pass: 1}
	p.Models = map[string]engine.ModelEndpoint{
		"m1": {
			Provider: engine.ProviderOpenAICompatible, Model: "gpt-x",
			BaseURL: "https://api.example.com/v1", KeyName: "main_key",
			Price:  engine.TokenPrice{InputMicrosPerMTok: 1, OutputMicrosPerMTok: 1},
			Limits: engine.ModelLimits{ContextTokens: 1000, MaxOutputTokens: 8192},
			Capability: engine.CapabilityProfile{
				V: 1, StructuredOutputTier: 1, Refusals: "error",
			},
		},
	}
	if err := engine.ValidatePolicy(p); err != nil {
		t.Fatalf("policy invalid: %v", err)
	}
	return p
}

func TestS_195_4_PolicyDiffCapsuleOrderLimitsAndEscaping(t *testing.T) {
	t.Run("capsule limits preserve risk order and count every dropped record", func(t *testing.T) {
		// Risk order from Compare: loosening+egress, loosening, other egress,
		// tightening, neutral. Build 250 ordered records: 5 loosening, 5
		// tightening, 240 neutral. The 200-record cap must keep both riskier
		// groups and drop only neutral records.
		var changes []policydiff.Change
		add := func(effect policydiff.Effect, n int, pathPrefix string) {
			for i := 0; i < n; i++ {
				changes = append(changes, policydiff.Change{
					Path: pathPrefix + string(rune('a'+i%26)), Area: "checks",
					Summary: "summary", Before: "old", After: "new",
					BeforeBytes: 3, AfterBytes: 3, Effect: effect, Egress: false,
				})
			}
		}
		add(policydiff.EffectLoosening, 5, "loosen-")
		add(policydiff.EffectTightening, 5, "tighten-")
		add(policydiff.EffectNeutral, 240, "neutral-")
		got, omitted := policyDiffCapsule(policydiff.Diff{Changes: changes})
		if len(got) != MaxPolicyDiffChanges {
			t.Fatalf("kept %d changes, want %d", len(got), MaxPolicyDiffChanges)
		}
		if omitted != (apigen.PolicyDiffOmitted{Neutral: 50}) {
			t.Fatalf("omitted = %+v, want neutral 50", omitted)
		}
		for i, c := range got {
			if i < 5 && c.Effect != apigen.Loosening {
				t.Errorf("change %d effect = %s, want loosening first", i, c.Effect)
			}
			if i >= 5 && i < 10 && c.Effect != apigen.Tightening {
				t.Errorf("change %d effect = %s, want tightening next", i, c.Effect)
			}
			if i >= 10 && c.Effect != apigen.Neutral {
				t.Errorf("change %d effect = %s, want neutral last", i, c.Effect)
			}
		}
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) > MaxPolicyDiffBytes {
			t.Fatalf("encoded changes = %d bytes, want <= %d", len(raw), MaxPolicyDiffBytes)
		}
	})

	t.Run("all loosening over the cap counts omitted loosening", func(t *testing.T) {
		changes := make([]policydiff.Change, 205)
		for i := range changes {
			changes[i] = policydiff.Change{
				Path: "checks.c", Area: "checks", Summary: "s", Before: "a", After: "b",
				BeforeBytes: 1, AfterBytes: 1, Effect: policydiff.EffectLoosening,
			}
		}
		got, omitted := policyDiffCapsule(policydiff.Diff{Changes: changes})
		if len(got) != 200 || omitted.Loosening != 5 || omitted.Tightening != 0 || omitted.Neutral != 0 {
			t.Fatalf("kept=%d omitted=%+v, want 200 kept and 5 omitted loosening", len(got), omitted)
		}
	})

	t.Run("64 KiB encoded bound drops the tail and counts it", func(t *testing.T) {
		big := strings.Repeat("x", 1000)
		changes := make([]policydiff.Change, 80)
		for i := range changes {
			effect := policydiff.EffectTightening
			if i < 2 {
				effect = policydiff.EffectLoosening
			} else if i >= 40 {
				effect = policydiff.EffectNeutral
			}
			changes[i] = policydiff.Change{
				Path: "checks.c", Area: "checks", Summary: "s",
				Before: big, After: big, BeforeBytes: len(big), AfterBytes: len(big),
				Effect: effect,
			}
		}
		got, omitted := policyDiffCapsule(policydiff.Diff{Changes: changes})
		if len(got) == 0 || len(got) == len(changes) {
			t.Fatalf("kept %d of %d changes, want a strict non-empty prefix", len(got), len(changes))
		}
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) > MaxPolicyDiffBytes {
			t.Fatalf("encoded changes = %d bytes, want <= %d", len(raw), MaxPolicyDiffBytes)
		}
		// The first two loosening records and first tightening records are
		// kept; the dropped tail is counted by effect.
		if got[0].Effect != apigen.Loosening || got[1].Effect != apigen.Loosening {
			t.Fatalf("loosening changes dropped before lower-risk records: %+v", got[:2])
		}
		if omitted.Loosening+omitted.Tightening+omitted.Neutral != len(changes)-len(got) {
			t.Fatalf("omitted %+v does not sum to %d dropped", omitted, len(changes)-len(got))
		}
		if omitted.Loosening != 0 {
			t.Errorf("omitted loosening = %d, want 0", omitted.Loosening)
		}
		// Adding one more record from the tail must not fit: the prefix is
		// maximal under the encoded bound.
		next, err := json.Marshal(append(append([]apigen.PolicyDiffChange(nil), got...), policyDiffChange(changes[len(got)])))
		if err != nil {
			t.Fatal(err)
		}
		if len(next) <= MaxPolicyDiffBytes {
			t.Fatalf("prefix + 1 = %d bytes fits in %d; prefix was not maximal", len(next), MaxPolicyDiffBytes)
		}
	})

	t.Run("hostile values are ASCII-escaped through Compare", func(t *testing.T) {
		base := s195PolicyForEscaping(t, "Review carefully.")
		// Lookalike Cyrillic 'а' (U+0430), direction control (U+202E) and HTML
		// metacharacters must all become visible ASCII escapes.
		next := s195PolicyForEscaping(t, "Review \u0430\u0430 <script>&\u202e")
		diff := policydiff.Compare(base, next)
		got, omitted := policyDiffCapsule(diff)
		if len(got) == 0 {
			t.Fatal("no changes for prompt edit")
		}
		if omitted != (apigen.PolicyDiffOmitted{}) {
			t.Fatalf("unexpected omitted %+v", omitted)
		}
		var prompt apigen.PolicyDiffChange
		for _, c := range got {
			if c.Path == "checks.review.llm.prompt" {
				prompt = c
			}
			for _, s := range []string{c.Path, c.Area, c.Summary, c.Before, c.After} {
				for _, r := range s {
					if r < 0x20 || r == 0x7f || r > 0x7e {
						t.Fatalf("raw non-printable/non-ASCII char U+%04X in %+v", r, c)
					}
				}
				if strings.Contains(s, "<") || strings.Contains(s, ">") || strings.Contains(s, "&") {
					t.Fatalf("raw HTML metacharacter in %q", s)
				}
			}
		}
		if !strings.Contains(prompt.After, `\u003cscript\u003e\u0026`) ||
			!strings.Contains(prompt.After, `\u202e`) ||
			!strings.Contains(prompt.After, `\u0430\u0430`) {
			t.Fatalf("prompt after not ASCII-escaped: %q", prompt.After)
		}
	})

	t.Run("Compare output is risk ordered", func(t *testing.T) {
		base := s195PolicyForEscaping(t, "Review.")
		base.Checks = append(base.Checks, engine.Check{ID: "gate", Mode: engine.ModeRequired, Weight: 1})
		base.Thresholds[engine.ClassOrdinary] = engine.Thresholds{Hold: 1, Pass: 2}
		base.Thresholds[engine.ClassSensitive] = engine.Thresholds{Hold: 1, Pass: 2}
		base.Thresholds[engine.ClassPrivileged] = engine.Thresholds{Hold: 1, Pass: 2}
		base.Repos = []string{"acme/app"}
		if err := engine.ValidatePolicy(base); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(base)
		if err != nil {
			t.Fatal(err)
		}
		var next engine.Policy
		if err := json.Unmarshal(raw, &next); err != nil {
			t.Fatal(err)
		}
		next.Checks = []engine.Check{next.Checks[0]}
		next.Checks[0].LLM.Model = "m2"
		next.Checks[0].LLM.TimeoutSeconds = 45
		m2 := next.Models["m1"]
		m2.BaseURL = "https://api.other.example/v1"
		m2.KeyName = "other_key"
		next.Models["m2"] = m2
		next.Thresholds[engine.ClassOrdinary] = engine.Thresholds{Hold: 1, Pass: 1}
		next.Thresholds[engine.ClassSensitive] = engine.Thresholds{Hold: 1, Pass: 1}
		next.Thresholds[engine.ClassPrivileged] = engine.Thresholds{Hold: 1, Pass: 1}
		next.Release.AllowInitiators = true
		next.Repos = []string{"acme/app", "acme/other"}
		if err := engine.ValidatePolicy(next); err != nil {
			t.Fatal(err)
		}
		// Guard against the shared-thresholds aliasing bug: next must be an
		// independent copy, so changing next leaves base intact.
		if base.Thresholds[engine.ClassOrdinary].Pass != 2 {
			t.Fatalf("base thresholds mutated: %+v", base.Thresholds)
		}
		diff := policydiff.Compare(base, next)
		if diff.Effect != policydiff.EffectLoosening {
			t.Fatalf("effect = %s, want loosening", diff.Effect)
		}
		got, _ := policyDiffCapsule(diff)
		if len(got) != len(diff.Changes) {
			t.Fatalf("capsule dropped changes from a small diff")
		}
		rank := func(e apigen.PolicyEffect, egress bool) int {
			switch {
			case e == apigen.Loosening && egress:
				return 0
			case e == apigen.Loosening:
				return 1
			case egress:
				return 2
			case e == apigen.Tightening:
				return 3
			default:
				return 4
			}
		}
		last := -1
		seen := map[int]bool{}
		for _, c := range got {
			r := rank(c.Effect, c.Egress)
			if r < last {
				t.Fatalf("changes not risk ordered: %+v", got)
			}
			seen[r] = true
			last = r
		}
		for _, want := range []int{0, 1, 3, 4} {
			if !seen[want] {
				t.Errorf("ordering test missing rank %d in %+v", want, got)
			}
		}
	})
}
