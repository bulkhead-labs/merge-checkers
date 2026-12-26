package policydiff

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

type diffCase struct {
	name       string
	base, next engine.Policy
	wantEffect Effect
	wantEgress bool
	wantPath   string
	wantChange Effect
}

func checkDiffCases(t *testing.T, cases []diffCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := validPolicy(t, clonePolicy(t, tc.base))
			next := validPolicy(t, clonePolicy(t, tc.next))
			baseCopy, nextCopy := clonePolicy(t, base), clonePolicy(t, next)
			diff := Compare(base, next)
			if diff.Effect != tc.wantEffect {
				t.Fatalf("Effect = %s, want %s; changes=%+v", diff.Effect, tc.wantEffect, diff.Changes)
			}
			if diff.Egress != tc.wantEgress {
				t.Fatalf("Egress = %v, want %v; changes=%+v", diff.Egress, tc.wantEgress, diff.Changes)
			}
			if diff.Version != Version {
				t.Fatalf("Version = %d, want %d", diff.Version, Version)
			}
			if diff.Counts.Loosening+diff.Counts.Tightening+diff.Counts.Neutral != len(diff.Changes) {
				t.Fatalf("counts %+v do not sum to %d", diff.Counts, len(diff.Changes))
			}
			if tc.wantPath != "" {
				if _, ok := findChange(diff, tc.wantPath, tc.wantChange); !ok {
					t.Fatalf("missing change path=%s effect=%s in %+v", tc.wantPath, tc.wantChange, diff.Changes)
				}
			}
			// Inputs must not be mutated and output must be deterministic.
			if !equalPolicy(t, base, baseCopy) || !equalPolicy(t, next, nextCopy) {
				t.Fatal("Compare mutated its inputs")
			}
			if again := Compare(base, next); !equalDiff(diff, again) {
				t.Fatal("Compare is not deterministic")
			}
		})
	}
}

func TestS_195_1_IdenticalAndCheckChanges(t *testing.T) {
	base := basePolicy()
	base.Models = map[string]engine.ModelEndpoint{
		"m1": modelEndpoint(engine.ProviderOpenAICompatible, "gpt-x", "https://api.example.com/v1", "main_key"),
	}
	base.Checks = []engine.Check{
		llmCheck("review", engine.ModeRequired, "m1", "Review."),
		{ID: "lint", Mode: engine.ModeAdvisory, Weight: 1},
	}
	base.Thresholds = defaultThresholds(1, 1)
	base = validPolicy(t, base)

	t.Run("identical neutral", func(t *testing.T) {
		d := Compare(base, clonePolicy(t, base))
		if d.Effect != EffectNeutral || len(d.Changes) != 0 || d.Egress {
			t.Fatalf("identical diff = %+v, want neutral with no changes", d)
		}
	})

	var cases []diffCase

	// Removed check (advisory) is loosening.
	p := clonePolicy(t, base)
	p.Checks = p.Checks[:1]
	p.Thresholds = defaultThresholds(1, 1)
	cases = append(cases, diffCase{"remove advisory check", base, p, EffectLoosening, false, "checks.lint", EffectLoosening})

	// Added advisory check is tightening.
	p = clonePolicy(t, base)
	p.Checks = append(p.Checks, engine.Check{ID: "typecheck", Mode: engine.ModeAdvisory, Weight: 1})
	cases = append(cases, diffCase{"add advisory check", base, p, EffectTightening, false, "checks.typecheck", EffectTightening})

	// Adding a required check without raising pass loosens: the new check's
	// weight can reach pass by itself.
	p = clonePolicy(t, base)
	p.Checks = []engine.Check{
		{ID: "review", Mode: engine.ModeRequired, Weight: 1},
		{ID: "lint", Mode: engine.ModeRequired, Weight: 1},
	}
	p.Models = nil
	p.Thresholds = defaultThresholds(1, 1)
	cases = append(cases, diffCase{"add required check without raising pass", baseNoLLM(), p, EffectLoosening, false, "checks.lint", EffectLoosening})

	// Adding a required check and raising pass/hold keeps old approvals from
	// being enough: tightening.
	p = clonePolicy(t, base)
	p.Checks = []engine.Check{
		{ID: "review", Mode: engine.ModeRequired, Weight: 1},
		{ID: "lint", Mode: engine.ModeRequired, Weight: 1},
	}
	p.Models = nil
	p.Thresholds = defaultThresholds(1, 2)
	cases = append(cases, diffCase{"add required check with raised pass", baseNoLLM(), p, EffectTightening, false, "checks.lint", EffectTightening})

	// Reordering checks is neutral.
	reordered := clonePolicy(t, base)
	reordered.Checks[0], reordered.Checks[1] = reordered.Checks[1], reordered.Checks[0]
	cases = append(cases, diffCase{"reorder checks", base, reordered, EffectNeutral, false, "checks", EffectNeutral})

	// Kind change on a required check is loosening.
	ruleBase := baseNoLLM()
	kindNext := clonePolicy(t, ruleBase)
	kindNext.Checks = []engine.Check{llmCheck("review", engine.ModeRequired, "m1", "Review.")}
	kindNext.Models = map[string]engine.ModelEndpoint{
		"m1": modelEndpoint(engine.ProviderOpenAICompatible, "gpt-x", "https://api.example.com/v1", "main_key"),
	}
	kindNext.Thresholds = defaultThresholds(1, 1)
	cases = append(cases, diffCase{"kind rule to llm", ruleBase, kindNext, EffectLoosening, true, "checks.review.kind", EffectLoosening})

	// "" and "rule" are the same kind: neutral bytes-only change.
	aliasNext := clonePolicy(t, ruleBase)
	aliasNext.Checks[0].Kind = engine.CheckKindRule
	cases = append(cases, diffCase{"kind alias empty to rule", ruleBase, aliasNext, EffectNeutral, false, "checks.review.kind", EffectNeutral})

	// Prompt edit on a required check is loosening.
	p = clonePolicy(t, base)
	p.Checks[0].LLM.Prompt = "Review very carefully."
	cases = append(cases, diffCase{"prompt edit required llm", base, p, EffectLoosening, false, "checks.review.llm.prompt", EffectLoosening})

	// Prompt edit on a check that stays advisory is neutral.
	adv := clonePolicy(t, base)
	adv.Checks[0].Mode = engine.ModeAdvisory
	adv.Checks = append(adv.Checks, engine.Check{ID: "gate", Mode: engine.ModeRequired, Weight: 1})
	adv.Thresholds = defaultThresholds(1, 1)
	adv = validPolicy(t, adv)
	p = clonePolicy(t, adv)
	p.Checks[0].LLM.Prompt = "New advisory prompt."
	cases = append(cases, diffCase{"prompt edit advisory llm", adv, p, EffectNeutral, false, "checks.review.llm.prompt", EffectNeutral})

	// Model ref change to an endpoint at the same destination is loosening
	// without egress.
	baseSameDest := clonePolicy(t, base)
	b2 := baseSameDest.Models["m1"]
	b2.Model = "gpt-y"
	baseSameDest.Models["m2"] = b2
	p = clonePolicy(t, base)
	p.Models["m2"] = b2
	p.Checks[0].LLM.Model = "m2"
	cases = append(cases, diffCase{"model ref change same destination", base, p, EffectLoosening, false, "checks.review.llm.model", EffectLoosening})

	// Model ref change to a new destination is loosening and egress.
	newEP := modelEndpoint(engine.ProviderAnthropic, "claude-x", "https://api.other.example/v1", "other_key")
	p = clonePolicy(t, base)
	p.Models["m2"] = newEP
	p.Checks[0].LLM.Model = "m2"
	cases = append(cases, diffCase{"model ref change new destination", base, p, EffectLoosening, true, "checks.review.llm.model", EffectLoosening})

	// Changing endpoint provider/base_url/key_name used by a required check is
	// loosening and egress.
	for _, field := range []string{"provider", "base_url", "key_name"} {
		p = clonePolicy(t, base)
		ep := p.Models["m1"]
		switch field {
		case "provider":
			ep.Provider = engine.ProviderAnthropic
			ep.BaseURL = "https://api.other.example/v1"
			ep.KeyName = "other_key"
		case "base_url":
			ep.BaseURL = "https://api.other.example/v1"
			ep.BaseURL = "https://api.other.example/v1"
		case "key_name":
			ep.KeyName = "other_key"
		}
		p.Models["m1"] = ep
		cases = append(cases, diffCase{
			"endpoint " + field + " change used", base, p, EffectLoosening, true,
			"models.m1." + field, EffectLoosening,
		})
	}

	// Endpoint model id and capability changes on a used endpoint are
	// loosening without egress.
	p = clonePolicy(t, base)
	ep := p.Models["m1"]
	ep.Model = "gpt-y"
	p.Models["m1"] = ep
	cases = append(cases, diffCase{"endpoint model id change used", base, p, EffectLoosening, false, "models.m1.model", EffectLoosening})

	p = clonePolicy(t, base)
	ep = p.Models["m1"]
	ep.Capability.StructuredOutputTier = 2
	p.Models["m1"] = ep
	cases = append(cases, diffCase{"endpoint capability change used", base, p, EffectLoosening, false, "models.m1.capability.structured_output_tier", EffectLoosening})

	// Unused endpoint changes are neutral, including a new destination.
	p = clonePolicy(t, base)
	p.Models["unused"] = modelEndpoint(engine.ProviderOpenAICompatible, "gpt-u", "https://api.unused.example/v1", "unused_key")
	cases = append(cases, diffCase{"add unused model endpoint", base, p, EffectNeutral, false, "models.unused", EffectNeutral})

	p = clonePolicy(t, base)
	ep = p.Models["m1"]
	p.Models["m1"] = ep
	p.Models["unused"] = modelEndpoint(engine.ProviderOpenAICompatible, "gpt-u", "https://api.unused.example/v1", "unused_key")
	p2 := clonePolicy(t, p)
	epu := p2.Models["unused"]
	epu.BaseURL = "https://api.unused2.example/v1"
	p2.Models["unused"] = epu
	cases = append(cases, diffCase{"change unused endpoint destination", p, p2, EffectNeutral, false, "models.unused.base_url", EffectNeutral})

	// Price and endpoint token limit changes are neutral.
	p = clonePolicy(t, base)
	ep = p.Models["m1"]
	ep.Price.InputMicrosPerMTok = 999
	ep.Limits.ContextTokens = 2048
	p.Models["m1"] = ep
	cases = append(cases, diffCase{"endpoint price and limits neutral", base, p, EffectNeutral, false, "models.m1.price.input_micros_per_mtok", EffectNeutral})

	// Check retry limits: more runs or shorter window is loosening, reverse
	// tightening; fallback on loosening; caps/timeouts neutral.
	p = clonePolicy(t, base)
	p.Checks[0].LLM.RateLimit.Runs = 3
	cases = append(cases, diffCase{"rate runs up", base, p, EffectLoosening, false, "checks.review.llm.rate_limit.runs", EffectLoosening})
	p = clonePolicy(t, base)
	p.Checks[0].LLM.RateLimit.Runs = 1
	cases = append(cases, diffCase{"rate runs down", base, p, EffectTightening, false, "checks.review.llm.rate_limit.runs", EffectTightening})
	p = clonePolicy(t, base)
	p.Checks[0].LLM.RateLimit.WindowSeconds = 30
	cases = append(cases, diffCase{"rate window shorter", base, p, EffectLoosening, false, "checks.review.llm.rate_limit.window_seconds", EffectLoosening})
	p = clonePolicy(t, base)
	p.Checks[0].LLM.RateLimit.WindowSeconds = 120
	cases = append(cases, diffCase{"rate window longer", base, p, EffectTightening, false, "checks.review.llm.rate_limit.window_seconds", EffectTightening})

	anth := clonePolicy(t, base)
	anth.Models["m1"] = modelEndpoint(engine.ProviderAnthropic, "claude-x", "https://api.example.com/v1", "main_key")
	anth = validPolicy(t, anth)
	p = clonePolicy(t, anth)
	p.Checks[0].LLM.Fallback = true
	cases = append(cases, diffCase{"fallback on", anth, p, EffectLoosening, false, "checks.review.llm.fallback", EffectLoosening})
	p = clonePolicy(t, base)
	p.Checks[0].LLM.Fallback = false
	anthFallback := clonePolicy(t, anth)
	anthFallback.Checks[0].LLM.Fallback = true
	anthFallback = validPolicy(t, anthFallback)
	cases = append(cases, diffCase{"fallback off", anthFallback, anth, EffectTightening, false, "checks.review.llm.fallback", EffectTightening})

	p = clonePolicy(t, base)
	p.Checks[0].LLM.TimeoutSeconds = 60
	p.Checks[0].LLM.MaxInputBytes = 200
	p.Checks[0].LLM.MaxCostMicros = 2000
	p.Checks[0].LLM.SpendCap.Micros = 20000
	p.Checks[0].LLM.SpendCap.WindowSeconds = 7200
	cases = append(cases, diffCase{"llm caps and timeout neutral", base, p, EffectNeutral, false, "checks.review.llm.timeout_seconds", EffectNeutral})

	checkDiffCases(t, cases)
}

func baseNoLLM() engine.Policy {
	p := basePolicy()
	p.Thresholds = defaultThresholds(1, 1)
	return p
}

func TestS_195_1_WeightsThresholdsModes(t *testing.T) {
	mk := func(checks []engine.Check, th map[engine.ChangeClass]engine.Thresholds) engine.Policy {
		p := basePolicy()
		p.Checks = checks
		p.Thresholds = th
		p.Models = nil
		return p
	}

	var cases []diffCase
	// Lower pass threshold loosens; raising pass tightens.
	base := mk([]engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
	}, defaultThresholds(1, 2))
	next := mk(base.Checks, defaultThresholds(1, 1))
	cases = append(cases, diffCase{"lower pass threshold", base, next, EffectLoosening, false, "thresholds.ordinary.pass", EffectLoosening})
	cases = append(cases, diffCase{"raise pass threshold", next, base, EffectTightening, false, "thresholds.ordinary.pass", EffectTightening})

	// Raising hold lets more denials through (loosening); lowering tightens.
	base = mk([]engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
	}, defaultThresholds(1, 1))
	next = mk(base.Checks, defaultThresholds(2, 1))
	cases = append(cases, diffCase{"raise hold threshold", base, next, EffectLoosening, false, "thresholds.ordinary.hold", EffectLoosening})
	cases = append(cases, diffCase{"lower hold threshold", next, base, EffectTightening, false, "thresholds.ordinary.hold", EffectTightening})

	// Weight increase on one of two checks lets it alone reach pass: loosening.
	base = mk([]engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
	}, defaultThresholds(1, 2))
	next = mk([]engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 2},
	}, defaultThresholds(1, 2))
	cases = append(cases, diffCase{"weight change loosens", base, next, EffectLoosening, false, "checks.b.weight", EffectLoosening})

	// Weight decrease requiring both checks instead of one: tightening.
	base = mk([]engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 2},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
	}, defaultThresholds(1, 2))
	next = mk([]engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
	}, defaultThresholds(1, 2))
	cases = append(cases, diffCase{"weight change tightens", base, next, EffectTightening, false, "checks.a.weight", EffectTightening})

	// Scaling weights with exact thresholds leaves pass outcomes unchanged.
	base = mk([]engine.Check{{ID: "a", Mode: engine.ModeRequired, Weight: 2}}, defaultThresholds(1, 2))
	next = mk([]engine.Check{{ID: "a", Mode: engine.ModeRequired, Weight: 1}}, defaultThresholds(1, 1))
	cases = append(cases, diffCase{"weight scaling same outcomes", base, next, EffectNeutral, false, "checks.a.weight", EffectNeutral})

	// Class weight change affects only its class.
	base = mk([]engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
	}, defaultThresholds(1, 2))
	next = mk([]engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1, ClassWeights: map[engine.ChangeClass]int{engine.ClassOrdinary: 2}},
	}, defaultThresholds(1, 2))
	cases = append(cases, diffCase{"class weight loosens class", base, next, EffectLoosening, false, "checks.b.class_weights.ordinary", EffectLoosening})

	// Explicit class weight equal to weight is neutral.
	next = mk([]engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1, ClassWeights: map[engine.ChangeClass]int{engine.ClassOrdinary: 1}},
	}, defaultThresholds(1, 2))
	cases = append(cases, diffCase{"explicit same class weight neutral", base, next, EffectNeutral, false, "checks.b.class_weights.ordinary", EffectNeutral})

	// Mode changes follow outcome sets.
	base = mk([]engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
	}, defaultThresholds(1, 2))
	next = mk([]engine.Check{
		{ID: "a", Mode: engine.ModeAdvisory, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
	}, defaultThresholds(1, 1))
	cases = append(cases, diffCase{"mode required to advisory", base, next, EffectLoosening, false, "checks.a.mode", EffectLoosening})
	base2 := mk([]engine.Check{
		{ID: "a", Mode: engine.ModeAdvisory, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
	}, defaultThresholds(1, 1))
	next2 := mk([]engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
	}, defaultThresholds(1, 2))
	cases = append(cases, diffCase{"mode advisory to required", base2, next2, EffectTightening, false, "checks.a.mode", EffectTightening})

	checkDiffCases(t, cases)
}

func TestS_195_1_ReleaseReposGovernanceAndClassPaths(t *testing.T) {
	var cases []diffCase
	base := basePolicy()
	base.Thresholds = defaultThresholds(1, 1)
	base = validPolicy(t, base)

	// Release flags.
	p := clonePolicy(t, base)
	p.Release.AllowInitiators = true
	cases = append(cases, diffCase{"allow initiators on", base, p, EffectLoosening, false, "release.allow_initiators", EffectLoosening})
	cases = append(cases, diffCase{"allow initiators off", p, base, EffectTightening, false, "release.allow_initiators", EffectTightening})
	p = clonePolicy(t, base)
	p.Release.AllowSyncedPasskeys = true
	cases = append(cases, diffCase{"allow synced passkeys on", base, p, EffectLoosening, false, "release.allow_synced_passkeys", EffectLoosening})
	cases = append(cases, diffCase{"allow synced passkeys off", p, base, EffectTightening, false, "release.allow_synced_passkeys", EffectTightening})

	// AAGUID allowlist.
	p = clonePolicy(t, base)
	p.Release.AAGUIDs = []string{"01234567-89ab-cdef-0123-456789abcdef"}
	cases = append(cases, diffCase{"aaguid list added", base, p, EffectTightening, false, "release.aaguids", EffectTightening})
	p2 := clonePolicy(t, p)
	p2.Release.AAGUIDs = append(p2.Release.AAGUIDs, "abcdef01-2345-6789-abcd-ef0123456789")
	cases = append(cases, diffCase{"aaguid added", p, p2, EffectLoosening, false, "release.aaguids", EffectLoosening})
	cases = append(cases, diffCase{"aaguid removed", p2, p, EffectTightening, false, "release.aaguids", EffectTightening})
	cases = append(cases, diffCase{"aaguid list emptied", p, base, EffectLoosening, false, "release.aaguids", EffectLoosening})
	// null vs [] is neutral.
	a := clonePolicy(t, base)
	a.Release.AAGUIDs = []string{}
	cases = append(cases, diffCase{"aaguid null vs empty neutral", base, a, EffectNeutral, false, "release.aaguids", EffectNeutral})
	// reorder neutral.
	cases = append(cases, diffCase{"aaguid reorder neutral", p2, func() engine.Policy {
		q := clonePolicy(t, p2)
		q.Release.AAGUIDs[0], q.Release.AAGUIDs[1] = q.Release.AAGUIDs[1], q.Release.AAGUIDs[0]
		return q
	}(), EffectNeutral, false, "release.aaguids", EffectNeutral})

	// Request TTL.
	p = clonePolicy(t, base)
	p.Release.RequestTTLSeconds = 7200
	cases = append(cases, diffCase{"ttl longer", base, p, EffectLoosening, false, "release.request_ttl_seconds", EffectLoosening})
	cases = append(cases, diffCase{"ttl shorter", p, base, EffectTightening, false, "release.request_ttl_seconds", EffectTightening})
	explicitDefault := clonePolicy(t, base)
	explicitDefault.Release.RequestTTLSeconds = engine.DefaultReleaseRequestTTLSeconds
	cases = append(cases, diffCase{"ttl omitted vs 3600 neutral", base, explicitDefault, EffectNeutral, false, "release.request_ttl_seconds", EffectNeutral})

	// Approvers and required.
	p = clonePolicy(t, base)
	p.Release.Approvers = []string{"alice", "bob"}
	cases = append(cases, diffCase{"approver added alone loosens", base, p, EffectLoosening, false, "release.approvers", EffectLoosening})
	p2 = clonePolicy(t, p)
	p2.Release.Required = 2
	cases = append(cases, diffCase{"approver added and required raised not loosening", base, p2, EffectTightening, false, "release.required", EffectTightening})
	reordered := clonePolicy(t, p)
	reordered.Release.Approvers = []string{"bob", "alice"}
	reordered.Release.Required = 1
	cases = append(cases, diffCase{"approvers reorder neutral", p, reordered, EffectNeutral, false, "release.approvers", EffectNeutral})
	baseTwo := clonePolicy(t, p2)
	baseTwo.Release.Approvers = []string{"alice", "bob"}
	baseTwo.Release.Required = 2
	nextOne := clonePolicy(t, base)
	nextOne.Release.Required = 1
	p3 := clonePolicy(t, baseTwo)
	p3.Release.Approvers = []string{"alice"}
	p3.Release.Required = 1
	cases = append(cases, diffCase{"approver removed and required lowered loosens", baseTwo, p3, EffectLoosening, false, "release.approvers", EffectLoosening})
	// Keep variables used in generated branches.
	_ = nextOne

	// Governance admins and quorum.
	gBase := clonePolicy(t, base)
	adminA := "per_" + "0123456789abcdef0123456789abcdef"
	adminB := "per_" + "fedcba9876543210fedcba9876543210"
	gNext := clonePolicy(t, base)
	gNext.Governance = &engine.Governance{Admins: []string{adminA}}
	cases = append(cases, diffCase{"admins omitted to explicit loosens", gBase, gNext, EffectLoosening, false, "governance.admins", EffectLoosening})
	cases = append(cases, diffCase{"admins explicit to omitted loosens", gNext, gBase, EffectLoosening, false, "governance.admins", EffectLoosening})
	// With admin_quorum fixed at 1, adding an admin loosens and removing
	// tightens. With the default all-admins quorum, adding an admin tightens
	// because the quorum grows with the list.
	gOne := clonePolicy(t, gNext)
	gOne.Governance = &engine.Governance{Admins: []string{adminA}, AdminQuorum: intPtr(1)}
	gTwo := clonePolicy(t, gNext)
	gTwo.Governance = &engine.Governance{Admins: []string{adminA, adminB}, AdminQuorum: intPtr(1)}
	cases = append(cases, diffCase{"admin added loosens", gOne, gTwo, EffectLoosening, false, "governance.admins", EffectLoosening})
	cases = append(cases, diffCase{"admin removed tightens", gTwo, gOne, EffectTightening, false, "governance.admins", EffectTightening})
	gTwoAllDefault := clonePolicy(t, gTwo)
	gTwoAllDefault.Governance = &engine.Governance{Admins: []string{adminA, adminB}}
	cases = append(cases, diffCase{"admin added with all-admins quorum tightens", gNext, gTwoAllDefault, EffectTightening, false, "governance.admins", EffectTightening})
	gTwoQ := clonePolicy(t, gTwo)
	gTwoQ.Governance.AdminQuorum = intPtr(2)
	cases = append(cases, diffCase{"admin quorum raised tightens", gTwo, gTwoQ, EffectTightening, false, "governance.admin_quorum", EffectTightening})
	cases = append(cases, diffCase{"admin quorum lowered loosens", gTwoQ, gTwo, EffectLoosening, false, "governance.admin_quorum", EffectLoosening})
	// nil quorum vs explicit len(admins) is neutral (both require 2 of 2).
	cases = append(cases, diffCase{"admin quorum omitted vs implicit all neutral", gTwoQ, gTwoAllDefault, EffectNeutral, false, "governance.admin_quorum", EffectNeutral})
	gRole := clonePolicy(t, base)
	gRole.Governance = &engine.Governance{AdminQuorum: intPtr(0)}
	gRole2 := clonePolicy(t, base)
	gRole2.Governance = &engine.Governance{}
	cases = append(cases, diffCase{"admin quorum omitted vs explicit 0 neutral", gRole2, gRole, EffectNeutral, false, "governance.admin_quorum", EffectNeutral})

	// Delays.
	enrollDefault := clonePolicy(t, base)
	enrollDefault.Governance = &engine.Governance{EnrollmentDelaySeconds: intPtr(3600)}
	cases = append(cases, diffCase{"enrollment delay shorter", base, enrollDefault, EffectLoosening, false, "governance.enrollment_delay_seconds", EffectLoosening})
	cases = append(cases, diffCase{"enrollment delay longer", enrollDefault, base, EffectTightening, false, "governance.enrollment_delay_seconds", EffectTightening})
	enrollExplicitDefault := clonePolicy(t, base)
	enrollExplicitDefault.Governance = &engine.Governance{EnrollmentDelaySeconds: intPtr(int(engine.DefaultEnrollmentDelaySeconds))}
	cases = append(cases, diffCase{"enrollment delay omitted vs default neutral", base, enrollExplicitDefault, EffectNeutral, false, "governance.enrollment_delay_seconds", EffectNeutral})
	changeLonger := clonePolicy(t, base)
	changeLonger.Governance = &engine.Governance{ChangeDelaySeconds: intPtr(3600)}
	cases = append(cases, diffCase{"change delay longer", base, changeLonger, EffectTightening, false, "governance.change_delay_seconds", EffectTightening})
	cases = append(cases, diffCase{"change delay shorter", changeLonger, base, EffectLoosening, false, "governance.change_delay_seconds", EffectLoosening})
	changeZero := clonePolicy(t, base)
	changeZero.Governance = &engine.Governance{ChangeDelaySeconds: intPtr(0)}
	cases = append(cases, diffCase{"change delay omitted vs explicit 0 neutral", base, changeZero, EffectNeutral, false, "governance.change_delay_seconds", EffectNeutral})

	// Repos.
	repoTwo := clonePolicy(t, base)
	repoTwo.Repos = []string{"acme/app", "acme/other"}
	cases = append(cases, diffCase{"repo removed loosens", repoTwo, base, EffectLoosening, false, "repos", EffectLoosening})
	cases = append(cases, diffCase{"repo added tightens", base, repoTwo, EffectTightening, false, "repos", EffectTightening})
	repoReordered := clonePolicy(t, repoTwo)
	repoReordered.Repos = []string{"acme/other", "acme/app"}
	cases = append(cases, diffCase{"repos reorder neutral", repoTwo, repoReordered, EffectNeutral, false, "repos", EffectNeutral})
	repoCase := clonePolicy(t, base)
	repoCase.Repos = []string{"Acme/App"}
	cases = append(cases, diffCase{"repo case neutral", base, repoCase, EffectNeutral, false, "repos", EffectNeutral})

	// Class paths.
	cpDropBase := clonePolicy(t, base)
	cpDropBase.ClassPaths = map[engine.ChangeClass][]string{engine.ClassSensitive: {"auth"}}
	cpDropNext := clonePolicy(t, base)
	cases = append(cases, diffCase{"class path drops to ordinary", cpDropBase, cpDropNext, EffectLoosening, false, "class_paths", EffectLoosening})
	cases = append(cases, diffCase{"class path rises ordinary to sensitive", cpDropNext, cpDropBase, EffectTightening, false, "class_paths", EffectTightening})

	// Moving to privileged with looser thresholds than ordinary loosens.
	twoStrict := basePolicy()
	twoStrict.Checks = []engine.Check{
		{ID: "a", Mode: engine.ModeRequired, Weight: 1},
		{ID: "b", Mode: engine.ModeRequired, Weight: 1},
	}
	twoStrict.Thresholds = defaultThresholds(1, 2)
	twoStrict.ClassPaths = nil
	twoLoosePriv := clonePolicy(t, twoStrict)
	twoLoosePriv.Thresholds = map[engine.ChangeClass]engine.Thresholds{
		engine.ClassOrdinary:   {Hold: 1, Pass: 2},
		engine.ClassSensitive:  {Hold: 1, Pass: 2},
		engine.ClassPrivileged: {Hold: 1, Pass: 1},
	}
	twoLoosePriv.ClassPaths = map[engine.ChangeClass][]string{engine.ClassPrivileged: {"deploy"}}
	cases = append(cases, diffCase{"class path moves to higher class with looser rules", twoStrict, twoLoosePriv, EffectLoosening, false, "class_paths", EffectLoosening})

	// Parent coverage in the same class is neutral.
	cpParent := clonePolicy(t, base)
	cpParent.ClassPaths = map[engine.ChangeClass][]string{engine.ClassSensitive: {"a"}}
	cpChild := clonePolicy(t, cpParent)
	cpChild.ClassPaths = map[engine.ChangeClass][]string{engine.ClassSensitive: {"a", "a/b"}}
	cases = append(cases, diffCase{"class path covered by parent neutral", cpParent, cpChild, EffectNeutral, false, "class_paths", EffectNeutral})
	cpChildOnly := clonePolicy(t, cpParent)
	cpChildOnly.ClassPaths = map[engine.ChangeClass][]string{engine.ClassSensitive: {"a/b"}}
	cases = append(cases, diffCase{"class path parent removed loosens", cpParent, cpChildOnly, EffectLoosening, false, "class_paths", EffectLoosening})

	// Moving sensitive to privileged with same rules is tightening.
	cpSens := clonePolicy(t, base)
	cpSens.ClassPaths = map[engine.ChangeClass][]string{engine.ClassSensitive: {"auth"}}
	cpPriv := clonePolicy(t, base)
	cpPriv.ClassPaths = map[engine.ChangeClass][]string{engine.ClassPrivileged: {"auth"}}
	cases = append(cases, diffCase{"class path sensitive to privileged tightens", cpSens, cpPriv, EffectTightening, false, "class_paths", EffectTightening})
	// Privileged to sensitive is a drop: loosening.
	cases = append(cases, diffCase{"class path privileged to sensitive loosens", cpPriv, cpSens, EffectLoosening, false, "class_paths", EffectLoosening})

	// Mixed: remove a check (loosening) and add a repo (tightening) -> loosening.
	mixedBase := clonePolicy(t, base)
	mixedBase.Checks = []engine.Check{
		{ID: "review", Mode: engine.ModeRequired, Weight: 1},
		{ID: "lint", Mode: engine.ModeAdvisory, Weight: 1},
	}
	mixedBase.Thresholds = defaultThresholds(1, 1)
	mixedNext := clonePolicy(t, base)
	mixedNext.Repos = []string{"acme/app", "acme/other"}
	cases = append(cases, diffCase{"mixed loosening wins", mixedBase, mixedNext, EffectLoosening, false, "repos", EffectTightening})

	checkDiffCases(t, cases)
}

func TestS_195_1_Classify(t *testing.T) {
	base := basePolicy()
	base.Thresholds = defaultThresholds(1, 1)
	base = validPolicy(t, base)

	loosenPolicy := clonePolicy(t, base)
	loosenPolicy.Release.AllowInitiators = true
	loosenPolicy = validPolicy(t, loosenPolicy)

	tightenPolicy := clonePolicy(t, base)
	tightenPolicy.Release.AllowSyncedPasskeys = false
	// Remove a gated repo? Base already false; make a tightening change.
	tightenPolicy.Repos = []string{"acme/app", "acme/other"}
	tightenPolicy = validPolicy(t, tightenPolicy)

	action := func(b engine.Policy, typ string, p *engine.Policy) engine.ProposalAction {
		a := engine.ProposalAction{Action: typ, BasePolicyHash: engine.HashPolicy(b)}
		if p != nil {
			a.PolicyHash = engine.HashPolicy(*p)
		}
		return a
	}

	res, err := Classify(base, action(base, "policy.change", &loosenPolicy), &loosenPolicy)
	if err != nil || res.Effect != EffectLoosening || !res.Waits || res.Egress {
		t.Fatalf("loosening policy.change = %+v, %v", res, err)
	}
	res, err = Classify(base, action(base, "policy.change", &tightenPolicy), &tightenPolicy)
	if err != nil || res.Effect != EffectTightening || res.Waits {
		t.Fatalf("tightening policy.change = %+v, %v", res, err)
	}

	// No gated repo: first setup does not wait even when loosening.
	firstSetup := clonePolicy(t, base)
	firstSetup.Repos = nil
	firstSetup = validPolicy(t, firstSetup)
	firstLoosen := clonePolicy(t, firstSetup)
	firstLoosen.Release.AllowInitiators = true
	firstLoosen = validPolicy(t, firstLoosen)
	res, err = Classify(firstSetup, action(firstSetup, "policy.change", &firstLoosen), &firstLoosen)
	if err != nil || res.Effect != EffectLoosening || res.Waits {
		t.Fatalf("first setup policy.change = %+v, %v", res, err)
	}

	// New destination sets egress and waits.
	llm := llmBasePolicy(t, engine.ModeRequired)
	llmNext := clonePolicy(t, llm)
	llmNext.Models["m2"] = modelEndpoint(engine.ProviderAnthropic, "claude-x", "https://api.other.example/v1", "other_key")
	llmNext.Checks[0].LLM.Model = "m2"
	llmNext = validPolicy(t, llmNext)
	res, err = Classify(llm, action(llm, "policy.change", &llmNext), &llmNext)
	if err != nil || res.Effect != EffectLoosening || !res.Egress || !res.Waits {
		t.Fatalf("egress policy.change = %+v, %v", res, err)
	}

	// Policy-change validation errors.
	if _, err := Classify(base, action(base, "policy.change", nil), nil); err == nil {
		t.Fatal("policy.change with nil next did not error")
	}
	badBase := action(base, "policy.change", &loosenPolicy)
	badBase.BasePolicyHash = "not-a-hash"
	if _, err := Classify(base, badBase, &loosenPolicy); err == nil {
		t.Fatal("policy.change with mismatched base hash did not error")
	}
	emptyBase := action(base, "policy.change", &loosenPolicy)
	emptyBase.BasePolicyHash = ""
	if _, err := Classify(base, emptyBase, &loosenPolicy); err == nil {
		t.Fatal("policy.change with empty base hash did not error")
	}
	badHash := action(base, "policy.change", &loosenPolicy)
	badHash.PolicyHash = "not-a-hash"
	if _, err := Classify(base, badHash, &loosenPolicy); err == nil {
		t.Fatal("policy.change with mismatched hash did not error")
	}
	emptyHash := action(base, "policy.change", &loosenPolicy)
	emptyHash.PolicyHash = ""
	if _, err := Classify(base, emptyHash, &loosenPolicy); err == nil {
		t.Fatal("policy.change with empty hash did not error")
	}

	// People and key actions.
	personAction := func(b engine.Policy, action string, roles ...string) engine.ProposalAction {
		return engine.ProposalAction{Action: action, BasePolicyHash: engine.HashPolicy(b), Roles: roles}
	}
	res, err = Classify(base, personAction(base, "person.add", "admin"), nil)
	if err != nil || res.Effect != EffectLoosening || !res.Waits {
		t.Fatalf("person.add admin omitted admins = %+v, %v", res, err)
	}
	res, err = Classify(base, personAction(base, "person.add", "admin", "member"), nil)
	if err != nil || res.Effect != EffectLoosening || !res.Waits {
		t.Fatalf("person.add admin+member omitted admins = %+v, %v", res, err)
	}
	res, err = Classify(base, personAction(base, "person.add", "member"), nil)
	if err != nil || res.Effect != EffectNeutral || res.Waits {
		t.Fatalf("person.add member = %+v, %v", res, err)
	}
	explicit := clonePolicy(t, base)
	explicit.Governance = &engine.Governance{Admins: []string{"per_" + "0123456789abcdef0123456789abcdef"}}
	res, err = Classify(explicit, personAction(explicit, "person.add", "admin"), nil)
	if err != nil || res.Effect != EffectNeutral || res.Waits {
		t.Fatalf("person.add admin explicit admins = %+v, %v", res, err)
	}
	// No gated repo: admin add does not wait.
	res, err = Classify(firstSetup, personAction(firstSetup, "person.add", "admin"), nil)
	if err != nil || res.Effect != EffectLoosening || res.Waits {
		t.Fatalf("person.add admin no repos = %+v, %v", res, err)
	}
	for _, typ := range []string{"key.revoke", "key.enroll"} {
		res, err = Classify(base, personAction(base, typ), nil)
		if err != nil || res.Effect != EffectTightening || res.Waits || res.Egress {
			t.Fatalf("%s = %+v, %v", typ, res, err)
		}
	}
	for _, bad := range []engine.ProposalAction{
		{Action: "person.add", BasePolicyHash: engine.HashPolicy(base)},
		{Action: "person.add", BasePolicyHash: engine.HashPolicy(base), Roles: []string{"owner"}},
		{Action: "person.add", BasePolicyHash: engine.HashPolicy(base), Roles: []string{"admin", "admin"}},
		{Action: "unknown", BasePolicyHash: engine.HashPolicy(base)},
		{},
	} {
		if _, err := Classify(base, bad, nil); err == nil {
			t.Fatalf("invalid action %+v did not error", bad)
		}
	}
}
