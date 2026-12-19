package engine

import (
	"fmt"
	"testing"
)

func TestS_11_2_ClassThresholds(t *testing.T) {
	p := policyWith([]Check{{ID: "a"}, {ID: "b"}, {ID: "c"}}, "alice")
	p.Thresholds = map[ChangeClass]Thresholds{
		ClassOrdinary:   {Hold: 2, Pass: 3},
		ClassSensitive:  {Hold: 1, Pass: 3},
		ClassPrivileged: {Hold: 2, Pass: 2},
	}
	if err := ValidatePolicy(p); err != nil {
		t.Fatalf("ValidatePolicy: %v", err)
	}
	cases := []struct {
		class   ChangeClass
		outcome Outcome
		reason  string
	}{
		{ClassOrdinary, OutcomePending, "needs_person"},
		{ClassSensitive, OutcomeHeld, "deny_threshold"},
		{ClassPrivileged, OutcomeApproved, "pass_threshold"},
	}
	for _, tc := range cases {
		s := testSubject(p, tc.class, 9, nil)
		vs := []Verdict{
			testVerdict(s, "a", VerdictPass, 10),
			testVerdict(s, "b", VerdictDeny, 11),
			testVerdict(s, "c", VerdictPass, 12),
		}
		d := Decide(p, vs, nil, s)
		if !d.Valid {
			t.Fatalf("%s: decision invalid: %+v", tc.class, d.Reasons)
		}
		if d.Outcome != tc.outcome {
			t.Errorf("%s: outcome = %v, want %v", tc.class, d.Outcome, tc.outcome)
		}
		if !hasReason(d.Reasons, tc.reason) {
			t.Errorf("%s: reasons = %v, want %s", tc.class, reasonCodes(d.Reasons), tc.reason)
		}
		if d.Thresholds != p.Thresholds[tc.class] {
			t.Errorf("%s: thresholds = %+v, want %+v", tc.class, d.Thresholds, p.Thresholds[tc.class])
		}
		if (d.Outcome == OutcomeApproved) != d.Passes() {
			t.Errorf("%s: passes = %v, outcome = %v", tc.class, d.Passes(), d.Outcome)
		}
	}
}

func TestS_11_2_StrongDenyHoldsAlone(t *testing.T) {
	p := policyWith([]Check{
		{ID: "strong"},
		{ID: "weak-a"},
		{ID: "weak-b"},
	}, "alice")
	p.Checks[0].Weight = 2
	p.Thresholds = map[ChangeClass]Thresholds{
		ClassOrdinary:   {Hold: 2, Pass: 3},
		ClassSensitive:  {Hold: 2, Pass: 3},
		ClassPrivileged: {Hold: 2, Pass: 3},
	}
	s := testSubject(p, ClassOrdinary, 9, nil)
	d := Decide(p, []Verdict{
		testVerdict(s, "strong", VerdictDeny, 10),
		testVerdict(s, "weak-a", VerdictPass, 11),
		testVerdict(s, "weak-b", VerdictPass, 12),
	}, nil, s)
	if d.Outcome != OutcomeHeld {
		t.Fatalf("outcome = %v, want held", d.Outcome)
	}
	if d.DenyWeight != 2 || d.PassWeight != 2 {
		t.Errorf("deny=%d pass=%d, want 2 and 2", d.DenyWeight, d.PassWeight)
	}
	if !hasReason(d.Reasons, "deny_threshold") {
		t.Errorf("reasons = %v, want deny_threshold", reasonCodes(d.Reasons))
	}
}

func TestS_11_2_WeakDeniesMustAgree(t *testing.T) {
	p := policyWith([]Check{{ID: "weak-a"}, {ID: "weak-b"}}, "alice")
	p.Thresholds = map[ChangeClass]Thresholds{
		ClassOrdinary:   {Hold: 2, Pass: 2},
		ClassSensitive:  {Hold: 2, Pass: 2},
		ClassPrivileged: {Hold: 2, Pass: 2},
	}
	s := testSubject(p, ClassOrdinary, 9, nil)

	one := Decide(p, []Verdict{
		testVerdict(s, "weak-a", VerdictDeny, 10),
		testVerdict(s, "weak-b", VerdictPass, 11),
	}, nil, s)
	if one.Outcome != OutcomePending || !one.Complete {
		t.Fatalf("one deny: outcome=%v complete=%v, want pending complete", one.Outcome, one.Complete)
	}
	if one.DenyWeight != 1 || !hasReason(one.Reasons, "needs_person") {
		t.Errorf("one deny: deny=%d reasons=%v, want deny 1 and needs_person", one.DenyWeight, reasonCodes(one.Reasons))
	}

	both := Decide(p, []Verdict{
		testVerdict(s, "weak-a", VerdictDeny, 10),
		testVerdict(s, "weak-b", VerdictDeny, 11),
	}, nil, s)
	if both.Outcome != OutcomeHeld || both.DenyWeight != 2 {
		t.Fatalf("both deny: outcome=%v deny=%d, want held and 2", both.Outcome, both.DenyWeight)
	}
}

func TestS_11_2_ClassWeightOverride(t *testing.T) {
	p := policyWith([]Check{
		{ID: "c1"},
		{ID: "c2"},
	}, "alice")
	p.Checks[0].ClassWeights = map[ChangeClass]int{ClassSensitive: 3}
	p.Thresholds = map[ChangeClass]Thresholds{
		ClassOrdinary:   {Hold: 2, Pass: 2},
		ClassSensitive:  {Hold: 3, Pass: 4},
		ClassPrivileged: {Hold: 1, Pass: 2},
	}
	if err := ValidatePolicy(p); err != nil {
		t.Fatalf("ValidatePolicy: %v", err)
	}

	ordinary := testSubject(p, ClassOrdinary, 9, nil)
	dOrd := Decide(p, []Verdict{
		testVerdict(ordinary, "c1", VerdictDeny, 10),
		testVerdict(ordinary, "c2", VerdictPass, 11),
	}, nil, ordinary)
	if dOrd.Outcome != OutcomePending || dOrd.DenyWeight != 1 || dOrd.PassWeight != 1 {
		t.Fatalf("ordinary: outcome=%v deny=%d pass=%d, want pending 1 1", dOrd.Outcome, dOrd.DenyWeight, dOrd.PassWeight)
	}

	sensitive := testSubject(p, ClassSensitive, 9, nil)
	dSens := Decide(p, []Verdict{
		testVerdict(sensitive, "c1", VerdictDeny, 10),
		testVerdict(sensitive, "c2", VerdictPass, 11),
	}, nil, sensitive)
	if dSens.Outcome != OutcomeHeld || dSens.DenyWeight != 3 || dSens.PassWeight != 1 {
		t.Fatalf("sensitive: outcome=%v deny=%d pass=%d, want held 3 1", dSens.Outcome, dSens.DenyWeight, dSens.PassWeight)
	}
	for _, cr := range dSens.Verdicts {
		if cr.Check == "c1" && cr.Weight != 3 {
			t.Errorf("sensitive c1 effective weight = %d, want 3", cr.Weight)
		}
	}
}

func TestS_11_2_DenyBeatsPassWhenBothMet(t *testing.T) {
	p := policyWith([]Check{{ID: "a"}, {ID: "b"}}, "alice")
	p.Thresholds = map[ChangeClass]Thresholds{
		ClassOrdinary:   {Hold: 1, Pass: 1},
		ClassSensitive:  {Hold: 1, Pass: 1},
		ClassPrivileged: {Hold: 1, Pass: 1},
	}
	s := testSubject(p, ClassOrdinary, 9, nil)
	d := Decide(p, []Verdict{
		testVerdict(s, "a", VerdictDeny, 10),
		testVerdict(s, "b", VerdictPass, 11),
	}, nil, s)
	if d.Outcome != OutcomeHeld {
		t.Fatalf("outcome = %v, want held", d.Outcome)
	}
	if d.DenyWeight != 1 || d.PassWeight != 1 {
		t.Errorf("deny=%d pass=%d, want 1 and 1", d.DenyWeight, d.PassWeight)
	}
	if !hasReason(d.Reasons, "deny_threshold") {
		t.Errorf("reasons = %v, want deny_threshold", reasonCodes(d.Reasons))
	}
	if d.Passes() {
		t.Error("deny-beats-pass decision passes")
	}
}

func TestS_11_2_AdvisoryCarriesNoWeight(t *testing.T) {
	p := policyWith([]Check{
		{ID: "req", Mode: ModeRequired},
		{ID: "adv", Mode: ModeAdvisory},
	}, "alice")
	p.Checks[1].Weight = 10
	p.Thresholds = map[ChangeClass]Thresholds{
		ClassOrdinary:   {Hold: 1, Pass: 1},
		ClassSensitive:  {Hold: 1, Pass: 1},
		ClassPrivileged: {Hold: 1, Pass: 1},
	}
	s := testSubject(p, ClassOrdinary, 9, nil)

	advDeny := Decide(p, []Verdict{
		testVerdict(s, "req", VerdictPass, 10),
		testVerdict(s, "adv", VerdictDeny, 11),
	}, nil, s)
	if advDeny.Outcome != OutcomeApproved {
		t.Fatalf("advisory deny: outcome = %v, want approved", advDeny.Outcome)
	}
	if advDeny.DenyWeight != 0 || advDeny.PassWeight != 1 {
		t.Errorf("advisory deny: deny=%d pass=%d, want 0 and 1", advDeny.DenyWeight, advDeny.PassWeight)
	}

	advPass := Decide(p, []Verdict{
		testVerdict(s, "req", VerdictGrey, 10),
		testVerdict(s, "adv", VerdictPass, 11),
	}, nil, s)
	if advPass.Outcome != OutcomePending {
		t.Fatalf("advisory pass: outcome = %v, want pending", advPass.Outcome)
	}
	if advPass.PassWeight != 0 || advPass.DenyWeight != 0 {
		t.Errorf("advisory pass: deny=%d pass=%d, want 0 and 0", advPass.DenyWeight, advPass.PassWeight)
	}
	if !hasReason(advPass.Reasons, "needs_person") {
		t.Errorf("reasons = %v, want needs_person", reasonCodes(advPass.Reasons))
	}
}

func TestS_11_2_InvalidThresholdsHold(t *testing.T) {
	base := func() Policy {
		return policyWith([]Check{{ID: "a"}, {ID: "b"}}, "alice")
	}
	many := make([]Check, 257)
	for i := range many {
		many[i] = Check{ID: fmt.Sprintf("c-%d", i)}
	}
	cases := []struct {
		name   string
		mutate func(*Policy)
	}{
		{"zero hold", func(p *Policy) { p.Thresholds[ClassOrdinary] = Thresholds{Hold: 0, Pass: 2} }},
		{"zero pass", func(p *Policy) { p.Thresholds[ClassOrdinary] = Thresholds{Hold: 1, Pass: 0} }},
		{"hold above total", func(p *Policy) { p.Thresholds[ClassOrdinary] = Thresholds{Hold: 3, Pass: 2} }},
		{"pass above total", func(p *Policy) { p.Thresholds[ClassOrdinary] = Thresholds{Hold: 1, Pass: 3} }},
		{"missing class", func(p *Policy) { delete(p.Thresholds, ClassSensitive) }},
		{"unknown threshold class", func(p *Policy) { p.Thresholds["other"] = Thresholds{Hold: 1, Pass: 2} }},
		{"required zero", func(p *Policy) { p.Release.Required = 0 }},
		{"required above approvers", func(p *Policy) { p.Release.Required = 2 }},
		{"no checks", func(p *Policy) { p.Checks = nil }},
		{"no required check", func(p *Policy) {
			p.Checks = []Check{{ID: "a", Mode: ModeAdvisory}, {ID: "b", Mode: ModeAdvisory}}
		}},
		{"duplicate check id", func(p *Policy) { p.Checks = []Check{{ID: "a"}, {ID: "a"}} }},
		{"malformed check id upper", func(p *Policy) { p.Checks = []Check{{ID: "A"}} }},
		{"malformed check id hyphen", func(p *Policy) { p.Checks = []Check{{ID: "-a"}} }},
		{"malformed check id empty", func(p *Policy) { p.Checks = []Check{{ID: ""}} }},
		{"weight zero", func(p *Policy) { p.Checks[0].Weight = 0 }},
		{"weight too big", func(p *Policy) { p.Checks[0].Weight = 1001 }},
		{"class weight zero", func(p *Policy) {
			p.Checks[0].ClassWeights = map[ChangeClass]int{ClassSensitive: 0}
		}},
		{"class weight too big", func(p *Policy) {
			p.Checks[0].ClassWeights = map[ChangeClass]int{ClassSensitive: 1001}
		}},
		{"unknown class weight", func(p *Policy) {
			p.Checks[0].ClassWeights = map[ChangeClass]int{"other": 1}
		}},
		{"empty approver", func(p *Policy) { p.Release.Approvers = []string{""} }},
		{"duplicate approver", func(p *Policy) { p.Release.Approvers = []string{"alice", "alice"} }},
		{"empty aaguid", func(p *Policy) { p.Release.AAGUIDs = []string{""} }},
		{"too many checks", func(p *Policy) { p.Checks = many }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base()
			tc.mutate(&p)
			if err := ValidatePolicy(p); err == nil {
				t.Fatal("ValidatePolicy accepted invalid policy")
			}
			s := testSubject(p, ClassOrdinary, 9, nil)
			d := Decide(p, []Verdict{
				testVerdict(s, "a", VerdictPass, 10),
				testVerdict(s, "b", VerdictPass, 11),
			}, nil, s)
			requireInvalid(t, d)
		})
	}
}
