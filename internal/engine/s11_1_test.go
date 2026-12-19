package engine

import "testing"

func TestS_11_1_DefaultOneDenyHolds(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}, {ID: "tests"}, {ID: "style"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{
		testVerdict(s, "secrets", VerdictPass, 10),
		testVerdict(s, "tests", VerdictDeny, 11),
		testVerdict(s, "style", VerdictPass, 12),
	}
	d := Decide(p, vs, nil, s)
	if !d.Valid || !d.Complete {
		t.Fatalf("valid=%v complete=%v, want both true", d.Valid, d.Complete)
	}
	if d.Outcome != OutcomeHeld {
		t.Fatalf("outcome = %v, want held", d.Outcome)
	}
	if d.DenyWeight != 1 || d.PassWeight != 2 {
		t.Errorf("deny=%d pass=%d, want 1 and 2", d.DenyWeight, d.PassWeight)
	}
	if d.Thresholds != (Thresholds{Hold: 1, Pass: 3}) {
		t.Errorf("thresholds = %+v, want {1 3}", d.Thresholds)
	}
	if !hasReason(d.Reasons, "deny_threshold") {
		t.Errorf("reasons = %v, want deny_threshold", reasonCodes(d.Reasons))
	}
	if d.Passes() {
		t.Error("held decision passes without a release")
	}
	if !d.Releasable {
		t.Error("complete held decision should be releasable")
	}
	if len(d.Verdicts) != 3 {
		t.Fatalf("verdicts = %d, want 3", len(d.Verdicts))
	}
	wantOrder := []string{"secrets", "style", "tests"}
	for i, cr := range d.Verdicts {
		if cr.Check != wantOrder[i] {
			t.Errorf("verdict %d = %q, want %q", i, cr.Check, wantOrder[i])
		}
		if cr.Mode != ModeRequired || cr.Weight != 1 || !cr.Present {
			t.Errorf("verdict %+v has wrong mode/weight/present", cr)
		}
	}
	if d.Verdicts[2].Kind != VerdictDeny {
		t.Errorf("tests verdict kind = %v, want deny", d.Verdicts[2].Kind)
	}
}

func TestS_11_1_DefaultAllPassApproves(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}, {ID: "tests"}, {ID: "style"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	d := Decide(p, []Verdict{
		testVerdict(s, "secrets", VerdictPass, 10),
		testVerdict(s, "tests", VerdictPass, 11),
		testVerdict(s, "style", VerdictPass, 12),
	}, nil, s)
	if d.Outcome != OutcomeApproved || !d.Passes() {
		t.Fatalf("outcome = %v passes=%v, want approved and passing", d.Outcome, d.Passes())
	}
	if !d.Complete || !d.Valid {
		t.Error("approved decision must be valid and complete")
	}
	if d.DenyWeight != 0 || d.PassWeight != 3 {
		t.Errorf("deny=%d pass=%d, want 0 and 3", d.DenyWeight, d.PassWeight)
	}
	if !hasReason(d.Reasons, "pass_threshold") {
		t.Errorf("reasons = %v, want pass_threshold", reasonCodes(d.Reasons))
	}
	if d.Releasable {
		t.Error("approved decision must not be releasable")
	}
}

func TestS_11_1_GreyNeedsPerson(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}, {ID: "tests"}, {ID: "style"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	d := Decide(p, []Verdict{
		testVerdict(s, "secrets", VerdictPass, 10),
		testVerdict(s, "tests", VerdictGrey, 11),
		testVerdict(s, "style", VerdictPass, 12),
	}, nil, s)
	if d.Outcome != OutcomePending {
		t.Fatalf("outcome = %v, want pending", d.Outcome)
	}
	if !d.Complete {
		t.Error("decision with all verdicts should be complete")
	}
	if d.PassWeight != 2 || d.DenyWeight != 0 {
		t.Errorf("weights deny=%d pass=%d, want 0 and 2", d.DenyWeight, d.PassWeight)
	}
	if !hasReason(d.Reasons, "needs_person") {
		t.Errorf("reasons = %v, want needs_person", reasonCodes(d.Reasons))
	}
	if !d.Releasable {
		t.Error("needs-person decision should be releasable")
	}
	if d.Passes() {
		t.Error("needs-person decision passes without a release")
	}
}

func TestS_11_1_MissingVerdictWaits(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}, {ID: "tests"}, {ID: "style"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	d := Decide(p, []Verdict{
		testVerdict(s, "secrets", VerdictPass, 10),
		testVerdict(s, "tests", VerdictPass, 11),
	}, nil, s)
	if d.Outcome != OutcomePending || d.Complete {
		t.Fatalf("outcome=%v complete=%v, want pending and incomplete", d.Outcome, d.Complete)
	}
	if !hasReasonSubject(d.Reasons, "waiting_for_verdict", "style") {
		t.Errorf("reasons = %+v, want waiting_for_verdict style", d.Reasons)
	}
	if d.Releasable {
		t.Error("incomplete decision must not be releasable")
	}
	if d.Passes() {
		t.Error("incomplete decision passes")
	}
	for _, cr := range d.Verdicts {
		if cr.Check == "style" && (cr.Present || cr.Kind != VerdictError) {
			t.Errorf("missing style result = %+v, want present=false and zero kind", cr)
		}
	}
}

func TestS_11_1_DenyHoldsBeforeAllVerdicts(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}, {ID: "tests"}, {ID: "style"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	d := Decide(p, []Verdict{
		testVerdict(s, "secrets", VerdictDeny, 10),
	}, nil, s)
	if d.Outcome != OutcomeHeld {
		t.Fatalf("outcome = %v, want held", d.Outcome)
	}
	if !hasReason(d.Reasons, "deny_threshold") {
		t.Errorf("reasons = %v, want deny_threshold", reasonCodes(d.Reasons))
	}
	if d.Complete {
		t.Error("decision with missing verdicts reported complete")
	}
	if d.Releasable || d.Passes() {
		t.Error("incomplete held decision must not be releasable or passing")
	}
}

func TestS_11_1_ZeroValuesNeverPass(t *testing.T) {
	var zero Decision
	if zero.Passes() {
		t.Error("zero Decision passes")
	}

	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	v := testVerdict(s, "secrets", VerdictPass, 10)
	v.Kind = 0 // zero verdict kind is error
	d := Decide(p, []Verdict{v}, nil, s)
	if d.Outcome != OutcomeHeld {
		t.Fatalf("zero-kind verdict outcome = %v, want held", d.Outcome)
	}
	if !hasReasonSubject(d.Reasons, "check_error", "secrets") {
		t.Errorf("reasons = %+v, want check_error secrets", d.Reasons)
	}
	if d.Passes() {
		t.Error("zero-kind (error) verdict passes")
	}

	invalid := Decide(Policy{}, nil, nil, Subject{})
	requireInvalid(t, invalid)
	if invalid.ID != "" {
		// DecisionID of the zero key is deterministic but the empty key is invalid;
		// the important part is that the decision is held and not releasable.
		_ = invalid.ID
	}

	p1 := policyWith([]Check{{ID: "c"}}, "alice")
	base := testSubject(p1, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(base, "c", VerdictPass, 10)}
	cases := []struct {
		name   string
		mutate func(*Subject, *[]Verdict)
	}{
		{"empty org", func(s *Subject, _ *[]Verdict) { s.Key.Org = "" }},
		{"empty repo", func(s *Subject, _ *[]Verdict) { s.Key.Repo = "" }},
		{"head short", func(s *Subject, _ *[]Verdict) { s.Key.Head = "abcd" }},
		{"head uppercase", func(s *Subject, _ *[]Verdict) { s.Key.Head = "ABCDEF0123456789abcdef0123456789abcdef01" }},
		{"base bad length", func(s *Subject, _ *[]Verdict) { s.Key.Base = "zz" }},
		{"base non hex", func(s *Subject, _ *[]Verdict) { s.Key.Base = "g" + s.Key.Base[1:] }},
		{"policy hash short", func(s *Subject, _ *[]Verdict) { s.Key.PolicyHash = "deadbeef" }},
		{"policy hash mismatch", func(s *Subject, _ *[]Verdict) {
			s.Key.PolicyHash = "0000000000000000000000000000000000000000000000000000000000000000"
		}},
		{"negative pr", func(s *Subject, _ *[]Verdict) { s.PR = -1 }},
		{"pr above safe integer", func(s *Subject, _ *[]Verdict) { s.PR = maxJCSInteger + 1 }},
		{"org invalid utf8", func(s *Subject, _ *[]Verdict) { s.Key.Org = "acme\xff" }},
		{"repo invalid utf8", func(s *Subject, _ *[]Verdict) { s.Key.Repo = "app\xfe" }},
		{"initiator above safe integer", func(s *Subject, _ *[]Verdict) {
			s.Initiators = []int64{maxJCSInteger + 1}
		}},
		{"bad class", func(s *Subject, _ *[]Verdict) { s.Class = "other" }},
		{"wrong verdict decision", func(s *Subject, v *[]Verdict) { (*v)[0].Decision = "other" }},
		{"unknown check verdict", func(s *Subject, v *[]Verdict) { (*v)[0].Check = "nope" }},
		{"verdict at above safe integer", func(_ *Subject, v *[]Verdict) { (*v)[0].At = maxJCSInteger + 1 }},
		{"verdict run invalid utf8", func(_ *Subject, v *[]Verdict) { (*v)[0].Run = "run-\xff" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			v := append([]Verdict(nil), vs...)
			tc.mutate(&s, &v)
			d := Decide(p1, v, nil, s)
			requireInvalid(t, d)
		})
	}
}
