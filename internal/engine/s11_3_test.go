package engine

import (
	"encoding/json"
	"testing"
)

func TestS_11_3_ErrorHolds(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}, {ID: "tests"}}, "alice")
	s := testSubject(p, ClassOrdinary, 5, nil)
	d := Decide(p, []Verdict{
		testVerdict(s, "secrets", VerdictError, 10),
		testVerdict(s, "tests", VerdictPass, 11),
	}, nil, s)
	if d.Outcome != OutcomeHeld || d.Passes() {
		t.Fatalf("outcome=%v passes=%v, want held and not passing", d.Outcome, d.Passes())
	}
	if !hasReasonSubject(d.Reasons, "check_error", "secrets") {
		t.Errorf("reasons = %+v, want check_error secrets", d.Reasons)
	}
	if d.DenyWeight != 0 || d.PassWeight != 1 {
		t.Errorf("deny=%d pass=%d, want 0 and 1", d.DenyWeight, d.PassWeight)
	}
	if !d.Complete || !d.Releasable {
		t.Error("complete held-by-error decision should be complete and releasable")
	}
}

func TestS_11_3_AdvisoryErrorHolds(t *testing.T) {
	p := policyWith([]Check{
		{ID: "req", Mode: ModeRequired},
		{ID: "adv", Mode: ModeAdvisory},
	}, "alice")
	s := testSubject(p, ClassOrdinary, 5, nil)
	d := Decide(p, []Verdict{
		testVerdict(s, "req", VerdictPass, 10),
		testVerdict(s, "adv", VerdictError, 11),
	}, nil, s)
	if d.Outcome != OutcomeHeld || d.Passes() {
		t.Fatalf("outcome=%v passes=%v, want held and not passing", d.Outcome, d.Passes())
	}
	if !hasReasonSubject(d.Reasons, "check_error", "adv") {
		t.Errorf("reasons = %+v, want check_error adv", d.Reasons)
	}
	if d.PassWeight != 1 {
		t.Errorf("pass weight = %d, want 1", d.PassWeight)
	}
}

func TestS_11_3_ErrorBeatsPassThreshold(t *testing.T) {
	p := policyWith([]Check{{ID: "a"}, {ID: "b"}}, "alice")
	p.Thresholds = map[ChangeClass]Thresholds{
		ClassOrdinary:   {Hold: 1, Pass: 1},
		ClassSensitive:  {Hold: 1, Pass: 1},
		ClassPrivileged: {Hold: 1, Pass: 1},
	}
	s := testSubject(p, ClassOrdinary, 5, nil)
	d := Decide(p, []Verdict{
		testVerdict(s, "a", VerdictError, 10),
		testVerdict(s, "b", VerdictPass, 11),
	}, nil, s)
	if d.Outcome != OutcomeHeld || d.Passes() {
		t.Fatalf("outcome=%v passes=%v, want held and not passing", d.Outcome, d.Passes())
	}
	if !hasReasonSubject(d.Reasons, "check_error", "a") {
		t.Errorf("reasons = %+v, want check_error a", d.Reasons)
	}
	if d.PassWeight != 1 {
		t.Errorf("pass weight = %d, want 1 (threshold met but error holds)", d.PassWeight)
	}
}

func TestS_11_3_DuplicateVerdictMostSevereWins(t *testing.T) {
	p := policyWith([]Check{{ID: "c"}}, "alice")
	p.Thresholds = map[ChangeClass]Thresholds{
		ClassOrdinary:   {Hold: 1, Pass: 1},
		ClassSensitive:  {Hold: 1, Pass: 1},
		ClassPrivileged: {Hold: 1, Pass: 1},
	}
	s := testSubject(p, ClassOrdinary, 5, nil)
	cases := []struct {
		name    string
		a, b    VerdictKind
		outcome Outcome
		eff     VerdictKind
		deny    int
		pass    int
	}{
		{"pass+error", VerdictPass, VerdictError, OutcomeHeld, VerdictError, 0, 0},
		{"error+pass", VerdictError, VerdictPass, OutcomeHeld, VerdictError, 0, 0},
		{"pass+deny", VerdictPass, VerdictDeny, OutcomeHeld, VerdictDeny, 1, 0},
		{"deny+pass", VerdictDeny, VerdictPass, OutcomeHeld, VerdictDeny, 1, 0},
		{"grey+deny", VerdictGrey, VerdictDeny, OutcomeHeld, VerdictDeny, 1, 0},
		{"deny+grey", VerdictDeny, VerdictGrey, OutcomeHeld, VerdictDeny, 1, 0},
		{"pass+grey", VerdictPass, VerdictGrey, OutcomePending, VerdictGrey, 0, 0},
		{"grey+pass", VerdictGrey, VerdictPass, OutcomePending, VerdictGrey, 0, 0},
		{"pass+pass", VerdictPass, VerdictPass, OutcomeApproved, VerdictPass, 0, 1},
		{"deny+deny", VerdictDeny, VerdictDeny, OutcomeHeld, VerdictDeny, 1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vs := []Verdict{
				testVerdictRun(s, "c", tc.a, 10, "r1"),
				testVerdictRun(s, "c", tc.b, 11, "r2"),
			}
			d := Decide(p, vs, nil, s)
			if d.Outcome != tc.outcome {
				t.Errorf("outcome = %v, want %v", d.Outcome, tc.outcome)
			}
			if len(d.Verdicts) != 1 || d.Verdicts[0].Kind != tc.eff {
				t.Errorf("effective verdict = %+v, want kind %v", d.Verdicts, tc.eff)
			}
			if d.DenyWeight != tc.deny || d.PassWeight != tc.pass {
				t.Errorf("deny=%d pass=%d, want %d and %d", d.DenyWeight, d.PassWeight, tc.deny, tc.pass)
			}
		})
	}
}

func TestS_11_3_UnknownKindIsError(t *testing.T) {
	p := policyWith([]Check{{ID: "c"}}, "alice")
	s := testSubject(p, ClassOrdinary, 5, nil)
	v := testVerdict(s, "c", VerdictKind(99), 10)
	d := Decide(p, []Verdict{v}, nil, s)
	if d.Outcome != OutcomeHeld || d.Passes() {
		t.Fatalf("outcome=%v passes=%v, want held and not passing", d.Outcome, d.Passes())
	}
	if !hasReasonSubject(d.Reasons, "check_error", "c") {
		t.Errorf("reasons = %+v, want check_error c", d.Reasons)
	}
	if len(d.Verdicts) != 1 || d.Verdicts[0].Kind != VerdictError {
		t.Errorf("effective verdict = %+v, want error", d.Verdicts)
	}

	if _, err := json.Marshal(VerdictKind(99)); err == nil {
		t.Error("marshalling an unknown verdict kind succeeded")
	}
	if _, err := json.Marshal(Outcome(99)); err == nil {
		t.Error("marshalling an unknown outcome succeeded")
	}
	if _, err := json.Marshal(CheckMode(99)); err == nil {
		t.Error("marshalling an unknown check mode succeeded")
	}
	var k VerdictKind
	if err := json.Unmarshal([]byte(`"bogus"`), &k); err == nil {
		t.Error("unmarshalling an unknown verdict kind succeeded")
	}
	if err := json.Unmarshal([]byte(`1`), &k); err == nil {
		t.Error("unmarshalling a non-string verdict kind succeeded")
	}
	for in, want := range map[string]VerdictKind{"error": VerdictError, "pass": VerdictPass, "deny": VerdictDeny, "grey": VerdictGrey} {
		var got VerdictKind
		if err := json.Unmarshal([]byte(`"`+in+`"`), &got); err != nil || got != want {
			t.Errorf("unmarshal kind %q = %v, %v; want %v", in, got, err, want)
		}
	}
	var o Outcome
	if err := json.Unmarshal([]byte(`"bogus"`), &o); err == nil {
		t.Error("unmarshalling an unknown outcome succeeded")
	}
	if err := json.Unmarshal([]byte(`1`), &o); err == nil {
		t.Error("unmarshalling a non-string outcome succeeded")
	}
	for in, want := range map[string]Outcome{"held": OutcomeHeld, "pending": OutcomePending, "approved": OutcomeApproved} {
		var got Outcome
		if err := json.Unmarshal([]byte(`"`+in+`"`), &got); err != nil || got != want {
			t.Errorf("unmarshal outcome %q = %v, %v; want %v", in, got, err, want)
		}
	}
	var m CheckMode
	if err := json.Unmarshal([]byte(`"bogus"`), &m); err == nil {
		t.Error("unmarshalling an unknown check mode succeeded")
	}
	if err := json.Unmarshal([]byte(`1`), &m); err == nil {
		t.Error("unmarshalling a non-string check mode succeeded")
	}
	for in, want := range map[string]CheckMode{"required": ModeRequired, "advisory": ModeAdvisory} {
		var got CheckMode
		if err := json.Unmarshal([]byte(`"`+in+`"`), &got); err != nil || got != want {
			t.Errorf("unmarshal mode %q = %v, %v; want %v", in, got, err, want)
		}
	}
}

func TestS_11_3_DuplicateReasonsDedupe(t *testing.T) {
	p := policyWith([]Check{{ID: "c"}}, "alice")
	s := testSubject(p, ClassOrdinary, 5, nil)
	vs := []Verdict{
		testVerdictRun(s, "c", VerdictError, 10, "same-run"),
		testVerdictRun(s, "c", VerdictError, 10, "same-run"),
	}
	d := Decide(p, vs, nil, s)
	if len(d.Reasons) != 1 || d.Reasons[0].Code != "check_error" {
		t.Errorf("reasons = %+v, want one deduped check_error", d.Reasons)
	}
	// Identical-kind tie with different timestamps is still deterministic.
	vsTie := []Verdict{
		testVerdictRun(s, "c", VerdictError, 20, "same-run"),
		testVerdictRun(s, "c", VerdictError, 10, "same-run"),
	}
	dTie := Decide(p, vsTie, nil, s)
	if dTie.Outcome != OutcomeHeld || len(dTie.Reasons) != 1 {
		t.Errorf("tie decision = %+v, want held with one reason", dTie)
	}
}

func TestS_11_3_ErrorHoldIsReleasable(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 5, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictError, 100)}
	action := testAction(s, "nonce-err", 300)
	rel := testRelease(action, testSig("alice", 101, action, 150))
	d := Decide(p, vs, []Release{rel}, s)

	if d.Outcome != OutcomeHeld {
		t.Fatalf("outcome = %v, want held (release must not edit verdicts)", d.Outcome)
	}
	if !hasReasonSubject(d.Reasons, "check_error", "secrets") {
		t.Errorf("reasons = %+v, want check_error secrets", d.Reasons)
	}
	if !d.Releasable || !d.Released {
		t.Fatalf("releasable=%v released=%v, want both true", d.Releasable, d.Released)
	}
	if !d.Passes() {
		t.Error("held-by-error decision with a counted release should pass")
	}
}
