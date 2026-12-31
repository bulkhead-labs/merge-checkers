package engine

import (
	"strings"
	"testing"
)

// TestS_455_2_ApprovedWithAdvisoryObjection proves scenario 2 on the real
// engine: an approved outcome does not mean every check passed, because an
// advisory check carries no weight and may object (deny) while the decision is
// still approved; an advisory error still holds it.
func TestS_455_2_ApprovedWithAdvisoryObjection(t *testing.T) {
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

	d := Decide(p, []Verdict{
		testVerdict(s, "req", VerdictPass, 10),
		testVerdict(s, "adv", VerdictDeny, 11),
	}, nil, s)
	if d.Outcome != OutcomeApproved || !d.Passes() {
		t.Fatalf("required pass with advisory deny: outcome=%v passes=%v, want approved and passing", d.Outcome, d.Passes())
	}
	if !d.Valid || !d.Complete {
		t.Errorf("valid=%v complete=%v, want both true", d.Valid, d.Complete)
	}
	if d.DenyWeight != 0 || d.PassWeight != 1 {
		t.Errorf("deny=%d pass=%d, want 0 and 1", d.DenyWeight, d.PassWeight)
	}
	if !hasReason(d.Reasons, "pass_threshold") {
		t.Errorf("reasons = %v, want pass_threshold", reasonCodes(d.Reasons))
	}
	for _, code := range []string{"check_error", "deny_threshold", "needs_person"} {
		if hasReason(d.Reasons, code) {
			t.Errorf("reasons = %v, want no %s", reasonCodes(d.Reasons), code)
		}
	}

	// An advisory check that does not pass (grey) neither holds nor blocks.
	grey := Decide(p, []Verdict{
		testVerdict(s, "req", VerdictPass, 10),
		testVerdict(s, "adv", VerdictGrey, 11),
	}, nil, s)
	if grey.Outcome != OutcomeApproved || !grey.Passes() {
		t.Errorf("required pass with advisory grey: outcome=%v passes=%v, want approved and passing", grey.Outcome, grey.Passes())
	}

	// An advisory error is not a mere objection: it holds the decision.
	held := Decide(p, []Verdict{
		testVerdict(s, "req", VerdictPass, 10),
		testVerdict(s, "adv", VerdictError, 11),
	}, nil, s)
	if held.Outcome != OutcomeHeld || held.Passes() {
		t.Fatalf("advisory error: outcome=%v passes=%v, want held and not passing", held.Outcome, held.Passes())
	}
	if !hasReasonSubject(held.Reasons, "check_error", "adv") {
		t.Errorf("reasons = %v, want check_error adv", reasonCodes(held.Reasons))
	}
}

// TestS455_RequiredBelowHoldStillApproves proves the other half of the
// approved wording: a required check can object below the hold threshold and
// the decision is still approved, because the required passes reach the pass
// threshold and the required deny weight stays below the hold threshold.
func TestS455_RequiredBelowHoldStillApproves(t *testing.T) {
	p := policyWith([]Check{
		{ID: "first", Mode: ModeRequired},
		{ID: "second", Mode: ModeRequired},
	}, "alice")
	p.Thresholds = map[ChangeClass]Thresholds{
		ClassOrdinary:   {Hold: 2, Pass: 1},
		ClassSensitive:  {Hold: 2, Pass: 1},
		ClassPrivileged: {Hold: 2, Pass: 1},
	}
	s := testSubject(p, ClassOrdinary, 9, nil)
	d := Decide(p, []Verdict{
		testVerdict(s, "first", VerdictPass, 10),
		testVerdict(s, "second", VerdictDeny, 11),
	}, nil, s)
	if d.Outcome != OutcomeApproved || !d.Passes() {
		t.Fatalf("one required pass and one required deny below hold: outcome=%v passes=%v, want approved and passing", d.Outcome, d.Passes())
	}
	if d.PassWeight != 1 || d.DenyWeight != 1 {
		t.Errorf("pass=%d deny=%d, want 1 and 1", d.PassWeight, d.DenyWeight)
	}
	if !hasReason(d.Reasons, "pass_threshold") {
		t.Errorf("reasons = %v, want pass_threshold", reasonCodes(d.Reasons))
	}
}

// TestS455_DecisionKeyIncludesBaseCommit proves that changing only the base
// commit SHA is a different decision key, so it is a new decision.
func TestS455_DecisionKeyIncludesBaseCommit(t *testing.T) {
	p := policyWith([]Check{{ID: "req", Mode: ModeRequired}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	id := DecisionID(s.Key)
	if id == "" {
		t.Fatal("DecisionID is empty for a valid key")
	}
	s.Key.Base = strings.Repeat("c", 40)
	if got := DecisionID(s.Key); got == id || got == "" {
		t.Fatalf("DecisionID with a changed base commit = %q, want a different non-empty id from %q", got, id)
	}
}
