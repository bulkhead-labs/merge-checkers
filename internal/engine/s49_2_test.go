package engine

import "testing"

func TestS_49_2_IncompleteInitiatorsRefusesRelease(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	if p.Release.AllowInitiators {
		t.Fatal("default policy must keep the initiator rule on")
	}

	base := testSubject(p, ClassOrdinary, 7, []int64{101})
	if !base.InitiatorsComplete {
		t.Fatal("testSubject should set InitiatorsComplete=true")
	}
	vs := []Verdict{testVerdict(base, "secrets", VerdictDeny, 20)}
	action := testAction(base, "nonce-1", 300)
	sig := testSig("alice", 999, action, 50) // 999 is not an initiator
	rel := []Release{testRelease(action, sig)}

	t.Run("complete list counts the release", func(t *testing.T) {
		d := Decide(p, vs, rel, base)
		if d.Outcome != OutcomeHeld || !d.Releasable {
			t.Fatalf("outcome=%v releasable=%v, want held and releasable", d.Outcome, d.Releasable)
		}
		if !d.Released || !d.Passes() {
			t.Fatalf("complete list: released=%v passes=%v, want both true", d.Released, d.Passes())
		}
		rr := mustOneRelease(t, d, "nonce-1")
		if !rr.Counted {
			t.Errorf("release = %+v, want counted", rr)
		}
	})

	for _, tc := range []struct {
		name string
		s    Subject
	}{
		{"incomplete list refuses", func() Subject {
			s := base
			s.InitiatorsComplete = false
			return s
		}()},
		{"zero-value flag refuses", Subject{
			Key:        base.Key,
			PR:         base.PR,
			Class:      base.Class,
			Initiators: base.Initiators, DeniesKnown: true,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.s.InitiatorsComplete {
				t.Fatal("test subject should have InitiatorsComplete=false")
			}
			d := Decide(p, vs, rel, tc.s)
			if d.Outcome != OutcomeHeld || !d.Valid || !d.Complete || !d.Releasable {
				t.Fatalf("decision = outcome %v valid %v complete %v releasable %v, want unchanged held/valid/complete/releasable",
					d.Outcome, d.Valid, d.Complete, d.Releasable)
			}
			if !hasReason(d.Reasons, "deny_threshold") {
				t.Errorf("decision reasons = %v, want deny_threshold unchanged", reasonCodes(d.Reasons))
			}
			if d.Released || d.Passes() {
				t.Fatalf("incomplete list: released=%v passes=%v, want both false", d.Released, d.Passes())
			}
			rr := mustOneRelease(t, d, "nonce-1")
			if rr.Counted {
				t.Errorf("release = %+v, want not counted", rr)
			}
			if !hasReason(rr.Reasons, "initiators_incomplete") {
				t.Errorf("release reasons = %v, want initiators_incomplete", reasonCodes(rr.Reasons))
			}
			if len(rr.Reasons) != 1 {
				t.Errorf("release reasons = %v, want exactly initiators_incomplete", reasonCodes(rr.Reasons))
			}
			if len(rr.People) != 0 {
				t.Errorf("release people = %v, want empty", rr.People)
			}
		})
	}

	t.Run("allow_initiators counts even when incomplete", func(t *testing.T) {
		p2 := p
		p2.Release.AllowInitiators = true
		s2 := testSubject(p2, ClassOrdinary, 7, []int64{101})
		s2.InitiatorsComplete = false
		vs2 := []Verdict{testVerdict(s2, "secrets", VerdictDeny, 20)}
		action2 := testAction(s2, "nonce-2", 300)
		sig2 := testSig("alice", 101, action2, 50)
		d := Decide(p2, vs2, []Release{testRelease(action2, sig2)}, s2)
		if !d.Released || !d.Passes() {
			t.Fatalf("allow_initiators: released=%v passes=%v, want both true", d.Released, d.Passes())
		}
		rr := mustOneRelease(t, d, "nonce-2")
		if !rr.Counted || len(rr.Reasons) != 0 {
			t.Errorf("release = %+v, want counted with no reasons", rr)
		}
	})

	t.Run("approved on verdicts still passes when incomplete", func(t *testing.T) {
		s3 := testSubject(p, ClassOrdinary, 7, []int64{101})
		s3.InitiatorsComplete = false
		v := testVerdict(s3, "secrets", VerdictPass, 20)
		d := Decide(p, []Verdict{v}, nil, s3)
		if d.Outcome != OutcomeApproved || !d.Passes() {
			t.Fatalf("outcome=%v passes=%v, want approved and passing", d.Outcome, d.Passes())
		}
		if d.Released {
			t.Error("approved decision without releases reported released")
		}
	})
}
