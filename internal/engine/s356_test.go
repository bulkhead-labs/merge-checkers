package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// s356Running stands for a check that has not answered yet.
const s356Running = VerdictKind(255)

func s356Deny(n byte, person string, needed int) Deny {
	return Deny{ID: strings.Repeat(string(n), 64), Person: person, Needed: needed}
}

// s356Case returns a one-check policy with three approvers, the subject with
// denies and the check's verdict.
func s356Case(kind VerdictKind, denies ...Deny) (Policy, Subject, []Verdict) {
	p := policyWith([]Check{{ID: "review", Mode: ModeRequired}}, "alice", "bob", "carol")
	s := testSubject(p, ClassOrdinary, 7, []int64{101})
	s.Denies = denies
	if kind == s356Running {
		return p, s, nil
	}
	return p, s, []Verdict{testVerdict(s, "review", kind, 100)}
}

func TestS356_1_OneDenyStopsAnyOutcome(t *testing.T) {
	for name, tc := range map[string]struct {
		kind    VerdictKind
		outcome Outcome
	}{
		"held":     {VerdictDeny, OutcomeHeld},
		"approved": {VerdictPass, OutcomeApproved},
		"running":  {s356Running, OutcomePending},
	} {
		t.Run(name, func(t *testing.T) {
			p, s, vs := s356Case(tc.kind, s356Deny('a', "alice", 1))
			d := Decide(p, vs, nil, s)
			if !d.Valid || d.Passes() || d.Deny != DenyStops || !hasReason(d.Reasons, "person_denied") {
				t.Errorf("decision = %+v, want stopped by the deny", d)
			}
			if d.Outcome != tc.outcome {
				t.Errorf("outcome = %v, want %v from the checks alone", d.Outcome, tc.outcome)
			}
			if d.Releasable != d.Complete {
				t.Errorf("releasable = %v, complete = %v, want equal", d.Releasable, d.Complete)
			}
		})
	}
}

func TestS356_8_BelowTheNumberIsANoOp(t *testing.T) {
	for name, denies := range map[string][]Deny{
		"one of two":  {s356Deny('a', "alice", 2)},
		"alice twice": {s356Deny('a', "alice", 2), s356Deny('b', "alice", 2)},
	} {
		p, s, vs := s356Case(VerdictPass, denies...)
		if d := Decide(p, vs, nil, s); !d.Passes() || d.Deny != DenyBelow || hasReason(d.Reasons, "person_denied") {
			t.Errorf("%s: passing decision = %+v, want still passing", name, d)
		}
		p, s, vs = s356Case(VerdictDeny, denies...)
		if d := Decide(p, vs, nil, s); d.Passes() || d.Deny != DenyBelow || d.Outcome != OutcomeHeld {
			t.Errorf("%s: held decision = %+v, want still held", name, d)
		}
	}
	p, s, vs := s356Case(VerdictPass, s356Deny('a', "alice", 2), s356Deny('b', "bob", 2))
	if d := Decide(p, vs, nil, s); d.Passes() || d.Deny != DenyStops {
		t.Errorf("two people = %+v, want stopped", d)
	}
}

func TestS356_9_TheSmallestNumberNeededCounts(t *testing.T) {
	p, s, vs := s356Case(VerdictPass, s356Deny('a', "alice", 1))
	p.Release.DeniesRequired = 2
	s.Key = testKey(p)
	vs[0].Decision = DecisionID(s.Key)
	if d := Decide(p, vs, nil, s); d.Passes() || d.Deny != DenyStops {
		t.Errorf("after raising to 2 = %+v, want still denied", d)
	}
	// A later deny that needed more people does not raise the number either.
	s.Denies = append(s.Denies, s356Deny('b', "alice", 2))
	if d := Decide(p, vs, nil, s); d.Passes() || d.Deny != DenyStops {
		t.Errorf("with a later deny = %+v, want still denied", d)
	}
}

// The canonical JSON below is what was hashed and signed before denies existed.
func TestS356_10_OldPoliciesAndReleasesKeepTheirBytes(t *testing.T) {
	p := Policy{
		Checks:  []Check{{ID: "review", Mode: ModeRequired, Weight: 1}},
		Release: ReleaseRule{Required: 1, Approvers: []string{"alice", "bob"}},
	}
	const canonicalPolicy = `{"checks":[{"class_weights":null,"id":"review","mode":"required","weight":1}],"release":{"aaguids":null,"allow_initiators":false,"allow_synced_passkeys":false,"approvers":["alice","bob"],"required":1},"thresholds":null}`
	if want := fmt.Sprintf("%x", sha256.Sum256([]byte(canonicalPolicy))); HashPolicy(p) != want {
		t.Errorf("policy hash = %s, want %s", HashPolicy(p), want)
	}
	if p.DeniesNeeded() != 1 {
		t.Errorf("unset number = %d, want 1", p.DeniesNeeded())
	}
	explicit := p
	explicit.Release.DeniesRequired = 1
	if HashPolicy(p) == HashPolicy(explicit) {
		t.Error("the number is not part of the policy hash")
	}

	action := ReleaseAction{
		Action: "release", Org: "acme", Repo: "app", PR: 7, Head: strings.Repeat("a", 40), Base: strings.Repeat("b", 40),
		BaseRef: "main", Decision: strings.Repeat("c", 64), PolicyHash: strings.Repeat("d", 64), Nonce: "n", Expires: 9,
	}
	const canonical = `{"action":"release","base":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","base_ref":"main","decision":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","expires":9,"head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","nonce":"n","org":"acme","policy_hash":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","pr":7,"repo":"app"}`
	got, err := action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if want := sha256.Sum256([]byte(canonical)); got != want {
		t.Errorf("release digest = %x, want %x", got, want)
	}
	action.Overrules = strings.Repeat("e", 64)
	if with, _ := action.Digest(); with == got {
		t.Error("overrules is not part of the signed digest")
	}
}

func TestS356_11_ReleaseMustListTheDenies(t *testing.T) {
	a, b := s356Deny('a', "alice", 1), s356Deny('b', "bob", 1)
	unknown := strings.Repeat("c", 64)
	for name, tc := range map[string]struct {
		overrules string
		counted   bool
	}{
		"all":         {a.ID + "," + b.ID, true},
		"none":        {"", false},
		"some":        {a.ID, false},
		"unknown id":  {a.ID + "," + b.ID + "," + unknown, false},
		"unsorted":    {b.ID + "," + a.ID, false},
		"repeated id": {a.ID + "," + a.ID + "," + b.ID, false},
		"malformed":   {a.ID + "," + b.ID + ",", false},
	} {
		for _, kind := range []VerdictKind{VerdictPass, VerdictDeny} {
			p, s, vs := s356Case(kind, a, b)
			action := testAction(s, "n1", 1000)
			action.Overrules = tc.overrules
			d := Decide(p, vs, []Release{testRelease(action, testSig("carol", 303, action, 200))}, s)
			if d.Passes() != tc.counted || d.Released != tc.counted {
				t.Errorf("%s: passes = %v released = %v, want %v", name, d.Passes(), d.Released, tc.counted)
			}
			want := DenyStops
			if tc.counted {
				want = DenyOverruled
			} else if d.Valid && !releaseReason(mustOneRelease(t, d, "n1"), "deny_not_overruled") {
				t.Errorf("%s: reasons = %+v, want deny_not_overruled", name, d.Releases)
			}
			if d.Valid && d.Deny != want {
				t.Errorf("%s: deny = %v, want %v", name, d.Deny, want)
			}
		}
	}

	// A release that lists a deny which is not on the commit never counts.
	p, s, vs := s356Case(VerdictDeny)
	action := testAction(s, "n1", 1000)
	action.Overrules = a.ID
	requireNoReleaseCounted(t, Decide(p, vs, []Release{testRelease(action, testSig("carol", 303, action, 200))}, s))

	// A deny below the number does not have to be listed.
	p, s, vs = s356Case(VerdictDeny, s356Deny('a', "alice", 2))
	action = testAction(s, "n1", 1000)
	if d := Decide(p, vs, []Release{testRelease(action, testSig("carol", 303, action, 200))}, s); !d.Released || d.Deny != DenyBelow {
		t.Errorf("release with a deny below the number = %+v, want released", d)
	}
}

func TestS356_16_UnknownOrInvalidDeniesNeverPass(t *testing.T) {
	good := s356Deny('a', "alice", 1)
	for name, mutate := range map[string]func(*Subject){
		"zero value":    func(s *Subject) { *s = Subject{} },
		"not known":     func(s *Subject) { s.DeniesKnown = false },
		"bad id":        func(s *Subject) { s.Denies = []Deny{{ID: "x", Person: "alice", Needed: 1}} },
		"no person":     func(s *Subject) { s.Denies = []Deny{{ID: good.ID, Needed: 1}} },
		"needed zero":   func(s *Subject) { s.Denies = []Deny{{ID: good.ID, Person: "alice"}} },
		"same id twice": func(s *Subject) { s.Denies = []Deny{good, good} },
	} {
		p, s, vs := s356Case(VerdictPass)
		mutate(&s)
		d := Decide(p, vs, nil, s)
		if d.Valid || d.Passes() || d.Deny != DenyUnknown {
			t.Errorf("%s: decision = %+v, want invalid", name, d)
		}
	}
	if (Decision{}).Passes() {
		t.Error("zero decision passes")
	}
}

func TestS356_19_NumberIsBoundedByTheApprovers(t *testing.T) {
	p, _, _ := s356Case(VerdictPass)
	for n, ok := range map[int]bool{-1: false, 0: true, 1: true, 3: true, 4: false} {
		p.Release.DeniesRequired = n
		if err := ValidatePolicy(p); (err == nil) != ok {
			t.Errorf("denies_required %d: err = %v, want valid %v", n, err, ok)
		}
	}
}

func TestS356_15_DenyDigestIsItsOwn(t *testing.T) {
	a := DenyAction{Action: ActionDeny, Org: "acme", Repo: "app", PR: 7, Reason: "no", Nonce: "n", Expires: 9}
	id, err := a.ID()
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := a.Digest()
	if id != hex.EncodeToString(digest[:]) {
		t.Errorf("id = %s, want the digest", id)
	}
	b := a
	b.Reason = "yes"
	if other, _ := b.ID(); other == id {
		t.Error("the id does not cover the reason")
	}
	r := ReleaseAction{Action: "release", Org: "acme", Repo: "app", PR: 7, Nonce: "n", Expires: 9}
	if rd, _ := r.Digest(); rd == digest {
		t.Error("a deny and a release share a digest")
	}
}
