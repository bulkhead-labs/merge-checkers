package engine

import (
	"strings"
	"testing"
)

const (
	testOrg  = "acme"
	testRepo = "app"
	testHead = "0123456789abcdef0123456789abcdef01234567"
	testBase = "fedcba9876543210fedcba9876543210fedcba98"
)

func testKey(p Policy) Key {
	return Key{
		Org:        testOrg,
		Repo:       testRepo,
		Head:       testHead,
		Base:       testBase,
		BaseRef:    "main",
		PolicyHash: HashPolicy(p),
	}
}

func testSubject(p Policy, class ChangeClass, pr int64, initiators []int64) Subject {
	return Subject{
		Key:                testKey(p),
		PR:                 pr,
		Class:              class,
		Initiators:         initiators,
		InitiatorsComplete: true,
		DeniesKnown:        true,
	}
}

func testVerdict(s Subject, check string, kind VerdictKind, at int64) Verdict {
	return Verdict{
		Check:    check,
		Decision: DecisionID(s.Key),
		Kind:     kind,
		At:       at,
		Run:      "run-" + check,
	}
}

func testVerdictRun(s Subject, check string, kind VerdictKind, at int64, run string) Verdict {
	return Verdict{
		Check:    check,
		Decision: DecisionID(s.Key),
		Kind:     kind,
		At:       at,
		Run:      run,
	}
}

func policyWith(checks []Check, approvers ...string) Policy {
	p := DefaultPolicy(checks)
	p.Release.Approvers = approvers
	return p
}

func testAction(s Subject, nonce string, expires int64) ReleaseAction {
	return ReleaseAction{
		Action:     "release",
		Org:        s.Key.Org,
		Repo:       s.Key.Repo,
		PR:         s.PR,
		Head:       s.Key.Head,
		Base:       s.Key.Base,
		BaseRef:    s.Key.BaseRef,
		Decision:   DecisionID(s.Key),
		PolicyHash: s.Key.PolicyHash,
		Nonce:      nonce,
		Expires:    expires,
	}
}

func testSig(person string, githubID int64, action ReleaseAction, signedAt int64) Signature {
	digest, err := action.Digest()
	if err != nil {
		panic("testSig: action digest: " + err.Error())
	}
	return Signature{
		Person:       person,
		GitHubID:     githubID,
		Credential:   "cred-" + person,
		Digest:       digest,
		UserVerified: true,
		AAGUID:       "aaguid-test",
		UsableAfter:  0,
		SignedAt:     signedAt,
	}
}

func testRelease(action ReleaseAction, sigs ...Signature) Release {
	return Release{Action: action, Signatures: sigs}
}

func hasReason(reasons []Reason, code string) bool {
	for _, r := range reasons {
		if r.Code == code {
			return true
		}
	}
	return false
}

func hasReasonSubject(reasons []Reason, code, subject string) bool {
	for _, r := range reasons {
		if r.Code == code && r.Subject == subject {
			return true
		}
	}
	return false
}

func reasonCodes(reasons []Reason) []string {
	out := make([]string, len(reasons))
	for i, r := range reasons {
		out[i] = r.Code
	}
	return out
}

func requireInvalid(t *testing.T, d Decision) {
	t.Helper()
	if d.Valid {
		t.Fatal("decision is valid, want invalid")
	}
	if d.Outcome != OutcomeHeld {
		t.Errorf("outcome = %v, want held", d.Outcome)
	}
	if !hasReason(d.Reasons, "invalid_input") {
		t.Errorf("reasons = %v, want invalid_input", reasonCodes(d.Reasons))
	}
	if d.Releasable {
		t.Error("invalid decision is releasable")
	}
	if d.Passes() {
		t.Error("invalid decision passes")
	}
	if d.Released {
		t.Error("invalid decision was released")
	}
}

func requireNoReleaseCounted(t *testing.T, d Decision) {
	t.Helper()
	if d.Released {
		t.Error("decision released, want no counted release")
	}
	if d.Passes() {
		t.Error("decision passes, want not passing")
	}
	for _, rr := range d.Releases {
		if rr.Counted {
			t.Errorf("release %q counted, want not counted", rr.Nonce)
		}
	}
}

func releaseReason(rr ReleaseResult, code string) bool {
	return hasReason(rr.Reasons, code)
}

func mustOneRelease(t *testing.T, d Decision, nonce string) ReleaseResult {
	t.Helper()
	for _, rr := range d.Releases {
		if rr.Nonce == nonce {
			return rr
		}
	}
	t.Fatalf("no release result for nonce %q; got %+v", nonce, d.Releases)
	return ReleaseResult{}
}

func joinedCodes(reasons []Reason) string {
	return strings.Join(reasonCodes(reasons), ",")
}
