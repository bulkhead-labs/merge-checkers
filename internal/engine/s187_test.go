package engine

import (
	"strings"
	"testing"
)

// TestS1879_LegacyKeyNeverPasses verifies an old empty-base_ref decision key
// still hashes to its pre-#187 id and digest, but Decide rejects it so an old
// decision can never pass.
func TestS1879_LegacyKeyNeverPasses(t *testing.T) {
	p := Policy{
		Checks: []Check{
			{ID: "secrets", Mode: ModeRequired, Weight: 2, ClassWeights: map[ChangeClass]int{ClassSensitive: 3}},
			{ID: "tests", Mode: ModeAdvisory, Weight: 1},
		},
		Thresholds: map[ChangeClass]Thresholds{
			ClassOrdinary:   {Hold: 2, Pass: 2},
			ClassSensitive:  {Hold: 3, Pass: 3},
			ClassPrivileged: {Hold: 1, Pass: 2},
		},
		Release: ReleaseRule{Required: 1, Approvers: []string{"alice"}},
	}
	key := Key{
		Org:        "acme",
		Repo:       "app",
		Head:       strings.Repeat("a", 40),
		Base:       strings.Repeat("b", 40),
		PolicyHash: HashPolicy(p),
	}
	const oldID = "131b69947c646f2d08e662653e788d45327ef0cc57c12a44bc269d339eb252ac"
	if got := DecisionID(key); got != oldID {
		t.Fatalf("legacy DecisionID = %s, want %s", got, oldID)
	}
	s := Subject{Key: key, PR: 7, Class: ClassOrdinary, InitiatorsComplete: true}
	v := Verdict{Check: "secrets", Decision: oldID, Kind: VerdictPass, At: 10, Run: "run"}
	d := Decide(p, []Verdict{v}, nil, s)
	if d.Valid || d.Passes() || !hasReason(d.Reasons, "invalid_input") {
		t.Fatalf("legacy decision = valid:%v passes:%v reasons:%v, want invalid non-passing", d.Valid, d.Passes(), reasonCodes(d.Reasons))
	}

	// Legacy release action digest stays identical when base_ref is omitted,
	// but it cannot count for a new key or a legacy invalid decision.
	oldAction := ReleaseAction{
		Action: "release", Org: "acme", Repo: "app", PR: 7,
		Head: strings.Repeat("a", 40), Base: strings.Repeat("b", 40),
		Decision: oldID, PolicyHash: key.PolicyHash, Nonce: "nonce-1", Expires: 1700000000,
	}
	digest, err := oldAction.Digest()
	if err != nil {
		t.Fatalf("legacy digest: %v", err)
	}
	const oldDigest = "a2c1eb2cd2e0567d896a69715ca0de80e04c72f82d9c6a9e2788d716c2e90724"
	const hex = "0123456789abcdef"
	var gotDigest []byte
	for _, b := range digest {
		gotDigest = append(gotDigest, hex[b>>4], hex[b&0x0f])
	}
	if string(gotDigest) != oldDigest {
		t.Errorf("legacy digest = %s, want %s", gotDigest, oldDigest)
	}
	sig := testSigForDigest("alice", 101, digest, 1)
	legacy := Decide(p, []Verdict{v}, []Release{testRelease(oldAction, sig)}, s)
	requireInvalid(t, legacy)

	// New base_ref changes the decision id: dev and main are distinct.
	devKey := key
	devKey.BaseRef = "dev"
	mainKey := key
	mainKey.BaseRef = "main"
	if DecisionID(devKey) == DecisionID(mainKey) {
		t.Fatal("dev and main decision ids collide")
	}

	// A release signed for one base_ref never counts for another base_ref on
	// the same head/base SHA.
	sMain := Subject{Key: mainKey, PR: 7, Class: ClassOrdinary, InitiatorsComplete: true}
	vDeny := Verdict{Check: "secrets", Decision: DecisionID(mainKey), Kind: VerdictDeny, At: 10, Run: "run"}
	testsMain := Verdict{Check: "tests", Decision: DecisionID(mainKey), Kind: VerdictPass, At: 10, Run: "run-tests"}
	actMain := testAction(sMain, "nonce-main", 300)
	sDev := Subject{Key: devKey, PR: 7, Class: ClassOrdinary, InitiatorsComplete: true}
	vDev := Verdict{Check: "secrets", Decision: DecisionID(devKey), Kind: VerdictDeny, At: 10, Run: "run"}
	testsDev := Verdict{Check: "tests", Decision: DecisionID(devKey), Kind: VerdictPass, At: 10, Run: "run-tests"}
	actDev := testAction(sDev, "nonce-dev", 300)
	// Sign the dev action but attach it to the main decision: key/base_ref/decision mismatch.
	dCross := Decide(p, []Verdict{vDev, testsDev}, []Release{testRelease(actMain, testSig("alice", 101, actMain, 50))}, sDev)
	requireNoReleaseCounted(t, dCross)
	if rr := mustOneRelease(t, dCross, "nonce-main"); !releaseReason(rr, "key_mismatch") {
		t.Errorf("cross-base release reasons = %v, want key_mismatch", reasonCodes(rr.Reasons))
	}
	// Releasing dev passes only dev's decision, not main's held decision.
	dDev := Decide(p, []Verdict{vDev, testsDev}, []Release{testRelease(actDev, testSig("alice", 101, actDev, 50))}, sDev)
	if !dDev.Passes() {
		t.Fatalf("released dev decision does not pass: %+v", dDev)
	}
	dMain := Decide(p, []Verdict{vDeny, testsMain}, []Release{testRelease(actDev, testSig("alice", 101, actDev, 50))}, sMain)
	requireNoReleaseCounted(t, dMain)
}
