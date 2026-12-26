package engine

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestS_11_4_ValidReleaseCounts(t *testing.T) {
	p := policyWith([]Check{{ID: "a"}, {ID: "b"}}, "alice", "bob")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{
		testVerdict(s, "a", VerdictDeny, 20),
		testVerdict(s, "b", VerdictPass, 21),
	}

	action := testAction(s, "nonce-1", 300)
	d := Decide(p, vs, []Release{testRelease(action, testSig("alice", 101, action, 50))}, s)
	if d.Outcome != OutcomeHeld {
		t.Fatalf("outcome = %v, want held", d.Outcome)
	}
	if !d.Released || !d.Passes() {
		t.Fatalf("released=%v passes=%v, want both true", d.Released, d.Passes())
	}
	rr := mustOneRelease(t, d, "nonce-1")
	if !rr.Counted || len(rr.People) != 1 || rr.People[0] != "alice" {
		t.Errorf("release result = %+v, want counted with alice", rr)
	}
	if len(rr.Reasons) != 0 {
		t.Errorf("release reasons = %+v, want none", rr.Reasons)
	}

	// 2 of 2 distinct people.
	p2 := p
	p2.Release.Required = 2
	s2 := testSubject(p2, ClassOrdinary, 7, nil)
	vs2 := []Verdict{
		testVerdict(s2, "a", VerdictDeny, 20),
		testVerdict(s2, "b", VerdictPass, 21),
	}
	action2 := testAction(s2, "nonce-2", 300)
	two := Decide(p2, vs2, []Release{testRelease(action2,
		testSig("alice", 101, action2, 50),
		testSig("bob", 102, action2, 51),
	)}, s2)
	if !two.Released || !two.Passes() {
		t.Fatalf("2 of 2: released=%v passes=%v, want both true", two.Released, two.Passes())
	}
	rr2 := mustOneRelease(t, two, "nonce-2")
	if len(rr2.People) != 2 || rr2.People[0] != "alice" || rr2.People[1] != "bob" {
		t.Errorf("2 of 2 people = %v, want [alice bob]", rr2.People)
	}

	// 1 of 2 does not count.
	oneOfTwo := Decide(p2, vs2, []Release{testRelease(action2, testSig("alice", 101, action2, 50))}, s2)
	requireNoReleaseCounted(t, oneOfTwo)
	rr3 := mustOneRelease(t, oneOfTwo, "nonce-2")
	if !releaseReason(rr3, "too_few_people") {
		t.Errorf("1 of 2 reasons = %v, want too_few_people", reasonCodes(rr3.Reasons))
	}

	// A complete needs-person decision is releasable too.
	p3 := policyWith([]Check{{ID: "c"}}, "alice")
	s3 := testSubject(p3, ClassOrdinary, 7, nil)
	vs3 := []Verdict{testVerdict(s3, "c", VerdictGrey, 20)}
	action3 := testAction(s3, "nonce-3", 300)
	needsPerson := Decide(p3, vs3, []Release{testRelease(action3, testSig("alice", 101, action3, 50))}, s3)
	if needsPerson.Outcome != OutcomePending || !needsPerson.Releasable {
		t.Fatalf("outcome=%v releasable=%v, want pending and releasable", needsPerson.Outcome, needsPerson.Releasable)
	}
	if !needsPerson.Released || !needsPerson.Passes() {
		t.Errorf("needs-person release: released=%v passes=%v, want both true", needsPerson.Released, needsPerson.Passes())
	}
}

func TestS_11_4_EachSignedFieldBinds(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}
	base := testAction(s, "nonce-1", 200)

	mutations := []struct {
		name   string
		code   string
		mutate func(*ReleaseAction)
	}{
		{"action", "wrong_action", func(a *ReleaseAction) { a.Action = "approve" }},
		{"org", "key_mismatch", func(a *ReleaseAction) { a.Org = "other" }},
		{"repo", "key_mismatch", func(a *ReleaseAction) { a.Repo = "other" }},
		{"pr", "key_mismatch", func(a *ReleaseAction) { a.PR = 8 }},
		{"head", "key_mismatch", func(a *ReleaseAction) { a.Head = strings.Repeat("1", 40) }},
		{"base", "key_mismatch", func(a *ReleaseAction) { a.Base = strings.Repeat("2", 40) }},
		{"base_ref", "key_mismatch", func(a *ReleaseAction) { a.BaseRef = "dev" }},
		{"decision", "decision_mismatch", func(a *ReleaseAction) { a.Decision = strings.Repeat("0", 64) }},
		{"policy_hash", "key_mismatch", func(a *ReleaseAction) { a.PolicyHash = strings.Repeat("0", 64) }},
		{"nonce", "nonce_reused", func(a *ReleaseAction) { a.Nonce = "" }},
		{"expires", "expired", func(a *ReleaseAction) { a.Expires = 0 }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			action := base
			tc.mutate(&action)
			sig := testSig("alice", 101, action, 150) // digest recomputed over the mutated action
			d := Decide(p, vs, []Release{testRelease(action, sig)}, s)
			requireNoReleaseCounted(t, d)
			rr := mustOneRelease(t, d, action.Nonce)
			if rr.Counted {
				t.Fatalf("release with mutated %s counted", tc.name)
			}
			if !releaseReason(rr, tc.code) {
				t.Errorf("mutated %s reasons = %v, want %s", tc.name, reasonCodes(rr.Reasons), tc.code)
			}
		})
	}
}

func TestS_11_4_DigestMismatch(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}
	base := testAction(s, "nonce-1", 200)
	baseSig := testSig("alice", 101, base, 150)

	mutations := []struct {
		name   string
		mutate func(*ReleaseAction)
	}{
		{"action", func(a *ReleaseAction) { a.Action = "approve" }},
		{"org", func(a *ReleaseAction) { a.Org = "other" }},
		{"repo", func(a *ReleaseAction) { a.Repo = "other" }},
		{"pr", func(a *ReleaseAction) { a.PR = 8 }},
		{"head", func(a *ReleaseAction) { a.Head = strings.Repeat("1", 40) }},
		{"base", func(a *ReleaseAction) { a.Base = strings.Repeat("2", 40) }},
		{"decision", func(a *ReleaseAction) { a.Decision = strings.Repeat("0", 64) }},
		{"policy_hash", func(a *ReleaseAction) { a.PolicyHash = strings.Repeat("0", 64) }},
		{"nonce", func(a *ReleaseAction) { a.Nonce = "nonce-2" }},
		{"expires", func(a *ReleaseAction) { a.Expires = 400 }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			action := base
			tc.mutate(&action)
			sig := baseSig // digest still covers the unmutated action
			d := Decide(p, vs, []Release{testRelease(action, sig)}, s)
			requireNoReleaseCounted(t, d)
			rr := mustOneRelease(t, d, action.Nonce)
			if !releaseReason(rr, "digest_mismatch") {
				t.Errorf("mutated %s reasons = %v, want digest_mismatch", tc.name, reasonCodes(rr.Reasons))
			}
		})
	}

	action := base
	sig := baseSig
	sig.Digest = [32]byte{}
	d := Decide(p, vs, []Release{testRelease(action, sig)}, s)
	requireNoReleaseCounted(t, d)
	if rr := mustOneRelease(t, d, "nonce-1"); !releaseReason(rr, "digest_mismatch") {
		t.Errorf("zero digest reasons = %v, want digest_mismatch", reasonCodes(rr.Reasons))
	}
}

func TestS_11_4_DigestFailureFailsClosed(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}

	cases := []struct {
		name   string
		mutate func(*ReleaseAction)
	}{
		{"expires above safe integer", func(a *ReleaseAction) { a.Expires = maxJCSInteger + 1 }},
		{"expires below safe integer", func(a *ReleaseAction) { a.Expires = -maxJCSInteger - 1 }},
		{"pr above safe integer", func(a *ReleaseAction) { a.PR = maxJCSInteger + 1 }},
		{"invalid utf8 nonce", func(a *ReleaseAction) { a.Nonce = "nonce-\xff" }},
		{"invalid utf8 org", func(a *ReleaseAction) { a.Org = "acme\xff" }},
		{"invalid utf8 repo", func(a *ReleaseAction) { a.Repo = "app\xfe" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			action := testAction(s, "nonce-zero", 300)
			tc.mutate(&action)
			digest, err := action.Digest()
			if err == nil {
				t.Fatalf("Digest() = %x, nil; want error", digest)
			}
			if digest != ([32]byte{}) {
				t.Fatalf("Digest() on error = %x, want zero", digest)
			}
			sig := Signature{
				Person:       "alice",
				GitHubID:     101,
				Credential:   "cred-alice",
				Digest:       [32]byte{},
				UserVerified: true,
				AAGUID:       "aaguid-test",
				SignedAt:     150,
			}
			d := Decide(p, vs, []Release{testRelease(action, sig)}, s)
			requireNoReleaseCounted(t, d)
			rr := mustOneRelease(t, d, action.Nonce)
			if !releaseReason(rr, "invalid_action") {
				t.Errorf("reasons = %v, want invalid_action", reasonCodes(rr.Reasons))
			}
		})
	}

	// The same out-of-range action with a signature whose digest matches a
	// recomputed-looking zero can never count.
	zeroAction := testAction(s, "nonce-zero", maxJCSInteger+1)
	zeroSig := testSigForDigest("alice", 101, [32]byte{}, 150)
	d := Decide(p, vs, []Release{testRelease(zeroAction, zeroSig)}, s)
	requireNoReleaseCounted(t, d)
	if rr := mustOneRelease(t, d, "nonce-zero"); !releaseReason(rr, "invalid_action") {
		t.Errorf("zero-digest out-of-range reasons = %v, want invalid_action", reasonCodes(rr.Reasons))
	}

	// A release must carry PR > 0; zero PR cannot pass the key binding.
	zeroPR := testAction(s, "nonce-pr-zero", 300)
	zeroPR.PR = 0
	zeroPRDigest, err := zeroPR.Digest()
	if err != nil {
		t.Fatalf("zero-PR Digest: %v", err)
	}
	d = Decide(p, vs, []Release{testRelease(zeroPR, testSigForDigest("alice", 101, zeroPRDigest, 150))}, s)
	requireNoReleaseCounted(t, d)
	if rr := mustOneRelease(t, d, "nonce-pr-zero"); !releaseReason(rr, "key_mismatch") {
		t.Errorf("zero-PR reasons = %v, want key_mismatch", reasonCodes(rr.Reasons))
	}
	// A merge group (PR 0) is not releasable either.
	sZeroPR := testSubject(p, ClassOrdinary, 0, nil)
	vsZeroPR := []Verdict{testVerdict(sZeroPR, "secrets", VerdictDeny, 100)}
	mergeAction := testAction(sZeroPR, "nonce-merge", 300)
	d = Decide(p, vsZeroPR, []Release{testRelease(mergeAction, testSig("alice", 101, mergeAction, 150))}, sZeroPR)
	requireNoReleaseCounted(t, d)
	if rr := mustOneRelease(t, d, "nonce-merge"); !releaseReason(rr, "key_mismatch") {
		t.Errorf("merge-group release reasons = %v, want key_mismatch", reasonCodes(rr.Reasons))
	}
}

func testSigForDigest(person string, githubID int64, digest [32]byte, signedAt int64) Signature {
	return Signature{
		Person:       person,
		GitHubID:     githubID,
		Credential:   "cred-" + person,
		Digest:       digest,
		UserVerified: true,
		AAGUID:       "aaguid-test",
		SignedAt:     signedAt,
	}
}

func TestS_11_4_InvalidSignatureFailsClosed(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}
	action := testAction(s, "nonce-1", 300)
	digest, err := action.Digest()
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	base := testSigForDigest("alice", 101, digest, 150)

	cases := []struct {
		name   string
		mutate func(*Signature)
	}{
		{"invalid utf8 person", func(sig *Signature) { sig.Person = "alice\xff" }},
		{"invalid utf8 credential", func(sig *Signature) { sig.Credential = "cred-\xfe" }},
		{"invalid utf8 aaguid", func(sig *Signature) { sig.AAGUID = "aaguid-\xff" }},
		{"github id above safe integer", func(sig *Signature) { sig.GitHubID = maxJCSInteger + 1 }},
		{"usable after above safe integer", func(sig *Signature) { sig.UsableAfter = maxJCSInteger + 1 }},
		{"signed at above safe integer", func(sig *Signature) { sig.SignedAt = maxJCSInteger + 1 }},
		{"signed at below safe integer", func(sig *Signature) { sig.SignedAt = -maxJCSInteger - 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sig := base
			tc.mutate(&sig)
			d := Decide(p, vs, []Release{testRelease(action, sig)}, s)
			requireNoReleaseCounted(t, d)
			rr := mustOneRelease(t, d, "nonce-1")
			if !releaseReason(rr, "invalid_signature") {
				t.Errorf("reasons = %v, want invalid_signature", reasonCodes(rr.Reasons))
			}
		})
	}
}

func TestS_11_4_InvalidUTF8NoHashCollision(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	validHash := HashPolicy(p)
	for _, bad := range []string{"alice\xff", "alice\xfe"} {
		pBad := p
		pBad.Release.Approvers = []string{bad}
		if err := ValidatePolicy(pBad); err == nil {
			t.Errorf("ValidatePolicy(%q) = nil, want error", bad)
		}
		if got := HashPolicy(pBad); got != "" {
			t.Errorf("HashPolicy(%q) = %q, want empty failure sentinel", bad, got)
		}
	}
	pReplacement := p
	pReplacement.Release.Approvers = []string{"alice\ufffd"}
	if err := ValidatePolicy(pReplacement); err != nil {
		t.Fatalf("ValidatePolicy(U+FFFD approver): %v", err)
	}
	if got := HashPolicy(pReplacement); got == "" || got == validHash {
		t.Errorf("HashPolicy(U+FFFD) = %q, want a distinct non-empty hash", got)
	}

	s := testSubject(p, ClassOrdinary, 7, nil)
	for _, bad := range []string{"acme\xff", "acme\xfe"} {
		key := s.Key
		key.Org = bad
		if id := DecisionID(key); id != "" {
			t.Errorf("DecisionID(%q) = %q, want empty failure sentinel", bad, id)
		}
	}
	badSubject := s
	badSubject.Key.Org = "acme\xff"
	d := Decide(p, []Verdict{testVerdict(badSubject, "secrets", VerdictDeny, 100)}, nil, badSubject)
	requireInvalid(t, d)

	validAction := testAction(s, "nonce-ok", 300)
	validDigest, err := validAction.Digest()
	if err != nil {
		t.Fatalf("valid Digest: %v", err)
	}
	replacement := testAction(s, "nonce-\ufffd", 300)
	replacementDigest, err := replacement.Digest()
	if err != nil {
		t.Fatalf("U+FFFD Digest: %v", err)
	}
	if replacementDigest == validDigest {
		t.Error("distinct valid nonces hashed to the same digest")
	}
	for _, bad := range []string{"nonce-\xff", "nonce-\xfe"} {
		action := testAction(s, bad, 300)
		if got, err := action.Digest(); err == nil {
			t.Errorf("Digest(%q) = %x, nil; want error", bad, got)
		}
	}
}

func TestS_11_4_HostileReleaseOrderIsDeterministic(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}

	actionA := testAction(s, "shared", 300)
	actionB := actionA
	actionB.Expires = maxJCSInteger + 1
	sigA := Signature{
		Person:       "alice\xff",
		GitHubID:     maxJCSInteger + 1,
		Credential:   "cred-\xfe",
		Digest:       [32]byte{},
		UserVerified: true,
		AAGUID:       "aaguid-\xff",
		UsableAfter:  maxJCSInteger + 1,
		SignedAt:     maxJCSInteger + 1,
	}
	relA := testRelease(actionA, sigA)
	sigB := sigA
	sigB.Person = "alice\xfe"
	relB := testRelease(actionB, sigB)

	d1 := Decide(p, vs, []Release{relA, relB}, s)
	d2 := Decide(p, vs, []Release{relB, relA}, s)
	requireNoReleaseCounted(t, d1)
	requireNoReleaseCounted(t, d2)
	j1, err := json.Marshal(d1)
	if err != nil {
		t.Fatalf("marshal d1: %v", err)
	}
	j2, err := json.Marshal(d2)
	if err != nil {
		t.Fatalf("marshal d2: %v", err)
	}
	if !bytes.Equal(j1, j2) {
		t.Errorf("release order depends on input order:\n%s\n%s", j1, j2)
	}
}

func TestS_11_4_Expired(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}

	action := testAction(s, "at-expiry", 150)
	atBoundary := Decide(p, vs, []Release{testRelease(action, testSig("alice", 101, action, 150))}, s)
	if !atBoundary.Released || !atBoundary.Passes() {
		t.Fatalf("signed at expiry: released=%v passes=%v, want both true", atBoundary.Released, atBoundary.Passes())
	}

	action2 := testAction(s, "past-expiry", 150)
	past := Decide(p, vs, []Release{testRelease(action2, testSig("alice", 101, action2, 151))}, s)
	requireNoReleaseCounted(t, past)
	if rr := mustOneRelease(t, past, "past-expiry"); !releaseReason(rr, "expired") {
		t.Errorf("past expiry reasons = %v, want expired", reasonCodes(rr.Reasons))
	}
}

func TestS_11_4_NotYetUsable(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}
	action := testAction(s, "nonce-1", 300)

	ready := testSig("alice", 101, action, 150)
	ready.UsableAfter = 150
	dReady := Decide(p, vs, []Release{testRelease(action, ready)}, s)
	if !dReady.Released || !dReady.Passes() {
		t.Fatalf("signed at usable-after: released=%v passes=%v, want both true", dReady.Released, dReady.Passes())
	}

	early := testSig("alice", 101, action, 149)
	early.UsableAfter = 150
	dEarly := Decide(p, vs, []Release{testRelease(action, early)}, s)
	requireNoReleaseCounted(t, dEarly)
	if rr := mustOneRelease(t, dEarly, "nonce-1"); !releaseReason(rr, "not_yet_usable") {
		t.Errorf("early reasons = %v, want not_yet_usable", reasonCodes(rr.Reasons))
	}
}

func TestS_11_4_UserNotVerified(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}
	action := testAction(s, "nonce-1", 300)
	sig := testSig("alice", 101, action, 150)
	sig.UserVerified = false
	d := Decide(p, vs, []Release{testRelease(action, sig)}, s)
	requireNoReleaseCounted(t, d)
	if rr := mustOneRelease(t, d, "nonce-1"); !releaseReason(rr, "user_not_verified") {
		t.Errorf("reasons = %v, want user_not_verified", reasonCodes(rr.Reasons))
	}

	// Two failing signatures of the same person dedupe their reason.
	sig2 := sig
	sig2.Credential = "cred-alice-2"
	d2 := Decide(p, vs, []Release{testRelease(action, sig, sig2)}, s)
	requireNoReleaseCounted(t, d2)
	rr := mustOneRelease(t, d2, "nonce-1")
	count := 0
	for _, r := range rr.Reasons {
		if r.Code == "user_not_verified" {
			count++
		}
	}
	if count != 1 || !releaseReason(rr, "too_few_people") {
		t.Errorf("deduped reasons = %+v, want one user_not_verified and too_few_people", rr.Reasons)
	}
}

func TestS_11_4_SyncedPasskeyRefusedByDefault(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}
	action := testAction(s, "nonce-1", 300)
	sig := testSig("alice", 101, action, 150)
	sig.BackupEligible = true
	d := Decide(p, vs, []Release{testRelease(action, sig)}, s)
	requireNoReleaseCounted(t, d)
	if rr := mustOneRelease(t, d, "nonce-1"); !releaseReason(rr, "synced_passkey_not_allowed") {
		t.Errorf("default reasons = %v, want synced_passkey_not_allowed", reasonCodes(rr.Reasons))
	}

	p2 := p
	p2.Release.AllowSyncedPasskeys = true
	s2 := testSubject(p2, ClassOrdinary, 7, nil)
	vs2 := []Verdict{testVerdict(s2, "secrets", VerdictDeny, 100)}
	action2 := testAction(s2, "nonce-2", 300)
	sig2 := testSig("alice", 101, action2, 150)
	sig2.BackupEligible = true
	d2 := Decide(p2, vs2, []Release{testRelease(action2, sig2)}, s2)
	if !d2.Released || !d2.Passes() {
		t.Fatalf("allowed synced passkey: released=%v passes=%v, want both true", d2.Released, d2.Passes())
	}
}

func TestS_11_4_AAGUIDAllowlist(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	p.Release.AAGUIDs = []string{"aaguid-yubi", "aaguid-other"}
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}

	action := testAction(s, "nonce-ok", 300)
	okSig := testSig("alice", 101, action, 150)
	okSig.AAGUID = "aaguid-yubi"
	dOK := Decide(p, vs, []Release{testRelease(action, okSig)}, s)
	if !dOK.Released || !dOK.Passes() {
		t.Fatalf("allowed AAGUID: released=%v passes=%v, want both true", dOK.Released, dOK.Passes())
	}

	for _, aaguid := range []string{"aaguid-bad", ""} {
		actionBad := testAction(s, "nonce-"+aaguid, 300)
		sigBad := testSig("alice", 101, actionBad, 150)
		sigBad.AAGUID = aaguid
		d := Decide(p, vs, []Release{testRelease(actionBad, sigBad)}, s)
		requireNoReleaseCounted(t, d)
		rr := mustOneRelease(t, d, actionBad.Nonce)
		if !releaseReason(rr, "aaguid_not_allowed") {
			t.Errorf("AAGUID %q reasons = %v, want aaguid_not_allowed", aaguid, reasonCodes(rr.Reasons))
		}
	}

	// Empty allowlist means any AAGUID (including none supplied).
	pAny := policyWith([]Check{{ID: "secrets"}}, "alice")
	sAny := testSubject(pAny, ClassOrdinary, 7, nil)
	vsAny := []Verdict{testVerdict(sAny, "secrets", VerdictDeny, 100)}
	actionAny := testAction(sAny, "nonce-any", 300)
	sigAny := testSig("alice", 101, actionAny, 150)
	sigAny.AAGUID = ""
	dAny := Decide(pAny, vsAny, []Release{testRelease(actionAny, sigAny)}, sAny)
	if !dAny.Released || !dAny.Passes() {
		t.Errorf("empty allowlist: released=%v passes=%v, want both true", dAny.Released, dAny.Passes())
	}
}

func TestS_11_4_NotAnApprover(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}

	for _, person := range []string{"mallory", ""} {
		action := testAction(s, "nonce-"+person, 300)
		sig := testSig(person, 105, action, 150)
		sig.Credential = "cred-mallory"
		d := Decide(p, vs, []Release{testRelease(action, sig)}, s)
		requireNoReleaseCounted(t, d)
		rr := mustOneRelease(t, d, action.Nonce)
		if !releaseReason(rr, "not_an_approver") {
			t.Errorf("person %q reasons = %v, want not_an_approver", person, reasonCodes(rr.Reasons))
		}
	}
}

func TestS_11_4_InitiatorRule(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice", "bob", "carol")
	// 101 alice authored, 102 bob pushed, 103 carol approved the PR.
	s := testSubject(p, ClassOrdinary, 7, []int64{101, 102, 103})
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}
	cases := []struct {
		name     string
		person   string
		githubID int64
		counted  bool
	}{
		{"author", "alice", 101, false},
		{"pusher", "bob", 102, false},
		{"approver-initiator", "carol", 103, false},
		{"unknown github id zero", "alice", 0, false},
		{"non-initiator", "alice", 999, true},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			action := testAction(s, "nonce-"+string(rune('a'+i)), 300)
			sig := testSig(tc.person, tc.githubID, action, 150)
			d := Decide(p, vs, []Release{testRelease(action, sig)}, s)
			if tc.counted {
				if !d.Released || !d.Passes() {
					t.Fatalf("released=%v passes=%v, want both true", d.Released, d.Passes())
				}
				return
			}
			requireNoReleaseCounted(t, d)
			rr := mustOneRelease(t, d, action.Nonce)
			if !releaseReason(rr, "initiator") {
				t.Errorf("reasons = %v, want initiator", reasonCodes(rr.Reasons))
			}
		})
	}

	// AllowInitiators lets a team of one release its own PR.
	pSolo := policyWith([]Check{{ID: "secrets"}}, "alice")
	pSolo.Release.AllowInitiators = true
	sSolo := testSubject(pSolo, ClassOrdinary, 7, []int64{101})
	vsSolo := []Verdict{testVerdict(sSolo, "secrets", VerdictDeny, 100)}
	action := testAction(sSolo, "nonce-solo", 300)
	d := Decide(pSolo, vsSolo, []Release{testRelease(action, testSig("alice", 101, action, 150))}, sSolo)
	if !d.Released || !d.Passes() {
		t.Fatalf("allow initiators: released=%v passes=%v, want both true", d.Released, d.Passes())
	}
}

func TestS_11_4_SamePersonTwoKeysCountsOnce(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice", "bob")
	p.Release.Required = 2
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}
	action := testAction(s, "nonce-1", 300)
	sigA1 := testSig("alice", 101, action, 150)
	sigA2 := testSig("alice", 101, action, 151)
	sigA2.Credential = "cred-alice-2"
	d := Decide(p, vs, []Release{testRelease(action, sigA1, sigA2)}, s)
	requireNoReleaseCounted(t, d)
	rr := mustOneRelease(t, d, "nonce-1")
	if len(rr.People) != 1 || rr.People[0] != "alice" {
		t.Errorf("people = %v, want only alice once", rr.People)
	}
	if !releaseReason(rr, "too_few_people") {
		t.Errorf("reasons = %v, want too_few_people", reasonCodes(rr.Reasons))
	}

	sigB := testSig("bob", 102, action, 152)
	d2 := Decide(p, vs, []Release{testRelease(action, sigA1, sigA2, sigB)}, s)
	if !d2.Released || !d2.Passes() {
		t.Fatalf("two distinct people: released=%v passes=%v, want both true", d2.Released, d2.Passes())
	}
}

func TestS_11_4_SignaturesFromDifferentReleasesDontAdd(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice", "bob")
	p.Release.Required = 2
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}
	action1 := testAction(s, "nonce-1", 300)
	action2 := testAction(s, "nonce-2", 300)
	d := Decide(p, vs, []Release{
		testRelease(action1, testSig("alice", 101, action1, 150)),
		testRelease(action2, testSig("bob", 102, action2, 151)),
	}, s)
	requireNoReleaseCounted(t, d)
	if len(d.Releases) != 2 {
		t.Fatalf("release results = %d, want 2", len(d.Releases))
	}
	for _, rr := range d.Releases {
		if rr.Counted || !releaseReason(rr, "too_few_people") {
			t.Errorf("release %q = %+v, want not counted with too_few_people", rr.Nonce, rr)
		}
	}

	action3 := testAction(s, "nonce-3", 300)
	both := Decide(p, vs, []Release{testRelease(action3,
		testSig("alice", 101, action3, 150),
		testSig("bob", 102, action3, 151),
	)}, s)
	if !both.Released || !both.Passes() {
		t.Errorf("one release with both signatures: released=%v passes=%v, want both true", both.Released, both.Passes())
	}
}

func TestS_11_4_NonceReuse(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}

	// Empty nonce fails with nonce_reused.
	emptyAction := testAction(s, "", 300)
	dEmpty := Decide(p, vs, []Release{testRelease(emptyAction, testSig("alice", 101, emptyAction, 150))}, s)
	requireNoReleaseCounted(t, dEmpty)
	if rr := mustOneRelease(t, dEmpty, ""); !releaseReason(rr, "nonce_reused") {
		t.Errorf("empty nonce reasons = %v, want nonce_reused", reasonCodes(rr.Reasons))
	}

	// Same nonce on two different actions invalidates both.
	actionA := testAction(s, "shared", 300)
	actionB := actionA
	actionB.PR++
	dConflict := Decide(p, vs, []Release{
		testRelease(actionA, testSig("alice", 101, actionA, 150)),
		testRelease(actionB, testSig("alice", 101, actionB, 151)),
	}, s)
	requireNoReleaseCounted(t, dConflict)
	if len(dConflict.Releases) != 2 {
		t.Fatalf("conflict release results = %d, want 2", len(dConflict.Releases))
	}
	for _, rr := range dConflict.Releases {
		if rr.Nonce != "shared" || rr.Counted || !releaseReason(rr, "nonce_reused") {
			t.Errorf("conflict release = %+v, want shared/not counted/nonce_reused", rr)
		}
	}

	// A valid release with a different nonce in the same input still counts.
	actionOK := testAction(s, "fresh", 300)
	dMixed := Decide(p, vs, []Release{
		testRelease(actionA, testSig("alice", 101, actionA, 150)),
		testRelease(actionB, testSig("alice", 101, actionB, 151)),
		testRelease(actionOK, testSig("alice", 101, actionOK, 152)),
	}, s)
	if !dMixed.Released || !dMixed.Passes() {
		t.Fatalf("mixed nonces: released=%v passes=%v, want both true", dMixed.Released, dMixed.Passes())
	}
	rrOK := mustOneRelease(t, dMixed, "fresh")
	if !rrOK.Counted {
		t.Errorf("fresh release = %+v, want counted", rrOK)
	}
	for _, rr := range dMixed.Releases {
		if rr.Nonce == "shared" && rr.Counted {
			t.Errorf("shared-nonce release counted: %+v", rr)
		}
	}

	// Same nonce with the identical action is not reuse of a different action.
	dup := Decide(p, vs, []Release{
		testRelease(actionOK, testSig("alice", 101, actionOK, 152)),
		testRelease(actionOK, testSig("alice", 101, actionOK, 152)),
	}, s)
	if !dup.Released || len(dup.Releases) != 2 {
		t.Fatalf("duplicate identical releases: released=%v results=%d, want true and 2", dup.Released, len(dup.Releases))
	}
	for _, rr := range dup.Releases {
		if !rr.Counted || releaseReason(rr, "nonce_reused") {
			t.Errorf("duplicate identical release = %+v, want counted without nonce_reused", rr)
		}
	}
}

func TestS_11_4_SignedBeforeCompleteDoesntCount(t *testing.T) {
	p := policyWith([]Check{{ID: "a"}, {ID: "b"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{
		testVerdict(s, "a", VerdictDeny, 100),
		testVerdict(s, "b", VerdictPass, 250),
	}
	action := testAction(s, "nonce-1", 400)

	early := Decide(p, vs, []Release{testRelease(action, testSig("alice", 101, action, 200))}, s)
	requireNoReleaseCounted(t, early)
	if rr := mustOneRelease(t, early, "nonce-1"); !releaseReason(rr, "signed_before_complete") {
		t.Errorf("early reasons = %v, want signed_before_complete", reasonCodes(rr.Reasons))
	}

	atLatest := Decide(p, vs, []Release{testRelease(action, testSig("alice", 101, action, 250))}, s)
	if !atLatest.Released || !atLatest.Passes() {
		t.Fatalf("signed at latest verdict: released=%v passes=%v, want both true", atLatest.Released, atLatest.Passes())
	}

	// A later duplicate verdict raises the completeness time.
	vsLate := append([]Verdict(nil), vs...)
	vsLate = append(vsLate, testVerdictRun(s, "a", VerdictDeny, 300, "later-run"))
	late := Decide(p, vsLate, []Release{testRelease(action, testSig("alice", 101, action, 250))}, s)
	requireNoReleaseCounted(t, late)
	if rr := mustOneRelease(t, late, "nonce-1"); !releaseReason(rr, "signed_before_complete") {
		t.Errorf("duplicate later verdict reasons = %v, want signed_before_complete", reasonCodes(rr.Reasons))
	}
}

func TestS_11_4_IncompleteOrInvalidNotReleasable(t *testing.T) {
	p := policyWith([]Check{{ID: "a"}, {ID: "b"}}, "alice")

	// Held by deny before all verdicts: incomplete, not releasable.
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "a", VerdictDeny, 100)}
	action := testAction(s, "nonce-1", 300)
	d := Decide(p, vs, []Release{testRelease(action, testSig("alice", 101, action, 150))}, s)
	if d.Outcome != OutcomeHeld || d.Complete {
		t.Fatalf("outcome=%v complete=%v, want held and incomplete", d.Outcome, d.Complete)
	}
	if d.Releasable || d.Released || d.Passes() {
		t.Errorf("incomplete held: releasable=%v released=%v passes=%v, want all false", d.Releasable, d.Released, d.Passes())
	}
	if len(d.Releases) != 0 {
		t.Errorf("incomplete decision evaluated releases: %+v", d.Releases)
	}

	// Incomplete pending (missing verdict, no deny).
	p2 := policyWith([]Check{{ID: "a"}, {ID: "b"}}, "alice")
	s2 := testSubject(p2, ClassOrdinary, 7, nil)
	vs2 := []Verdict{testVerdict(s2, "a", VerdictGrey, 100)}
	action2 := testAction(s2, "nonce-2", 300)
	d2 := Decide(p2, vs2, []Release{testRelease(action2, testSig("alice", 101, action2, 150))}, s2)
	if d2.Outcome != OutcomePending || d2.Complete || d2.Releasable || d2.Released || d2.Passes() {
		t.Errorf("incomplete pending: outcome=%v complete=%v releasable=%v released=%v passes=%v", d2.Outcome, d2.Complete, d2.Releasable, d2.Released, d2.Passes())
	}

	// Invalid input (policy hash mismatch).
	p3 := policyWith([]Check{{ID: "a"}}, "alice")
	s3 := testSubject(p3, ClassOrdinary, 7, nil)
	s3.Key.PolicyHash = strings.Repeat("0", 64)
	action3 := testAction(s3, "nonce-3", 300)
	d3 := Decide(p3, []Verdict{testVerdict(s3, "a", VerdictDeny, 100)},
		[]Release{testRelease(action3, testSig("alice", 101, action3, 150))}, s3)
	requireInvalid(t, d3)
	if len(d3.Releases) != 0 {
		t.Errorf("invalid decision evaluated releases: %+v", d3.Releases)
	}
}

func TestS_11_4_NonReleaseActionIgnored(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}
	action := testAction(s, "nonce-1", 300)
	action.Action = "approve"
	d := Decide(p, vs, []Release{testRelease(action, testSig("alice", 101, action, 150))}, s)
	requireNoReleaseCounted(t, d)
	if rr := mustOneRelease(t, d, "nonce-1"); !releaseReason(rr, "wrong_action") {
		t.Errorf("reasons = %v, want wrong_action", reasonCodes(rr.Reasons))
	}

	// A release on an approved decision is ignored.
	sApproved := testSubject(p, ClassOrdinary, 7, nil)
	vsApproved := []Verdict{testVerdict(sApproved, "secrets", VerdictPass, 100)}
	actionApproved := testAction(sApproved, "nonce-approved", 300)
	dApproved := Decide(p, vsApproved, []Release{testRelease(actionApproved, testSig("alice", 101, actionApproved, 150))}, sApproved)
	if dApproved.Outcome != OutcomeApproved || !dApproved.Passes() {
		t.Fatalf("approved decision: outcome=%v passes=%v, want approved and passing", dApproved.Outcome, dApproved.Passes())
	}
	if dApproved.Releasable || dApproved.Released || len(dApproved.Releases) != 0 {
		t.Errorf("approved decision processed release: releasable=%v released=%v releases=%+v",
			dApproved.Releasable, dApproved.Released, dApproved.Releases)
	}
}

func TestS_11_4_NewPushMovedBaseNewPolicyIsFreshDecision(t *testing.T) {
	p := policyWith([]Check{{ID: "secrets"}}, "alice")
	s := testSubject(p, ClassOrdinary, 7, nil)
	vs := []Verdict{testVerdict(s, "secrets", VerdictDeny, 100)}
	action := testAction(s, "nonce-1", 300)
	sig := testSig("alice", 101, action, 150)
	ok := Decide(p, vs, []Release{testRelease(action, sig)}, s)
	if !ok.Released || !ok.Passes() {
		t.Fatalf("base release did not count: released=%v passes=%v", ok.Released, ok.Passes())
	}
	oldID := DecisionID(s.Key)
	if ok.ID != oldID {
		t.Fatalf("decision id = %q, want %q", ok.ID, oldID)
	}

	t.Run("new head", func(t *testing.T) {
		s2 := s
		s2.Key.Head = strings.Repeat("3", 40)
		id2 := DecisionID(s2.Key)
		if id2 == oldID {
			t.Fatal("new head produced the same decision id")
		}
		vs2 := []Verdict{testVerdict(s2, "secrets", VerdictDeny, 100)}
		d := Decide(p, vs2, []Release{testRelease(action, sig)}, s2)
		if d.ID != id2 || d.Outcome != OutcomeHeld {
			t.Fatalf("id=%q outcome=%v, want new id and held", d.ID, d.Outcome)
		}
		requireNoReleaseCounted(t, d)
		rr := mustOneRelease(t, d, "nonce-1")
		if !releaseReason(rr, "key_mismatch") || !releaseReason(rr, "decision_mismatch") {
			t.Errorf("new head reasons = %v, want key_mismatch and decision_mismatch", reasonCodes(rr.Reasons))
		}
	})

	t.Run("moved base", func(t *testing.T) {
		s2 := s
		s2.Key.Base = strings.Repeat("4", 40)
		id2 := DecisionID(s2.Key)
		if id2 == oldID {
			t.Fatal("moved base produced the same decision id")
		}
		vs2 := []Verdict{testVerdict(s2, "secrets", VerdictDeny, 100)}
		d := Decide(p, vs2, []Release{testRelease(action, sig)}, s2)
		if d.ID != id2 || d.Outcome != OutcomeHeld {
			t.Fatalf("id=%q outcome=%v, want new id and held", d.ID, d.Outcome)
		}
		requireNoReleaseCounted(t, d)
		rr := mustOneRelease(t, d, "nonce-1")
		if !releaseReason(rr, "key_mismatch") {
			t.Errorf("moved base reasons = %v, want key_mismatch", reasonCodes(rr.Reasons))
		}
	})

	t.Run("new policy version", func(t *testing.T) {
		p2 := policyWith([]Check{{ID: "a"}, {ID: "b"}}, "alice")
		s2 := testSubject(p2, ClassOrdinary, 7, nil)
		id2 := DecisionID(s2.Key)
		if id2 == oldID {
			t.Fatal("new policy produced the same decision id")
		}
		vs2 := []Verdict{
			testVerdict(s2, "a", VerdictDeny, 100),
			testVerdict(s2, "b", VerdictPass, 101),
		}
		d := Decide(p2, vs2, []Release{testRelease(action, sig)}, s2)
		if d.ID != id2 || d.Outcome != OutcomeHeld {
			t.Fatalf("id=%q outcome=%v, want new id and held", d.ID, d.Outcome)
		}
		requireNoReleaseCounted(t, d)
		rr := mustOneRelease(t, d, "nonce-1")
		if !releaseReason(rr, "key_mismatch") || !releaseReason(rr, "decision_mismatch") {
			t.Errorf("new policy reasons = %v, want key_mismatch and decision_mismatch", reasonCodes(rr.Reasons))
		}
	})
}
