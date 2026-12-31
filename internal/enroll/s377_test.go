package enroll_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
)

// Every action a key can sign has its own digest, also when all the fields they
// share are equal, so no signature can stand in for a reject or the reverse.
func TestS377_SignedActionsNeverShareADigest(t *testing.T) {
	const (
		org     = "acme"
		id      = "prp_0123456789abcdef0123456789abcdef"
		expires = int64(1800000300)
	)
	nonce := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("n", 32)))
	hash := strings.Repeat("b", 64)
	reject := engine.RejectAction{
		Action: engine.ActionProposalReject, Org: org, ProposalID: id,
		ProposalDigest: nonce, Nonce: nonce, Expires: expires,
	}
	got, err := reject.Digest()
	if err != nil {
		t.Fatal(err)
	}
	const want = "lWCHZ-IcIdyV1elEtba5mhiVCikBAlprP5KOLYuRnbY"
	if s := base64.RawURLEncoding.EncodeToString(got[:]); s != want {
		t.Errorf("reject digest = %s, want %s", s, want)
	}

	signed := map[string]interface{ Digest() ([32]byte, error) }{
		"proposal.reject": reject,
		"release":         engine.ReleaseAction{Action: "release", Org: org, Decision: id, PolicyHash: hash, Nonce: nonce, Expires: expires},
		"deny":            engine.DenyAction{Action: engine.ActionDeny, Org: org, Decision: id, PolicyHash: hash, Nonce: nonce, Expires: expires},
		"key.add":         enroll.KeyAddAction{Action: "key.add", Org: org, PersonID: "per_1", ProposalID: id, SessionID: "s", Nonce: nonce, Expires: expires},
	}
	// The last one is an approval that borrows the reject's action name.
	for _, kind := range []string{"policy.change", "person.add", "person.set_roles", "person.remove", "key.enroll", "key.revoke", "proposal.reject"} {
		signed["proposal "+kind] = engine.ProposalAction{Action: kind, Org: org, BasePolicyHash: hash, Nonce: nonce, Expires: expires}
	}
	seen := map[[32]byte]string{}
	for name, a := range signed {
		d, err := a.Digest()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if other, ok := seen[d]; ok {
			t.Errorf("%s and %s have the same digest", name, other)
		}
		seen[d] = name
	}

	for name, mutate := range map[string]func(*engine.RejectAction){
		"org":             func(a *engine.RejectAction) { a.Org = "other" },
		"proposal_id":     func(a *engine.RejectAction) { a.ProposalID = "prp_" + strings.Repeat("0", 32) },
		"proposal_digest": func(a *engine.RejectAction) { a.ProposalDigest = strings.Repeat("A", 43) },
		"nonce":           func(a *engine.RejectAction) { a.Nonce = strings.Repeat("A", 43) },
		"expires":         func(a *engine.RejectAction) { a.Expires++ },
	} {
		changed := reject
		mutate(&changed)
		if d, err := changed.Digest(); err != nil || d == got {
			t.Errorf("changing %s keeps the digest (err %v)", name, err)
		}
	}
	reject.Org = "\xff"
	if _, err := reject.Digest(); err == nil {
		t.Error("invalid UTF-8 has a digest")
	}
}
