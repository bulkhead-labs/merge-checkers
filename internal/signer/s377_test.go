package signer

import (
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

// The signer reads the whole history of a releasing key, so it has to know the
// purpose of a reject, before the release and after it.
func TestS377_ReleaseByAKeyThatRejectedAChange(t *testing.T) {
	e := newS356Env(t, nil)
	now := s57Time(time.Now().Unix())
	rejected := func() {
		t.Helper()
		a := engine.RejectAction{
			Action: engine.ActionProposalReject, Org: "acme", ProposalID: "prp_" + strings.Repeat("a", 32),
			ProposalDigest: s356Nonce(t), Nonce: s356Nonce(t), Expires: now.Unix() + facts.RejectTTLSeconds,
		}
		digest, err := a.Digest()
		if err != nil {
			t.Fatal(err)
		}
		signed, _ := s57Sign(t, e.cred, digest, webauthntest.Mutate{})
		e.appendDrafts(s57DraftAsserted(e.cred.CredentialID, e.cred.PersonID, a.Nonce, s57Count(signed), facts.PurposeReject, a.ProposalID))
	}
	rejected()
	req := e.decide(1, e.head, e.base, engine.VerdictDeny)
	e.release(req, "", now, now.Unix()+600)
	rejected()
	if apiErr := e.settle(req); apiErr != nil {
		t.Fatal(apiErr)
	}
	e.wantLatest(e.head, "success", "Released")
}
