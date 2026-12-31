package facts_test

import (
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

const s377ID = "prp_0123456789abcdef0123456789abcdef"

func s377Body(t *testing.T, mutate func(p, action, assertion map[string]any)) []byte {
	t.Helper()
	action := map[string]any{
		"action": "proposal.reject", "org": "acme", "proposal_id": s377ID,
		"proposal_digest": strings.Repeat("A", 43), "nonce": testProposalNonce(), "expires": 1800000300,
	}
	assertion := map[string]any{
		"credential_id": "AQID", "authenticator_data": "AQID", "client_data_json": "AQID", "signature": "AQID",
	}
	p := map[string]any{"action": action, "person_id": "per_" + strings.Repeat("a", 32), "assertion": assertion}
	if mutate != nil {
		mutate(p, action, assertion)
	}
	body, err := events.CanonicalBody(events.Envelope{
		V: events.Version, Org: "acme", Seq: 1, At: time.Unix(1800000000, 0).UTC().Format(events.AtLayout),
		Type: facts.TypeProposalRejected, Actor: "app", Subject: s377ID, Writer: facts.WriterApp, Payload: p,
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestS377_DecodeProposalRejected(t *testing.T) {
	good := s377Body(t, nil)
	p, err := facts.DecodeProposalRejected(good)
	if err != nil {
		t.Fatalf("valid payload refused: %v", err)
	}
	if p.Action.ProposalID != s377ID || p.Action.Expires != 1800000300 || p.Assertion.CredentialID != "AQID" {
		t.Errorf("decoded = %+v", p)
	}

	type m = map[string]any
	for name, mutate := range map[string]func(p, action, assertion m){
		"no action":            func(p, _, _ m) { delete(p, "action") },
		"no person_id":         func(p, _, _ m) { delete(p, "person_id") },
		"no assertion":         func(p, _, _ m) { delete(p, "assertion") },
		"extra field":          func(p, _, _ m) { p["reason"] = "x" },
		"action not an object": func(p, _, _ m) { p["action"] = "proposal.reject" },
		"action null":          func(p, _, _ m) { p["action"] = nil },
		"assertion null":       func(p, _, _ m) { p["assertion"] = nil },
		"assertion a list":     func(p, _, a m) { p["assertion"] = []any{a} },
		"person_id a number":   func(p, _, _ m) { p["person_id"] = 1 },
		"bad person_id":        func(p, _, _ m) { p["person_id"] = "alice" },
		"action extra field":   func(_, a, _ m) { a["policy_hash"] = "x" },
		"action field missing": func(_, a, _ m) { delete(a, "nonce") },
		"field in other case":  func(_, a, _ m) { a["Nonce"] = a["nonce"]; delete(a, "nonce") },
		"another action":       func(_, a, _ m) { a["action"] = "key.revoke" },
		"no org":               func(_, a, _ m) { a["org"] = "" },
		"bad proposal_id":      func(_, a, _ m) { a["proposal_id"] = "prp_1" },
		"short digest":         func(_, a, _ m) { a["proposal_digest"] = "AQID" },
		"digest not canonical": func(_, a, _ m) { a["proposal_digest"] = strings.Repeat("A", 42) + "B" },
		"short nonce":          func(_, a, _ m) { a["nonce"] = "AQID" },
		"expires a string":     func(_, a, _ m) { a["expires"] = "1800000300" },
		"expires zero":         func(_, a, _ m) { a["expires"] = 0 },
		"no signature":         func(_, _, a m) { delete(a, "signature") },
		"assertion extra":      func(_, _, a m) { a["purpose"] = "reject" },
	} {
		if _, err := facts.DecodeProposalRejected(s377Body(t, mutate)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	twice := strings.Replace(string(good), `"nonce":`, `"nonce":"x","nonce":`, 1)
	if twice == string(good) {
		t.Fatal("duplicate field not inserted")
	}
	if _, err := facts.DecodeProposalRejected([]byte(twice)); err == nil {
		t.Error("a duplicate field was accepted")
	}
}

func TestS377_RejectClock(t *testing.T) {
	at := time.Unix(1800000000, 0)
	for name, tc := range map[string]struct {
		expires int64
		at      time.Time
		ok      bool
	}{
		"just made":         {at.Unix() + facts.RejectTTLSeconds, at, true},
		"last second":       {at.Unix(), at, true},
		"last fraction":     {at.Unix(), at.Add(999 * time.Millisecond), true},
		"too late":          {at.Unix() - 1, at, false},
		"lifetime too long": {at.Unix() + facts.RejectTTLSeconds + 1, at, false},
		"no event time":     {at.Unix(), time.Time{}, false},
	} {
		if err := facts.ValidateRejectClock(engine.RejectAction{Expires: tc.expires}, tc.at); (err == nil) != tc.ok {
			t.Errorf("%s: %v, want ok=%v", name, err, tc.ok)
		}
	}
}

// credential.asserted with purpose reject names the rejected change.
func TestS377_RejectPurposeNamesAProposal(t *testing.T) {
	asserted := facts.CredentialAsserted{
		CredentialID: "AQID", PersonID: "per_" + strings.Repeat("a", 32), Nonce: testProposalNonce(),
		Purpose: facts.PurposeReject, Action: s377ID,
	}
	if err := facts.ValidateCredentialAsserted(asserted); err != nil {
		t.Fatalf("valid reject purpose refused: %v", err)
	}
	for _, action := range []string{"", "proposal.reject", "prp_1", s377ID + "0", strings.Repeat("a", 64), strings.ToUpper(s377ID)} {
		asserted.Action = action
		if err := facts.ValidateCredentialAsserted(asserted); err == nil {
			t.Errorf("action %q accepted for purpose reject", action)
		}
	}
}
