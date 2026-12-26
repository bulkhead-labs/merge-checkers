package signer

import (
	"encoding/json"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_57_1_ValidReleaseFromHeldDecision(t *testing.T) {
	p1 := s57PersonID(1)
	b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
	opts := s57AuthOpts()
	opts.AAGUID = [16]byte{1, 2, 3, 4}
	s57SeedSingle(t, b, opts, p1, 900, webauthntest.Mutate{})

	resp, apiErr := b.settle()
	if apiErr != nil {
		t.Fatalf("settle: %v", apiErr)
	}
	if resp.Conclusion != "success" {
		t.Fatalf("conclusion = %q, want success (reasons %v)", resp.Conclusion, resp.Reasons)
	}
	run := b.env.latestRun(b.env.head)
	if run.GetConclusion() != "success" || !titleMatches(run.GetOutput().GetTitle(), "Released") {
		t.Errorf("check run = %q/%q, want success/Released", run.GetConclusion(), run.GetOutput().GetTitle())
	}
	settled := b.env.signerSettledFacts()
	if len(settled) != 1 || settled[0]["passes"] != true || settled[0]["conclusion"] != "success" ||
		settled[0]["outcome"] != "held" {
		t.Errorf("signer.settled = %v, want passes=true success held", settled)
	}
	d, _, err := b.verifyAndDecide()
	if err != nil {
		t.Fatalf("verifyAndDecide: %v", err)
	}
	if !d.Released || !d.Passes() {
		t.Errorf("decision Released=%v Passes=%v, want both true", d.Released, d.Passes())
	}
}

func TestS_57_1_PersonAndCredentialFacts(t *testing.T) {
	p1 := s57PersonID(1)
	type setup func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage)
	standard := func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
		b.seedSingle(c, a, raw)
	}
	withoutRP := func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
		b.env.appendDrafts(
			s57DraftPerson(c.PersonID),
			s57DraftLink(c.PersonID, s57Login, s57GitHubID),
			s57DraftEnroll(c),
			s57DraftAsserted(c.CredentialID, c.PersonID, b.action.Nonce, s57Count(a), facts.PurposeRelease, b.id),
			s57DraftRelease(b.id, b.action, b.signedAt, raw),
		)
	}
	withoutPerson := func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftLink(c.PersonID, s57Login, s57GitHubID),
			s57DraftEnroll(c),
			s57DraftAsserted(c.CredentialID, c.PersonID, b.action.Nonce, s57Count(a), facts.PurposeRelease, b.id),
			s57DraftRelease(b.id, b.action, b.signedAt, raw),
		)
	}
	withoutLink := func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftPerson(c.PersonID),
			s57DraftEnroll(c),
			s57DraftAsserted(c.CredentialID, c.PersonID, b.action.Nonce, s57Count(a), facts.PurposeRelease, b.id),
			s57DraftRelease(b.id, b.action, b.signedAt, raw),
		)
	}
	unknownCredential := func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftPerson(c.PersonID),
			s57DraftLink(c.PersonID, s57Login, s57GitHubID),
			s57DraftRelease(b.id, b.action, b.signedAt, raw),
		)
	}
	missingAsserted := func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftPerson(c.PersonID),
			s57DraftLink(c.PersonID, s57Login, s57GitHubID),
			s57DraftEnroll(c),
			s57DraftRelease(b.id, b.action, b.signedAt, raw),
		)
	}
	duplicateAsserted := func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftPerson(c.PersonID),
			s57DraftLink(c.PersonID, s57Login, s57GitHubID),
			s57DraftEnroll(c),
			s57DraftAsserted(c.CredentialID, c.PersonID, b.action.Nonce, s57Count(a), facts.PurposeRelease, b.id),
			s57DraftAsserted(c.CredentialID, c.PersonID, b.action.Nonce, s57Count(a)+1, facts.PurposeRelease, b.id),
			s57DraftRelease(b.id, b.action, b.signedAt, raw),
		)
	}
	signCountMismatch := func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftPerson(c.PersonID),
			s57DraftLink(c.PersonID, s57Login, s57GitHubID),
			s57DraftEnroll(c),
			s57DraftAsserted(c.CredentialID, c.PersonID, b.action.Nonce, s57Count(a)+1, facts.PurposeRelease, b.id),
			s57DraftRelease(b.id, b.action, b.signedAt, raw),
		)
	}
	revokedAfterAssertion := func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
		standard(t, b, c, a, raw)
		b.env.appendDrafts(events.Draft{
			Type:    facts.TypeCredentialRevoked,
			Actor:   "app",
			Subject: c.CredentialID,
			Payload: facts.CredentialRevoked{CredentialID: c.CredentialID},
		})
	}
	revokedBeforeAssertion := func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftPerson(c.PersonID),
			s57DraftLink(c.PersonID, s57Login, s57GitHubID),
			s57DraftEnroll(c),
			events.Draft{
				Type:    facts.TypeCredentialRevoked,
				Actor:   "app",
				Subject: c.CredentialID,
				Payload: facts.CredentialRevoked{CredentialID: c.CredentialID},
			},
			s57DraftAsserted(c.CredentialID, c.PersonID, b.action.Nonce, s57Count(a), facts.PurposeRelease, b.id),
			s57DraftRelease(b.id, b.action, b.signedAt, raw),
		)
	}

	cases := []struct {
		name  string
		setup setup
	}{
		{"missing rp config", withoutRP},
		{"missing person", withoutPerson},
		{"missing person link", withoutLink},
		{"unknown credential", unknownCredential},
		{"tampered credential enrolled", func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
			standard(t, b, c, a, raw)
			s57TamperLastEvent(t, b.env, facts.TypeCredentialEnrolled)
		}},
		{"tampered credential asserted", func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
			standard(t, b, c, a, raw)
			s57TamperLastEvent(t, b.env, facts.TypeCredentialAsserted)
		}},
		{"tampered rp configured", func(t *testing.T, b *s57Base, c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
			standard(t, b, c, a, raw)
			s57TamperLastEvent(t, b.env, facts.TypeGateRPConfigured)
		}},
		{"missing matching asserted", missingAsserted},
		{"duplicate matching asserted", duplicateAsserted},
		{"sign count mismatch", signCountMismatch},
		{"revoked after assertion before settle", revokedAfterAssertion},
		{"revoked before matching assertion", revokedBeforeAssertion},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
			c := s57NewCred(t, s57AuthOpts(), p1, 0, s57RP, s57Origin)
			a, raw := s57Sign(t, c, b.digest(), webauthntest.Mutate{})
			tc.setup(t, b, c, a, raw)
			resp, apiErr := b.settle()
			s57AssertFailClosed(t, b.env, resp, apiErr)
		})
	}
}

func TestS_57_1_OwnClockExpiry(t *testing.T) {
	p1 := s57PersonID(1)
	t.Run("before expiry succeeds", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		resp, apiErr := b.settle()
		if apiErr != nil || resp.Conclusion != "success" {
			t.Fatalf("settle = %+v, %v; want success", resp, apiErr)
		}
	})
	t.Run("equal expiry succeeds", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(5000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		resp, apiErr := b.settle()
		if apiErr != nil || resp.Conclusion != "success" {
			t.Fatalf("settle = %+v, %v; want success", resp, apiErr)
		}
	})
	t.Run("now after expiry never counts", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(5001), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		resp, apiErr := b.settle()
		if apiErr != nil {
			t.Fatalf("settle = %v, want expired action omitted without error", apiErr)
		}
		if resp.Conclusion != "failure" || !titleMatches(b.env.latestRun(b.env.head).GetOutput().GetTitle(), "Held") {
			t.Fatalf("settle conclusion=%q title=%q, want failure/Held", resp.Conclusion, b.env.latestRun(b.env.head).GetOutput().GetTitle())
		}
		b.env.assertNoSuccessEver(b.env.head)
		d, releases, err := b.verifyAndDecide()
		if err != nil {
			t.Fatalf("verifyAndDecide: %v", err)
		}
		if len(releases) != 0 || d.Passes() {
			t.Errorf("expired release counted: releases=%+v passes=%v", releases, d.Passes())
		}
	})
	t.Run("signed after expiry refused by engine", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(6000), s57Time(2000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		resp, apiErr := b.settle()
		if apiErr != nil {
			t.Fatalf("settle: %v", apiErr)
		}
		if resp.Conclusion != "failure" || !titleMatches(b.env.latestRun(b.env.head).GetOutput().GetTitle(), "Held") {
			t.Fatalf("settle conclusion=%q title=%q, want failure/Held", resp.Conclusion, b.env.latestRun(b.env.head).GetOutput().GetTitle())
		}
		b.env.assertNoSuccessEver(b.env.head)
		d, _, err := b.verifyAndDecide()
		if err != nil {
			t.Fatalf("verifyAndDecide: %v", err)
		}
		if !s57HasReleaseReason(d, "expired") {
			t.Errorf("releases = %+v, want expired reason", d.Releases)
		}
	})
}

func TestS_57_1_CounterBaselinesInterleaved(t *testing.T) {
	p1 := s57PersonID(1)
	t.Run("baseline before matching assertion", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		c := s57NewCred(t, s57AuthOpts(), p1, 0, s57RP, s57Origin)
		digest := b.digest()
		a1, _ := s57Sign(t, c, digest, webauthntest.Mutate{})
		a2, raw2 := s57Sign(t, c, digest, webauthntest.Mutate{})
		a3, _ := s57Sign(t, c, digest, webauthntest.Mutate{})
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftPerson(c.PersonID),
			s57DraftLink(c.PersonID, s57Login, s57GitHubID),
			s57DraftEnroll(c),
			s57DraftAsserted(c.CredentialID, c.PersonID, "nonce-other", s57Count(a1), facts.PurposeRelease, "other-decision"),
			s57DraftAsserted(c.CredentialID, c.PersonID, b.action.Nonce, s57Count(a2), facts.PurposeRelease, b.id),
			s57DraftAsserted(c.CredentialID, c.PersonID, "nonce-later", s57Count(a3), facts.PurposeRelease, "later-decision"),
			s57DraftRelease(b.id, b.action, b.signedAt, raw2),
		)
		resp, apiErr := b.settle()
		if apiErr != nil || resp.Conclusion != "success" {
			t.Fatalf("settle = %+v, %v; want success", resp, apiErr)
		}
	})
	t.Run("assertion counter regression refused", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		opts := s57AuthOpts()
		opts.Counter = 4
		c := s57NewCred(t, opts, p1, 0, s57RP, s57Origin)
		digest := b.digest()
		aPrev, _ := s57Sign(t, c, digest, webauthntest.Mutate{}) // counter 5
		five := uint32(5)
		_, rawMatch := s57Sign(t, c, digest, webauthntest.Mutate{Counter: &five}) // data counter 5, event says 6
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftPerson(c.PersonID),
			s57DraftLink(c.PersonID, s57Login, s57GitHubID),
			s57DraftEnroll(c),
			s57DraftAsserted(c.CredentialID, c.PersonID, "nonce-prev", s57Count(aPrev), facts.PurposeRelease, "prev-decision"),
			s57DraftAsserted(c.CredentialID, c.PersonID, b.action.Nonce, s57Count(aPrev)+1, facts.PurposeRelease, b.id),
			s57DraftRelease(b.id, b.action, b.signedAt, rawMatch),
		)
		resp, apiErr := b.settle()
		s57AssertFailClosed(t, b.env, resp, apiErr)
	})
	t.Run("recorded regression leaves no matching asserted", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		opts := s57AuthOpts()
		opts.Counter = 4
		c := s57NewCred(t, opts, p1, 0, s57RP, s57Origin)
		digest := b.digest()
		aPrev, rawPrev := s57Sign(t, c, digest, webauthntest.Mutate{}) // counter 5
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftPerson(c.PersonID),
			s57DraftLink(c.PersonID, s57Login, s57GitHubID),
			s57DraftEnroll(c),
			s57DraftAsserted(c.CredentialID, c.PersonID, "nonce-prev", s57Count(aPrev), facts.PurposeRelease, "prev-decision"),
			events.Draft{
				Type:    facts.TypeCredentialCounterRegression,
				Actor:   "app",
				Subject: c.CredentialID,
				Payload: facts.CredentialCounterRegression{
					CredentialID:       c.CredentialID,
					PersonID:           c.PersonID,
					Nonce:              b.action.Nonce,
					PresentedSignCount: 4,
					StoredSignCount:    5,
					Purpose:            facts.PurposeRelease,
					Action:             b.id,
				},
			},
			s57DraftRelease(b.id, b.action, b.signedAt, rawPrev),
		)
		resp, apiErr := b.settle()
		s57AssertFailClosed(t, b.env, resp, apiErr)
	})
}

func TestS_57_1_IncompleteInitiatorsRefused(t *testing.T) {
	p1 := s57PersonID(1)
	incomplete := func(s *facts.PRSnapshot) { s.InitiatorsComplete = false }
	t.Run("default initiator rule refuses", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), incomplete, s57Time(1000), s57Time(2000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		resp, apiErr := b.settle()
		if apiErr != nil {
			t.Fatalf("settle: %v", apiErr)
		}
		if resp.Conclusion != "failure" || !titleMatches(b.env.latestRun(b.env.head).GetOutput().GetTitle(), "Held") {
			t.Fatalf("settle conclusion=%q title=%q, want failure/Held", resp.Conclusion, b.env.latestRun(b.env.head).GetOutput().GetTitle())
		}
		b.env.assertNoSuccessEver(b.env.head)
		d, _, err := b.verifyAndDecide()
		if err != nil {
			t.Fatalf("verifyAndDecide: %v", err)
		}
		if !s57HasReleaseReason(d, "initiators_incomplete") {
			t.Errorf("releases = %+v, want initiators_incomplete", d.Releases)
		}
	})
	t.Run("allow initiators succeeds", func(t *testing.T) {
		p := s57Policy(p1)
		p.Release.AllowInitiators = true
		b := newS57Base(t, p, incomplete, s57Time(1000), s57Time(2000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		resp, apiErr := b.settle()
		if apiErr != nil || resp.Conclusion != "success" {
			t.Fatalf("settle = %+v, %v; want success", resp, apiErr)
		}
	})
	t.Run("tampered snapshot fails closed", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		s57TamperLastEvent(t, b.env, facts.TypePRSnapshot)
		resp, apiErr := b.settle()
		s57AssertFailClosed(t, b.env, resp, apiErr)
	})
}

func TestS_57_1_AssertionDecodeFailsClosed(t *testing.T) {
	p1 := s57PersonID(1)
	b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
	c := s57NewCred(t, s57AuthOpts(), p1, 0, s57RP, s57Origin)
	b.env.appendDrafts(
		s57DraftRP(),
		s57DraftPerson(c.PersonID),
		s57DraftLink(c.PersonID, s57Login, s57GitHubID),
		s57DraftEnroll(c),
		s57DraftAsserted(c.CredentialID, c.PersonID, b.action.Nonce, 1, facts.PurposeRelease, b.id),
		s57DraftRelease(b.id, b.action, b.signedAt, json.RawMessage(`{"credential_id":1}`)),
	)
	resp, apiErr := b.settle()
	s57AssertFailClosed(t, b.env, resp, apiErr)
}
