package signer

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const s57TestAAGUIDHex = "0102030405060708090a0b0c0d0e0f10"

var s57TestAAGUID = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

func TestS_57_2_SuccessRequiresPasses(t *testing.T) {
	p1 := s57PersonID(1)
	t.Run("valid verified release succeeds", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		resp, apiErr := b.settle()
		if apiErr != nil || resp.Conclusion != "success" {
			t.Fatalf("settle = %+v, %v; want success", resp, apiErr)
		}
		run := b.env.latestRun(b.env.head)
		if run.GetConclusion() != "success" || !titleMatches(run.GetOutput().GetTitle(), "Released") {
			t.Errorf("latest run = %q/%q, want success/Released", run.GetConclusion(), run.GetOutput().GetTitle())
		}
		settled := b.env.signerSettledFacts()
		last := settled[len(settled)-1]
		if last["passes"] != true || last["conclusion"] != "success" || last["outcome"] != "held" {
			t.Errorf("signer.settled = %v, want passes=true success held", last)
		}
	})
	t.Run("held decision with no release fails", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		resp, apiErr := b.settle()
		if apiErr != nil {
			t.Fatalf("settle: %v", apiErr)
		}
		if resp.Conclusion != "failure" || !titleMatches(b.env.latestRun(b.env.head).GetOutput().GetTitle(), "Held") {
			t.Fatalf("settle conclusion=%q title=%q, want failure/Held", resp.Conclusion, b.env.latestRun(b.env.head).GetOutput().GetTitle())
		}
		b.env.assertNoSuccessEver(b.env.head)
	})
	t.Run("held decision with bad assertion fails closed", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{CorruptSignature: true})
		resp, apiErr := b.settle()
		s57AssertFailClosed(t, b.env, resp, apiErr)
	})
	t.Run("approved decision succeeds with no release facts", func(t *testing.T) {
		env := newTestEnv(t, nil)
		p := basePolicy()
		env.seedPolicy(p)
		k, id := decisionFor(p, "app", 1, env.head, env.base)
		env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
		env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictPass, 100))
		resp, apiErr := env.httpClient.Settle(context.Background(), settleReq(k, id, 1))
		if apiErr != nil || resp.Conclusion != "success" {
			t.Fatalf("settle = %+v, %v; want success", resp, apiErr)
		}
		run := env.latestRun(env.head)
		if run.GetConclusion() != "success" || !titleMatches(run.GetOutput().GetTitle(), "Approved") {
			t.Errorf("latest run = %q/%q, want success/Approved", run.GetConclusion(), run.GetOutput().GetTitle())
		}
		settled := env.signerSettledFacts()
		last := settled[len(settled)-1]
		if last["passes"] != true || last["outcome"] != "approved" || last["conclusion"] != "success" {
			t.Errorf("signer.settled = %v, want passes=true approved success", last)
		}
	})
	t.Run("release action for another decision is held", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		b.action.Decision = strings.Repeat("a", 64)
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
		if !s57HasReleaseReason(d, "decision_mismatch") {
			t.Errorf("releases = %+v, want decision_mismatch", d.Releases)
		}
	})
}

func TestS_57_2_PolicyAndEngineRefusals(t *testing.T) {
	p1 := s57PersonID(1)
	type row struct {
		name          string
		modPolicy     func(*engine.Policy)
		modSnap       func(*facts.PRSnapshot)
		authOpts      func() webauthntest.Options
		mutate        func() webauthntest.Mutate
		usableAfter   int64
		signedAt      time.Time
		wantSuccess   bool
		wantFailClose bool
		wantReason    string
	}
	defaultOpts := func() webauthntest.Options { return s57AuthOpts() }
	rows := []row{
		{
			name: "synced passkey refused",
			authOpts: func() webauthntest.Options {
				o := s57AuthOpts()
				o.BackupEligible = true
				return o
			},
			wantReason: "synced_passkey_not_allowed",
		},
		{
			name: "synced passkey allowed",
			modPolicy: func(p *engine.Policy) {
				p.Release.AllowSyncedPasskeys = true
			},
			authOpts: func() webauthntest.Options {
				o := s57AuthOpts()
				o.BackupEligible = true
				return o
			},
			wantSuccess: true,
		},
		{
			name:          "backup eligible mismatch fails closed",
			authOpts:      defaultOpts,
			mutate:        func() webauthntest.Mutate { return webauthntest.Mutate{BE: s57BoolPtr(true)} },
			wantFailClose: true,
		},
		{
			name: "aaguid unlisted refused",
			modPolicy: func(p *engine.Policy) {
				p.Release.AAGUIDs = []string{strings.Repeat("ff", 16)}
			},
			authOpts: func() webauthntest.Options {
				o := s57AuthOpts()
				o.AAGUID = s57TestAAGUID
				return o
			},
			wantReason: "aaguid_not_allowed",
		},
		{
			name: "aaguid listed allowed",
			modPolicy: func(p *engine.Policy) {
				p.Release.AAGUIDs = []string{s57TestAAGUIDHex}
			},
			authOpts: func() webauthntest.Options {
				o := s57AuthOpts()
				o.AAGUID = s57TestAAGUID
				return o
			},
			wantSuccess: true,
		},
		{
			name:        "empty aaguid allowlist allows",
			modPolicy:   func(p *engine.Policy) {},
			authOpts:    defaultOpts,
			wantSuccess: true,
		},
		{
			name:        "enrollment delay not yet usable",
			modPolicy:   func(p *engine.Policy) {},
			authOpts:    defaultOpts,
			usableAfter: 1001,
			wantReason:  "not_yet_usable",
		},
		{
			name:        "enrollment delay boundary allowed",
			modPolicy:   func(p *engine.Policy) {},
			authOpts:    defaultOpts,
			usableAfter: 1000,
			wantSuccess: true,
		},
		{
			name:       "signed before latest verdict",
			modPolicy:  func(p *engine.Policy) {},
			authOpts:   defaultOpts,
			signedAt:   s57Time(99),
			wantReason: "signed_before_complete",
		},
		{
			name:      "initiator refused",
			modPolicy: func(p *engine.Policy) {},
			modSnap: func(s *facts.PRSnapshot) {
				s.Initiators = []int64{s57GitHubID}
			},
			authOpts:   defaultOpts,
			wantReason: "initiator",
		},
		{
			name: "initiator allowed",
			modPolicy: func(p *engine.Policy) {
				p.Release.AllowInitiators = true
			},
			modSnap: func(s *facts.PRSnapshot) {
				s.Initiators = []int64{s57GitHubID}
			},
			authOpts:    defaultOpts,
			wantSuccess: true,
		},
		{
			name: "not an approver",
			modPolicy: func(p *engine.Policy) {
				p.Release.Approvers = []string{s57PersonID(2)}
			},
			authOpts:   defaultOpts,
			wantReason: "not_an_approver",
		},
		{
			name: "too few distinct people",
			modPolicy: func(p *engine.Policy) {
				p.Release.Approvers = []string{p1, s57PersonID(2)}
				p.Release.Required = 2
			},
			authOpts:   defaultOpts,
			wantReason: "too_few_people",
		},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			p := s57Policy(p1)
			if tc.modPolicy != nil {
				tc.modPolicy(&p)
			}
			if err := engine.ValidatePolicy(p); err != nil {
				t.Fatalf("test policy invalid: %v", err)
			}
			signedAt := s57Time(1000)
			if !tc.signedAt.IsZero() {
				signedAt = tc.signedAt
			}
			b := newS57Base(t, p, tc.modSnap, signedAt, s57Time(2000), 5000)
			opts := s57AuthOpts()
			if tc.authOpts != nil {
				opts = tc.authOpts()
			}
			var m webauthntest.Mutate
			if tc.mutate != nil {
				m = tc.mutate()
			}
			s57SeedSingle(t, b, opts, p1, tc.usableAfter, m)
			resp, apiErr := b.settle()
			if tc.wantFailClose {
				s57AssertFailClosed(t, b.env, resp, apiErr)
				return
			}
			if apiErr != nil {
				t.Fatalf("settle: %v", apiErr)
			}
			d, _, err := b.verifyAndDecide()
			if err != nil {
				t.Fatalf("verifyAndDecide: %v", err)
			}
			if tc.wantReason != "" && !s57HasReleaseReason(d, tc.wantReason) {
				t.Errorf("releases = %+v, want reason %s", d.Releases, tc.wantReason)
			}
			if tc.wantSuccess {
				if resp.Conclusion != "success" || !d.Released || !d.Passes() {
					t.Errorf("settle conclusion=%q decision Released=%v Passes=%v, want success/released", resp.Conclusion, d.Released, d.Passes())
				}
				run := b.env.latestRun(b.env.head)
				if run.GetConclusion() != "success" || !titleMatches(run.GetOutput().GetTitle(), "Released") {
					t.Errorf("latest run = %q/%q, want success/Released", run.GetConclusion(), run.GetOutput().GetTitle())
				}
			} else {
				if resp.Conclusion != "failure" || d.Released || d.Passes() {
					t.Errorf("settle conclusion=%q Released=%v Passes=%v, want failure/held", resp.Conclusion, d.Released, d.Passes())
				}
				run := b.env.latestRun(b.env.head)
				if run.GetConclusion() != "failure" || !titleMatches(run.GetOutput().GetTitle(), "Held") {
					t.Errorf("latest run = %q/%q, want failure/Held", run.GetConclusion(), run.GetOutput().GetTitle())
				}
				b.env.assertNoSuccessEver(b.env.head)
			}
		})
	}

	t.Run("two keys of one person count once", func(t *testing.T) {
		p := s57Policy(p1)
		p.Release.Approvers = []string{p1, s57PersonID(2)}
		p.Release.Required = 2
		b := newS57Base(t, p, nil, s57Time(1000), s57Time(2000), 5000)
		c1 := s57NewCred(t, s57AuthOpts(), p1, 0, s57RP, s57Origin)
		c2 := s57NewCred(t, s57AuthOpts(), p1, 0, s57RP, s57Origin)
		digest := b.digest()
		a1, raw1 := s57Sign(t, c1, digest, webauthntest.Mutate{})
		a2, raw2 := s57Sign(t, c2, digest, webauthntest.Mutate{})
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftPerson(p1),
			s57DraftLink(p1, s57Login, s57GitHubID),
			s57DraftEnroll(c1),
			s57DraftEnroll(c2),
			s57DraftAsserted(c1.CredentialID, p1, b.action.Nonce, s57Count(a1), facts.PurposeRelease, b.id),
			s57DraftAsserted(c2.CredentialID, p1, b.action.Nonce, s57Count(a2), facts.PurposeRelease, b.id),
			s57DraftRelease(b.id, b.action, b.signedAt, raw1, raw2),
		)
		resp, apiErr := b.settle()
		if apiErr != nil {
			t.Fatalf("settle: %v", apiErr)
		}
		if resp.Conclusion != "failure" || !titleMatches(b.env.latestRun(b.env.head).GetOutput().GetTitle(), "Held") {
			t.Fatalf("settle conclusion=%q, want failure/Held", resp.Conclusion)
		}
		b.env.assertNoSuccessEver(b.env.head)
		d, releases, err := b.verifyAndDecide()
		if err != nil {
			t.Fatalf("verifyAndDecide: %v", err)
		}
		if len(releases) != 1 || len(releases[0].Signatures) != 2 {
			t.Fatalf("releases = %+v, want one release with two signatures", releases)
		}
		if !s57HasReleaseReason(d, "too_few_people") {
			t.Errorf("releases = %+v, want too_few_people", d.Releases)
		}
	})

	t.Run("two approvals merge into one release quorum", func(t *testing.T) {
		p2 := s57PersonID(2)
		p := s57Policy(p1)
		p.Release.Approvers = []string{p1, p2}
		p.Release.Required = 2
		b := newS57Base(t, p, nil, s57Time(1000), s57Time(2000), 5000)
		c1 := s57NewCred(t, s57AuthOpts(), p1, 0, s57RP, s57Origin)
		c2 := s57NewCred(t, s57AuthOpts(), p2, 0, s57RP, s57Origin)
		digest := b.digest()
		a1, raw1 := s57Sign(t, c1, digest, webauthntest.Mutate{})
		a2, raw2 := s57Sign(t, c2, digest, webauthntest.Mutate{})
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftPerson(p1),
			s57DraftLink(p1, s57Login, s57GitHubID),
			s57DraftEnroll(c1),
			s57DraftAsserted(c1.CredentialID, p1, b.action.Nonce, s57Count(a1), facts.PurposeRelease, b.id),
			s57DraftPerson(p2),
			s57DraftLink(p2, "bob", s57GitHubID+1),
			s57DraftEnroll(c2),
			s57DraftAsserted(c2.CredentialID, p2, b.action.Nonce, s57Count(a2), facts.PurposeRelease, b.id),
			s57DraftRelease(b.id, b.action, b.signedAt, raw1),
			s57DraftRelease(b.id, b.action, b.signedAt, raw2),
		)
		resp, apiErr := b.settle()
		if apiErr != nil || resp.Conclusion != "success" {
			t.Fatalf("settle = %+v, %v; want success", resp, apiErr)
		}
		d, releases, err := b.verifyAndDecide()
		if err != nil {
			t.Fatalf("verifyAndDecide: %v", err)
		}
		if len(releases) != 1 || len(releases[0].Signatures) != 2 {
			t.Fatalf("releases = %+v, want merged release with two signatures", releases)
		}
		if len(d.Releases) != 1 || !d.Releases[0].Counted || len(d.Releases[0].People) != 2 {
			t.Errorf("decision releases = %+v, want one counted release with two people", d.Releases)
		}
	})
}

func TestS_57_2_TamperedAndStaleFailClosed(t *testing.T) {
	p1 := s57PersonID(1)
	t.Run("tampered release row body", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		s57TamperLastEvent(t, b.env, facts.TypeReleaseRecorded)
		resp, apiErr := b.settle()
		s57AssertFailClosed(t, b.env, resp, apiErr)
	})

	mutations := []struct {
		name   string
		mutate func() webauthntest.Mutate
	}{
		{"corrupted signature", func() webauthntest.Mutate { return webauthntest.Mutate{CorruptSignature: true} }},
		{"signed by another key", func() webauthntest.Mutate { return webauthntest.Mutate{SignWithAnotherKey: true} }},
		{"wrong challenge", func() webauthntest.Mutate {
			return webauthntest.Mutate{Challenge: bytes.Repeat([]byte{0x7f}, 32)}
		}},
		{"wrong origin", func() webauthntest.Mutate {
			return webauthntest.Mutate{Origin: s57StrPtr("https://evil.example.com")}
		}},
		{"wrong rp id", func() webauthntest.Mutate {
			return webauthntest.Mutate{RPID: s57StrPtr("evil.example.com")}
		}},
		{"up clear", func() webauthntest.Mutate { return webauthntest.Mutate{UP: s57BoolPtr(false)} }},
		{"uv clear", func() webauthntest.Mutate { return webauthntest.Mutate{UV: s57BoolPtr(false)} }},
		{"attested data flag", func() webauthntest.Mutate { return webauthntest.Mutate{AT: true} }},
		{"extensions flag", func() webauthntest.Mutate { return webauthntest.Mutate{ED: true} }},
	}
	for _, tc := range mutations {
		t.Run("assertion "+tc.name, func(t *testing.T) {
			b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
			s57SeedSingle(t, b, s57AuthOpts(), p1, 0, tc.mutate())
			resp, apiErr := b.settle()
			s57AssertFailClosed(t, b.env, resp, apiErr)
		})
	}

	t.Run("malformed assertion JSON", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		c := s57NewCred(t, s57AuthOpts(), p1, 0, s57RP, s57Origin)
		b.env.appendDrafts(
			s57DraftRP(),
			s57DraftPerson(c.PersonID),
			s57DraftLink(c.PersonID, s57Login, s57GitHubID),
			s57DraftEnroll(c),
			s57DraftAsserted(c.CredentialID, c.PersonID, b.action.Nonce, 1, facts.PurposeRelease, b.id),
			s57DraftRelease(b.id, b.action, b.signedAt, json.RawMessage(`{"opaque":true}`)),
		)
		resp, apiErr := b.settle()
		s57AssertFailClosed(t, b.env, resp, apiErr)
	})

	t.Run("new push is stale and fresh decision is held", func(t *testing.T) {
		p := s57Policy(p1)
		b := newS57Base(t, p, nil, s57Time(1000), s57Time(2000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		newHead := b.env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"feature.txt": "new\n"}, "new push")
		if newHead == b.env.head {
			t.Fatal("head did not move")
		}
		b.env.seedSnapshot(defaultSnapshot("app", 1, newHead, b.env.base))
		_, apiErr := b.settle()
		if apiErr == nil || apiErr.Status != 409 || apiErr.Code != "stale" {
			t.Fatalf("old settle error = %v, want 409 stale", apiErr)
		}
		if runs := b.env.runs(b.env.head, true); len(runs) != 0 {
			t.Errorf("stale request posted %d check runs", len(runs))
		}
		k2, id2 := decisionFor(p, "app", 1, newHead, b.env.base)
		b.env.seedVerdicts(id2, makeVerdict(id2, "review", engine.VerdictDeny, 100))
		resp2, err2 := b.env.httpClient.Settle(context.Background(), settleReq(k2, id2, 1))
		if err2 != nil || resp2.Conclusion != "failure" {
			t.Fatalf("fresh settle = %+v, %v; want failure", resp2, err2)
		}
		if run := b.env.latestRun(newHead); run.GetConclusion() != "failure" || !titleMatches(run.GetOutput().GetTitle(), "Held") {
			t.Errorf("fresh check run = %q/%q, want failure/Held", run.GetConclusion(), run.GetOutput().GetTitle())
		}
		b.env.assertNoSuccessEver(newHead)
	})

	t.Run("moved base is stale and fresh decision is held", func(t *testing.T) {
		p := s57Policy(p1)
		b := newS57Base(t, p, nil, s57Time(1000), s57Time(2000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		newBase := b.env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "moved\n"}, "move base")
		if newBase == b.env.base {
			t.Fatal("base did not move")
		}
		b.env.seedSnapshot(defaultSnapshot("app", 1, b.env.head, newBase))
		_, apiErr := b.settle()
		if apiErr == nil || apiErr.Status != 409 || apiErr.Code != "stale" {
			t.Fatalf("old settle error = %v, want 409 stale", apiErr)
		}
		if runs := b.env.runs(b.env.head, true); len(runs) != 0 {
			t.Errorf("stale request posted %d check runs", len(runs))
		}
		k2, id2 := decisionFor(p, "app", 1, b.env.head, newBase)
		b.env.seedVerdicts(id2, makeVerdict(id2, "review", engine.VerdictDeny, 100))
		resp2, err2 := b.env.httpClient.Settle(context.Background(), settleReq(k2, id2, 1))
		if err2 != nil || resp2.Conclusion != "failure" {
			t.Fatalf("fresh settle = %+v, %v; want failure", resp2, err2)
		}
		if run := b.env.latestRun(b.env.head); run.GetConclusion() != "failure" || !titleMatches(run.GetOutput().GetTitle(), "Held") {
			t.Errorf("fresh check run = %q/%q, want failure/Held", run.GetConclusion(), run.GetOutput().GetTitle())
		}
		b.env.assertNoSuccessEver(b.env.head)
	})

	t.Run("new policy is stale and fresh decision is held", func(t *testing.T) {
		p := s57Policy(p1)
		b := newS57Base(t, p, nil, s57Time(1000), s57Time(2000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		p2 := p
		p2.Release.Approvers = []string{p1, s57PersonID(2)}
		b.env.seedPolicy(p2)
		_, apiErr := b.settle()
		if apiErr == nil || apiErr.Status != 409 || apiErr.Code != "stale" {
			t.Fatalf("old settle error = %v, want 409 stale", apiErr)
		}
		if runs := b.env.runs(b.env.head, true); len(runs) != 0 {
			t.Errorf("stale request posted %d check runs", len(runs))
		}
		k2, id2 := decisionFor(p2, "app", 1, b.env.head, b.env.base)
		b.env.seedVerdicts(id2, makeVerdict(id2, "review", engine.VerdictDeny, 100))
		resp2, err2 := b.env.httpClient.Settle(context.Background(), settleReq(k2, id2, 1))
		if err2 != nil || resp2.Conclusion != "failure" {
			t.Fatalf("fresh settle = %+v, %v; want failure", resp2, err2)
		}
		if run := b.env.latestRun(b.env.head); run.GetConclusion() != "failure" || !titleMatches(run.GetOutput().GetTitle(), "Held") {
			t.Errorf("fresh check run = %q/%q, want failure/Held", run.GetConclusion(), run.GetOutput().GetTitle())
		}
		b.env.assertNoSuccessEver(b.env.head)
	})
}

func s57EventCount(t *testing.T, env *testEnv, typ string) int {
	t.Helper()
	var n int
	if err := env.adminPool.QueryRow(context.Background(),
		`SELECT count(*) FROM public.events WHERE org_id = $1 AND type = $2`, env.org, typ).Scan(&n); err != nil {
		t.Fatalf("count %s events: %v", typ, err)
	}
	return n
}

func TestS_57_2_SettledFactUnchanged(t *testing.T) {
	p1 := s57PersonID(1)
	wantKeys := []string{"decision_id", "key", "class", "outcome", "passes", "conclusion", "check_run_id", "reasons", "_writer", "_subject"}
	checkSettled := func(t *testing.T, b *s57Base, wantPasses bool, wantConclusion, wantOutcome string, resp SettleResponse) {
		t.Helper()
		settled := b.env.signerSettledFacts()
		if len(settled) != 1 {
			t.Fatalf("signer.settled count = %d, want 1", len(settled))
		}
		f := settled[0]
		if len(f) != len(wantKeys) {
			t.Errorf("signer.settled fields = %v, want exactly %v", f, wantKeys)
		}
		for _, key := range wantKeys {
			if _, ok := f[key]; !ok {
				t.Errorf("signer.settled missing %q", key)
			}
		}
		if f["_writer"] != facts.WriterSigner || f["_subject"] != b.id || f["decision_id"] != b.id {
			t.Errorf("signer.settled identity = writer %v subject %v decision %v", f["_writer"], f["_subject"], f["decision_id"])
		}
		if f["class"] != "ordinary" || f["outcome"] != wantOutcome || f["passes"] != wantPasses || f["conclusion"] != wantConclusion {
			t.Errorf("signer.settled = class %v outcome %v passes %v conclusion %v", f["class"], f["outcome"], f["passes"], f["conclusion"])
		}
		if int64(f["check_run_id"].(float64)) != resp.CheckRunID {
			t.Errorf("signer.settled check_run_id = %v, want %d", f["check_run_id"], resp.CheckRunID)
		}
		key, ok := f["key"].(map[string]any)
		if !ok || key["org"] != b.key.Org || key["repo"] != b.key.Repo || key["head"] != b.key.Head ||
			key["base"] != b.key.Base || key["policy_hash"] != b.key.PolicyHash {
			t.Errorf("signer.settled key = %v, want %+v", f["key"], b.key)
		}
		if _, ok := f["reasons"].([]any); !ok {
			t.Errorf("signer.settled reasons = %T, want array", f["reasons"])
		}
	}

	t.Run("success path", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		s57SeedSingle(t, b, s57AuthOpts(), p1, 0, webauthntest.Mutate{})
		before := s57EventCount(t, b.env, "signer.settled")
		resp, apiErr := b.settle()
		if apiErr != nil {
			t.Fatalf("settle: %v", apiErr)
		}
		if got := s57EventCount(t, b.env, "signer.settled"); got != before+1 {
			t.Errorf("signer.settled events %d -> %d, want +1", before, got)
		}
		checkSettled(t, b, true, "success", "held", resp)
	})

	t.Run("failure path", func(t *testing.T) {
		b := newS57Base(t, s57Policy(p1), nil, s57Time(1000), s57Time(2000), 5000)
		before := s57EventCount(t, b.env, "signer.settled")
		resp, apiErr := b.settle()
		if apiErr != nil {
			t.Fatalf("settle: %v", apiErr)
		}
		if got := s57EventCount(t, b.env, "signer.settled"); got != before+1 {
			t.Errorf("signer.settled events %d -> %d, want +1", before, got)
		}
		checkSettled(t, b, false, "failure", "held", resp)
	})
}
