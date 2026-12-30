package api_test

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func newS386Env(t *testing.T, needed int, mod func(p *engine.Policy)) *s256Env {
	t.Helper()
	return newS386EnvWithin(t, 0, needed, mod)
}

// newS386VolumeEnv is for tests with 64 or more denies on one commit. Every read
// verifies all of them, and the race detector on CI makes that 10 to 30 times slower.
func newS386VolumeEnv(t *testing.T, needed int) *s256Env {
	t.Helper()
	return newS386EnvWithin(t, 5*time.Minute, needed, nil)
}

func newS386EnvWithin(t *testing.T, limit time.Duration, needed int, mod func(p *engine.Policy)) *s256Env {
	t.Helper()
	return newS256Env(t, s256Opts{limit: limit, policy: func(p *engine.Policy, _, _ string) {
		p.Release.DeniesRequired = needed
		if mod != nil {
			mod(p)
		}
	}})
}

// passed seeds a decision that its checks passed.
func (e *s256Env) passed(pr int64) string {
	e.t.Helper()
	return e.seed(pr, decisionSeed{Outcome: engine.OutcomeApproved, VerdictKind: engine.VerdictPass, InitiatorsComplete: true})
}

type s386Deny struct {
	pr     int64  // default the decision's
	reason string // default "not safe"
	raw    bool   // append without the writer's own check
	badSig bool   // raw, with a signature over something else
	times  int    // default 1
}

// deny signs denies of a decision's PR as w and records them as the app will. It
// returns the last deny's id.
func (e *s256Env) deny(w keyWorld, decisionID string, d s386Deny) string {
	e.t.Helper()
	a := engine.DenyAction{Action: engine.ActionDeny, Org: "acme", Decision: decisionID}
	if err := e.admin.QueryRow(e.ctx, `SELECT repo, pr, head_sha, base_sha, base_ref, policy_hash FROM public.decisions WHERE decision_id=$1`, decisionID).
		Scan(&a.Repo, &a.PR, &a.Head, &a.Base, &a.BaseRef, &a.PolicyHash); err != nil {
		e.t.Fatal(err)
	}
	if d.pr != 0 {
		a.PR = d.pr
	}
	if a.Reason = d.reason; a.Reason == "" {
		a.Reason = "not safe"
	}
	now := e.clock.Now().UTC()
	a.Expires = now.Unix() + 60
	tx, err := e.app.Begin(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog(append(flow.Projectors(), append(keys.Projectors(), release.Projectors()...)...)...)
	var id string
	for range max(d.times, 1) {
		if a.Nonce, err = release.NewNonce(); err != nil {
			e.t.Fatal(err)
		}
		digest, err := a.Digest()
		if err != nil {
			e.t.Fatal(err)
		}
		id, _ = a.ID()
		wire := s58SignWire(e.t, w, base64.RawURLEncoding.EncodeToString(digest[:]), webauthntest.Mutate{})
		if d.badSig {
			wire.Signature = s58SignWire(e.t, w, strings.Repeat("A", 43), webauthntest.Mutate{}).Signature
		}
		authData, _ := base64.RawURLEncoding.DecodeString(wire.AuthenticatorData)
		count, err := webauthn.SignCountFromAuthenticatorData(authData)
		if err != nil {
			e.t.Fatal(err)
		}
		if _, err := keys.NewWriter(log).RecordAssertion(e.ctx, tx, "acme", "app", facts.CredentialAsserted{
			CredentialID: w.credentialID, PersonID: w.personID, Nonce: a.Nonce, SignCount: int64(count), Purpose: facts.PurposeDeny, Action: id,
		}); err != nil {
			e.t.Fatal(err)
		}
		if d.raw || d.badSig {
			draft, err := release.DraftDenyRecorded("app", a, wire)
			if err != nil {
				e.t.Fatal(err)
			}
			draft.At = now
			if _, err = log.Append(e.ctx, tx, "acme", draft); err != nil {
				e.t.Fatal(err)
			}
		} else if _, err := release.NewWriter(log).AppendDenyRecorded(e.ctx, tx, "acme", "app", a, wire, now); err != nil {
			e.t.Fatal(err)
		}
	}
	if err := tx.Commit(e.ctx); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *s256Env) detail(pr int64) apigen.PRDetail {
	e.t.Helper()
	out, err := e.svc.GetPR(e.ctx, e.readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: pr})
	if err != nil {
		e.t.Fatalf("GetPR %d: %v", pr, err)
	}
	return out
}

func (e *s256Env) decision(id string) apigen.Decision {
	e.t.Helper()
	out, err := e.svc.GetDecision(e.ctx, e.readP, id)
	if err != nil {
		e.t.Fatalf("GetDecision: %v", err)
	}
	return out
}

// head returns a decision's commit without reading the denies on it.
func (e *s256Env) head(decisionID string) (head string) {
	e.t.Helper()
	if err := e.admin.QueryRow(e.ctx, `SELECT head_sha FROM public.decisions WHERE decision_id=$1`, decisionID).Scan(&head); err != nil {
		e.t.Fatal(err)
	}
	return head
}

func (e *s256Env) get(requestID string) apigen.ReleaseRequest {
	e.t.Helper()
	out, err := e.svc.GetReleaseRequest(e.ctx, e.readP, requestID)
	if err != nil {
		e.t.Fatalf("GetReleaseRequest: %v", err)
	}
	return out
}

func (e *s256Env) listState(pr int64) apigen.DenyState {
	e.t.Helper()
	for _, item := range e.list(api.ListPRsParams{Limit: 100}).Items {
		if item.Number == pr {
			return item.Decision.DenyState
		}
	}
	e.t.Fatalf("PR %d is not listed", pr)
	return ""
}

// wantState checks that every read of a PR whose decision is current says the
// same about its denies.
func (e *s256Env) wantState(when string, pr int64, decisionID string, want apigen.DenyState) {
	e.t.Helper()
	d := e.detail(pr)
	got := []apigen.DenyState{d.Denies.State, d.Decision.Denies.State, d.History[0].DenyState, e.decision(decisionID).Denies.State, e.listState(pr), e.explain(e.readP, pr).Denies.State}
	if slices.ContainsFunc(got, func(s apigen.DenyState) bool { return s != want }) {
		e.t.Errorf("%s: getPR, its decision, its history, getDecision, listPRs, explainHold = %v, want %s", when, got, want)
	}
}

// refused checks that w can't sign req and that trying records nothing.
func (e *s256Env) refused(when string, p api.Principal, w keyWorld, req apigen.ReleaseRequest) {
	e.t.Helper()
	before := e.countEvents()
	if _, err := e.approve(p, w, req); !errors.Is(err, api.ErrInvalidState) {
		e.t.Errorf("%s: approve = %v, want ErrInvalidState", when, err)
	}
	if after := e.countEvents(); after != before {
		e.t.Errorf("%s: a refusal recorded %d events", when, after-before)
	}
}

func overruleIDs(req apigen.ReleaseRequest) []string {
	ids := make([]string, 0, len(req.Overrules))
	for _, o := range req.Overrules {
		ids = append(ids, o.DenyId)
	}
	return ids
}

func sortedJoin(ids ...string) string {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	return strings.Join(ids, ",")
}
