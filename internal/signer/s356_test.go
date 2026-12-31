package signer

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

// s356Env is a signer with a policy that lists one person, whose key is
// enrolled, and helpers that write exactly what the app would.
type s356Env struct {
	*testEnv
	policy engine.Policy
	cred   s57Cred
}

func newS356Env(t *testing.T, wrap func(http.Handler) http.Handler) *s356Env {
	t.Helper()
	e := &s356Env{testEnv: newTestEnv(t, wrap)}
	e.cred = s57NewCred(t, s57AuthOpts(), s57PersonID(1), 0, s57RP, s57Origin)
	e.policy = s57Policy(e.cred.PersonID)
	e.appendDrafts(s57DraftRP(), s57DraftPerson(e.cred.PersonID), s57DraftLink(e.cred.PersonID, s57Login, s57GitHubID), s57DraftEnroll(e.cred))
	e.seedPolicy(e.policy)
	return e
}

// decide records a snapshot, the opened decision and its verdict, and returns
// the settle request for it.
func (e *s356Env) decide(pr int64, head, base string, kind engine.VerdictKind) SettleRequest {
	e.t.Helper()
	k, id := decisionFor(e.policy, "app", pr, head, base)
	e.seedSnapshot(defaultSnapshot("app", pr, head, base))
	e.appendDrafts(events.Draft{Type: facts.TypeDecisionOpened, Actor: "app", Subject: id, Payload: facts.DecisionOpened{
		DecisionID: id, Key: k, PR: pr, Class: engine.ClassOrdinary, SnapshotSeq: 1, InputHash: strings.Repeat("1", 64), Checks: []string{"review"},
	}})
	e.seedDecision(k, id, pr)
	e.seedVerdicts(id, makeVerdict(id, "review", kind, s57Verdict))
	return settleReq(k, id, pr)
}

func s356Nonce(t *testing.T) string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (e *s356Env) deny(req SettleRequest) string {
	e.t.Helper()
	id, drafts := e.denyDrafts(req)
	e.appendDrafts(drafts...)
	return id
}

func (e *s356Env) denyDrafts(req SettleRequest) (string, []events.Draft) {
	e.t.Helper()
	now := s57Time(time.Now().Unix())
	a := engine.DenyAction{
		Action: engine.ActionDeny, Org: req.Org, Repo: req.Repo, PR: req.PR, Head: req.Head, Base: req.Base, BaseRef: req.BaseRef,
		Decision: req.DecisionID, PolicyHash: req.PolicyHash, Reason: "SECRET REASON", Nonce: s356Nonce(e.t), Expires: now.Unix() + 60,
	}
	id, err := a.ID()
	if err != nil {
		e.t.Fatal(err)
	}
	digest, _ := a.Digest()
	signed, raw := s57Sign(e.t, e.cred, digest, webauthntest.Mutate{})
	return id, []events.Draft{
		s57DraftAsserted(e.cred.CredentialID, e.cred.PersonID, a.Nonce, s57Count(signed), facts.PurposeDeny, id),
		events.Draft{Type: facts.TypeDenyRecorded, Actor: "app", Subject: facts.DenySubject(a.Repo, a.PR), At: now,
			Payload: facts.DenyRecorded{Action: a, Assertions: []json.RawMessage{raw}}},
	}
}

func (e *s356Env) release(req SettleRequest, overrules string, signedAt time.Time, expires int64) {
	e.t.Helper()
	a := engine.ReleaseAction{
		Action: "release", Org: req.Org, Repo: req.Repo, PR: req.PR, Head: req.Head, Base: req.Base, BaseRef: req.BaseRef,
		Decision: req.DecisionID, PolicyHash: req.PolicyHash, Nonce: s356Nonce(e.t), Expires: expires, Overrules: overrules,
	}
	digest, err := a.Digest()
	if err != nil {
		e.t.Fatal(err)
	}
	signed, raw := s57Sign(e.t, e.cred, digest, webauthntest.Mutate{})
	e.appendDrafts(
		s57DraftAsserted(e.cred.CredentialID, e.cred.PersonID, a.Nonce, s57Count(signed), facts.PurposeRelease, req.DecisionID),
		s57DraftRelease(req.DecisionID, a, signedAt, raw),
	)
}

// recordPass records req's decision as passing, as decision.combine does.
func (e *s356Env) recordPass(req SettleRequest) {
	e.t.Helper()
	e.appendDrafts(events.Draft{Type: facts.TypeDecisionRecorded, Actor: "app", Subject: req.DecisionID, Payload: facts.DecisionRecorded{
		DecisionID: req.DecisionID, Class: engine.ClassOrdinary, Outcome: engine.OutcomeApproved, Valid: true, Complete: true, Passes: true, Reasons: []engine.Reason{},
	}})
}

func (e *s356Env) revokeKey() {
	e.t.Helper()
	draft, err := keys.DraftCredentialRevoked("app", e.cred.CredentialID)
	if err != nil {
		e.t.Fatal(err)
	}
	e.appendDrafts(draft)
}

// tamperLast breaks the newest event of a type and turns the log's triggers on
// again, so later appends still work.
func (e *s356Env) tamperLast(typ string) {
	e.t.Helper()
	s57TamperLastEvent(e.t, e.testEnv, typ)
	if _, err := e.adminPool.Exec(context.Background(), `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		e.t.Fatal(err)
	}
}

func (e *s356Env) settle(req SettleRequest) *APIError {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, apiErr := e.service.Settle(ctx, req)
	return apiErr
}

func (e *s356Env) wantLatest(head, conclusion, title string) {
	e.t.Helper()
	run := e.latestRun(head)
	if run.GetConclusion() != conclusion || !titleMatches(run.GetOutput().GetTitle(), title) {
		e.t.Errorf("latest check = %s/%q, want %s/%q", run.GetConclusion(), run.GetOutput().GetTitle(), conclusion, title)
	}
	for _, r := range e.runs(head, true) {
		if text := fmt.Sprint(r.GetOutput().GetTitle(), r.GetOutput().GetSummary()); strings.Contains(text, "SECRET") || strings.Contains(text, e.cred.PersonID) {
			e.t.Errorf("check text names the person or the reason: %q", text)
		}
	}
}

func TestS356_1_2_DeniedPostsFailure(t *testing.T) {
	for name, kind := range map[string]engine.VerdictKind{"held": engine.VerdictDeny, "passed": engine.VerdictPass} {
		t.Run(name, func(t *testing.T) {
			e := newS356Env(t, nil)
			req := e.decide(1, e.head, e.base, kind)
			if apiErr := e.settle(req); apiErr != nil {
				t.Fatal(apiErr)
			}
			if kind == engine.VerdictPass {
				e.wantLatest(e.head, "success", "Approved")
			}
			e.deny(req)
			if apiErr := e.settle(req); apiErr != nil {
				t.Fatal(apiErr)
			}
			e.wantLatest(e.head, "failure", "Denied")
		})
	}
}

func TestS356_4_DenyOnEitherPROfOneCommitStopsBoth(t *testing.T) {
	e := newS356Env(t, nil)
	first := e.decide(1, e.head, e.base, engine.VerdictPass)
	e.seedSnapshot(defaultSnapshot("app", 2, e.head, e.base))
	second := first
	second.PR = 2
	e.deny(second)
	if apiErr := e.settle(first); apiErr != nil {
		t.Fatal(apiErr)
	}
	e.wantLatest(e.head, "failure", "Denied")
	e.assertNoSuccessEver(e.head)
}

func TestS356_6_StaleKeyTurnsAnOldSuccessToFailure(t *testing.T) {
	e := newS356Env(t, nil)
	old := e.decide(1, e.head, e.base, engine.VerdictPass)
	if apiErr := e.settle(old); apiErr != nil {
		t.Fatal(apiErr)
	}
	next := e.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"feature.txt": "again\n"}, "next")
	cur := e.decide(1, next, e.base, engine.VerdictPass)

	// Without a deny an out-of-date key posts nothing.
	if apiErr := e.settle(old); apiErr == nil || apiErr.Status != 409 {
		t.Fatalf("stale settle = %v, want 409", apiErr)
	}
	e.wantLatest(e.head, "success", "Approved")

	e.deny(cur)
	for range 2 {
		if apiErr := e.settle(old); apiErr == nil || apiErr.Status != 409 {
			t.Fatalf("stale settle = %v, want 409", apiErr)
		}
	}
	e.wantLatest(e.head, "failure", "Denied")
	if n := len(e.runs(e.head, true)); n != 2 {
		t.Errorf("check runs on the old commit = %d, want 2", n)
	}
	// A success the denies do not reach is left alone.
	other := e.fake.Push(t, "alice", "acme", "app", "other", map[string]any{"o.txt": "o\n"}, "other")
	free := e.decide(3, other, e.base, engine.VerdictPass)
	if apiErr := e.settle(free); apiErr != nil {
		t.Fatal(apiErr)
	}
	e.seedSnapshot(defaultSnapshot("app", 3, e.fake.Push(t, "alice", "acme", "app", "other", map[string]any{"o.txt": "p\n"}, "other 2"), e.base))
	if apiErr := e.settle(free); apiErr == nil || apiErr.Status != 409 {
		t.Fatalf("stale settle = %v, want 409", apiErr)
	}
	e.wantLatest(other, "success", "Approved")
}

func TestS356_11_12_ReleaseOverrulesOnlyTheDeniesItLists(t *testing.T) {
	e := newS356Env(t, nil)
	req := e.decide(1, e.head, e.base, engine.VerdictPass)
	id := e.deny(req)
	now := s57Time(time.Now().Unix())
	e.release(req, "", now, now.Unix()+600)
	if apiErr := e.settle(req); apiErr != nil {
		t.Fatal(apiErr)
	}
	e.wantLatest(e.head, "failure", "Denied")
	e.assertNoSuccessEver(e.head)
	e.release(req, id, now, now.Unix()+600)
	if apiErr := e.settle(req); apiErr != nil {
		t.Fatal(apiErr)
	}
	e.wantLatest(e.head, "success", "Released, overrules a deny")
	// A newer deny is not on that release, so it wins.
	e.deny(req)
	if apiErr := e.settle(req); apiErr != nil {
		t.Fatal(apiErr)
	}
	e.wantLatest(e.head, "failure", "Denied")
}

func TestS356_13_StaleOverrulingReleaseKeepsItsSuccess(t *testing.T) {
	e := newS356Env(t, nil)
	req := e.decide(1, e.head, e.base, engine.VerdictPass)
	id := e.deny(req)
	now := s57Time(time.Now().Unix())
	e.release(req, id, now, now.Unix()+2)
	if apiErr := e.settle(req); apiErr != nil {
		t.Fatal(apiErr)
	}
	e.wantLatest(e.head, "success", "Released, overrules a deny")
	e.recordPass(req)
	e.revokeKey()
	time.Sleep(time.Until(now.Add(3100 * time.Millisecond)))
	next := e.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"feature.txt": "again\n"}, "next")
	cur := e.decide(1, next, e.base, engine.VerdictPass)
	if apiErr := e.settle(req); apiErr == nil || apiErr.Status != 409 {
		t.Fatalf("stale settle = %v, want 409", apiErr)
	}
	e.wantLatest(e.head, "success", "Released, overrules a deny")
	// The next push is denied again.
	if apiErr := e.settle(cur); apiErr != nil {
		t.Fatal(apiErr)
	}
	e.wantLatest(next, "failure", "Denied")
}

// Without a recorded pass that counted the release, a key revoked since is
// revoked: the old success is taken away.
func TestS356_14_StaleReleaseByARevokedKeyWithoutARecordedPass(t *testing.T) {
	e := newS356Env(t, nil)
	req := e.decide(1, e.head, e.base, engine.VerdictPass)
	if apiErr := e.settle(req); apiErr != nil {
		t.Fatal(apiErr)
	}
	e.recordPass(req)
	id := e.deny(req)
	now := s57Time(time.Now().Unix())
	e.release(req, id, now, now.Unix()+600)
	e.revokeKey()
	e.seedSnapshot(defaultSnapshot("app", 1, strings.Repeat("7", 40), e.base))
	if apiErr := e.settle(req); apiErr == nil || apiErr.Status != 409 {
		t.Fatalf("stale settle = %v, want 409", apiErr)
	}
	e.wantLatest(e.head, "failure", "Error")
}

// A deny undoes the recorded pass, so the release is judged again as of now and its
// revoked key fails that: the check says Error, not Denied. wantLatest also proves
// that it doesn't show the reason. So the page never says which title a deny gives.
func TestS436_DenyAfterTheReleasesKeyWasRevokedPostsError(t *testing.T) {
	for title, revoked := range map[string]bool{"Denied": false, "Error": true} {
		t.Run(title, func(t *testing.T) {
			e := newS356Env(t, nil)
			req := e.decide(1, e.head, e.base, engine.VerdictDeny)
			now := s57Time(time.Now().Unix())
			e.release(req, "", now, now.Unix()+600)
			if apiErr := e.settle(req); apiErr != nil {
				t.Fatal(apiErr)
			}
			e.wantLatest(e.head, "success", "Released")
			e.recordPass(req)
			// The env has one key, so it denies before it is revoked. The deny stands either way.
			e.deny(req)
			if revoked {
				e.revokeKey()
			}
			if apiErr := e.settle(req); (apiErr != nil) != revoked {
				t.Fatalf("settle = %v, want an error: %v", apiErr, revoked)
			}
			e.wantLatest(e.head, "failure", title)
		})
	}
}

func TestS356_16_UnverifiableDenyPostsError(t *testing.T) {
	t.Run("current key", func(t *testing.T) {
		e := newS356Env(t, nil)
		req := e.decide(1, e.head, e.base, engine.VerdictPass)
		e.deny(req)
		e.tamperLast(facts.TypeDenyRecorded)
		s57AssertFailClosed(t, e.testEnv, SettleResponse{}, e.settle(req))
	})
	// The success of an old key is taken away when anything needed to judge it
	// can't be read.
	for _, typ := range []string{facts.TypeDenyRecorded, facts.TypeVerdictRecorded, facts.TypeDecisionOpened} {
		t.Run("old key, bad "+typ, func(t *testing.T) {
			e := newS356Env(t, nil)
			old := e.decide(1, e.head, e.base, engine.VerdictPass)
			if apiErr := e.settle(old); apiErr != nil {
				t.Fatal(apiErr)
			}
			e.deny(old)
			e.tamperLast(typ)
			e.seedSnapshot(defaultSnapshot("app", 1, strings.Repeat("7", 40), e.base))
			for range 2 {
				if apiErr := e.settle(old); apiErr == nil || apiErr.Status != 409 {
					t.Fatalf("stale settle = %v, want 409", apiErr)
				}
			}
			e.wantLatest(e.head, "failure", "Error")
			if n := len(e.runs(e.head, true)); n != 2 {
				t.Errorf("check runs = %d, want 2", n)
			}
		})
	}
}

func TestS356_17_StalePostFailureIsRetried(t *testing.T) {
	var down atomic.Bool
	e := newS356Env(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if down.Load() && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/check-runs") {
				http.Error(w, `{"message":"down"}`, http.StatusBadGateway)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	old := e.decide(1, e.head, e.base, engine.VerdictPass)
	if apiErr := e.settle(old); apiErr != nil {
		t.Fatal(apiErr)
	}
	e.seedSnapshot(defaultSnapshot("app", 1, strings.Repeat("7", 40), e.base))
	e.deny(old)
	down.Store(true)
	if apiErr := e.settle(old); apiErr == nil || apiErr.Status < 500 {
		t.Fatalf("settle while GitHub is down = %v, want an error the job retries", apiErr)
	}
	down.Store(false)
	if apiErr := e.settle(old); apiErr == nil || apiErr.Status != 409 {
		t.Fatalf("stale settle = %v, want 409", apiErr)
	}
	e.wantLatest(e.head, "failure", "Denied")
}
