package api_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

// s366ReadsFailClosed checks that the list, explainHold and the release request
// all refuse PR 1 as a damaged log.
func (e *s256Env) s366ReadsFailClosed(when, requestID string) {
	e.t.Helper()
	for _, status := range []string{"", "held"} {
		if _, err := e.svc.ListPRs(e.ctx, e.readP, api.ListPRsParams{Limit: 50, Status: status}); !errors.Is(err, api.ErrChainInvalid) {
			e.t.Errorf("%s: listPRs %q = %v, want ErrChainInvalid", when, status, err)
		}
	}
	e.checkTampered(when, 1)
	if _, err := e.svc.GetReleaseRequest(e.ctx, e.readP, requestID); !errors.Is(err, api.ErrChainInvalid) {
		e.t.Errorf("%s: getReleaseRequest = %v, want ErrChainInvalid", when, err)
	}
}

func (e *s256Env) alterRelease(decisionID string) {
	e.t.Helper()
	e.tamper("events", `UPDATE public.events SET body = body || ' ' WHERE org_id='acme' AND type=$1 AND subject=$2`, facts.TypeReleaseRecorded, decisionID)
}

// TestS_366_1_KeyRevokedAfterItReleased also proves S-new-2 of #287 for a release
// that a recorded pass counted.
func TestS_366_1_KeyRevokedAfterItReleased(t *testing.T) {
	cases := []struct {
		name string
		// after changes something once the pass is recorded.
		after    func(e *s256Env)
		outdated string
		status   apigen.ReleaseRequestStatus
	}{
		{"revoked", func(e *s256Env) { e.revoke(e.alice.credentialID) }, "<nil>", apigen.ReleaseRequestStatusReleased},
		{"revoked and the request expired", func(e *s256Env) {
			e.clock.Advance(2 * time.Hour)
			e.revoke(e.alice.credentialID)
		}, "<nil>", apigen.ReleaseRequestStatusReleased},
		{"revoked, then new rules", func(e *s256Env) {
			e.revoke(e.alice.credentialID)
			e.newPolicy()
		}, "rules", apigen.ReleaseRequestStatusSuperseded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newS256Env(t, s256Opts{})
			id := e.seed(1, decisionSeed{InitiatorsComplete: true})
			e.seed(2, decisionSeed{InitiatorsComplete: true})
			req := e.request(id)
			if _, err := e.approve(e.aliceP, e.alice, req); err != nil {
				t.Fatal(err)
			}
			e.combine(id)
			tc.after(e)

			for _, status := range []string{"", "held"} {
				if got := e.numbers(status); !slices.Equal(got, []int64{2, 1}) {
					t.Errorf("listPRs %q = %v, want [2 1]", status, got)
				}
			}
			if got := e.numbers("needs_release"); !slices.Equal(got, []int64{2}) {
				t.Errorf("needs_release = %v, want [2]", got)
			}
			if item := s366Item(t, e, 1); s366Released(item) != e.alice.personID || boolText(item.Passes) != "true" || s366Outdated(item) != tc.outdated {
				t.Errorf("row = released_by %s, passes %s, outdated_by %s", s366Released(item), boolText(item.Passes), s366Outdated(item))
			}
			if out := e.explain(e.readP, 1); !out.Passes || out.RequiresPerson || out.Release.Allowed ||
				!strings.HasPrefix(out.Summary, "Released:") || !strings.Contains(out.Summary, e.alice.personID) {
				t.Errorf("explainHold = %+v, want released by alice", out)
			}
			got := e.get(req.ReleaseRequestId)
			if got.Status != tc.status || !got.Quorum.Satisfied || len(got.Approvals) != 1 {
				t.Errorf("release request = %s, quorum %+v, %d approvals, want %s and satisfied", got.Status, got.Quorum, len(got.Approvals), tc.status)
			}

			// The pass proves nothing about a release that was altered.
			e.alterRelease(id)
			e.s366ReadsFailClosed("altered", req.ReleaseRequestId)
		})
	}
}

func TestS_366_1_KeyRevokedBeforeThePass(t *testing.T) {
	e := newS256Env(t, s256Opts{})
	id := e.seed(1, decisionSeed{InitiatorsComplete: true})
	req := e.request(id)
	if _, err := e.approve(e.aliceP, e.alice, req); err != nil {
		t.Fatal(err)
	}
	e.revoke(e.alice.credentialID)
	// combine records no pass with it, so the pass below can only be a forgery.
	if err := e.flow.Combine(e.ctx, flow.DecisionCombineArgs{Org: "acme", DecisionID: id, Trigger: "test"}); !errors.Is(err, release.ErrKeyRevoked) {
		t.Fatalf("combine = %v, want ErrKeyRevoked", err)
	}
	e.record(id, engine.OutcomeHeld, true)
	e.s366ReadsFailClosed("revoked before the pass", req.ReleaseRequestId)
}

func TestS_366_1_ForgedRelease(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(fmt.Sprintf("revoked after=%v", revoke), func(t *testing.T) {
			e := newS256Env(t, s256Opts{})
			id := e.seed(1, decisionSeed{InitiatorsComplete: true})
			req := e.request(id)
			a := req.Action
			// Every row is well formed and in the chain; only the signature is over
			// something else.
			wire := s58SignWire(t, e.alice, strings.Repeat("A", 43), webauthntest.Mutate{})
			raw, _ := base64.RawURLEncoding.DecodeString(wire.AuthenticatorData)
			count, err := webauthn.SignCountFromAuthenticatorData(raw)
			if err != nil {
				t.Fatal(err)
			}
			draft, err := release.DraftReleaseRecorded("app", id, engine.ReleaseAction{
				Action: "release", Org: a.Org, Repo: a.Repo, PR: a.Pr, Head: a.Head, Base: a.Base, BaseRef: a.BaseRef,
				Decision: a.Decision, PolicyHash: a.PolicyHash, Nonce: a.Nonce, Expires: a.Expires,
			}, wire)
			if err != nil {
				t.Fatal(err)
			}
			e.keyEvents(func(tx pgx.Tx, w *keys.Writer) error {
				_, err := w.RecordAssertion(e.ctx, tx, "acme", "app", facts.CredentialAsserted{
					CredentialID: e.alice.credentialID, PersonID: e.alice.personID, Nonce: a.Nonce,
					SignCount: int64(count), Purpose: facts.PurposeRelease, Action: id,
				})
				return err
			})
			draft.At = e.clock.Now()
			appendAPIApp(t, e.ctx, e.app, "acme", draft)
			e.record(id, engine.OutcomeHeld, true)
			if revoke {
				e.revoke(e.alice.credentialID)
			}
			e.s366ReadsFailClosed("forged", req.ReleaseRequestId)
		})
	}
}

// A release that expired before combine saw it was never counted, so the list
// must not name its signer once somebody else's release counted.
func TestS_366_1_ExpiredReleaseIsNotNamed(t *testing.T) {
	e := newS256Env(t, s256Opts{})
	id := e.seed(1, decisionSeed{InitiatorsComplete: true})
	if _, err := e.approve(e.aliceP, e.alice, e.request(id)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(2 * time.Hour)
	e.combine(id)
	if got := e.numbers("needs_release"); !slices.Equal(got, []int64{1}) {
		t.Fatalf("needs_release after an expired release = %v, want [1]", got)
	}
	if _, err := e.approve(e.session(e.bob), e.bob, e.request(id)); err != nil {
		t.Fatal(err)
	}
	e.combine(id)
	if got := s366Released(s366Item(t, e, 1)); got != e.bob.personID {
		t.Errorf("released_by = %s, want only bob (%s)", got, e.bob.personID)
	}
}

func s366DecidedIn(item apigen.PRSummary) int64 {
	if item.DecidedInPr == nil {
		return 0
	}
	return *item.DecidedInPr
}

// TestS_366_1_BackToAnEarlierVersion: another version of the PR got its own
// decision, then the PR went back. The row is about the version it has now.
func TestS_366_1_BackToAnEarlierVersion(t *testing.T) {
	away := map[string]decisionSeed{
		"commit":      {Head: strings.Repeat("f", 40)},
		"base commit": {Base: strings.Repeat("c", 40)},
		"base branch": {BaseRef: `rel"ease/é`},
	}
	first := map[string]struct {
		set   func(e *s256Env) string
		needs bool
		want  func(e *s256Env) s366Want
	}{
		"held": {
			func(e *s256Env) string { return e.seed(1, decisionSeed{InitiatorsComplete: true}) }, true,
			func(e *s256Env) s366Want { return s366WantRow(e, nil, nil, 0, nil, "false", "none", "held") },
		},
		"released": {
			func(e *s256Env) string {
				id := e.seed(1, decisionSeed{InitiatorsComplete: true})
				if _, err := e.approve(e.aliceP, e.alice, e.request(id)); err != nil {
					e.t.Fatal(err)
				}
				e.combine(id)
				return id
			}, false,
			func(e *s256Env) s366Want {
				return s366WantRow(e, []string{e.alice.personID}, nil, 0, nil, "true", "none", "held")
			},
		},
		"denied": {
			func(e *s256Env) string {
				id := e.passed(1)
				e.deny(e.alice, id, s386Deny{reason: "no"})
				e.combine(id)
				return id
			}, true,
			func(e *s256Env) s366Want {
				return s366WantRow(e, nil, []string{e.alice.personID}, 1, s366Str("no"), "false", "stops", "approved")
			},
		},
		"checks running": {
			func(e *s256Env) string { return e.seed(1, decisionSeed{SkipVerdict: true, SkipRecorded: true}) }, false,
			func(e *s256Env) s366Want { return s366WantRow(e, nil, nil, 0, nil, "null", "none", "deciding") },
		},
	}
	for state, a := range first {
		for what, b := range away {
			for _, bPasses := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s, another %s, passes=%v", state, what, bPasses), func(t *testing.T) {
					e := newS386Env(t, 1, nil)
					id := a.set(e)
					b.InitiatorsComplete = true
					if bPasses {
						b.Outcome, b.VerdictKind = engine.OutcomeApproved, engine.VerdictPass
					}
					other := e.seed(1, b)
					if item := s366Item(t, e, 1); item.Decision.DecisionId != other || item.OutdatedBy != nil {
						t.Fatalf("while away: decision %s, outdated_by %s", item.Decision.DecisionId, s366Outdated(item))
					}

					e.snapshot(1, func(*facts.PRSnapshot) {})
					item := s366Item(t, e, 1)
					if item.Decision.DecisionId != id {
						t.Fatalf("row shows decision %s, want the one for the current version %s", item.Decision.DecisionId, id)
					}
					got := s366Want{
						outdated: s366Outdated(item), released: s366Released(item), denied: s366Denied(item),
						passes: boolText(item.Passes), denyState: string(item.Decision.DenyState), status: string(item.Decision.Status),
					}
					if want := a.want(e); got != want {
						t.Errorf("row = %+v, want %+v", got, want)
					}
					want := []int64{}
					if a.needs {
						want = append(want, 1)
					}
					if got := e.numbers("needs_release"); !slices.Equal(got, want) {
						t.Errorf("needs_release = %v, want %v", got, want)
					}
					for _, status := range []string{"held", "approved", "deciding"} {
						if got := len(e.numbers(status)) == 1; got != (status == string(item.Decision.Status)) {
							t.Errorf("listed under status %s = %v, row says %s", status, got, item.Decision.Status)
						}
					}

					// Away again: the other version's decision counts again.
					e.seedSnapshotLike(b)
					if item := s366Item(t, e, 1); item.Decision.DecisionId != other || item.OutdatedBy != nil {
						t.Errorf("away again: decision %s, outdated_by %s", item.Decision.DecisionId, s366Outdated(item))
					}
				})
			}
		}
	}
}

func (e *s256Env) seedSnapshotLike(d decisionSeed) {
	e.t.Helper()
	e.snapshot(1, func(s *facts.PRSnapshot) {
		if d.Head != "" {
			s.Head = d.Head
		}
		if d.Base != "" {
			s.Base = d.Base
		}
		if d.BaseRef != "" {
			s.BaseRef = d.BaseRef
		}
	})
}

// The rules changed while the PR was away, so its old decision needs new checks.
func TestS_366_1_BackUnderNewRules(t *testing.T) {
	e := newS256Env(t, s256Opts{})
	id := e.seed(1, decisionSeed{InitiatorsComplete: true})
	e.seed(1, decisionSeed{Head: strings.Repeat("f", 40)})
	e.newPolicy()
	e.snapshot(1, func(*facts.PRSnapshot) {})
	item := s366Item(t, e, 1)
	if item.Decision.DecisionId != id || s366Outdated(item) != "rules" || item.DecidedInPr != nil {
		t.Errorf("row = decision %s, outdated_by %s, decided_in_pr %d", item.Decision.DecisionId, s366Outdated(item), s366DecidedIn(item))
	}
}

// Pages stay complete when rows show an earlier decision: every PR once, in
// opened_seq order, whatever the page size.
func TestS_366_1_BackKeepsPagesComplete(t *testing.T) {
	e := newS256Env(t, s256Opts{limit: 2 * time.Minute})
	const prs = 6
	for pr := int64(1); pr <= prs; pr++ {
		e.seed(pr, decisionSeed{InitiatorsComplete: true})
	}
	for pr := int64(1); pr <= prs; pr += 2 {
		e.seed(pr, decisionSeed{Head: fmt.Sprintf("%039xf", pr), Outcome: engine.OutcomeApproved, VerdictKind: engine.VerdictPass})
	}
	for _, pr := range []int64{1, 5} {
		e.snapshot(pr, func(*facts.PRSnapshot) {})
	}
	for status, want := range map[string][]int64{"": {3, 6, 5, 4, 2, 1}, "needs_release": {6, 5, 4, 2, 1}, "approved": {3}} {
		for _, limit := range []int{1, 2, 4, 100} {
			got := []int64{}
			var last int64
			params := api.ListPRsParams{Limit: limit, Status: status}
			for range prs + 1 {
				page := e.list(params)
				for _, item := range page.Items {
					if last != 0 && item.Decision.OpenedSeq >= last {
						t.Errorf("%q limit %d: opened_seq %d after %d", status, limit, item.Decision.OpenedSeq, last)
					}
					last = item.Decision.OpenedSeq
					got = append(got, item.Number)
				}
				if page.NextCursor == nil {
					break
				}
				params.Cursor = *page.NextCursor
			}
			if !slices.Equal(got, want) {
				t.Errorf("%q in pages of %d = %v, want %v", status, limit, got, want)
			}
		}
	}
}

// A commit that another PR has too is decided once, for the PR that was checked
// first. The row says where, because no new checks will come.
func TestS_366_1_DecidedInAnotherPR(t *testing.T) {
	e := newS256Env(t, s256Opts{})
	e.seed(1, decisionSeed{InitiatorsComplete: true})
	e.seed(2, decisionSeed{InitiatorsComplete: true})
	e.snapshot(2, func(s *facts.PRSnapshot) { s.Head = fmt.Sprintf("%040x", 1) })
	item := s366Item(t, e, 2)
	if s366Outdated(item) != "pull_request" || s366DecidedIn(item) != 1 {
		t.Errorf("PR 2 = outdated_by %s, decided_in_pr %d, want pull_request and 1", s366Outdated(item), s366DecidedIn(item))
	}
	if item := s366Item(t, e, 1); item.DecidedInPr != nil || item.OutdatedBy != nil {
		t.Errorf("PR 1 = outdated_by %s, decided_in_pr %d, want neither", s366Outdated(item), s366DecidedIn(item))
	}
	// An ordinary new commit still waits for its own checks.
	e.snapshot(2, func(s *facts.PRSnapshot) { s.Head = strings.Repeat("e", 40) })
	if item := s366Item(t, e, 2); s366Outdated(item) != "pull_request" || item.DecidedInPr != nil {
		t.Errorf("new commit = outdated_by %s, decided_in_pr %d", s366Outdated(item), s366DecidedIn(item))
	}
}

// TestS_366_1_DecidedInAnotherPRStates: PR 1 holds the decision that counts for PR 2's
// version, before and after PR 1 moves on. PR 2's row carries its own old decision, so
// decided_in_pr must be there whatever that one was: it alone says that the rest is old.
func TestS_366_1_DecidedInAnotherPRStates(t *testing.T) {
	commit := strings.Repeat("d", 40)
	release := func(e *s256Env, id string) {
		e.t.Helper()
		if _, err := e.approve(e.aliceP, e.alice, e.request(id)); err != nil {
			e.t.Fatal(err)
		}
		e.combine(id)
	}
	own := map[string]struct {
		seed  decisionSeed
		after func(e *s256Env, id string)
		// passes, denyState and status are what PR 2's own old decision says.
		passes, denyState, status string
	}{
		"held":     {decisionSeed{}, nil, "false", "none", "held"},
		"deciding": {decisionSeed{SkipVerdict: true, SkipRecorded: true}, nil, "null", "none", "deciding"},
		"passed":   {decisionSeed{Outcome: engine.OutcomeApproved, VerdictKind: engine.VerdictPass}, nil, "true", "none", "approved"},
		"released": {decisionSeed{}, release, "true", "none", "held"},
		"denied": {decisionSeed{}, func(e *s256Env, id string) {
			e.deny(e.bob, id, s386Deny{})
			e.combine(id)
		}, "false", "stops", "held"},
		"overruled": {decisionSeed{}, func(e *s256Env, id string) {
			e.deny(e.bob, id, s386Deny{})
			e.combine(id)
			release(e, id)
		}, "true", "overruled", "held"},
	}
	counts := map[string]struct {
		seed    decisionSeed
		release bool
	}{
		"held":     {decisionSeed{}, false},
		"running":  {decisionSeed{SkipVerdict: true, SkipRecorded: true}, false},
		"released": {decisionSeed{}, true},
	}
	for ownName, o := range own {
		for countsName, c := range counts {
			for _, changed := range []string{"rules", "pull_request"} {
				t.Run(fmt.Sprintf("%s changed, own %s, PR 1's %s", changed, ownName, countsName), func(t *testing.T) {
					e := newS386Env(t, 1, nil)
					seed := o.seed
					seed.InitiatorsComplete = true
					if changed == "rules" {
						seed.Head = commit
					}
					id := e.seed(2, seed)
					if o.after != nil {
						o.after(e, id)
					}
					if changed == "rules" {
						p := e.policy
						p.Repos = []string{"acme/app", "acme/other"}
						e.newPolicy()
						e.policy, e.policyHash = p, engine.HashPolicy(p)
					}
					first := c.seed
					first.Head, first.InitiatorsComplete = commit, true
					firstID := e.seed(1, first)
					if c.release {
						release(e, firstID)
					}
					e.snapshot(2, func(s *facts.PRSnapshot) { s.Head = commit })

					check := func(when string) {
						t.Helper()
						item := s366Item(t, e, 2)
						if item.Decision.DecisionId != id || s366Outdated(item) != changed || s366DecidedIn(item) != 1 {
							t.Errorf("%s: PR 2 = decision %s, outdated_by %s, decided_in_pr %d, want its own old one, %s and 1",
								when, item.Decision.DecisionId, s366Outdated(item), s366DecidedIn(item), changed)
						}
						if got := []string{boolText(item.Passes), string(item.Decision.DenyState), string(item.Decision.Status)}; !slices.Equal(got, []string{o.passes, o.denyState, o.status}) {
							t.Errorf("%s: PR 2's own decision = %v, want %s, %s, %s", when, got, o.passes, o.denyState, o.status)
						}
						if item := s366Item(t, e, 1); item.DecidedInPr != nil || item.OutdatedBy != nil {
							t.Errorf("%s: PR 1 = outdated_by %s, decided_in_pr %d, want neither", when, s366Outdated(item), s366DecidedIn(item))
						}
					}
					check("both on the commit")
					e.seed(1, decisionSeed{Head: strings.Repeat("e", 40), Outcome: engine.OutcomeApproved, VerdictKind: engine.VerdictPass, InitiatorsComplete: true})
					check("PR 1 moved on")
				})
			}
		}
	}
}
