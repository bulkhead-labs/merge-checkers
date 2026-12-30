package api_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// s386Invalid are the ways to an engine decision that isn't valid although every
// fact verifies.
var s386Invalid = map[string]struct {
	seed    decisionSeed
	verdict string // a check the policy doesn't have
}{
	"long base branch": {seed: decisionSeed{BaseRef: strings.Repeat("b", 90)}},
	"no base branch":   {seed: decisionSeed{NoBaseRef: true}},
	"unknown check":    {verdict: "not-in-the-policy"},
}

// seedInvalid seeds a decision for pr on PR 1's commit that the engine calls
// invalid, and has decision.combine record it.
func (e *s256Env) seedInvalid(pr int64, name string) string {
	e.t.Helper()
	tc := s386Invalid[name]
	opts := tc.seed
	opts.Head, opts.Base = strings.Repeat("0", 39)+"1", strings.Repeat("c", 40)
	opts.InitiatorsComplete, opts.SkipRecorded, opts.VerdictKind = true, true, engine.VerdictPass
	id := e.seed(pr, opts)
	if tc.verdict != "" {
		e.verdict(id, tc.verdict, engine.VerdictPass)
	}
	e.combine(id)
	if d := e.decision(id); d.Valid || d.Status != apigen.DecisionStatusHeld || d.Passes == nil || *d.Passes || d.Denies.State != apigen.DenyStateNone {
		e.t.Fatalf("seeded decision = %+v, want it recorded as held and invalid", d)
	}
	return id
}

func TestS386_8_InvalidDecisionDoesNotBreakReads(t *testing.T) {
	for name := range s386Invalid {
		for needed, want := range map[int]apigen.DenyState{1: apigen.DenyStateStops, 2: apigen.DenyStateBelow} {
			t.Run(name+", "+string(want), func(t *testing.T) {
				e := newS386Env(t, needed, nil)
				// PR 1 is denied and PR 2 has nothing to do with it. PR 3 is at PR 1's
				// commit, and so was PR 4's older decision.
				denied := e.passed(1)
				e.seed(2, decisionSeed{InitiatorsComplete: true})
				invalid := e.seedInvalid(3, name)
				older := e.seed(4, decisionSeed{InitiatorsComplete: true, Head: strings.Repeat("0", 39) + "1", Base: strings.Repeat("d", 40), BaseRef: strings.Repeat("e", 90)})
				newer := e.seed(4, decisionSeed{InitiatorsComplete: true, Head: strings.Repeat("0", 39) + "1", Base: strings.Repeat("d", 40)})
				deny := e.deny(e.alice, denied, s386Deny{})

				for _, when := range []string{"before combine", "after combine"} {
					states := map[int64]apigen.DenyState{}
					for _, item := range e.list(api.ListPRsParams{Limit: 50}).Items {
						states[item.Number] = item.Decision.DenyState
					}
					if len(states) != 4 || states[1] != want || states[2] != apigen.DenyStateNone || states[3] != want || states[4] != want {
						t.Errorf("%s: listPRs = %v, want PR 2 none and the others %s", when, states, want)
					}
					nums := []int64{4, 3, 2}
					if want == apigen.DenyStateStops && when == "after combine" {
						nums = []int64{4, 3, 2, 1}
					}
					if got := e.numbers("needs_release"); !slices.Equal(got, nums) {
						t.Errorf("%s: needs_release = %v, want %v", when, got, nums)
					}
					d, full := e.detail(3), e.decision(invalid)
					if d.History[0].DenyState != want || d.Decision.Valid || full.Valid || *full.Passes {
						t.Errorf("%s: getPR = %+v, getDecision = %+v", when, d, full)
					}
					for what, v := range map[string]apigen.DenyView{"getPR": d.Denies, "its decision": d.Decision.Denies, "getDecision": full.Denies} {
						if v.State != want || v.People != 1 || v.Needed != needed || len(v.Items) != 1 || v.Items[0].DenyId != deny || v.Items[0].Overruled {
							t.Errorf("%s: %s denies = %+v, want %s", when, what, v, want)
						}
					}
					history := e.detail(4).History
					if len(history) != 2 || history[0].DecisionId != newer || history[1].DecisionId != older || history[0].DenyState != want || history[1].DenyState != want {
						t.Errorf("%s: PR 4 history = %+v, want both %s", when, history, want)
					}
					if got := e.decision(older).Denies.State; got != want {
						t.Errorf("%s: older decision = %s, want %s", when, got, want)
					}
					if _, _, err := e.svc.CreateReleaseRequest(e.ctx, e.proposeP, invalid, ""); !errors.Is(err, api.ErrInvalidState) {
						t.Errorf("%s: createReleaseRequest = %v, want ErrInvalidState", when, err)
					}
					e.combine(denied)
					e.combine(invalid)
				}
			})
		}
	}
}

// A decision the engine would call invalid is no reason to skip a damaged fact.
func TestS386_7_DamageOnAnInvalidDecisionIsChainInvalid(t *testing.T) {
	for name := range s386Invalid {
		for _, typ := range []string{facts.TypeDenyRecorded, facts.TypeVerdictRecorded, facts.TypePRSnapshot} {
			t.Run(name+", "+typ, func(t *testing.T) {
				e := newS386Env(t, 0, nil)
				denied := e.passed(1)
				invalid := e.seedInvalid(3, name)
				e.deny(e.alice, denied, s386Deny{})
				subject := map[string]string{facts.TypeDenyRecorded: "app#1", facts.TypeVerdictRecorded: invalid, facts.TypePRSnapshot: "app#3"}[typ]
				e.tamper("events", `UPDATE public.events SET hash = sha256(hash) WHERE seq = (SELECT max(seq) FROM public.events WHERE type=$1 AND subject=$2)`, typ, subject)

				_, err := e.svc.ListPRs(e.ctx, e.readP, api.ListPRsParams{Limit: 50})
				_, needsErr := e.svc.ListPRs(e.ctx, e.readP, api.ListPRsParams{Limit: 50, Status: "needs_release"})
				_, prErr := e.svc.GetPR(e.ctx, e.readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 3})
				_, decisionErr := e.svc.GetDecision(e.ctx, e.readP, invalid)
				for what, err := range map[string]error{"listPRs": err, "needs_release": needsErr, "getPR": prErr, "getDecision": decisionErr} {
					if !errors.Is(err, api.ErrChainInvalid) {
						t.Errorf("%s = %v, want ErrChainInvalid", what, err)
					}
				}
			})
		}
	}
}
