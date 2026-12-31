package api_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

const s457First, s457Second = "ci-workflow-edits", "second"

func newS457Env(t *testing.T, second engine.CheckMode, deniesRequired int) *s256Env {
	t.Helper()
	return newS256Env(t, s256Opts{limit: 2 * time.Minute, policy: func(p *engine.Policy, alice, bob string) {
		s256TwoChecks(p, alice, bob)
		p.Checks[len(p.Checks)-1].Mode = second
		p.Release.DeniesRequired = deniesRequired
		if second == engine.ModeAdvisory {
			// An advisory check weighs nothing.
			for class := range p.Thresholds {
				p.Thresholds[class] = engine.Thresholds{Hold: 1, Pass: 1}
			}
		}
	}})
}

// heldEarly opens a decision for pr that check holds before the other one finishes.
func (e *s256Env) heldEarly(pr int64, check string, kind engine.VerdictKind) string {
	e.t.Helper()
	id := e.seed(pr, decisionSeed{InitiatorsComplete: true, SkipVerdict: true, SkipRecorded: true})
	e.verdict(id, check, kind)
	e.combine(id)
	return id
}

func (e *s256Env) recordings(id string) (n int) {
	e.t.Helper()
	if err := e.admin.QueryRow(e.ctx, `SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeDecisionRecorded, id).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// wantComplete checks that every read of the decision says the same, and that nothing
// was recorded since the hold.
func (e *s256Env) wantComplete(when string, pr int64, id string, want bool) {
	e.t.Helper()
	d := e.detail(pr)
	got := []bool{d.Decision.Complete, d.History[0].Complete, e.decision(id).Complete}
	for _, item := range e.list(api.ListPRsParams{Limit: 100}).Items {
		if item.Number == pr {
			got = append(got, item.Decision.Complete)
		}
	}
	if !slices.Equal(got, []bool{want, want, want, want}) {
		e.t.Errorf("%s: complete in getPR, its history, getDecision, listPRs = %v, want all %v", when, got, want)
	}
	if string(d.Decision.Status) != "held" || !d.Decision.Valid {
		e.t.Errorf("%s: status %s, valid %v, want a valid hold", when, d.Decision.Status, d.Decision.Valid)
	}
	if n := e.recordings(id); n != 1 {
		e.t.Errorf("%s: %d decision.recorded, want only the hold", when, n)
	}
}

func TestS_457_1_LaterVerdictCompletesTheHold(t *testing.T) {
	kinds := []engine.VerdictKind{engine.VerdictPass, engine.VerdictDeny, engine.VerdictGrey, engine.VerdictError}
	for name, tc := range map[string]struct {
		second engine.CheckMode
		denies int // how many people it takes; one denies when it is 2
	}{
		"both required":   {second: engine.ModeRequired},
		"second advisory": {second: engine.ModeAdvisory},
		"too few denies":  {second: engine.ModeRequired, denies: 2},
	} {
		t.Run(name, func(t *testing.T) {
			e := newS457Env(t, tc.second, tc.denies)
			pr := int64(0)
			for _, holds := range []struct {
				check, other string
				kind         engine.VerdictKind
			}{
				{s457First, s457Second, engine.VerdictDeny},
				{s457First, s457Second, engine.VerdictError},
				{s457Second, s457First, engine.VerdictDeny},
				{s457Second, s457First, engine.VerdictError},
			} {
				if holds.check == s457Second && holds.kind == engine.VerdictDeny && tc.second == engine.ModeAdvisory {
					continue // It holds nothing.
				}
				for _, then := range kinds {
					if tc.denies > 0 && then != engine.VerdictPass {
						continue
					}
					pr++
					when := fmt.Sprintf("%s says %v, then %s says %v", holds.check, holds.kind, holds.other, then)
					id := e.heldEarly(pr, holds.check, holds.kind)
					if tc.denies > 0 {
						e.deny(e.bob, id, s386Deny{})
						e.combine(id)
					}
					e.verdict(id, holds.other, then)
					e.wantComplete(when+", before combine", pr, id, true)
					e.combine(id)
					e.wantComplete(when, pr, id, true)
					if out := e.explain(e.aliceP, pr); !out.Release.Allowed || len(out.PendingChecks) != 0 {
						t.Errorf("%s: explainHold = %+v, want a release allowed", when, out)
					}
					if _, err := e.approve(e.aliceP, e.alice, e.request(id)); err != nil {
						t.Fatalf("%s: approve = %v", when, err)
					}
					e.combine(id)
					if d := e.decision(id); !d.Complete || d.Passes == nil || !*d.Passes {
						t.Errorf("%s: after the release: complete %v, passes %s", when, d.Complete, boolText(d.Passes))
					}
				}
			}
		})
	}
}

// A guard: this held before #457 too.
func TestS_457_2_StillWaitingIsNotComplete(t *testing.T) {
	e := newS457Env(t, engine.ModeRequired, 0)
	id := e.heldEarly(1, s457First, engine.VerdictDeny)
	e.wantComplete("one check still runs", 1, id, false)
	if out := e.explain(e.aliceP, 1); out.Release.Allowed || !slices.Equal(out.PendingChecks, []string{s457Second}) {
		t.Errorf("explainHold = %+v, want it to wait for %s", out, s457Second)
	}
	if _, _, err := e.svc.CreateReleaseRequest(e.ctx, e.proposeP, id, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("createReleaseRequest = %v, want ErrInvalidState", err)
	}
	e.seed(2, decisionSeed{InitiatorsComplete: true, SkipVerdict: true, SkipRecorded: true})
	if d := e.detail(2).Decision; d.Complete || d.Status != apigen.DecisionStatusDeciding {
		t.Errorf("nothing recorded: status %s, complete %v", d.Status, d.Complete)
	}
}

func TestS_457_3_CompleteFailsClosed(t *testing.T) {
	for name, tamper := range map[string]func(e *s256Env, id string){
		"changed verdict event": func(e *s256Env, id string) {
			e.tamper("events", `UPDATE public.events SET body = body || ' ' WHERE type=$1 AND subject=$2 AND seq=(SELECT max(seq) FROM public.events WHERE type=$1)`, facts.TypeVerdictRecorded, id)
		},
		"missing verdict event": func(e *s256Env, id string) {
			e.tamper("events", `DELETE FROM public.events WHERE type=$1 AND subject=$2 AND seq=(SELECT max(seq) FROM public.events WHERE type=$1)`, facts.TypeVerdictRecorded, id)
		},
		"changed policy": func(e *s256Env, _ string) {
			e.tamper("events", `UPDATE public.events SET body = body || ' ' WHERE type=$1 AND subject=$2`, facts.TypePolicyVersion, e.policyHash)
		},
		"another policy in the decisions row": func(e *s256Env, id string) {
			p := e.policy
			p.Checks = p.Checks[:1]
			p.Thresholds = map[engine.ChangeClass]engine.Thresholds{
				engine.ClassOrdinary: {Hold: 1, Pass: 1}, engine.ClassSensitive: {Hold: 1, Pass: 1}, engine.ClassPrivileged: {Hold: 1, Pass: 1},
			}
			e.tamper("decisions", `UPDATE public.decisions SET policy_hash=$1 WHERE decision_id=$2`, s58SeedPolicy(e.t, e.ctx, e.app, "acme", p), id)
		},
		"changed verdicts row": func(e *s256Env, id string) {
			e.tamper("verdicts", `UPDATE public.verdicts SET kind='grey' WHERE decision_id=$1 AND check_id='second'`, id)
		},
		"missing verdicts row": func(e *s256Env, id string) {
			e.tamper("verdicts", `DELETE FROM public.verdicts WHERE decision_id=$1 AND check_id='second'`, id)
		},
		"changed decisions.complete": func(e *s256Env, id string) {
			e.tamper("decisions", `UPDATE public.decisions SET complete=true WHERE decision_id=$1`, id)
		},
		"verdict of a check outside the policy": func(e *s256Env, id string) {
			e.verdict(id, "unknown", engine.VerdictPass)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newS457Env(t, engine.ModeRequired, 0)
			id := e.heldEarly(1, s457First, engine.VerdictDeny)
			e.verdict(id, s457Second, engine.VerdictPass)
			e.wantComplete("untouched", 1, id, true)
			tamper(e, id)
			_, detailErr := e.svc.GetPR(e.ctx, e.readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1})
			_, decisionErr := e.svc.GetDecision(e.ctx, e.readP, id)
			_, listErr := e.svc.ListPRs(e.ctx, e.readP, api.ListPRsParams{Limit: 50})
			for read, err := range map[string]error{"getPR": detailErr, "getDecision": decisionErr, "listPRs": listErr} {
				if !errors.Is(err, api.ErrChainInvalid) {
					t.Errorf("%s = %v, want ErrChainInvalid", read, err)
				}
			}
		})
	}

	// A row that isn't the pull request's latest decision is only in getPR's history.
	t.Run("changed decisions.complete in the history", func(t *testing.T) {
		e := newS457Env(t, engine.ModeRequired, 0)
		old := e.heldEarly(1, s457First, engine.VerdictDeny)
		e.seed(1, decisionSeed{InitiatorsComplete: true, Head: strings.Repeat("e", 40)})
		if h := e.detail(1).History; len(h) != 2 || h[1].DecisionId != old || h[1].Complete {
			t.Fatalf("history = %+v, want the old hold, still waiting", h)
		}
		e.tamper("decisions", `UPDATE public.decisions SET complete=true WHERE decision_id=$1`, old)
		if _, err := e.svc.GetPR(e.ctx, e.readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1}); !errors.Is(err, api.ErrChainInvalid) {
			t.Errorf("getPR = %v, want ErrChainInvalid", err)
		}
	})
}
