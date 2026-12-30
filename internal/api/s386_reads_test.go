package api_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS386_7_UnverifiableDenyIsChainInvalid(t *testing.T) {
	base := decisionSeed{InitiatorsComplete: true}
	for name, tc := range map[string]struct {
		badSig bool
		tamper func(e *s256Env, decisionID string)
		// otherCommit is set when commits the deny doesn't cover fail too.
		otherCommit bool
	}{
		"changed deny row": {otherCommit: true, tamper: func(e *s256Env, _ string) {
			e.tamper("events", `UPDATE public.events SET body = replace(convert_from(body,'UTF8'), 'not safe', 'all good')::bytea WHERE type='deny.recorded'`)
		}},
		"signature over something else": {badSig: true},
		"decision moved to another commit": {tamper: func(e *s256Env, id string) {
			e.tamper("decisions", `UPDATE public.decisions SET head_sha=$1 WHERE decision_id=$2`, strings.Repeat("e", 40), id)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newS386Env(t, 0, nil)
			id := e.seed(1, base)
			old := e.request(id)
			// PR 2 is at the same commit on another base, PR 3 is elsewhere.
			second := e.seed(2, decisionSeed{InitiatorsComplete: true, Head: strings.Repeat("0", 39) + "1", Base: strings.Repeat("c", 40)})
			other := e.seed(3, base)
			e.deny(e.alice, id, s386Deny{badSig: tc.badSig})
			if tc.tamper != nil {
				tc.tamper(e, id)
			}

			fails := func(what string, err error) {
				t.Helper()
				if !errors.Is(err, api.ErrChainInvalid) {
					t.Errorf("%s = %v, want ErrChainInvalid", what, err)
				}
			}
			reads := func(pr int64, decisionID string) {
				t.Helper()
				_, err := e.svc.GetPR(e.ctx, e.readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: pr})
				fails("getPR", err)
				_, err = e.svc.GetDecision(e.ctx, e.readP, decisionID)
				fails("getDecision", err)
				e.checkTampered("explainHold", pr)
				_, _, err = e.svc.CreateReleaseRequest(e.ctx, e.proposeP, decisionID, "")
				fails("createReleaseRequest", err)
			}
			reads(1, id)
			if name != "decision moved to another commit" {
				reads(2, second)
			}
			// A request finds its denies through the action in the log, so a changed
			// decisions row doesn't touch it: it is replaced, never open.
			view, err := e.svc.GetReleaseRequest(e.ctx, e.readP, old.ReleaseRequestId)
			if name != "decision moved to another commit" {
				fails("getReleaseRequest", err)
			} else if err != nil || view.Status != apigen.ReleaseRequestStatusSuperseded {
				t.Errorf("getReleaseRequest = %s, %v, want superseded", view.Status, err)
			}
			before := e.countEvents()
			_, err = e.approve(e.aliceP, e.alice, old)
			fails("approveReleaseRequest", err)
			if after := e.countEvents(); after != before {
				t.Errorf("a refused signature recorded %d events", after-before)
			}
			for _, status := range []string{"", "held", "needs_release"} {
				list, err := e.svc.ListPRs(e.ctx, e.readP, api.ListPRsParams{Limit: 50, Status: status})
				fails("listPRs "+status, err)
				if len(list.Items) != 0 {
					t.Errorf("listPRs %q also returned %d items", status, len(list.Items))
				}
			}
			if tc.otherCommit {
				reads(3, other)
			} else if got := e.decision(other).Denies.State; got != apigen.DenyStateNone {
				t.Errorf("a commit the deny doesn't cover = %s, want none", got)
			}
		})
	}
}

func TestS386_8_NeedsReleaseListsDenied(t *testing.T) {
	e := newS386Env(t, 0, nil)
	first := e.passed(1)
	sameCommit := decisionSeed{
		Outcome: engine.OutcomeApproved, VerdictKind: engine.VerdictPass, InitiatorsComplete: true,
		Head: strings.Repeat("0", 39) + "1", Base: strings.Repeat("c", 40),
	}
	second := e.seed(2, sameCommit)
	e.passed(3)
	// PR 4 is at the denied commit too, but the gate has no decision for it.
	e.snapshot(4, func(s *facts.PRSnapshot) { s.Head, s.Base = sameCommit.Head, strings.Repeat("d", 40) })

	for _, pr := range []int64{1, 2, 3, 4} {
		if d := e.detail(pr); d.Denies.State != apigen.DenyStateNone || d.Denies.Items == nil || len(d.Denies.Items) != 0 {
			t.Errorf("PR %d without a deny: %+v", pr, d.Denies)
		}
	}
	deny := e.deny(e.alice, first, s386Deny{reason: "wait for legal"})
	if got := e.numbers("needs_release"); len(got) != 0 {
		t.Errorf("before the decisions are recorded again: needs_release = %v", got)
	}
	for _, when := range []string{"before combine", "after combine"} {
		e.wantState(when, 1, first, apigen.DenyStateStops)
		e.wantState(when, 2, second, apigen.DenyStateStops)
		if got := e.listState(3); got != apigen.DenyStateNone {
			t.Errorf("%s: PR 3 = %s, want none", when, got)
		}
		for _, pr := range []int64{1, 2, 4} {
			v := e.detail(pr).Denies
			if v.State != apigen.DenyStateStops || v.People != 1 || v.Needed != 1 || len(v.Items) != 1 {
				t.Fatalf("%s: PR %d denies = %+v", when, pr, v)
			}
			if it := v.Items[0]; it.DenyId != deny || it.Pr != 1 || it.PersonId != e.alice.personID || it.Reason != "wait for legal" || !it.At.Equal(testBaseTime) || it.Overruled {
				t.Errorf("%s: PR %d deny = %+v", when, pr, it)
			}
		}
		e.combine(first)
		e.combine(second)
	}
	if e.detail(4).Decision != nil {
		t.Fatal("PR 4 has a decision")
	}
	if got := e.numbers("needs_release"); !slices.Equal(got, []int64{2, 1}) {
		t.Errorf("needs_release = %v, want [2 1]", got)
	}
	for _, item := range e.list(api.ListPRsParams{Limit: 10, Status: "needs_release"}).Items {
		if item.Decision.Status != apigen.DecisionSummaryStatusApproved || item.Passes == nil || *item.Passes {
			t.Errorf("PR %d = %s, passes %s; want approved by its checks and not passing", item.Number, item.Decision.Status, boolText(item.Passes))
		}
	}
	if _, err := e.approve(e.aliceP, e.alice, e.request(first)); err != nil {
		t.Fatal(err)
	}
	e.combine(first)
	if got := e.numbers("needs_release"); !slices.Equal(got, []int64{2}) {
		t.Errorf("after PR 1 was released: needs_release = %v, want [2]", got)
	}
}

// s386Tracer counts how often denies are read from the log and verified. Each
// verification reads the policies since the deny, and nothing else does.
type s386Tracer struct {
	mu              sync.Mutex
	reads, verifies int
}

func (tr *s386Tracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "name: EventsByTypeBefore ") {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		switch {
		case slices.Contains(q.Args, any(facts.TypeDenyRecorded)):
			tr.reads++
		case slices.Contains(q.Args, any(facts.TypePolicyVersion)):
			tr.verifies++
		}
	}
	return ctx
}

func (*s386Tracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestS386_8_ReadsVerifyEachDenyOnce(t *testing.T) {
	e := newS386Env(t, 0, nil)
	seed := func(pr int64, base string) string {
		return e.seed(pr, decisionSeed{InitiatorsComplete: true, Head: strings.Repeat("0", 39) + "1", Base: strings.Repeat(base, 40)})
	}
	first := seed(1, "b")
	seed(2, "c")
	seed(3, "d")
	// Two decisions of PR 1, so that its history has two rows.
	seed(1, "e")
	e.deny(e.alice, first, s386Deny{})
	e.deny(e.bob, first, s386Deny{})

	tr := &s386Tracer{}
	cfg := e.app.Config()
	cfg.ConnConfig.Tracer = tr
	pool, err := pgxpool.NewWithConfig(e.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	svc := api.NewServiceWithOptions(pool, api.Options{Now: e.clock.Now, Blobs: testBlobs(t, e.app)})
	for name, read := range map[string]func() error{
		"listPRs": func() error {
			list, err := svc.ListPRs(e.ctx, e.readP, api.ListPRsParams{Limit: 50})
			if len(list.Items) != 3 {
				t.Errorf("listPRs returned %d items", len(list.Items))
			}
			return err
		},
		"getPR": func() error {
			d, err := svc.GetPR(e.ctx, e.readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1})
			if len(d.History) != 2 {
				t.Errorf("getPR returned %d history rows", len(d.History))
			}
			return err
		},
	} {
		tr.reads, tr.verifies = 0, 0
		if err := read(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// The judging of a decision doesn't load the denies again either.
		if tr.reads != 1 || tr.verifies != 2 {
			t.Errorf("%s read the denies %d times and verified %d, want 1 and 2", name, tr.reads, tr.verifies)
		}
	}
}

func TestS386_9_ExplainSummaries(t *testing.T) {
	want := func(e *s256Env, when, summary string) {
		t.Helper()
		if got := e.explain(e.readP, 1).Summary; got != summary {
			t.Errorf("%s:\n got %q\nwant %q", when, got, summary)
		}
	}
	const (
		releasable = "Denied: a person denied this pull request; a person with a key can release it with 1 required approval(s), which overrules the deny."
		stale      = "Denied: a person denied this pull request; the decision is stale (policy or snapshot changed) and must be re-evaluated before a release is allowed."
		running    = "Denied: a person denied this pull request; it can't be released until its checks finish."
		overruled  = "released this decision with a key and overruled a deny"
	)

	e := newS386Env(t, 0, nil)
	id := e.passed(1)
	e.deny(e.alice, id, s386Deny{})
	want(e, "denied, not recorded yet", releasable)
	e.combine(id)
	want(e, "denied", releasable)
	req := e.request(id)
	if _, err := e.approve(e.session(e.bob), e.bob, req); err != nil {
		t.Fatal(err)
	}
	for _, when := range []string{"overruled, not recorded yet", "overruled"} {
		if got := e.explain(e.readP, 1); !got.Passes || !strings.Contains(got.Summary, overruled) {
			t.Errorf("%s: %q", when, got.Summary)
		}
		e.combine(id)
	}

	e = newS386Env(t, 0, nil)
	id = e.passed(1)
	e.deny(e.alice, id, s386Deny{})
	e.newPolicy()
	want(e, "stale", stale)
	if out := e.explain(e.aliceP, 1); out.Passes || out.Release.Allowed {
		t.Errorf("stale and denied: %+v", out)
	}

	e = newS386Env(t, 0, nil)
	id = e.seed(1, decisionSeed{InitiatorsComplete: true, SkipVerdict: true, SkipRecorded: true})
	e.deny(e.alice, id, s386Deny{})
	want(e, "checks running", running)

	// Below the number a deny changes nothing but the list of denies.
	e = newS386Env(t, 2, nil)
	id = e.passed(1)
	before := e.explain(e.readP, 1).Summary
	e.deny(e.alice, id, s386Deny{})
	want(e, "below the number", before)
}
