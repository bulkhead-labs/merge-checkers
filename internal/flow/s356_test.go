package flow_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

type s356Env struct {
	*flowEnv
	people []flowKeyPerson
	policy engine.Policy
}

func newS356Env(t *testing.T, opts flowOptions, people int, mutate func(*engine.Policy)) *s356Env {
	t.Helper()
	opts.noRuleset = true
	e := &s356Env{flowEnv: newEnv(t, opts)}
	e.people = seedFlowKeyPeople(t, e.flowEnv, people)
	e.policy = flowSeedPersonPolicy(t, e.flowEnv, e.people, mutate)
	return e
}

func (e *s356Env) docsPR(title string) (int, string, string) {
	e.t.Helper()
	return e.createPR(map[string]any{"docs/" + title + ".md": title + "\n"}, title)
}

// deny signs a deny of d's PR and records it as the app will.
func (e *s356Env) deny(who int, d flowDecisionRow) string {
	e.t.Helper()
	return e.denyWith(who, d, func() {})
}

// denyWith is deny with beforeCommit run while the deny is written but not yet
// committed.
func (e *s356Env) denyWith(who int, d flowDecisionRow, beforeCommit func()) string {
	e.t.Helper()
	p := e.people[who]
	now := time.Now().UTC().Truncate(time.Second)
	nonce, err := release.NewNonce()
	if err != nil {
		e.t.Fatal(err)
	}
	action := engine.DenyAction{
		Action: engine.ActionDeny, Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef,
		Decision: d.ID, PolicyHash: d.PolicyHash, Reason: "not safe", Nonce: nonce, Expires: now.Unix() + 60,
	}
	id, err := action.ID()
	if err != nil {
		e.t.Fatal(err)
	}
	digest, _ := action.Digest()
	a, err := p.Auth.GetAssertion(flowReleaseRPID, flowReleaseOrigin, digest[:], webauthntest.Mutate{})
	if err != nil {
		e.t.Fatal(err)
	}
	count, err := webauthn.SignCountFromAuthenticatorData(a.AuthenticatorData)
	if err != nil {
		e.t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire := facts.ReleaseAssertion{
		CredentialID: b64(a.CredentialID), AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJSON: b64(a.ClientDataJSON), Signature: b64(a.Signature), UserHandle: b64(a.UserHandle),
	}
	ctx := context.Background()
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := keys.NewWriter(keys.NewLog()).RecordAssertion(ctx, tx, e.org, "app", facts.CredentialAsserted{
		CredentialID: p.CredentialID, PersonID: p.PersonID, Nonce: nonce, SignCount: int64(count), Purpose: facts.PurposeDeny, Action: id,
	}); err != nil {
		e.t.Fatalf("RecordAssertion: %v", err)
	}
	if _, err := flow.RecordDeny(ctx, tx, release.NewLog(), e.producer, e.org, "app", action, wire, now); err != nil {
		e.t.Fatalf("RecordDeny: %v", err)
	}
	beforeCommit()
	if err := tx.Commit(ctx); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// overrule signs a release of d that lists the denies and queues its combine.
func (e *s356Env) overrule(who int, d flowDecisionRow, overrules string, ttl time.Duration) {
	e.t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	nonce, _ := release.NewNonce()
	seedFlowReleaseApproval(e.t, e.flowEnv, e.people[who], engine.ReleaseAction{
		Action: "release", Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef,
		Decision: d.ID, PolicyHash: d.PolicyHash, Nonce: nonce, Expires: now.Add(ttl).Unix(), Overrules: overrules,
	}, now)
	e.combine(d.ID)
}

func (e *s356Env) combine(id string) {
	e.t.Helper()
	if err := e.flowSvc.Combine(context.Background(), flow.DecisionCombineArgs{Org: e.org, DecisionID: id}); err != nil {
		e.t.Fatalf("combine: %v", err)
	}
}

func (e *s356Env) sweep() {
	e.t.Helper()
	if err := e.flowSvc.RunSweep(context.Background()); err != nil {
		e.t.Fatalf("RunSweep: %v", err)
	}
}

func (e *s356Env) latest(head, baseRef string) *gogithub.CheckRun {
	var last *gogithub.CheckRun
	for _, r := range e.runs(head, true) {
		if r.GetName() == checkname.ContextFor(baseRef) && (last == nil || r.GetID() > last.GetID()) {
			last = r
		}
	}
	return last
}

func (e *s356Env) waitCheck(head, baseRef, conclusion, title string) {
	e.t.Helper()
	e.waitUntil(fmt.Sprintf("%s check %s/%s", baseRef, conclusion, title), func() bool {
		r := e.latest(head, baseRef)
		return r != nil && r.GetConclusion() == conclusion && titleMatches(r.GetOutput().GetTitle(), title)
	})
}

// idle waits until no flow job is left to run.
func (e *s356Env) idle() {
	e.t.Helper()
	e.waitUntil("no pending jobs", func() bool {
		return e.count(`SELECT count(*) FROM public.river_job WHERE state::text IN ('available','pending','retryable','running','scheduled')`) == 0
	})
}

// decisionFor waits for the decision of a commit and returns it.
func (e *s356Env) decisionFor(head, baseRef string) flowDecisionRow {
	e.t.Helper()
	const where = ` FROM public.decisions WHERE org_id=$1 AND head_sha=$2 AND base_ref=$3`
	e.waitUntil("decision for "+head, func() bool { return e.count(`SELECT count(*)`+where, e.org, head, baseRef) > 0 })
	var id string
	if err := e.adminPool.QueryRow(context.Background(), `SELECT decision_id`+where+` ORDER BY opened_seq DESC LIMIT 1`, e.org, head, baseRef).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return loadFlowDecision(e.t, e.flowEnv, id)
}

func (e *s356Env) passed(head string) flowDecisionRow {
	e.t.Helper()
	e.waitCheck(head, "main", "success", "Approved")
	e.idle()
	return e.decisionFor(head, "main")
}

func (e *s356Env) noSuccess(head string) {
	e.t.Helper()
	for _, r := range e.runs(head, true) {
		if r.GetConclusion() == "success" {
			e.t.Errorf("commit %s got a success: %q", head, r.GetOutput().GetTitle())
		}
	}
}

func (e *s356Env) recorded(id string) []facts.DecisionRecorded {
	e.t.Helper()
	var out []facts.DecisionRecorded
	rows, err := e.adminPool.Query(context.Background(), `SELECT body FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3 ORDER BY seq`, e.org, facts.TypeDecisionRecorded, id)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			e.t.Fatal(err)
		}
		d, err := facts.DecodeDecisionRecorded(body)
		if err != nil {
			e.t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

func TestS356_2_3_6_DenyTakesEverySuccessAndFollowsPushes(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 2, nil)
	_, first, branch := e.docsPR("one")
	e.passed(first)
	second := e.fake.Push(t, "alice", "acme", "app", branch, map[string]any{"docs/two.md": "two\n"}, "two")
	d := e.passed(second)

	id := e.deny(0, d)
	e.waitCheck(first, "main", "failure", "Denied")
	e.waitCheck(second, "main", "failure", "Denied")
	e.idle()
	if recs := e.recorded(d.ID); len(recs) != 2 || recs[1].Passes || recs[1].Deny != facts.DecisionDenyStops {
		t.Errorf("recorded = %+v, want a second record stopped by the deny", recs)
	}

	// Overruling releases this commit only.
	e.overrule(1, d, id, time.Hour)
	e.waitCheck(second, "main", "success", "Released, overrules a deny")
	e.idle()
	third := e.fake.Push(t, "alice", "acme", "app", branch, map[string]any{"docs/three.md": "three\n"}, "three")
	e.waitCheck(third, "main", "failure", "Denied")
	e.idle()
	e.noSuccess(third)

	// Force-pushing back to the first commit does not bring its pass back.
	if out := e.fake.PushExisting(t, "alice", "acme", "app", first, branch, true); out.Rejected || out.Err != nil {
		t.Fatalf("force push: %+v", out)
	}
	e.waitUntil("snapshot of the old commit", func() bool {
		evs := e.events()
		for i := len(evs) - 1; i >= 0; i-- {
			if evs[i].Type == facts.TypePRSnapshot {
				return evs[i].Payload["head"] == first
			}
		}
		return false
	})
	e.idle()
	e.sweep()
	e.idle()
	e.waitCheck(first, "main", "failure", "Denied")
}

func TestS356_4_5_CommitsSharedWithAnotherPR(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
	pr, head, branch := e.docsPR("shared")
	d := e.passed(head)

	// A second PR on the denied commit, the denied one closed.
	e.deny(0, d)
	e.waitCheck(head, "main", "failure", "Denied")
	closed := "closed"
	if _, _, err := e.s187Client().PullRequests.Edit(context.Background(), "acme", "app", pr, &gogithub.PullRequest{State: &closed}); err != nil {
		t.Fatal(err)
	}
	if out := e.fake.PushExisting(t, "alice", "acme", "app", branch, "copy", false); out.Rejected || out.Err != nil {
		t.Fatalf("push copy: %+v", out)
	}
	twin := e.fake.CreatePR(t, "alice", "acme", "app", "twin", "", "copy", "main")
	if err := e.ingestSvc.IngestPR(context.Background(), "acme/app", int64(twin)); err != nil {
		t.Fatal(err)
	}
	e.idle()
	e.sweep()
	e.idle()
	e.waitCheck(head, "main", "failure", "Denied")

	// The denied PR moves onto a commit that another PR passed.
	_, other, otherBranch := e.docsPR("clean")
	e.passed(other)
	open := "open"
	if _, _, err := e.s187Client().PullRequests.Edit(context.Background(), "acme", "app", pr, &gogithub.PullRequest{State: &open}); err != nil {
		t.Fatal(err)
	}
	if out := e.fake.PushExisting(t, "alice", "acme", "app", otherBranch, branch, true); out.Rejected || out.Err != nil {
		t.Fatalf("move the denied PR: %+v", out)
	}
	if err := e.ingestSvc.IngestPR(context.Background(), "acme/app", int64(pr)); err != nil {
		t.Fatal(err)
	}
	e.waitCheck(other, "main", "failure", "Denied")
}

func TestS356_7_RetargetBaseMoveAndNewRulesStayDenied(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
	e.fake.PushExisting(t, "alice", "acme", "app", "main", "dev", false)
	pr, head, _ := e.docsPR("follow")
	d := e.passed(head)
	e.deny(0, d)
	e.waitCheck(head, "main", "failure", "Denied")
	runs := len(e.runs(head, true))

	ingest := func() {
		t.Helper()
		if err := e.ingestSvc.IngestPR(context.Background(), "acme/app", int64(pr)); err != nil {
			t.Fatal(err)
		}
		e.idle()
	}
	stillDenied := func(what, baseRef string) {
		t.Helper()
		e.waitUntil(what+" is decided", func() bool { return len(e.runs(head, true)) > runs })
		e.waitCheck(head, baseRef, "failure", "Denied")
		runs = len(e.runs(head, true))
	}
	e.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"docs/main.md": "moved\n"}, "move base")
	ingest()
	stillDenied("moved base", "main")

	raised := e.policy
	raised.Release.RequestTTLSeconds = 120
	e.appendPolicy(raised)
	ingest()
	stillDenied("new rules", "main")

	dev := "dev"
	if _, _, err := e.s187Client().PullRequests.Edit(context.Background(), "acme", "app", pr, &gogithub.PullRequest{Base: &gogithub.PullRequestBranch{Ref: &dev}}); err != nil {
		t.Fatal(err)
	}
	ingest()
	stillDenied("retarget", "dev")
}

func TestS356_8_TwoPeopleNeeded(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 2, func(p *engine.Policy) { p.Release.DeniesRequired = 2 })
	_, head, _ := e.docsPR("two")
	d := e.passed(head)
	runs := len(e.runs(head, true))
	e.deny(0, d)
	e.deny(0, d)
	e.idle()
	e.sweep()
	e.idle()
	if got := len(e.runs(head, true)); got != runs || len(e.recorded(d.ID)) != 1 {
		t.Errorf("after one person: %d check runs and %d records, want %d and 1", got, len(e.recorded(d.ID)), runs)
	}
	e.deny(1, d)
	e.waitCheck(head, "main", "failure", "Denied")
}

// The denies and the release commit in both orders, and their jobs run in both
// orders. A deny the release does not list always wins.
func TestS356_12_DenyAndReleaseAtTheSameTime(t *testing.T) {
	for _, denyFirst := range []bool{true, false} {
		for _, applyFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("deny first %v, apply first %v", denyFirst, applyFirst), func(t *testing.T) {
				e := newS356Env(t, flowOptions{startQueues: true}, 2, nil)
				_, head, _ := createWorkflowPR(t, e.flowEnv, "race")
				e.waitCheck(head, "main", "failure", "Held")
				e.idle()
				d := e.decisionFor(head, "main")
				e.s187StopQueues()
				now := time.Now().UTC().Truncate(time.Second)
				nonce, _ := release.NewNonce()
				sign := func() {
					seedFlowReleaseApproval(t, e.flowEnv, e.people[1], engine.ReleaseAction{
						Action: "release", Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef,
						Decision: d.ID, PolicyHash: d.PolicyHash, Nonce: nonce, Expires: now.Unix() + 600,
					}, now)
				}
				if denyFirst {
					e.deny(0, d)
					sign()
				} else {
					sign()
					e.deny(0, d)
				}
				apply := func() {
					if err := e.flowSvc.ApplyDenies(context.Background(), flow.DenyApplyArgs{Org: e.org, Repo: d.Repo, PR: d.PR, Trigger: "test"}); err != nil {
						t.Fatal(err)
					}
				}
				if applyFirst {
					apply()
					e.combine(d.ID)
				} else {
					e.combine(d.ID)
					apply()
				}
				e.startQueues(time.Now)
				e.waitCheck(head, "main", "failure", "Denied")
				e.idle()
				e.noSuccess(head)
			})
		}
	}
}

func TestS356_13_ExpiredOverrulingReleaseKeepsItsSuccess(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 3, func(p *engine.Policy) { p.Release.DeniesRequired = 2 })
	_, head, _ := e.docsPR("expire")
	d := e.passed(head)
	a, b := e.deny(0, d), e.deny(1, d)
	e.waitCheck(head, "main", "failure", "Denied")
	if a > b {
		a, b = b, a
	}
	const ttl = 3 * time.Second
	signed := time.Now()
	e.overrule(2, d, a+","+b, ttl)
	e.waitCheck(head, "main", "success", "Released, overrules a deny")
	e.idle()
	time.Sleep(time.Until(signed.Add(ttl + 1100*time.Millisecond)))
	records, runs := len(e.recorded(d.ID)), len(e.runs(head, true))
	// One more deny is below the number once the first two are overruled.
	e.deny(2, d)
	e.idle()
	e.combine(d.ID)
	e.sweep()
	e.idle()
	if got := len(e.recorded(d.ID)); got != records {
		t.Errorf("decision.recorded = %d, want %d", got, records)
	}
	if got := len(e.runs(head, true)); got != runs {
		t.Errorf("check runs = %d, want %d", got, runs)
	}
	e.waitCheck(head, "main", "success", "Released, overrules a deny")
}

func TestS356_1_DenyIsRecordedBeforeTheChecksFinish(t *testing.T) {
	e := newS356Env(t, flowOptions{}, 1, nil)
	pr, head, _ := e.docsPR("early")
	e.waitUntil("pr.input", func() bool { return hasEvent(e.events(), facts.TypePRInput) })
	ctx := context.Background()
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatal(err)
	}
	d := e.decisionFor(head, "main")
	e.deny(0, d)
	e.combine(d.ID)
	recs := e.recorded(d.ID)
	if len(recs) != 1 || recs[0].Complete || recs[0].Deny != facts.DecisionDenyStops {
		t.Fatalf("recorded = %+v, want one incomplete record stopped by the deny", recs)
	}
	// Losing the check.run job must not leave it incomplete for good.
	if _, err := e.adminPool.Exec(ctx, `DELETE FROM public.river_job`); err != nil {
		t.Fatal(err)
	}
	e.sweep()
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, flow.KindCheckRun, d.ID); n != 1 {
		t.Fatalf("check.run jobs after the sweep = %d, want 1", n)
	}
	e.startQueues(time.Now)
	e.waitUntil("complete record", func() bool {
		recs = e.recorded(d.ID)
		return len(recs) == 2 && recs[1].Complete && recs[1].Outcome == engine.OutcomeApproved && !recs[1].Passes
	})
	e.waitCheck(head, "main", "failure", "Denied")
	e.idle()
	e.noSuccess(head)
}

func TestS356_16_UnverifiableDenyRecordsNothingAndPostsError(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
	_, head, _ := e.docsPR("broken")
	d := e.passed(head)
	e.s187StopQueues()
	e.deny(0, d)
	ctx := context.Background()
	for _, sql := range []string{
		`ALTER TABLE public.events DISABLE TRIGGER ALL`,
		`UPDATE public.events SET body = convert_to(replace(convert_from(body,'UTF8'),'not safe','changed!'),'UTF8') WHERE type='deny.recorded'`,
		`ALTER TABLE public.events ENABLE TRIGGER ALL`,
	} {
		if _, err := e.adminPool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: d.ID}); !errors.Is(err, release.ErrUnverified) {
		t.Errorf("combine err = %v, want ErrUnverified", err)
	}
	if n := len(e.recorded(d.ID)); n != 1 {
		t.Errorf("decision.recorded = %d, want 1", n)
	}
	e.startQueues(time.Now)
	e.waitCheck(head, "main", "failure", "Error")
}

func TestS356_17_LostJobsAndASignerOutageStillPostTheDeny(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true, retryDelay: 50 * time.Millisecond}, 1, nil)
	_, first, branch := e.docsPR("lost")
	e.passed(first)
	second := e.fake.Push(t, "alice", "acme", "app", branch, map[string]any{"docs/next.md": "next\n"}, "next")
	d := e.passed(second)
	e.s187StopQueues()

	// The process stops after the deny commits, and its job is lost.
	e.deny(0, d)
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND state='available'`, flow.KindDenyApply); n != 1 {
		t.Fatalf("deny.apply jobs = %d, want 1 in the deny's transaction", n)
	}
	if _, err := e.adminPool.Exec(context.Background(), `DELETE FROM public.river_job`); err != nil {
		t.Fatal(err)
	}
	e.sweep()
	e.signerDown.Store(true)
	e.startQueues(time.Now)
	e.waitUntil("a failed settle attempt", func() bool {
		return e.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND cardinality(errors) > 0`) > 0
	})
	e.signerDown.Store(false)
	e.waitCheck(first, "main", "failure", "Denied")
	e.waitCheck(second, "main", "failure", "Denied")
	e.idle()

	// Once everything shows the deny, a sweep adds no work.
	jobs := e.count(`SELECT count(*) FROM public.river_job`)
	e.sweep()
	if got := e.count(`SELECT count(*) FROM public.river_job`); got != jobs {
		t.Errorf("a settled sweep added %d jobs", got-jobs)
	}
}

func TestS356_18_ReplayKeepsTheDeny(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
	_, head, _ := e.docsPR("replay")
	d := e.passed(head)
	id := e.deny(0, d)
	e.waitCheck(head, "main", "failure", "Denied")
	e.idle()
	e.s187StopQueues()
	const state = `SELECT coalesce(string_agg(decision_id || ':' || outcome || ':' || complete || ':' || recorded_seq, ',' ORDER BY decision_id), '') FROM public.decisions`
	ctx := context.Background()
	var before, after string
	if err := e.adminPool.QueryRow(ctx, state).Scan(&before); err != nil || before == "" {
		t.Fatalf("decisions = %q, %v", before, err)
	}
	tx, err := e.adminPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `TRUNCATE public.policy_versions, public.decisions, public.runs, public.verdicts CASCADE`); err != nil {
		t.Fatal(err)
	}
	if err := events.Replay(ctx, tx, e.org, append(flow.Projectors(), release.Projectors()...)...); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if err := tx.QueryRow(ctx, state).Scan(&after); err != nil || after != before {
		t.Errorf("decisions after replay = %q, %v, want %q", after, err, before)
	}
	denies, err := release.LoadDenies(ctx, tx, e.org, e.repo, head, math.MaxInt64)
	if err != nil || len(denies) != 1 || denies[0].ID != id || !engine.DeniesStop(denies) {
		t.Errorf("denies after replay = %+v, %v", denies, err)
	}
}

// The API reads the denies too: it never explains a denied PR as passing, offers
// no release that could not count, and refuses to explain a deny it can't verify.
func TestS356_2_ExplainHoldCountsTheDeny(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
	pr, head, _ := e.docsPR("explain")
	d := e.passed(head)
	ctx := context.Background()
	admin, err := tokenadmin.New(e.appPool, tokenadmin.ActorTest)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := admin.Issue(ctx, e.org, api.ScopeRead, "s356", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p, err := api.NewAuthenticator(e.appPool).Authenticate(ctx, issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	explain := func() (apigen.ExplainHold, error) {
		return api.NewServiceWithClock(e.appPool, time.Now).ExplainHold(ctx, p, api.ExplainHoldParams{Owner: e.org, Repo: e.repo, Number: int64(pr)})
	}
	// A PR can be released exactly when it doesn't pass.
	want := func(when string, passes bool) {
		t.Helper()
		got, err := explain()
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if got.Passes != passes || got.Release.Allowed == passes {
			t.Errorf("%s: passes = %v, release allowed = %v, want %v and %v", when, got.Passes, got.Release.Allowed, passes, !passes)
		}
	}
	want("before the deny", true)
	e.s187StopQueues()
	id := e.deny(0, d)
	want("denied, not recorded yet", false)
	e.combine(d.ID)
	want("denied and recorded", false)
	e.overrule(0, d, id, time.Hour)
	want("overruled", true)

	for _, sql := range []string{
		`ALTER TABLE public.events DISABLE TRIGGER ALL`,
		`UPDATE public.events SET body = convert_to(replace(convert_from(body,'UTF8'),'not safe','changed!'),'UTF8') WHERE type='deny.recorded'`,
	} {
		if _, err := e.adminPool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := explain(); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("bad deny row: err = %v, want ErrChainInvalid", err)
	}
}
