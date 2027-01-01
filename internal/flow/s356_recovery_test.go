package flow_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
)

// damage breaks the body of the events that where picks, so they no longer
// parse or verify, and turns the log's triggers on again.
func (e *s356Env) damage(where string, args ...any) {
	e.t.Helper()
	ctx := context.Background()
	if _, err := e.adminPool.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		e.t.Fatal(err)
	}
	tag, err := e.adminPool.Exec(ctx, `UPDATE public.events SET body = set_byte(body, 0, 91) WHERE `+where, args...)
	if err != nil || tag.RowsAffected() == 0 {
		e.t.Fatalf("damage %s: %d rows, %v", where, tag.RowsAffected(), err)
	}
	if _, err := e.adminPool.Exec(ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		e.t.Fatal(err)
	}
}

func (e *s356Env) damageLatest(typ, subject string) {
	e.t.Helper()
	e.damage(`(org_id, seq) = (SELECT org_id, max(seq) FROM public.events WHERE type=$1 AND subject LIKE $2 GROUP BY org_id)`, typ, subject)
}

func (e *s356Env) dropJobs() {
	e.t.Helper()
	if _, err := e.adminPool.Exec(context.Background(), `DELETE FROM public.river_job`); err != nil {
		e.t.Fatal(err)
	}
}

// inTx runs fn in the app's transaction with a log that has every projector.
func (e *s356Env) inTx(fn func(ctx context.Context, tx pgx.Tx, log *events.Log) error) {
	e.t.Helper()
	log := events.NewLog(append(append(flow.Projectors(), keys.Projectors()...), release.Projectors()...)...)
	ctx := context.Background()
	if err := pgx.BeginFunc(ctx, e.appPool, func(tx pgx.Tx) error { return fn(ctx, tx, log) }); err != nil {
		e.t.Fatal(err)
	}
}

func (e *s356Env) revoke(who int) {
	e.t.Helper()
	e.inTx(func(ctx context.Context, tx pgx.Tx, log *events.Log) error {
		_, err := keys.NewWriter(log).RevokeCredential(ctx, tx, e.org, "app", e.people[who].CredentialID)
		return err
	})
}

// newSettles counts the settle jobs that two more sweeps add.
func (e *s356Env) newSettles() int {
	e.t.Helper()
	const settles = `SELECT count(*) FROM public.river_job WHERE kind='settle'`
	before := e.count(settles)
	for range 2 {
		_ = e.flowSvc.RunSweep(context.Background())
	}
	return e.count(settles) - before
}

// secondPR opens another PR on the commit of branch and waits for its input.
func (e *s356Env) secondPR(branch, name string) int64 {
	e.t.Helper()
	if out := e.fake.PushExisting(e.t, "alice", "acme", "app", branch, name, false); out.Rejected || out.Err != nil {
		e.t.Fatalf("push %s: %+v", name, out)
	}
	pr := e.fake.CreatePR(e.t, "alice", "acme", "app", name, "", name, "main")
	if err := e.ingestSvc.IngestPR(context.Background(), "acme/app", int64(pr)); err != nil {
		e.t.Fatal(err)
	}
	e.idle()
	return int64(pr)
}

// A row the app can't read must never keep the success of a denied commit, nor
// hold back the PR's other commits, whether deny.apply runs or only the sweep.
func TestS356_16_DamagedRowsNeverKeepASuccess(t *testing.T) {
	cases := map[string]struct {
		before, after func(e *s356Env, d flowDecisionRow)
		title         string // on the latest commit
	}{
		"decision.recorded": {title: "Denied", before: func(e *s356Env, d flowDecisionRow) {
			e.damageLatest(facts.TypeDecisionRecorded, d.ID)
		}},
		"latest pr.snapshot": {title: "Error", after: func(e *s356Env, d flowDecisionRow) {
			e.damageLatest(facts.TypePRSnapshot, facts.DenySubject(d.Repo, d.PR))
		}},
		"policy.version": {title: "Error", after: func(e *s356Env, d flowDecisionRow) {
			e.damageLatest(facts.TypePolicyVersion, "%")
		}},
		"signer.settled": {title: "Denied", after: func(e *s356Env, d flowDecisionRow) {
			e.damageLatest(facts.TypeSignerSettled, d.ID)
		}},
		"verdict.recorded": {title: "Error", after: func(e *s356Env, d flowDecisionRow) {
			e.damageLatest(facts.TypeVerdictRecorded, d.ID)
		}},
	}
	for name, tc := range cases {
		for _, lost := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, job lost %v", name, lost), func(t *testing.T) {
				e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
				_, first, branch := e.docsPR("one")
				e.passed(first)
				second := e.fake.Push(t, "alice", "acme", "app", branch, map[string]any{"docs/two.md": "two\n"}, "two")
				d := e.passed(second)
				e.s187StopQueues()
				if tc.before != nil {
					tc.before(e, d)
				}
				e.deny(0, d)
				if tc.after != nil {
					tc.after(e, d)
				}
				if lost {
					e.dropJobs()
					if err := e.flowSvc.RunSweep(context.Background()); err == nil && name != "signer.settled" {
						t.Error("the sweep did not report the damaged row")
					}
				}
				e.startQueues(time.Now)
				e.waitCheck(second, "main", "failure", tc.title)
				e.waitUntil("a failure on the older commit", func() bool { return e.latest(first, "main").GetConclusion() == "failure" })
				e.s187StopQueues()
				if n := e.newSettles(); n != 0 {
					t.Errorf("sweeps keep adding settles: %d", n)
				}
			})
		}
	}
}

// The decision of a shared commit names the other PR, whose snapshot is damaged.
func TestS356_16_DamagedSnapshotOfTheOtherPR(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
	_, head, branch := e.docsPR("named")
	d := e.passed(head)
	twin := e.secondPR(branch, "twin")
	e.s187StopQueues()
	denied := d
	denied.PR = twin
	e.deny(0, denied)
	e.damageLatest(facts.TypePRSnapshot, facts.DenySubject(d.Repo, d.PR))
	e.startQueues(time.Now)
	e.waitCheck(head, "main", "failure", "Error")
}

// The rows that say the denied PR was once on a shared commit are damaged beyond
// reading. Nobody can tell which commit they named, so none keeps its success.
func TestS356_16_UnknownCommitOfADeniedPR(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
	_, shared, branch := e.docsPR("shared")
	e.passed(shared)
	twin := e.secondPR(branch, "moves")
	next := e.fake.Push(t, "alice", "acme", "app", "moves", map[string]any{"docs/next.md": "next\n"}, "next")
	d := e.passed(next)
	if d.PR != twin {
		t.Fatalf("decision of %s is on PR %d, want %d", next, d.PR, twin)
	}
	e.s187StopQueues()
	e.damage(`type IN ('pr.snapshot','pr.input') AND subject=$1 AND position(convert_to($2,'UTF8') IN body) > 0`, facts.DenySubject(d.Repo, twin), shared)
	e.deny1Unchecked(d)
	e.startQueues(time.Now)
	e.waitCheck(shared, "main", "failure", "Error")
	e.waitCheck(next, "main", "failure", "Error")
}

// deny1Unchecked queues what a deny queues and leaves the row itself to an
// earlier deny: RecordDeny refuses one it can't verify.
func (e *s356Env) deny1Unchecked(d flowDecisionRow) {
	e.t.Helper()
	repair := `UPDATE public.events SET body = set_byte(body, 0, 123) WHERE get_byte(body, 0) = 91`
	spoil := `type IN ('pr.snapshot','pr.input') AND seq = ANY($1)`
	ctx := context.Background()
	rows, err := e.adminPool.Query(ctx, `SELECT seq FROM public.events WHERE get_byte(body, 0) = 91`)
	if err != nil {
		e.t.Fatal(err)
	}
	seqs, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		e.t.Fatal(err)
	}
	for _, sql := range []string{`ALTER TABLE public.events DISABLE TRIGGER ALL`, repair, `ALTER TABLE public.events ENABLE TRIGGER ALL`} {
		if _, err := e.adminPool.Exec(ctx, sql); err != nil {
			e.t.Fatal(err)
		}
	}
	e.deny(0, d)
	e.damage(spoil, seqs)
}

// decision.open can't open anything while a row is damaged, but a denied PR that
// moved onto a commit with a success still gets its deny applied.
func TestS356_5_16_OpenAppliesDeniesEvenIfItCannotOpen(t *testing.T) {
	for _, typ := range []string{facts.TypePolicyVersion, facts.TypePRSnapshot, facts.TypePRInput} {
		t.Run(typ, func(t *testing.T) {
			e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
			pr, head, branch := e.docsPR("denied")
			d := e.passed(head)
			_, other, otherBranch := e.docsPR("clean")
			e.passed(other)
			e.deny(0, d)
			e.waitCheck(head, "main", "failure", "Denied")
			e.idle()
			e.s187StopQueues()
			if out := e.fake.PushExisting(t, "alice", "acme", "app", otherBranch, branch, true); out.Rejected || out.Err != nil {
				t.Fatalf("move the denied PR: %+v", out)
			}
			if err := e.ingestSvc.IngestPR(context.Background(), "acme/app", int64(pr)); err != nil {
				t.Fatal(err)
			}
			subject := facts.DenySubject(e.repo, int64(pr))
			if typ == facts.TypePolicyVersion {
				subject = "%"
			}
			e.damageLatest(typ, subject)
			e.dropJobs()
			if err := e.flowSvc.Open(context.Background(), flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err == nil {
				t.Error("decision.open did not report the damaged row")
			}
			e.startQueues(time.Now)
			e.waitUntil("a failure on the commit it moved to", func() bool { return e.latest(other, "main").GetConclusion() == "failure" })
		})
	}
}

// The sweep looks only at denied PRs with something left to do, and a slow one
// does not keep it from the ones after it.
func TestS356_17_SweepSkipsSettledPRsAndReachesTheLast(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true, sweepPhaseTimeout: 700 * time.Millisecond}, 1, nil)
	const prs = 6
	var decisions []flowDecisionRow
	for i := range prs {
		_, head, _ := e.docsPR(fmt.Sprintf("pr%d", i))
		decisions = append(decisions, e.passed(head))
	}
	ctx := context.Background()
	work := func(when string, want ...string) {
		t.Helper()
		got, err := e.flowSvc.DeniedPRsWithWork(ctx)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: PRs with work = %v, %v, want %v", when, got, err, want)
		}
	}
	first, last := decisions[0], decisions[prs-1]
	for _, d := range decisions[1 : prs-1] {
		e.deny(0, d)
		e.waitCheck(d.Head, "main", "failure", "Denied")
	}
	e.idle()
	work("all settled")
	e.s187StopQueues()
	e.deny(0, first)
	e.deny(0, last)
	e.dropJobs()
	work("two lost jobs", facts.DenySubject(first.Repo, first.PR), facts.DenySubject(last.Repo, last.PR))

	// Another transaction holds the job the first PR needs, so handling it
	// takes longer than the whole budget.
	hold, err := e.adminPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback(ctx)
	if _, err := e.producer.InsertTx(ctx, hold, flow.DecisionCombineArgs{Org: e.org, DecisionID: first.ID, Trigger: "sweep"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.flowSvc.RunSweep(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked sweep = %v, want its budget used up", err)
	}
	if err := e.flowSvc.RunSweep(ctx); err == nil {
		t.Error("the second sweep did not come back to the blocked PR")
	}
	// On a busy machine one budget can run out on the way there. Each sweep goes on after the
	// PR that the one before looked at, so a few more get there while the first stays blocked.
	reached := func() bool {
		return e.count(`SELECT count(*) FROM public.river_job WHERE args->>'decision_id'=$1`, last.ID) > 0
	}
	for deadline := time.Now().Add(30 * time.Second); !reached(); {
		if time.Now().After(deadline) {
			t.Fatal("the sweep never reached the last PR")
		}
		_ = e.flowSvc.RunSweep(ctx)
	}
	if err := hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	e.sweep()
	e.startQueues(time.Now)
	e.waitCheck(first.Head, "main", "failure", "Denied")
	e.waitCheck(last.Head, "main", "failure", "Denied")
}

// A releaser whose key is revoked after the pass was recorded keeps the success
// they gave. One revoked before that never gives one.
func TestS356_13_14_RevokingAReleaserLater(t *testing.T) {
	t.Run("after the pass", func(t *testing.T) {
		e := newS356Env(t, flowOptions{startQueues: true}, 4, func(p *engine.Policy) { p.Release.DeniesRequired = 2 })
		_, head, _ := e.docsPR("leaves")
		d := e.passed(head)
		ids := []string{e.deny(0, d), e.deny(1, d)}
		e.waitCheck(head, "main", "failure", "Denied")
		if ids[0] > ids[1] {
			ids[0], ids[1] = ids[1], ids[0]
		}
		e.overrule(2, d, strings.Join(ids, ","), time.Hour)
		e.waitCheck(head, "main", "success", "Released, overrules a deny")
		e.idle()
		runs, records := len(e.runs(head, true)), len(e.recorded(d.ID))
		e.revoke(2)
		// Neither the sweep, a new combine nor a deny below the number undoes it.
		e.deny(3, d)
		e.idle()
		e.combine(d.ID)
		if n := e.newSettles(); n != 0 {
			t.Errorf("sweeps added %d settles", n)
		}
		e.idle()
		if got := len(e.runs(head, true)); got != runs || len(e.recorded(d.ID)) != records {
			t.Errorf("check runs = %d and records = %d, want %d and %d", got, len(e.recorded(d.ID)), runs, records)
		}
		e.waitCheck(head, "main", "success", "Released, overrules a deny")
	})
	t.Run("before the pass", func(t *testing.T) {
		e := newS356Env(t, flowOptions{startQueues: true}, 2, nil)
		_, head, _ := e.docsPR("left")
		d := e.passed(head)
		e.s187StopQueues()
		// The checks' own pass is still what is recorded when the key goes.
		id := e.deny(0, d)
		now := time.Now().UTC().Truncate(time.Second)
		nonce, _ := release.NewNonce()
		seedFlowReleaseApproval(t, e.flowEnv, e.people[1], engine.ReleaseAction{
			Action: "release", Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef,
			Decision: d.ID, PolicyHash: d.PolicyHash, Nonce: nonce, Expires: now.Unix() + 600, Overrules: id,
		}, now)
		e.revoke(1)
		if err := e.flowSvc.Combine(context.Background(), flow.DecisionCombineArgs{Org: e.org, DecisionID: d.ID}); !errors.Is(err, release.ErrUnverified) {
			t.Errorf("combine = %v, want ErrUnverified", err)
		}
		successes := func() (n int) {
			for _, r := range e.runs(head, true) {
				if r.GetConclusion() == "success" {
					n++
				}
			}
			return n
		}
		before := successes()
		e.startQueues(time.Now)
		e.waitCheck(head, "main", "failure", "Error")
		if got := successes(); got != before {
			t.Errorf("successes = %d, want still %d", got, before)
		}
		e.s187StopQueues()
		if n := e.newSettles(); n != 0 {
			t.Errorf("sweeps keep adding settles: %d", n)
		}
	})
}

// Someone who overruled the deny and then worked on the commit is an initiator,
// so their release stops counting, whether or not the PR has moved on.
func TestS356_11_ReleaserWhoBecomesAnInitiator(t *testing.T) {
	for _, moved := range []bool{false, true} {
		t.Run(fmt.Sprintf("PR moved on %v", moved), func(t *testing.T) {
			e := newS356Env(t, flowOptions{startQueues: true}, 2, nil)
			pr, head, branch := e.docsPR("works")
			d := e.passed(head)
			id := e.deny(0, d)
			e.waitCheck(head, "main", "failure", "Denied")
			e.overrule(1, d, id, time.Hour)
			e.waitCheck(head, "main", "success", "Released, overrules a deny")
			e.idle()
			e.s187StopQueues()
			e.inTx(func(ctx context.Context, tx pgx.Tx, log *events.Log) error {
				snap, err := facts.LatestSnapshot(ctx, tx, e.org, e.repo, int64(pr))
				if err != nil {
					return err
				}
				snap.Initiators = append(snap.Initiators, e.people[1].GitHubID)
				_, err = log.Append(ctx, tx, e.org, events.Draft{
					Type: facts.TypePRSnapshot, Actor: "ingest", Subject: facts.DenySubject(e.repo, int64(pr)), Payload: snap,
				})
				return err
			})
			if moved {
				e.fake.Push(t, "alice", "acme", "app", branch, map[string]any{"docs/later.md": "later\n"}, "later")
				if err := e.ingestSvc.IngestPR(context.Background(), "acme/app", int64(pr)); err != nil {
					t.Fatal(err)
				}
			}
			e.dropJobs()
			e.sweep()
			e.startQueues(time.Now)
			e.waitCheck(head, "main", "failure", "Denied")
		})
	}
}

// A settle that is already running may have read the log before the deny, so the
// deny's own settles must not be dropped as copies of it.
func TestS356_12_ARunningSettleDoesNotSwallowTheDenys(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 1, nil)
	_, head, _ := e.docsPR("running")
	d := e.passed(head)
	e.s187StopQueues()
	e.dropJobs()
	ctx := context.Background()
	if err := pgx.BeginFunc(ctx, e.appPool, func(tx pgx.Tx) error {
		_, err := e.producer.InsertTx(ctx, tx, flow.SettleArgs{
			Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef, PolicyHash: d.PolicyHash, DecisionID: d.ID,
		}, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.adminPool.Exec(ctx, `UPDATE public.river_job SET state='running', attempted_at=now(), attempt=1`); err != nil {
		t.Fatal(err)
	}
	waiting := func() int {
		return e.count(`SELECT count(*) FROM public.river_job WHERE kind='settle' AND state='available' AND args->>'passes'='false'`)
	}
	e.deny(0, d)
	if err := e.flowSvc.ApplyDenies(ctx, flow.DenyApplyArgs{Org: e.org, Repo: d.Repo, PR: d.PR, Trigger: "deny:1"}); err != nil {
		t.Fatal(err)
	}
	if n := waiting(); n != 1 {
		t.Errorf("settles waiting after deny.apply = %d, want 1", n)
	}
	e.combine(d.ID)
	if n := waiting(); n != 2 {
		t.Errorf("settles waiting after combine = %d, want 2", n)
	}
}

// combine holds the org's log while it reads and records, so a deny that commits
// at the same moment is either in what it records or comes after it.
func TestS356_12_CombineWaitsForADenyBeingWritten(t *testing.T) {
	e := newS356Env(t, flowOptions{startQueues: true}, 2, nil)
	_, head, _ := createWorkflowPR(t, e.flowEnv, "lock")
	e.waitCheck(head, "main", "failure", "Held")
	e.idle()
	d := e.decisionFor(head, "main")
	e.s187StopQueues()
	now := time.Now().UTC().Truncate(time.Second)
	nonce, _ := release.NewNonce()
	seedFlowReleaseApproval(t, e.flowEnv, e.people[1], engine.ReleaseAction{
		Action: "release", Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef,
		Decision: d.ID, PolicyHash: d.PolicyHash, Nonce: nonce, Expires: now.Unix() + 600,
	}, now)
	done := make(chan error, 1)
	e.denyWith(0, d, func() {
		go func() {
			done <- e.flowSvc.Combine(context.Background(), flow.DecisionCombineArgs{Org: e.org, DecisionID: d.ID})
		}()
		e.waitUntil("combine to wait for the log", func() bool {
			return e.count(`SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`) > 0
		})
	})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	recs := e.recorded(d.ID)
	if last := recs[len(recs)-1]; last.Passes || last.Deny != facts.DecisionDenyStops {
		t.Errorf("recorded = %+v, want stopped by the deny", last)
	}
}
