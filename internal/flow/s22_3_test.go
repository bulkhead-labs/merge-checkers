package flow_test

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
)

func (e *flowEnv) count(query string, args ...any) int {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var n int
	if err := e.adminPool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		e.t.Fatalf("count query %q: %v", query, err)
	}
	return n
}

func TestS_22_3_DecisionFixedPerKey(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	pr, head, branch := e.createPR(map[string]any{"docs/a.md": "a\n"}, "first")
	// Ingest runs through the webhook receiver; wait until pr.input is logged.
	e.waitEvents("pr input", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypePRSnapshot) && hasEvent(evs, facts.TypePRInput)
	})
	e.waitUntil("one decision.open job", func() bool {
		return e.count(`SELECT count(*) FROM public.river_job WHERE kind = $1`, flow.KindDecisionOpen) == 1
	})

	// Concurrent opens for the same PR serialize on the org head and produce
	// one decision and one run job per policy check.
	args := flow.DecisionOpenArgs{Org: "acme", Repo: "app", PR: int64(pr)}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- e.flowSvc.Open(context.Background(), args)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Open: %v", err)
		}
	}
	if n := e.count(`SELECT count(*) FROM public.decisions WHERE org_id = 'acme'`); n != 1 {
		t.Fatalf("decisions = %d, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE org_id = 'acme' AND type = $1`, facts.TypeDecisionOpened); n != 1 {
		t.Fatalf("decision.opened events = %d, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind = $1`, flow.KindCheckRun); n != 1 {
		t.Fatalf("check.run jobs = %d, want 1", n)
	}

	// Replaying pr.input enqueues no second decision.open (unique by args while
	// pending) and opening again creates nothing new.
	inPayload := findEvent(e.events(), facts.TypePRInput).Payload
	in := facts.PRInput{
		Repo:      "app",
		PR:        int64(pr),
		Head:      head,
		Base:      e.baseSHA,
		BaseRef:   "main",
		InputHash: inPayload["input_hash"].(string),
		Complete:  inPayload["complete"].(bool),
		Readable:  inPayload["readable"].(bool),
		Reasons:   []string{},
	}
	liveLog := events.NewLog(append(flow.Projectors(), flow.NewEnqueuer(e.producer))...)
	ctx := context.Background()
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := liveLog.Append(ctx, tx, e.org, events.Draft{
		Type: facts.TypePRInput, Actor: "ingest", Subject: fmt.Sprintf("app#%d", pr), Payload: in,
	}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("replay pr.input: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind = $1`, flow.KindDecisionOpen); n != 1 {
		t.Fatalf("decision.open jobs after replayed pr.input = %d, want 1", n)
	}
	if err := e.flowSvc.Open(ctx, args); err != nil {
		t.Fatalf("Open after replay: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM public.decisions`); n != 1 {
		t.Fatalf("decisions after replay = %d, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE type = $1`, facts.TypeDecisionOpened); n != 1 {
		t.Fatalf("decision.opened events after replay = %d, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM public.river_job WHERE kind = $1`, flow.KindCheckRun); n != 1 {
		t.Fatalf("check.run jobs after replay = %d, want 1", n)
	}

	// A direct duplicate decision.opened append fails on the unique index and
	// rolls the whole transaction back.
	var decisionID, repo, headSHA, baseSHA, policyHash, class, inputHash string
	var prNum, snapshotSeq int64
	if err := e.adminPool.QueryRow(ctx, `
		SELECT decision_id, repo, pr, head_sha, base_sha, policy_hash, class, snapshot_seq, input_hash
		FROM public.decisions WHERE org_id = 'acme'`).
		Scan(&decisionID, &repo, &prNum, &headSHA, &baseSHA, &policyHash, &class, &snapshotSeq, &inputHash); err != nil {
		t.Fatal(err)
	}
	eventsBefore := e.count(`SELECT count(*) FROM public.events`)
	decisionsBefore := e.count(`SELECT count(*) FROM public.decisions`)
	tx2, err := e.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := events.NewLog(flow.Projectors()...).Append(ctx, tx2, e.org, events.Draft{
		Type:    facts.TypeDecisionOpened,
		Actor:   flow.ActorApp,
		Subject: decisionID,
		Payload: facts.DecisionOpened{
			DecisionID:  decisionID,
			Key:         engine.Key{Org: e.org, Repo: repo, Head: headSHA, Base: baseSHA, BaseRef: "main", PolicyHash: policyHash},
			PR:          prNum,
			Class:       engine.ChangeClass(class),
			SnapshotSeq: snapshotSeq,
			InputHash:   inputHash,
			Checks:      []string{"ci-workflow-edits"},
		},
	}); err == nil {
		_ = tx2.Rollback(ctx)
		t.Fatal("duplicate decision.opened append succeeded")
	}
	_ = tx2.Rollback(ctx)
	if got := e.count(`SELECT count(*) FROM public.events`); got != eventsBefore {
		t.Errorf("events after rolled-back duplicate = %d, want %d", got, eventsBefore)
	}
	if got := e.count(`SELECT count(*) FROM public.decisions`); got != decisionsBefore {
		t.Errorf("decisions after rolled-back duplicate = %d, want %d", got, decisionsBefore)
	}

	// Start the queues and check that a new push, a moved base and a new policy
	// version each produce a new decision id.
	e.startQueues(time.Now)
	e.waitEvents("initial settle", func(evs []eventRow) bool { return hasEvent(evs, facts.TypeSignerSettled) })
	seen := map[string]bool{decisionID: true}
	newDecisionID := func(desc string, wantCount int) string {
		t.Helper()
		evs := e.waitEvents(desc, func(evs []eventRow) bool {
			ids := map[string]bool{}
			for _, ev := range evs {
				if ev.Type == facts.TypeDecisionOpened {
					ids[ev.Subject] = true
				}
			}
			return len(ids) >= wantCount
		})
		var id string
		for _, ev := range evs {
			if ev.Type == facts.TypeDecisionOpened && !seen[ev.Subject] {
				id = ev.Subject
			}
		}
		if id == "" {
			t.Fatalf("%s: no new decision id", desc)
		}
		seen[id] = true
		return id
	}

	// New push on the PR branch: the receiver's pull_request synchronize
	// trigger re-ingests with the new head.
	e.fake.Push(t, "alice", "acme", "app", branch, map[string]any{"docs/a.md": "a2\n"}, "second push")
	id2 := newDecisionID("new push decision", 2)
	if id2 == decisionID {
		t.Fatalf("new push reused decision id %s", id2)
	}

	// Moved base: push to main, then reconcile re-ingests the PR.
	e.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"docs/main.md": "main move\n"}, "move base")
	if err := e.ingestSvc.IngestPR(context.Background(), "acme/app", int64(pr)); err != nil {
		t.Fatalf("reconcile ingest: %v", err)
	}
	newDecisionID("moved base decision", 3)

	// New policy version: re-ingest picks up the new policy hash.
	e.appendPolicy(policyWithApprovers("alice", "bob"))
	if err := e.ingestSvc.IngestPR(context.Background(), "acme/app", int64(pr)); err != nil {
		t.Fatalf("policy-change ingest: %v", err)
	}
	newDecisionID("new policy decision", 4)
	_ = head
}

func policyWithApprovers(approvers ...string) engine.Policy {
	p := checks.M1Policy(approvers, []string{"acme/app"})
	return p
}

type badJobArgs struct {
	Ch chan int `json:"ch"`
}

func (badJobArgs) Kind() string { return "bad.test" }

func TestS_22_3_SameTransaction(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: false})
	ctx := context.Background()

	badDrafts := []struct {
		name  string
		draft events.Draft
	}{
		{"policy.version", events.Draft{
			Type: facts.TypePolicyVersion, Actor: "init", Subject: strings.Repeat("a", 64),
			Payload: facts.PolicyVersion{Policy: engine.Policy{}},
		}},
		{"decision.opened", events.Draft{
			Type: facts.TypeDecisionOpened, Actor: flow.ActorApp, Subject: strings.Repeat("a", 64),
			Payload: facts.DecisionOpened{},
		}},
		{"run.recorded", events.Draft{
			Type: facts.TypeRunRecorded, Actor: flow.ActorWorker, Subject: strings.Repeat("a", 64),
			Payload: facts.RunRecorded{},
		}},
		{"verdict.recorded", events.Draft{
			Type: facts.TypeVerdictRecorded, Actor: flow.ActorWorker, Subject: strings.Repeat("a", 64),
			Payload: engine.Verdict{},
		}},
		{"decision.recorded", events.Draft{
			Type: facts.TypeDecisionRecorded, Actor: flow.ActorApp, Subject: strings.Repeat("a", 64),
			Payload: facts.DecisionRecorded{
				DecisionID: strings.Repeat("a", 64), Class: engine.ClassOrdinary,
				Outcome: engine.OutcomeHeld, Reasons: []engine.Reason{},
			},
		}},
	}
	for _, tc := range badDrafts {
		t.Run(tc.name, func(t *testing.T) {
			evBefore := e.count(`SELECT count(*) FROM public.events`)
			jobBefore := e.count(`SELECT count(*) FROM public.river_job`)
			countsBefore := map[string]int{}
			for _, tbl := range []string{"policy_versions", "decisions", "runs", "verdicts"} {
				countsBefore[tbl] = e.count(`SELECT count(*) FROM public.` + tbl)
			}
			tx, err := e.appPool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := events.NewLog(flow.Projectors()...).Append(ctx, tx, e.org, tc.draft); err == nil {
				_ = tx.Rollback(ctx)
				t.Fatalf("projector %s accepted invalid event", tc.name)
			}
			_ = tx.Rollback(ctx)
			if got := e.count(`SELECT count(*) FROM public.events`); got != evBefore {
				t.Errorf("events after rollback = %d, want %d", got, evBefore)
			}
			if got := e.count(`SELECT count(*) FROM public.river_job`); got != jobBefore {
				t.Errorf("river jobs after rollback = %d, want %d", got, jobBefore)
			}
			for tbl, want := range countsBefore {
				if got := e.count(`SELECT count(*) FROM public.` + tbl); got != want {
					t.Errorf("%s after rollback = %d, want %d", tbl, got, want)
				}
			}
		})
	}

	// An InsertTx failure rolls back the event and projection with it.
	t.Run("InsertTx", func(t *testing.T) {
		evBefore := e.count(`SELECT count(*) FROM public.events`)
		jobBefore := e.count(`SELECT count(*) FROM public.river_job`)
		decBefore := e.count(`SELECT count(*) FROM public.decisions`)
		tx, err := e.appPool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		key := engine.Key{
			Org: "acme", Repo: "app",
			Head: strings.Repeat("b", 40),
			Base: strings.Repeat("c", 40), BaseRef: "main",
			PolicyHash: strings.Repeat("d", 64),
		}
		id := engine.DecisionID(key)
		if _, err := events.NewLog(flow.Projectors()...).Append(ctx, tx, "acme", events.Draft{
			Type: facts.TypeDecisionOpened, Actor: flow.ActorApp, Subject: id,
			Payload: facts.DecisionOpened{
				DecisionID: id, Key: key, PR: 1, Class: engine.ClassOrdinary,
				SnapshotSeq: 1, InputHash: strings.Repeat("e", 64),
				Checks: []string{"ci-workflow-edits"},
			},
		}); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("append valid decision.opened: %v", err)
		}
		if _, err := e.producer.InsertTx(ctx, tx, badJobArgs{Ch: make(chan int)}, nil); err == nil {
			_ = tx.Rollback(ctx)
			t.Fatal("InsertTx accepted unserializable args")
		}
		_ = tx.Rollback(ctx)
		if got := e.count(`SELECT count(*) FROM public.events`); got != evBefore {
			t.Errorf("events after InsertTx rollback = %d, want %d", got, evBefore)
		}
		if got := e.count(`SELECT count(*) FROM public.decisions`); got != decBefore {
			t.Errorf("decisions after InsertTx rollback = %d, want %d", got, decBefore)
		}
		if got := e.count(`SELECT count(*) FROM public.river_job`); got != jobBefore {
			t.Errorf("river jobs after InsertTx rollback = %d, want %d", got, jobBefore)
		}
	})
}

func TestS_22_3_ReplayRebuildsProjections(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true})
	e.createPR(map[string]any{"docs/replay.md": "x\n"}, "replay")
	e.waitEvents("decision settled", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypePolicyVersion) &&
			hasEvent(evs, facts.TypeDecisionOpened) &&
			hasEvent(evs, facts.TypeRunRecorded) &&
			hasEvent(evs, facts.TypeVerdictRecorded) &&
			hasEvent(evs, facts.TypeDecisionRecorded) &&
			hasEvent(evs, facts.TypeSignerSettled)
	})
	ctx := context.Background()
	tables := map[string]string{
		"policy_versions": `SELECT row_to_json(t)::text FROM (SELECT org_id, policy_hash, seq, encode(body,'hex') AS body FROM public.policy_versions ORDER BY org_id, policy_hash) t`,
		"decisions":       `SELECT row_to_json(t)::text FROM (SELECT org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash, class, snapshot_seq, input_hash, opened_seq, outcome, complete, valid, recorded_seq FROM public.decisions ORDER BY org_id, decision_id) t`,
		"runs":            `SELECT row_to_json(t)::text FROM (SELECT org_id, run_id, decision_id, check_id, input_hash, attempts, outcome, error, provider, model, output_digest, cost_micros, tokens_in, tokens_out, latency_ms, seq FROM public.runs ORDER BY org_id, run_id) t`,
		"verdicts":        `SELECT row_to_json(t)::text FROM (SELECT org_id, decision_id, check_id, kind, run_id, at, seq FROM public.verdicts ORDER BY org_id, decision_id, check_id) t`,
	}
	dump := func(pool *pgxpool.Pool) map[string][]string {
		t.Helper()
		out := map[string][]string{}
		for name, q := range tables {
			rows, err := pool.Query(ctx, q)
			if err != nil {
				t.Fatalf("dump %s: %v", name, err)
			}
			var vals []string
			for rows.Next() {
				var s string
				if err := rows.Scan(&s); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				vals = append(vals, s)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			out[name] = vals
		}
		return out
	}
	before := dump(e.adminPool)
	jobBefore := e.count(`SELECT count(*) FROM public.river_job`)
	for _, tbl := range []string{"policy_versions", "decisions", "runs", "verdicts"} {
		if len(before[tbl]) == 0 {
			t.Fatalf("table %s is empty before replay", tbl)
		}
		if _, err := e.adminPool.Exec(ctx, `TRUNCATE public.`+tbl); err != nil {
			t.Fatalf("truncate %s: %v", tbl, err)
		}
	}
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := events.Replay(ctx, tx, "acme", flow.Projectors()...); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("Replay: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	after := dump(e.adminPool)
	if !reflect.DeepEqual(before, after) {
		for tbl := range before {
			if !reflect.DeepEqual(before[tbl], after[tbl]) {
				t.Errorf("replayed %s differs:\nbefore=%v\nafter=%v", tbl, before[tbl], after[tbl])
			}
		}
	}
	if jobAfter := e.count(`SELECT count(*) FROM public.river_job`); jobAfter != jobBefore {
		t.Errorf("replay inserted river jobs: before=%d after=%d", jobBefore, jobAfter)
	}
}
