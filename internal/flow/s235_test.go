package flow_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

type s235FlowEnv struct {
	t        *testing.T
	ctx      context.Context
	admin    *pgxpool.Pool
	app      *pgxpool.Pool
	signer   *pgxpool.Pool
	svc      *flow.Service
	producer *queue.Client
	now      time.Time
}

var s235FlowBase = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func newS235FlowEnv(t *testing.T, now time.Time) *s235FlowEnv {
	t.Helper()
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	signer := db.PoolAs(t, store.RoleSigner)
	producer, err := queue.NewProducer(app)
	if err != nil {
		t.Fatalf("queue.NewProducer: %v", err)
	}
	log := events.NewLog(flow.Projectors()...)
	svc, err := flow.NewService(flow.Options{
		Pool: app, Producer: producer, Log: log,
		Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("flow.NewService: %v", err)
	}
	return &s235FlowEnv{t: t, ctx: ctx, admin: admin, app: app, signer: signer, svc: svc, producer: producer, now: now}
}

func (e *s235FlowEnv) appendOn(pool *pgxpool.Pool, log *events.Log, org string, drafts ...events.Draft) []events.Event {
	e.t.Helper()
	log.Clock = func() time.Time { return s235FlowBase }
	tx, err := pool.Begin(e.ctx)
	if err != nil {
		e.t.Fatalf("begin append %s: %v", org, err)
	}
	defer tx.Rollback(context.Background())
	out, err := log.Append(e.ctx, tx, org, drafts...)
	if err != nil {
		e.t.Fatalf("append %s: %v", org, err)
	}
	if err := tx.Commit(e.ctx); err != nil {
		e.t.Fatalf("commit append %s: %v", org, err)
	}
	return out
}

func (e *s235FlowEnv) appendApp(org string, drafts ...events.Draft) []events.Event {
	e.t.Helper()
	return e.appendOn(e.app, events.NewLog(flow.Projectors()...), org, drafts...)
}

func (e *s235FlowEnv) appendSigner(org string, drafts ...events.Draft) []events.Event {
	e.t.Helper()
	return e.appendOn(e.signer, events.NewLog(), org, drafts...)
}

func s235FlowPolicy() (engine.Policy, string) {
	p := checks.M1Policy([]string{"per_" + strings.Repeat("0", 31) + "1"}, nil)
	if err := engine.ValidatePolicy(p); err != nil {
		panic(err)
	}
	return p, engine.HashPolicy(p)
}

func policyDraft(p engine.Policy, hash string) events.Draft {
	return events.Draft{Type: facts.TypePolicyVersion, Actor: "init", Subject: hash, Payload: facts.PolicyVersion{Policy: p}}
}

func snapshotDraft(pr int64, head, base string) events.Draft {
	return events.Draft{
		Type: facts.TypePRSnapshot, Actor: "ingest", Subject: fmt.Sprintf("app#%d", pr),
		Payload: facts.PRSnapshot{
			Repo: "app", PR: pr, Head: head, Base: base,
			Entries:  []facts.SnapshotEntry{{Status: "modified", Path: "docs/a.md"}},
			Links:    []facts.SnapshotLink{},
			Complete: true, Initiators: []int64{101}, InitiatorsComplete: true,
		},
	}
}

func inputDraft(pr int64, head, base, inputHash string) events.Draft {
	return events.Draft{
		Type: facts.TypePRInput, Actor: "ingest", Subject: fmt.Sprintf("app#%d", pr),
		Payload: facts.PRInput{
			Repo: "app", PR: pr, Head: head, Base: base,
			InputHash: inputHash, Complete: true, Readable: true, Reasons: []string{},
		},
	}
}

func decisionOpenDraft(org string, pr int64, head, base, policyHash, inputHash string, snapshotSeq int64) (engine.Key, string, events.Draft) {
	key := engine.Key{Org: org, Repo: "app", Head: head, Base: base, PolicyHash: policyHash}
	id := engine.DecisionID(key)
	return key, id, events.Draft{
		Type: facts.TypeDecisionOpened, Actor: flow.ActorApp, Subject: id,
		Payload: facts.DecisionOpened{
			DecisionID: id, Key: key, PR: pr, Class: engine.ClassOrdinary,
			SnapshotSeq: snapshotSeq, InputHash: inputHash, Checks: []string{"ci-workflow-edits"},
		},
	}
}

func decisionRecordedDraft(id string) events.Draft {
	return events.Draft{
		Type: facts.TypeDecisionRecorded, Actor: flow.ActorApp, Subject: id,
		Payload: facts.DecisionRecorded{
			DecisionID: id, Class: engine.ClassOrdinary, Outcome: engine.OutcomeHeld,
			Valid: true, Complete: true, Passes: false, Reasons: []engine.Reason{},
		},
	}
}

func (e *s235FlowEnv) activeJobs(where string, args ...any) int {
	e.t.Helper()
	query := `SELECT count(*) FROM public.river_job WHERE state::text IN ('available','pending','retryable','running','scheduled')`
	if where != "" {
		query += " AND " + where
	}
	var n int
	if err := e.admin.QueryRow(e.ctx, query, args...).Scan(&n); err != nil {
		e.t.Fatalf("count jobs %q: %v", where, err)
	}
	return n
}

func (e *s235FlowEnv) countEvents(org, typ string) int {
	e.t.Helper()
	var n int
	if err := e.admin.QueryRow(e.ctx, `SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2`, org, typ).Scan(&n); err != nil {
		e.t.Fatalf("count events %s/%s: %v", org, typ, err)
	}
	return n
}

// TestS_235_9_SweepHandWrittenSQLOrgScoped exercises the hand-written recovery
// SQL in internal/flow/sweep.go with two orgs holding colliding identifiers so
// a missing org_id predicate on decisions, events, blobs or river_job changes
// which org's work is recovered.
func TestS_235_9_SweepHandWrittenSQLOrgScoped(t *testing.T) {
	t.Run("decision open recovery", func(t *testing.T) {
		e := newS235FlowEnv(t, s235FlowBase.Add(time.Hour))
		p, hash := s235FlowPolicy()
		head1 := strings.Repeat("1", 40)
		base1 := strings.Repeat("2", 40)
		head2 := strings.Repeat("3", 40)
		base2 := strings.Repeat("4", 40)
		acmeInput := strings.Repeat("a", 64)
		betaInput := strings.Repeat("b", 64)

		// Policy, PR1 snapshot/input and PR2 snapshot/input share the same
		// identifiers in both orgs.
		e.appendApp("acme", policyDraft(p, hash), snapshotDraft(1, head1, base1))
		e.appendApp("beta", policyDraft(p, hash), snapshotDraft(1, head1, base1))
		e.appendApp("acme", inputDraft(1, head1, base1, acmeInput), snapshotDraft(2, head2, base2))
		e.appendApp("beta", inputDraft(1, head1, base1, betaInput), snapshotDraft(2, head2, base2))
		e.appendApp("acme", inputDraft(2, head2, base2, acmeInput))
		e.appendApp("beta", inputDraft(2, head2, base2, betaInput))

		// Acme already opened a PR1 decision; beta has not. With the decisions
		// org predicate dropped, beta would be suppressed by acme's row.
		_, acmeID, opened := decisionOpenDraft("acme", 1, head1, base1, hash, acmeInput, 2)
		e.appendApp("acme", opened)

		// Beta already has a pending decision.open job for PR2; acme must still
		// get its own job. With the river_job org predicate dropped, beta's
		// pending job would suppress acme.
		betaJob, err := e.producer.Insert(e.ctx, flow.DecisionOpenArgs{Org: "beta", Repo: "app", PR: 2}, nil)
		if err != nil {
			t.Fatalf("seed beta pending decision.open: %v", err)
		}
		if betaJob == nil {
			t.Fatal("seed beta pending decision.open returned nil job")
		}

		if err := e.svc.RunSweep(e.ctx); err != nil {
			t.Fatalf("RunSweep: %v", err)
		}
		if n := e.activeJobs(`kind=$1 AND args->>'org'=$2 AND args->>'repo'='app' AND (args->>'pr')::bigint=1`, flow.KindDecisionOpen, "acme"); n != 0 {
			t.Errorf("acme PR1 decision.open jobs = %d, want 0 (decision already exists, id %s)", n, acmeID)
		}
		if n := e.activeJobs(`kind=$1 AND args->>'org'=$2 AND args->>'repo'='app' AND (args->>'pr')::bigint=1`, flow.KindDecisionOpen, "beta"); n != 1 {
			t.Errorf("beta PR1 decision.open jobs = %d, want 1", n)
		}
		if n := e.activeJobs(`kind=$1 AND args->>'org'=$2 AND args->>'repo'='app' AND (args->>'pr')::bigint=2`, flow.KindDecisionOpen, "acme"); n != 1 {
			t.Errorf("acme PR2 decision.open jobs = %d, want 1 (beta pending job must not suppress acme)", n)
		}
		if n := e.activeJobs(`kind=$1 AND args->>'org'=$2 AND args->>'repo'='app' AND (args->>'pr')::bigint=2`, flow.KindDecisionOpen, "beta"); n != 1 {
			t.Errorf("beta PR2 decision.open jobs = %d, want 1", n)
		}
	})

	t.Run("input blob org filter", func(t *testing.T) {
		e := newS235FlowEnv(t, s235FlowBase.Add(time.Hour))
		p, hash := s235FlowPolicy()
		head := strings.Repeat("1", 40)
		base := strings.Repeat("2", 40)
		// The only blob with the current policy hash lives in beta. Acme's
		// older pr.input (before acme's current policy) must not be treated as
		// built for the current policy through beta's blob row.
		raw := []byte(`{"policy_hash":"` + hash + `"}`)
		store, err := pgblob.New(e.app)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := store.Put(e.ctx, "beta", raw)
		if err != nil {
			t.Fatalf("put beta policy-hash blob: %v", err)
		}
		e.appendApp("acme", inputDraft(1, head, base, digest.Hex()))
		e.appendApp("acme", policyDraft(p, hash), snapshotDraft(1, head, base))
		if err := e.svc.RunSweep(e.ctx); err != nil {
			t.Fatalf("RunSweep: %v", err)
		}
		if n := e.activeJobs(`kind=$1`, flow.KindDecisionOpen); n != 0 {
			t.Errorf("decision.open jobs after sweep = %d, want 0 (beta blob must not match acme input)", n)
		}
	})

	t.Run("unrecorded decision recovery", func(t *testing.T) {
		e := newS235FlowEnv(t, s235FlowBase.Add(time.Hour))
		p, hash := s235FlowPolicy()
		pB := checks.M1Policy([]string{"per_" + strings.Repeat("0", 31) + "2"}, nil)
		if err := engine.ValidatePolicy(pB); err != nil {
			t.Fatalf("beta policy invalid: %v", err)
		}
		hashB := engine.HashPolicy(pB)
		headA := strings.Repeat("1", 40)
		baseA := strings.Repeat("2", 40)
		headB := strings.Repeat("3", 40)
		baseB := strings.Repeat("4", 40)
		inputA := strings.Repeat("a", 64)

		e.appendApp("acme", policyDraft(p, hash), snapshotDraft(1, headA, baseA), inputDraft(1, headA, baseA, inputA))
		// Beta has extra events so its policy and snapshot carry higher local
		// sequence numbers than acme's under a different policy hash. Without
		// the org predicate on the latest-policy lookup, beta's higher-seq
		// policy would hide acme's unrecorded decision. It has no input, so no
		// decision.open candidate is created for beta.
		e.appendApp("beta", events.Draft{
			Type: "fixture.added", Actor: "ingest", Subject: "beta-marker", Payload: map[string]any{"i": 1},
		}, policyDraft(pB, hashB), events.Draft{
			Type: "fixture.added", Actor: "ingest", Subject: "beta-marker", Payload: map[string]any{"i": 2},
		}, snapshotDraft(1, headB, baseB), events.Draft{
			Type: "fixture.added", Actor: "ingest", Subject: "beta-marker", Payload: map[string]any{"i": 3},
		})
		_, acmeID, opened := decisionOpenDraft("acme", 1, headA, baseA, hash, inputA, 2)
		e.appendApp("acme", opened)

		verdictsBeforeB := e.countEvents("beta", facts.TypeVerdictRecorded)
		if err := e.svc.RunSweep(e.ctx); err != nil {
			t.Fatalf("RunSweep: %v", err)
		}
		if n := e.countEvents("acme", facts.TypeVerdictRecorded); n != 1 {
			t.Errorf("acme verdict.recorded after sweep = %d, want 1 (deadline passed run_lost for %s)", n, acmeID)
		}
		if n := e.countEvents("beta", facts.TypeVerdictRecorded); n != verdictsBeforeB {
			t.Errorf("beta verdict.recorded changed from %d to %d", verdictsBeforeB, n)
		}
		if n := e.activeJobs(`kind=$1 AND args->>'org'=$2 AND args->>'decision_id'=$3`, flow.KindDecisionCombine, "acme", acmeID); n != 1 {
			t.Errorf("acme combine jobs = %d, want 1", n)
		}
		if n := e.activeJobs(`kind=$1 AND args->>'org'=$2`, flow.KindDecisionCombine, "beta"); n != 0 {
			t.Errorf("beta combine jobs = %d, want 0", n)
		}
	})

	t.Run("settle and release combine recovery", func(t *testing.T) {
		e := newS235FlowEnv(t, s235FlowBase.Add(time.Hour))
		pA, hashA := s235FlowPolicy()
		pB := checks.M1Policy([]string{"per_" + strings.Repeat("0", 31) + "2"}, nil)
		if err := engine.ValidatePolicy(pB); err != nil {
			t.Fatalf("beta policy invalid: %v", err)
		}
		hashB := engine.HashPolicy(pB)
		head := strings.Repeat("1", 40)
		base := strings.Repeat("2", 40)
		acmeInput := strings.Repeat("a", 64)
		betaInput := strings.Repeat("b", 64)

		// Both orgs have current recorded decisions on the same repo/head under
		// different policy hashes, with matching signer.settled events.
		e.appendApp("acme", policyDraft(pA, hashA), snapshotDraft(1, head, base), inputDraft(1, head, base, acmeInput))
		e.appendApp("beta", policyDraft(pB, hashB), snapshotDraft(1, head, base), inputDraft(1, head, base, betaInput))
		acmeKey, acmeID, acmeOpened := decisionOpenDraft("acme", 1, head, base, hashA, acmeInput, 2)
		betaKey, betaID, betaOpened := decisionOpenDraft("beta", 1, head, base, hashB, betaInput, 2)
		e.appendApp("acme", acmeOpened, decisionRecordedDraft(acmeID))
		e.appendApp("beta", betaOpened, decisionRecordedDraft(betaID))
		settledA := facts.SettledFact{
			DecisionID: acmeID, Key: acmeKey, Class: engine.ClassOrdinary,
			Outcome: engine.OutcomeHeld, Passes: false, Conclusion: "failure",
			CheckRunID: 11, Reasons: []engine.Reason{},
		}
		settledB := facts.SettledFact{
			DecisionID: betaID, Key: betaKey, Class: engine.ClassOrdinary,
			Outcome: engine.OutcomeHeld, Passes: false, Conclusion: "failure",
			CheckRunID: 12, Reasons: []engine.Reason{},
		}
		e.appendSigner("acme", events.Draft{
			Type: facts.TypeSignerSettled, Actor: "signer", Subject: acmeID, Payload: settledA,
		})
		// Raise beta's sequence past acme's signer.settled seq before beta's
		// settlement so a missing decisions/events org predicate would make
		// beta's later settlement look like a rollback on acme's head.
		for i := 0; i < 12; i++ {
			e.appendApp("beta", events.Draft{
				Type: "fixture.added", Actor: "tester", Subject: "beta-filler", Payload: map[string]any{"i": i},
			})
		}
		e.appendSigner("beta", events.Draft{
			Type: facts.TypeSignerSettled, Actor: "signer", Subject: betaID, Payload: settledB,
		})

		if err := e.svc.RunSweep(e.ctx); err != nil {
			t.Fatalf("RunSweep: %v", err)
		}
		if n := e.activeJobs(`kind=$1`, flow.KindSettle); n != 0 {
			t.Errorf("settle jobs after healthy sweep = %d, want 0", n)
		}

		// A release.recorded event after decision.recorded is recovered as a
		// combine job per org, without cross-org duplication.
		e.appendApp("acme", events.Draft{
			Type: facts.TypeReleaseRecorded, Actor: "app", Subject: acmeID,
			Payload: facts.ReleaseRecorded{Action: engine.ReleaseAction{
				Action: "release", Org: "acme", Repo: "app", PR: 1, Head: head, Base: base,
				Decision: acmeID, PolicyHash: hashA, Nonce: "acme-nonce", Expires: s235FlowBase.Add(time.Hour).Unix(),
			}, Assertions: []json.RawMessage{}},
		})
		e.appendApp("beta", events.Draft{
			Type: facts.TypeReleaseRecorded, Actor: "app", Subject: betaID,
			Payload: facts.ReleaseRecorded{Action: engine.ReleaseAction{
				Action: "release", Org: "beta", Repo: "app", PR: 1, Head: head, Base: base,
				Decision: betaID, PolicyHash: hashB, Nonce: "beta-nonce", Expires: s235FlowBase.Add(time.Hour).Unix(),
			}, Assertions: []json.RawMessage{}},
		})
		if err := e.svc.RunSweep(e.ctx); err != nil {
			t.Fatalf("RunSweep after releases: %v", err)
		}
		for _, tc := range []struct {
			org, id string
		}{{"acme", acmeID}, {"beta", betaID}} {
			if n := e.activeJobs(`kind=$1 AND args->>'org'=$2 AND args->>'decision_id'=$3 AND args->>'trigger' LIKE 'recover:release:%'`, flow.KindDecisionCombine, tc.org, tc.id); n != 1 {
				t.Errorf("%s recovered release combine jobs = %d, want 1", tc.org, n)
			}
		}
	})

	t.Run("settle recovery with different policies per org", func(t *testing.T) {
		e := newS235FlowEnv(t, s235FlowBase.Add(time.Hour))
		pA, hashA := s235FlowPolicy()
		pB := checks.M1Policy([]string{"per_" + strings.Repeat("0", 31) + "2"}, nil)
		if err := engine.ValidatePolicy(pB); err != nil {
			t.Fatalf("beta policy invalid: %v", err)
		}
		hashB := engine.HashPolicy(pB)
		head := strings.Repeat("1", 40)
		base := strings.Repeat("2", 40)
		acmeInput := strings.Repeat("a", 64)
		betaInput := strings.Repeat("b", 64)

		// Acme records a decision with no signer.settled at all, so the sweep
		// must recover it by enqueueing settle. Beta's policy.version is
		// appended at a higher local sequence under a different policy hash:
		// if the latest-policy subquery dropped its org predicate, beta's
		// policy would hide acme's recovery candidate. Beta is already settled
		// correctly and must queue nothing.
		e.appendApp("acme", policyDraft(pA, hashA), snapshotDraft(1, head, base), inputDraft(1, head, base, acmeInput))
		acmeKey, acmeID, acmeOpened := decisionOpenDraft("acme", 1, head, base, hashA, acmeInput, 2)
		_ = acmeKey
		e.appendApp("acme", acmeOpened, decisionRecordedDraft(acmeID))

		e.appendApp("beta", events.Draft{
			Type: "fixture.added", Actor: "tester", Subject: "beta-filler-1", Payload: map[string]any{"i": 1},
		}, events.Draft{
			Type: "fixture.added", Actor: "tester", Subject: "beta-filler-2", Payload: map[string]any{"i": 2},
		}, policyDraft(pB, hashB), snapshotDraft(1, head, base), inputDraft(1, head, base, betaInput))
		betaKey, betaID, betaOpened := decisionOpenDraft("beta", 1, head, base, hashB, betaInput, 4)
		e.appendApp("beta", betaOpened, decisionRecordedDraft(betaID))
		settledB := facts.SettledFact{
			DecisionID: betaID, Key: betaKey, Class: engine.ClassOrdinary,
			Outcome: engine.OutcomeHeld, Passes: false, Conclusion: "failure",
			CheckRunID: 21, Reasons: []engine.Reason{},
		}
		e.appendSigner("beta", events.Draft{
			Type: facts.TypeSignerSettled, Actor: "signer", Subject: betaID, Payload: settledB,
		})

		if err := e.svc.RunSweep(e.ctx); err != nil {
			t.Fatalf("RunSweep: %v", err)
		}
		if n := e.activeJobs(`kind=$1 AND args->>'org'=$2 AND args->>'decision_id'=$3`, flow.KindSettle, "acme", acmeID); n != 1 {
			t.Errorf("acme settle recovery jobs = %d, want 1", n)
		}
		if n := e.activeJobs(`kind=$1 AND args->>'org'=$2 AND args->>'decision_id'=$3 AND args->>'passes'='false'`, flow.KindSettle, "acme", acmeID); n != 1 {
			t.Errorf("acme settle recovery jobs with passes=false = %d, want 1", n)
		}
		if n := e.activeJobs(`kind=$1 AND args->>'org'=$2`, flow.KindSettle, "beta"); n != 0 {
			t.Errorf("beta settle jobs = %d, want 0", n)
		}
		// Repeated sweep is idempotent through pending settle uniqueness.
		if err := e.svc.RunSweep(e.ctx); err != nil {
			t.Fatalf("second RunSweep: %v", err)
		}
		if n := e.activeJobs(`kind=$1 AND args->>'org'=$2`, flow.KindSettle, "acme"); n != 1 {
			t.Errorf("acme settle jobs after second sweep = %d, want 1", n)
		}
	})
}
