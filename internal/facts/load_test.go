package facts_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/store/storetest"
)

func TestMain(m *testing.M) { pgtest.Main(m, storetest.Options()) }

const (
	head = "0123456789abcdef0123456789abcdef01234567"
	base = "fedcba9876543210fedcba9876543210fedcba98"
	org  = "acme"
	repo = "app"
)

func testPolicy() engine.Policy {
	p := engine.DefaultPolicy([]engine.Check{{ID: "review", Mode: engine.ModeRequired}})
	p.Release.Approvers = []string{"alice"}
	return p
}

func testSnapshot() facts.PRSnapshot {
	return facts.PRSnapshot{
		Repo:               repo,
		PR:                 1,
		Head:               head,
		Base:               base,
		BaseRef:            "main",
		Entries:            []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}},
		Links:              []facts.SnapshotLink{},
		Complete:           true,
		Initiators:         []int64{101},
		InitiatorsComplete: true,
	}
}

func appendApp(t *testing.T, pool *pgxpool.Pool, drafts ...events.Draft) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback(context.Background())
	if _, err := events.NewLog().Append(ctx, tx, org, drafts...); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

func policyDraft(p engine.Policy) events.Draft {
	return events.Draft{Type: facts.TypePolicyVersion, Actor: "ingest", Subject: engine.HashPolicy(p), Payload: facts.PolicyVersion{Policy: p}}
}

func snapshotDraft(s facts.PRSnapshot) events.Draft {
	return events.Draft{Type: facts.TypePRSnapshot, Actor: "ingest", Subject: fmt.Sprintf("%s#%d", s.Repo, s.PR), Payload: s}
}

func verdictDraft(id string, v engine.Verdict) events.Draft {
	return events.Draft{Type: facts.TypeVerdictRecorded, Actor: "worker", Subject: id, Payload: v}
}

func testRequest(p engine.Policy, s facts.PRSnapshot) (facts.Request, string) {
	ph := engine.HashPolicy(p)
	k := engine.Key{Org: org, Repo: s.Repo, Head: s.Head, Base: s.Base, BaseRef: s.BaseRef, PolicyHash: ph}
	id := engine.DecisionID(k)
	return facts.Request{Org: org, Repo: s.Repo, PR: s.PR, Head: s.Head, Base: s.Base, BaseRef: s.BaseRef, PolicyHash: ph, DecisionID: id}, id
}

func load(t *testing.T, signerPool *pgxpool.Pool, req facts.Request) (facts.Input, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := signerPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatalf("begin read tx: %v", err)
	}
	defer tx.Rollback(context.Background())
	return facts.LoadInput(ctx, tx, req.Org, req)
}

func TestS_14_2_FactsLoadAndRowChecks(t *testing.T) {
	db := pgtest.NewDB(t)
	appPool := db.PoolAs(t, store.RoleApp)
	signerPool := db.PoolAs(t, store.RoleSigner)
	p := testPolicy()
	s := testSnapshot()
	req, id := testRequest(p, s)
	v := engine.Verdict{Check: "review", Decision: id, Kind: engine.VerdictPass, At: 100, Run: "run-1"}
	action := engine.ReleaseAction{Action: "release", Org: org, Repo: repo, PR: 1, Head: head, Base: base, BaseRef: "main", Decision: id, PolicyHash: req.PolicyHash, Nonce: "n1", Expires: 1000}
	rec := facts.ReleaseRecord{Action: action, Assertions: []json.RawMessage{json.RawMessage(`{"signature":"opaque","person":"alice"}`)}}
	appendApp(t, appPool,
		policyDraft(p),
		snapshotDraft(s),
		verdictDraft(id, v),
		events.Draft{Type: facts.TypeReleaseRecorded, Actor: "app", Subject: id, Payload: rec},
	)

	in, err := load(t, signerPool, req)
	if err != nil {
		t.Fatalf("LoadInput: %v", err)
	}
	if in.PolicyHash != req.PolicyHash || engine.HashPolicy(in.Policy) != req.PolicyHash {
		t.Errorf("policy hash mismatch")
	}
	if in.Snapshot.Repo != repo || in.Snapshot.PR != 1 || in.Snapshot.Head != head || !in.Snapshot.Complete {
		t.Errorf("snapshot = %+v", in.Snapshot)
	}
	if len(in.Verdicts) != 1 || in.Verdicts[0].Check != "review" || in.Verdicts[0].Kind != engine.VerdictPass {
		t.Errorf("verdicts = %+v", in.Verdicts)
	}
	if len(in.Releases) != 1 || len(in.Releases[0].Assertions) != 1 ||
		!strings.Contains(string(in.Releases[0].Assertions[0]), `"opaque"`) ||
		!strings.Contains(string(in.Releases[0].Assertions[0]), `"signature"`) {
		t.Errorf("releases = %+v", in.Releases)
	}

	// The additive (org_id, type, subject) index exists.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var def string
	if err := db.Pool(t).QueryRow(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname='public' AND indexname='events_org_type_subject_idx'`).Scan(&def); err != nil {
		t.Fatalf("index missing: %v", err)
	}
	if !strings.Contains(def, "(org_id, type, subject)") {
		t.Errorf("index definition = %q", def)
	}
}

func TestS_14_3_FactsStrictAndTamperChecks(t *testing.T) {
	t.Run("policy hash mismatch", func(t *testing.T) {
		db := pgtest.NewDB(t)
		appPool := db.PoolAs(t, store.RoleApp)
		signerPool := db.PoolAs(t, store.RoleSigner)
		p := testPolicy()
		s := testSnapshot()
		req, _ := testRequest(p, s)
		wrong := strings.Repeat("a", 64)
		appendApp(t, appPool,
			events.Draft{Type: facts.TypePolicyVersion, Actor: "ingest", Subject: wrong, Payload: facts.PolicyVersion{Policy: p}},
			snapshotDraft(s),
		)
		req.PolicyHash = wrong
		if _, err := load(t, signerPool, req); err == nil {
			t.Fatal("LoadInput accepted policy payload not matching subject")
		}
	})
	t.Run("strict payload fields", func(t *testing.T) {
		db := pgtest.NewDB(t)
		appPool := db.PoolAs(t, store.RoleApp)
		signerPool := db.PoolAs(t, store.RoleSigner)
		p := testPolicy()
		s := testSnapshot()
		req, id := testRequest(p, s)
		appendApp(t, appPool,
			events.Draft{Type: facts.TypePolicyVersion, Actor: "ingest", Subject: req.PolicyHash, Payload: map[string]any{"policy": p, "extra": 1}},
			snapshotDraft(s),
			verdictDraft(id, engine.Verdict{Check: "review", Decision: id, Kind: engine.VerdictPass, At: 1, Run: "r"}),
		)
		if _, err := load(t, signerPool, req); err == nil {
			t.Fatal("LoadInput accepted unknown policy.version field")
		}
	})
	t.Run("stale and not found", func(t *testing.T) {
		db := pgtest.NewDB(t)
		appPool := db.PoolAs(t, store.RoleApp)
		signerPool := db.PoolAs(t, store.RoleSigner)
		p := testPolicy()
		s := testSnapshot()
		req, _ := testRequest(p, s)
		if _, err := load(t, signerPool, req); !errors.Is(err, facts.ErrNotFound) {
			t.Fatalf("empty log error = %v, want ErrNotFound", err)
		}
		appendApp(t, appPool, policyDraft(p), snapshotDraft(s))
		stale := req
		stale.Head = strings.Repeat("b", 40)
		if _, err := load(t, signerPool, stale); !errors.Is(err, facts.ErrStale) {
			t.Fatalf("stale head error = %v, want ErrStale", err)
		}
		stale = req
		stale.PolicyHash = strings.Repeat("b", 64)
		if _, err := load(t, signerPool, stale); !errors.Is(err, facts.ErrStale) {
			t.Fatalf("stale policy error = %v, want ErrStale", err)
		}
	})
	t.Run("unexpected writer", func(t *testing.T) {
		db := pgtest.NewDB(t)
		appPool := db.PoolAs(t, store.RoleApp)
		signerPool := db.PoolAs(t, store.RoleSigner)
		p := testPolicy()
		s := testSnapshot()
		req, _ := testRequest(p, s)
		// The database refuses a policy.version written by mc_signer, so forge
		// the row as the owner with triggers disabled to keep the loader check
		// covered.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := storetest.AppendForged(ctx, db.Pool(t), org, facts.WriterSigner, policyDraft(p)); err != nil {
			t.Fatalf("forge signer policy: %v", err)
		}
		appendApp(t, appPool, snapshotDraft(s))
		if _, err := load(t, signerPool, req); err == nil || !strings.Contains(err.Error(), "unexpected writer") {
			t.Fatalf("unexpected writer error = %v", err)
		}
	})
	t.Run("tampered row body fails hash check", func(t *testing.T) {
		db := pgtest.NewDB(t)
		adminPool := db.Pool(t)
		appPool := db.PoolAs(t, store.RoleApp)
		signerPool := db.PoolAs(t, store.RoleSigner)
		p := testPolicy()
		s := testSnapshot()
		req, id := testRequest(p, s)
		appendApp(t, appPool,
			policyDraft(p),
			snapshotDraft(s),
			verdictDraft(id, engine.Verdict{Check: "review", Decision: id, Kind: engine.VerdictPass, At: 1, Run: "r"}),
		)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := adminPool.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
		var body []byte
		if err := adminPool.QueryRow(ctx, `SELECT body FROM public.events WHERE org_id=$1 AND type='verdict.recorded' ORDER BY seq DESC LIMIT 1`, org).Scan(&body); err != nil {
			t.Fatal(err)
		}
		tampered := append([]byte(nil), body...)
		tampered[0] = '['
		if _, err := adminPool.Exec(ctx, `UPDATE public.events SET body=$1 WHERE org_id=$2 AND type='verdict.recorded'`, tampered, org); err != nil {
			t.Fatal(err)
		}
		if _, err := load(t, signerPool, req); err == nil || !strings.Contains(err.Error(), "row hash") {
			t.Fatalf("tampered row error = %v", err)
		}
		// A copied column mismatch is caught too.
		if _, err := adminPool.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
		if _, err := adminPool.Exec(ctx, `UPDATE public.events SET body=$1, actor='forged' WHERE org_id=$2 AND type='verdict.recorded'`, body, org); err != nil {
			t.Fatal(err)
		}
		if _, err := load(t, signerPool, req); err == nil || !strings.Contains(err.Error(), "columns") {
			t.Fatalf("column mismatch error = %v", err)
		}
	})
	t.Run("latest policy and snapshot win", func(t *testing.T) {
		db := pgtest.NewDB(t)
		appPool := db.PoolAs(t, store.RoleApp)
		signerPool := db.PoolAs(t, store.RoleSigner)
		p1 := testPolicy()
		p2 := p1
		p2.Checks = []engine.Check{{ID: "review", Mode: engine.ModeRequired}}
		p2.Thresholds[engine.ClassOrdinary] = engine.Thresholds{Hold: 1, Pass: 1}
		s1 := testSnapshot()
		s2 := s1
		s2.Head = strings.Repeat("c", 40)
		appendApp(t, appPool, policyDraft(p1), policyDraft(p2), snapshotDraft(s1), snapshotDraft(s2))
		req, _ := testRequest(p2, s2)
		in, err := load(t, signerPool, req)
		if err != nil {
			t.Fatalf("LoadInput latest: %v", err)
		}
		if in.PolicyHash != engine.HashPolicy(p2) || in.Snapshot.Head != s2.Head {
			t.Errorf("loaded stale latest: policy=%s snapshot=%s", in.PolicyHash, in.Snapshot.Head)
		}
	})
}

func TestLatestInputLoadsAndValidates(t *testing.T) {
	db := pgtest.NewDB(t)
	appPool := db.PoolAs(t, store.RoleApp)
	signerPool := db.PoolAs(t, store.RoleSigner)
	good := facts.PRInput{
		Repo:      repo,
		PR:        1,
		Head:      head,
		Base:      base,
		BaseRef:   "main",
		InputHash: strings.Repeat("a", 64),
		Complete:  true,
		Readable:  false,
		Reasons:   []string{facts.ReasonBinary},
	}
	appendApp(t, appPool, events.Draft{
		Type:    facts.TypePRInput,
		Actor:   "ingest",
		Subject: fmt.Sprintf("%s#%d", repo, 1),
		Payload: good,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := signerPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	got, err := facts.LatestInput(ctx, tx, org, repo, 1)
	if err != nil {
		t.Fatalf("LatestInput: %v", err)
	}
	if got.Repo != good.Repo || got.PR != good.PR || got.Head != good.Head ||
		got.Base != good.Base || got.InputHash != good.InputHash || got.Complete != good.Complete ||
		got.Readable != good.Readable || len(got.Reasons) != 1 || got.Reasons[0] != good.Reasons[0] {
		t.Errorf("LatestInput = %+v, want %+v", got, good)
	}
	bad := good
	bad.Reasons = []string{"not-a-code"}
	appendApp(t, appPool, events.Draft{
		Type:    facts.TypePRInput,
		Actor:   "ingest",
		Subject: fmt.Sprintf("%s#%d", repo, 2),
		Payload: bad,
	})
	tx2, err := signerPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx2.Rollback(context.Background())
	if _, err := facts.LatestInput(ctx, tx2, org, repo, 2); err == nil {
		t.Error("LatestInput accepted an unknown reason code")
	}
}
