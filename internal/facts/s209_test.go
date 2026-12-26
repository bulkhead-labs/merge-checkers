package facts_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/store/storetest"
)

// TestS_199_11_LoadersRejectWorkerWrittenAppFacts proves the verified loaders
// still accept only mc_app for policy, snapshot and release facts even if a
// row is forged with writer mc_worker (the MD2 trigger normally refuses this).
func TestS_199_11_LoadersRejectWorkerWrittenAppFacts(t *testing.T) {
	t.Run("policy", func(t *testing.T) {
		db := pgtest.NewDB(t)
		p := testPolicy()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := storetest.AppendForged(ctx, db.Pool(t), org, facts.WriterWorker, policyDraft(p)); err != nil {
			t.Fatalf("forge worker policy: %v", err)
		}
		readAndFail(t, ctx, db, func(tx pgx.Tx) error {
			_, _, _, err := facts.LatestPolicyWithSeq(ctx, tx, org)
			if !errors.Is(err, facts.ErrInvalid) || !strings.Contains(err.Error(), "unexpected writer") {
				t.Errorf("LatestPolicyWithSeq = %v, want ErrInvalid unexpected writer", err)
			}
			return nil
		})
	})

	t.Run("snapshot", func(t *testing.T) {
		db := pgtest.NewDB(t)
		s := testSnapshot()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := storetest.AppendForged(ctx, db.Pool(t), org, facts.WriterWorker, snapshotDraft(s)); err != nil {
			t.Fatalf("forge worker snapshot: %v", err)
		}
		readAndFail(t, ctx, db, func(tx pgx.Tx) error {
			if _, err := facts.LatestSnapshot(ctx, tx, org, repo, s.PR); !errors.Is(err, facts.ErrInvalid) || !strings.Contains(err.Error(), "unexpected writer") {
				t.Errorf("LatestSnapshot = %v, want ErrInvalid unexpected writer", err)
			}
			if _, err := facts.SnapshotAtSeq(ctx, tx, org, repo, s.PR, 1); !errors.Is(err, facts.ErrInvalid) || !strings.Contains(err.Error(), "unexpected writer") {
				t.Errorf("SnapshotAtSeq = %v, want ErrInvalid unexpected writer", err)
			}
			return nil
		})
	})

	t.Run("release", func(t *testing.T) {
		db := pgtest.NewDB(t)
		p := testPolicy()
		s := testSnapshot()
		req, id := testRequest(p, s)
		action := engine.ReleaseAction{
			Action: "release", Org: org, Repo: repo, PR: 1, Head: head, Base: base,
			Decision: id, PolicyHash: req.PolicyHash, Nonce: "n1", Expires: 1000,
		}
		rec := facts.ReleaseRecord{Action: action, Assertions: []json.RawMessage{json.RawMessage(`{"signature":"opaque"}`)}}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := storetest.AppendForged(ctx, db.Pool(t), org, facts.WriterWorker,
			events.Draft{Type: facts.TypeReleaseRecorded, Actor: "app", Subject: id, Payload: rec}); err != nil {
			t.Fatalf("forge worker release: %v", err)
		}
		readAndFail(t, ctx, db, func(tx pgx.Tx) error {
			if _, err := facts.ReleaseRecordsForDecision(ctx, tx, org, id); !errors.Is(err, facts.ErrInvalid) || !strings.Contains(err.Error(), "unexpected writer") {
				t.Errorf("ReleaseRecordsForDecision = %v, want ErrInvalid unexpected writer", err)
			}
			return nil
		})
	})
}

func readAndFail(t *testing.T, ctx context.Context, db *pgtest.DB, fn func(tx pgx.Tx) error) {
	t.Helper()
	readTx, err := db.PoolAs(t, store.RoleSigner).BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer readTx.Rollback(context.Background())
	if err := fn(readTx); err != nil {
		t.Fatal(err)
	}
}

// TestS_199_10_RunsAndVerdictLoadersAcceptWorkerAndApp proves run/verdict
// loaders accept mc_worker events from the real worker role alongside older
// mc_app rows (for example the sweep's run_lost), and refuse other writers.
func TestS_199_10_RunsAndVerdictLoadersAcceptWorkerAndApp(t *testing.T) {
	db := pgtest.NewDB(t)
	appPool := db.PoolAs(t, store.RoleApp)
	workerPool := db.PoolAs(t, store.RoleWorker)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	decisionID := strings.Repeat("d", 64)
	inputHash := strings.Repeat("e", 64)
	appendApp(t, appPool, runDraft(decisionID, "app-check", inputHash, 1))
	appendApp(t, workerPool,
		runDraft(decisionID, "worker-check", inputHash, 2),
		verdictDraft(decisionID, engine.Verdict{
			Check: "worker-check", Decision: decisionID, Kind: engine.VerdictPass, At: 100,
			Run: facts.RunID(decisionID, "worker-check", inputHash),
		}),
	)
	appendApp(t, workerPool, runDraft(decisionID, "worker-check-2", inputHash, 3))
	appendApp(t, appPool, verdictDraft(decisionID, engine.Verdict{
		Check: "app-check", Decision: decisionID, Kind: engine.VerdictDeny, At: 100,
		Run: facts.RunID(decisionID, "app-check", inputHash),
	}))

	tx, err := db.PoolAs(t, store.RoleSigner).BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	runs, err := facts.RunsForDecision(ctx, tx, org, decisionID)
	if err != nil {
		t.Fatalf("RunsForDecision mixed writers: %v", err)
	}
	if len(runs) != 3 {
		t.Fatalf("runs = %d, want 3 (mc_app + mc_worker)", len(runs))
	}
	verdicts, err := facts.VerdictsForDecision(ctx, tx, org, decisionID)
	if err != nil {
		t.Fatalf("VerdictsForDecision mixed writers: %v", err)
	}
	if len(verdicts) != 2 {
		t.Fatalf("verdicts = %d, want 2 (mc_app + mc_worker)", len(verdicts))
	}

	// A forged signer-written verdict is still refused by the loader.
	if _, err := storetest.AppendForged(ctx, db.Pool(t), org, facts.WriterSigner,
		verdictDraft(decisionID, engine.Verdict{
			Check: "bad-check", Decision: decisionID, Kind: engine.VerdictPass, At: 100, Run: "run-bad",
		})); err != nil {
		t.Fatal(err)
	}
	tx2, err := db.PoolAs(t, store.RoleSigner).BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx2.Rollback(context.Background())
	if _, err := facts.VerdictsForDecision(ctx, tx2, org, decisionID); !errors.Is(err, facts.ErrInvalid) || !strings.Contains(err.Error(), "unexpected writer") {
		t.Errorf("VerdictsForDecision with signer writer = %v, want ErrInvalid unexpected writer", err)
	}
}
