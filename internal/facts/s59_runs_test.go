package facts_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func runDraft(decisionID, check, inputHash string, seq int) events.Draft {
	runID := facts.RunID(decisionID, check, inputHash)
	return events.Draft{
		Type:    facts.TypeRunRecorded,
		Actor:   "worker",
		Subject: decisionID,
		Payload: facts.RunRecorded{
			Run: runID, Decision: decisionID, Check: check, InputHash: inputHash,
			Attempts: 1, Outcome: engine.VerdictDeny, Error: "",
			Provider: "test-provider", Model: "test-model",
			Output: strings.Repeat("a", 64), CostMicros: 12, TokensIn: 3, TokensOut: 4, LatencyMS: 56,
		},
	}
}

func TestS_59_1_RunsForDecisionVerifiedOrder(t *testing.T) {
	db := pgtest.NewDB(t)
	appPool := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	decisionID := strings.Repeat("d", 64)
	inputHash := strings.Repeat("e", 64)
	appendApp(t, appPool,
		runDraft(decisionID, "z-check", inputHash, 1),
		runDraft(decisionID, "a-check", inputHash, 2),
	)
	tx, err := appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	runs, err := facts.RunsForDecision(ctx, tx, org, decisionID)
	if err != nil {
		t.Fatalf("RunsForDecision: %v", err)
	}
	if len(runs) != 2 {
		t.Fatalf("runs = %+v, want 2", runs)
	}
	if runs[0].Check != "z-check" || runs[1].Check != "a-check" {
		t.Errorf("runs order = %s, %s", runs[0].Check, runs[1].Check)
	}
	if runs[0].Seq <= 0 || runs[1].Seq <= runs[0].Seq {
		t.Errorf("run seqs = %d, %d; want ascending positive", runs[0].Seq, runs[1].Seq)
	}
	if runs[0].Run != facts.RunID(decisionID, "z-check", inputHash) ||
		runs[0].Decision != decisionID || runs[0].InputHash != inputHash ||
		runs[0].Attempts != 1 || runs[0].Outcome != engine.VerdictDeny ||
		runs[0].Provider != "test-provider" || runs[0].Model != "test-model" ||
		runs[0].Output != strings.Repeat("a", 64) || runs[0].CostMicros != 12 ||
		runs[0].TokensIn != 3 || runs[0].TokensOut != 4 || runs[0].LatencyMS != 56 {
		t.Errorf("run[0] = %+v", runs[0])
	}

	other, err := facts.RunsForDecision(ctx, tx, org, strings.Repeat("f", 64))
	if err != nil || len(other) != 0 {
		t.Errorf("no-runs decision = %+v, %v; want empty nil", other, err)
	}
}

func TestS_59_1_RunsForDecisionFailsClosed(t *testing.T) {
	cases := []struct {
		name   string
		draft  func(decisionID, inputHash string) []events.Draft
		tamper func(t *testing.T, db *pgtest.DB, decisionID string)
	}{
		{
			name: "payload decision does not match subject",
			draft: func(decisionID, inputHash string) []events.Draft {
				other := strings.Repeat("c", 64)
				return []events.Draft{{
					Type: facts.TypeRunRecorded, Actor: "worker", Subject: decisionID,
					Payload: facts.RunRecorded{
						Run: facts.RunID(other, "ci-workflow-edits", inputHash), Decision: other,
						Check: "ci-workflow-edits", InputHash: inputHash, Attempts: 1,
						Outcome: engine.VerdictDeny, Output: strings.Repeat("a", 64),
					},
				}}
			},
		},
		{
			name: "malformed payload",
			draft: func(decisionID, inputHash string) []events.Draft {
				runID := facts.RunID(decisionID, "ci-workflow-edits", inputHash)
				return []events.Draft{{
					Type: facts.TypeRunRecorded, Actor: "worker", Subject: decisionID,
					Payload: facts.RunRecorded{
						Run: runID, Decision: decisionID, Check: "ci-workflow-edits",
						InputHash: inputHash, Attempts: 1, Outcome: engine.VerdictDeny,
						Output: "not-a-digest",
					},
				}}
			},
		},
		{
			name: "tampered event body",
			draft: func(decisionID, inputHash string) []events.Draft {
				return []events.Draft{runDraft(decisionID, "ci-workflow-edits", inputHash, 1)}
			},
			tamper: func(t *testing.T, db *pgtest.DB, decisionID string) {
				t.Helper()
				admin := db.Pool(t)
				if _, err := admin.Exec(context.Background(),
					`ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
					t.Fatal(err)
				}
				if _, err := admin.Exec(context.Background(),
					`UPDATE public.events SET body = $1 WHERE org_id = $2 AND type = $3 AND subject = $4`,
					[]byte(`{}`), org, facts.TypeRunRecorded, decisionID); err != nil {
					t.Fatal(err)
				}
				if _, err := admin.Exec(context.Background(),
					`ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "wrong writer",
			draft: func(decisionID, inputHash string) []events.Draft {
				d := runDraft(decisionID, "ci-workflow-edits", inputHash, 1)
				d.Actor = "signer"
				return []events.Draft{d}
			},
			tamper: func(t *testing.T, db *pgtest.DB, decisionID string) {
				t.Helper()
				// Events appended through the app pool carry mc_app; rewrite the
				// writer column directly to simulate a non-app writer.
				admin := db.Pool(t)
				if _, err := admin.Exec(context.Background(), `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
					t.Fatal(err)
				}
				if _, err := admin.Exec(context.Background(),
					`UPDATE public.events SET writer = 'mc_signer' WHERE org_id = $1 AND type = $2 AND subject = $3`,
					org, facts.TypeRunRecorded, decisionID); err != nil {
					t.Fatal(err)
				}
				if _, err := admin.Exec(context.Background(), `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := pgtest.NewDB(t)
			appPool := db.PoolAs(t, store.RoleApp)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			decisionID := fmt.Sprintf("%064x", i+1)
			inputHash := strings.Repeat("e", 64)
			appendApp(t, appPool, tc.draft(decisionID, inputHash)...)
			if tc.tamper != nil {
				tc.tamper(t, db, decisionID)
			}
			tx, err := appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := facts.RunsForDecision(ctx, tx, org, decisionID); !errors.Is(err, facts.ErrInvalid) {
				t.Errorf("RunsForDecision = %v, want ErrInvalid", err)
			}
		})
	}
}
