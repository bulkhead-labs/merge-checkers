package facts_test

import (
	"context"
	"errors"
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
)

func TestS_125_1_LatestPolicyWithSeq(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	appPool := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	read := func(t *testing.T, pool *pgxpool.Pool, fn func(tx pgx.Tx) error) error {
		t.Helper()
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		return fn(tx)
	}

	p := testPolicy()
	pHash := engine.HashPolicy(p)
	if err := read(t, appPool, func(tx pgx.Tx) error {
		if _, _, _, err := facts.LatestPolicyWithSeq(ctx, tx, org); !errors.Is(err, facts.ErrNotFound) {
			t.Errorf("empty LatestPolicyWithSeq = %v, want ErrNotFound", err)
		}
		if _, _, err := facts.LatestPolicy(ctx, tx, org); !errors.Is(err, facts.ErrNotFound) {
			t.Errorf("empty LatestPolicy = %v, want ErrNotFound", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// A snapshot event first makes the policy event seq 2, so the returned
	// seq is the policy.version row's own seq.
	appendApp(t, appPool, snapshotDraft(testSnapshot()), policyDraft(p))
	if err := read(t, appPool, func(tx pgx.Tx) error {
		got, hash, seq, err := facts.LatestPolicyWithSeq(ctx, tx, org)
		if err != nil {
			t.Errorf("LatestPolicyWithSeq: %v", err)
			return nil
		}
		if seq != 2 {
			t.Errorf("seq = %d, want 2", seq)
		}
		if hash != pHash || engine.HashPolicy(got) != pHash {
			t.Errorf("hash = %q, want %q", hash, pHash)
		}
		if len(got.Checks) != 1 || got.Checks[0].ID != "review" {
			t.Errorf("policy = %+v", got)
		}
		legacy, legacyHash, err := facts.LatestPolicy(ctx, tx, org)
		if err != nil {
			t.Errorf("LatestPolicy: %v", err)
		} else if legacyHash != pHash || engine.HashPolicy(legacy) != pHash {
			t.Errorf("LatestPolicy hash = %q, want %q", legacyHash, pHash)
		}
		if _, _, _, err := facts.LatestPolicyWithSeq(ctx, tx, "other"); !errors.Is(err, facts.ErrNotFound) {
			t.Errorf("other org LatestPolicyWithSeq = %v, want ErrNotFound", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// A policy payload whose hash does not match the subject fails closed as
	// ErrInvalid rather than returning an unverified policy.
	db2 := pgtest.NewDB(t)
	app2 := db2.PoolAs(t, store.RoleApp)
	appendApp(t, app2, events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   "ingest",
		Subject: strings.Repeat("a", 64),
		Payload: facts.PolicyVersion{Policy: p},
	})
	if err := read(t, app2, func(tx pgx.Tx) error {
		if _, _, _, err := facts.LatestPolicyWithSeq(ctx, tx, org); !errors.Is(err, facts.ErrInvalid) {
			t.Errorf("hash mismatch LatestPolicyWithSeq = %v, want ErrInvalid", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// A tampered stored row fails hash verification as ErrInvalid.
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	var body []byte
	if err := admin.QueryRow(ctx, `SELECT body FROM public.events WHERE org_id=$1 AND type='policy.version' ORDER BY seq DESC LIMIT 1`, org).Scan(&body); err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), body...)
	tampered[0] = ' '
	if _, err := admin.Exec(ctx, `UPDATE public.events SET body=$1 WHERE org_id=$2 AND type='policy.version'`, tampered, org); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if err := read(t, appPool, func(tx pgx.Tx) error {
		_, _, _, err := facts.LatestPolicyWithSeq(ctx, tx, org)
		if !errors.Is(err, facts.ErrInvalid) {
			t.Errorf("tampered LatestPolicyWithSeq = %v, want ErrInvalid", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
