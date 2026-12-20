package facts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_49_1_SnapshotInitiatorsCompleteRoundTrip(t *testing.T) {
	db := pgtest.NewDB(t)
	appPool := db.PoolAs(t, store.RoleApp)
	signerPool := db.PoolAs(t, store.RoleSigner)

	sTrue := testSnapshot()
	sTrue.InitiatorsComplete = true
	appendApp(t, appPool, snapshotDraft(sTrue))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	read := func(t *testing.T, fn func(tx pgx.Tx) error) {
		t.Helper()
		tx, err := signerPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		if err := fn(tx); err != nil {
			t.Fatal(err)
		}
	}

	var trueSeq int64
	read(t, func(tx pgx.Tx) error {
		snap, seq, err := facts.LatestSnapshotWithSeq(ctx, tx, org, repo, 1)
		if err != nil {
			return err
		}
		if !snap.InitiatorsComplete {
			t.Errorf("latest snapshot InitiatorsComplete = false, want true")
		}
		trueSeq = seq
		at, err := facts.SnapshotAtSeq(ctx, tx, org, repo, 1, trueSeq)
		if err != nil {
			return err
		}
		if !at.InitiatorsComplete {
			t.Errorf("SnapshotAtSeq true InitiatorsComplete = false, want true")
		}
		return nil
	})

	sFalse := sTrue
	sFalse.InitiatorsComplete = false
	appendApp(t, appPool, snapshotDraft(sFalse))
	var falseSeq int64
	read(t, func(tx pgx.Tx) error {
		snap, seq, err := facts.LatestSnapshotWithSeq(ctx, tx, org, repo, 1)
		if err != nil {
			return err
		}
		if snap.InitiatorsComplete {
			t.Errorf("latest snapshot InitiatorsComplete = true, want false")
		}
		falseSeq = seq
		atFalse, err := facts.SnapshotAtSeq(ctx, tx, org, repo, 1, falseSeq)
		if err != nil {
			return err
		}
		if atFalse.InitiatorsComplete {
			t.Errorf("SnapshotAtSeq false InitiatorsComplete = true, want false")
		}
		atTrue, err := facts.SnapshotAtSeq(ctx, tx, org, repo, 1, trueSeq)
		if err != nil {
			return err
		}
		if !atTrue.InitiatorsComplete {
			t.Errorf("SnapshotAtSeq old true row lost InitiatorsComplete")
		}
		return nil
	})
	if trueSeq == falseSeq {
		t.Errorf("snapshot seqs equal: %d", trueSeq)
	}
}

func snapshotPayloadMap(t *testing.T, snap facts.PRSnapshot) map[string]any {
	t.Helper()
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

func TestS_49_1_SnapshotStrictBooleanDecode(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"missing initiators_complete", func(m map[string]any) {
			delete(m, "initiators_complete")
		}},
		{"null initiators_complete", func(m map[string]any) {
			m["initiators_complete"] = nil
		}},
		{"string initiators_complete", func(m map[string]any) {
			m["initiators_complete"] = "true"
		}},
		{"number initiators_complete", func(m map[string]any) {
			m["initiators_complete"] = 1
		}},
		{"null complete", func(m map[string]any) {
			m["complete"] = nil
		}},
		{"string complete", func(m map[string]any) {
			m["complete"] = "true"
		}},
		{"extra field", func(m map[string]any) {
			m["extra"] = true
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := pgtest.NewDB(t)
			appPool := db.PoolAs(t, store.RoleApp)
			signerPool := db.PoolAs(t, store.RoleSigner)
			payload := snapshotPayloadMap(t, testSnapshot())
			tc.mutate(payload)
			appendApp(t, appPool, events.Draft{
				Type:    facts.TypePRSnapshot,
				Actor:   "ingest",
				Subject: fmt.Sprintf("%s#%d", repo, 1),
				Payload: payload,
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			tx, err := signerPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := facts.LatestSnapshot(ctx, tx, org, repo, 1); err == nil {
				t.Fatalf("LatestSnapshot accepted %s", tc.name)
			}
		})
	}
}
