package events_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
)

func TestS_10_4_VerifyDetectsTamper(t *testing.T) {
	const acme = "acme"
	fiveDrafts := func() []events.Draft {
		drafts := make([]events.Draft, 5)
		for i := range drafts {
			drafts[i] = draftFixture(i + 1)
		}
		return drafts
	}
	canonicalBody := func(t *testing.T, org string, seq int64, payload map[string]any) []byte {
		t.Helper()
		body, err := events.CanonicalBody(events.Envelope{
			V:       events.Version,
			Org:     org,
			Seq:     seq,
			At:      fixedTime.Format(events.AtLayout),
			Type:    "fixture.added",
			Actor:   "tester",
			Subject: "s",
			Writer:  roleApp,
			Payload: payload,
		})
		if err != nil {
			t.Fatalf("CanonicalBody: %v", err)
		}
		return body
	}

	cases := []struct {
		name       string
		wantFirst  int64
		wantReason string
		tamper     func(t *testing.T, ctx context.Context, admin *pgxpool.Pool)
	}{
		{
			name: "body byte flipped", wantFirst: 3, wantReason: events.ReasonHashMismatch,
			tamper: func(t *testing.T, ctx context.Context, admin *pgxpool.Pool) {
				row := getStored(t, ctx, admin, acme, 3)
				body := append([]byte(nil), row.Body...)
				body[len(body)-1] ^= 1
				if _, err := admin.Exec(ctx, `UPDATE public.events SET body = $1 WHERE org_id = $2 AND seq = $3`, body, acme, 3); err != nil {
					t.Fatalf("tamper: %v", err)
				}
			},
		},
		{
			name: "row rewritten with recomputed hash", wantFirst: 4, wantReason: events.ReasonPrevHashMismatch,
			tamper: func(t *testing.T, ctx context.Context, admin *pgxpool.Pool) {
				row := getStored(t, ctx, admin, acme, 3)
				body := canonicalBody(t, acme, 3, map[string]any{"i": 3, "tampered": true})
				var prev [32]byte
				copy(prev[:], row.PrevHash)
				hash := events.Hash(prev, body)
				if _, err := admin.Exec(ctx, `UPDATE public.events SET body = $1, hash = $2 WHERE org_id = $3 AND seq = $4`, body, hash[:], acme, 3); err != nil {
					t.Fatalf("tamper: %v", err)
				}
			},
		},
		{
			name: "tail row rewritten with recomputed hash", wantFirst: 5, wantReason: events.ReasonHeadMismatch,
			tamper: func(t *testing.T, ctx context.Context, admin *pgxpool.Pool) {
				row := getStored(t, ctx, admin, acme, 5)
				body := canonicalBody(t, acme, 5, map[string]any{"i": 5, "tampered": true})
				var prev [32]byte
				copy(prev[:], row.PrevHash)
				hash := events.Hash(prev, body)
				if _, err := admin.Exec(ctx, `UPDATE public.events SET body = $1, hash = $2 WHERE org_id = $3 AND seq = $4`, body, hash[:], acme, 5); err != nil {
					t.Fatalf("tamper: %v", err)
				}
			},
		},
		{
			name: "column changed", wantFirst: 3, wantReason: events.ReasonColumnMismatch,
			tamper: func(t *testing.T, ctx context.Context, admin *pgxpool.Pool) {
				if _, err := admin.Exec(ctx, `UPDATE public.events SET actor = 'mallory' WHERE org_id = $1 AND seq = 3`, acme); err != nil {
					t.Fatalf("tamper: %v", err)
				}
			},
		},
		{
			name: "non-canonical body with chain recomputed", wantFirst: 3, wantReason: events.ReasonNotCanonical,
			tamper: func(t *testing.T, ctx context.Context, admin *pgxpool.Pool) {
				row := getStored(t, ctx, admin, acme, 3)
				body := append([]byte{row.Body[0], ' '}, row.Body[1:]...)
				var prev [32]byte
				copy(prev[:], row.PrevHash)
				hash := events.Hash(prev, body)
				if _, err := admin.Exec(ctx, `UPDATE public.events SET body = $1, hash = $2 WHERE org_id = $3 AND seq = $4`, body, hash[:], acme, 3); err != nil {
					t.Fatalf("tamper: %v", err)
				}
			},
		},
		{
			name: "middle row deleted", wantFirst: 3, wantReason: events.ReasonSeqGap,
			tamper: func(t *testing.T, ctx context.Context, admin *pgxpool.Pool) {
				if _, err := admin.Exec(ctx, `DELETE FROM public.events WHERE org_id = $1 AND seq = 3`, acme); err != nil {
					t.Fatalf("tamper: %v", err)
				}
			},
		},
		{
			name: "tail truncated chain valid", wantFirst: 5, wantReason: events.ReasonTailTruncated,
			tamper: func(t *testing.T, ctx context.Context, admin *pgxpool.Pool) {
				if _, err := admin.Exec(ctx, `DELETE FROM public.events WHERE org_id = $1 AND seq = 5`, acme); err != nil {
					t.Fatalf("tamper: %v", err)
				}
			},
		},
		{
			name: "head deleted", wantFirst: 0, wantReason: events.ReasonHeadMissing,
			tamper: func(t *testing.T, ctx context.Context, admin *pgxpool.Pool) {
				if _, err := admin.Exec(ctx, `DELETE FROM public.event_heads WHERE org_id = $1`, acme); err != nil {
					t.Fatalf("tamper: %v", err)
				}
			},
		},
		{
			name: "cross-org splice", wantFirst: 3, wantReason: events.ReasonColumnMismatch,
			tamper: func(t *testing.T, ctx context.Context, admin *pgxpool.Pool) {
				other := getStored(t, ctx, admin, "other", 3)
				row := getStored(t, ctx, admin, acme, 3)
				var prev [32]byte
				copy(prev[:], row.PrevHash)
				hash := events.Hash(prev, other.Body)
				if _, err := admin.Exec(ctx, `UPDATE public.events SET body = $1, hash = $2 WHERE org_id = $3 AND seq = 3`, other.Body, hash[:], acme); err != nil {
					t.Fatalf("tamper: %v", err)
				}
			},
		},
		{
			name: "two rows swapped", wantFirst: 3, wantReason: events.ReasonHashMismatch,
			tamper: func(t *testing.T, ctx context.Context, admin *pgxpool.Pool) {
				r3 := getStored(t, ctx, admin, acme, 3)
				r4 := getStored(t, ctx, admin, acme, 4)
				tx, err := admin.Begin(ctx)
				if err != nil {
					t.Fatalf("begin tamper tx: %v", err)
				}
				defer tx.Rollback(context.Background())
				if _, err := tx.Exec(ctx, `UPDATE public.events SET body = $1, hash = $2 WHERE org_id = $3 AND seq = 3`, r4.Body, r4.Hash, acme); err != nil {
					t.Fatalf("tamper row 3: %v", err)
				}
				if _, err := tx.Exec(ctx, `UPDATE public.events SET body = $1, hash = $2 WHERE org_id = $3 AND seq = 4`, r3.Body, r3.Hash, acme); err != nil {
					t.Fatalf("tamper row 4: %v", err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatalf("commit tamper: %v", err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := pgtest.NewDB(t)
			admin := db.Pool(t)
			app := db.PoolAs(t, roleApp)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			appendDrafts(t, ctx, app, newLog(), acme, fiveDrafts()...)
			appendDrafts(t, ctx, app, newLog(), "other", fiveDrafts()...)
			disableTriggers(t, ctx, admin)
			tc.tamper(t, ctx, admin)

			reports, err := events.Verify(ctx, app, acme)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if len(reports) != 1 {
				t.Fatalf("Verify returned %d reports, want 1", len(reports))
			}
			rep := reports[0]
			if rep.OK() {
				t.Fatalf("Verify passed tampered log; report = %+v", rep)
			}
			if rep.FirstBad != tc.wantFirst || rep.Reason != tc.wantReason {
				t.Errorf("Verify report = first_bad=%d reason=%s, want first_bad=%d reason=%s",
					rep.FirstBad, rep.Reason, tc.wantFirst, tc.wantReason)
			}
		})
	}
}
