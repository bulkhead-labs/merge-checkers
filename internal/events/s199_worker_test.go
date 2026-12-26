package events_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
)

// knownEventTypes lists every event type the repo defines or documents,
// including the future key.recovery_* events from #198. The trigger must
// answer every known type for every writer without a migration per new type.
var knownEventTypes = []string{
	"policy.version",
	"pr.snapshot",
	"pr.input",
	"decision.opened",
	"run.recorded",
	"verdict.recorded",
	"decision.recorded",
	"release.requested",
	"release.recorded",
	"signer.settled",
	"signer.fact",
	"api_token.issued",
	"api_token.revoked",
	"proposal.created",
	"proposal.approved",
	"proposal.applied",
	"proposal.superseded",
	"gate.rp_configured",
	"person.added",
	"person.github_linked",
	"credential.enrolled",
	"credential.revoked",
	"credential.asserted",
	"credential.counter_regression",
	"session.started",
	"session.ended",
	"fixture.added",
	"key.recovery_started",
	"key.recovery_approved",
	"key.recovery_completed",
}

// TestS_199_9_EventTypeWriterMatrix checks every known event type against
// every writer: mc_worker may append only run.recorded and verdict.recorded,
// mc_signer only signer.*, mc_app everything except signer.*, and anyone else
// (including the owner) nothing.
func TestS_199_9_EventTypeWriterMatrix(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	type writerCase struct {
		name    string
		pool    *pgxpool.Pool
		allowed func(typ string) bool
		// deniedCode is the SQLSTATE for a refused append; 42501 means the role
		// lacks table privileges rather than reaching the trigger.
		deniedCode string
	}
	app := db.PoolAs(t, "mc_app")
	worker := db.PoolAs(t, "mc_worker")
	signer := db.PoolAs(t, "mc_signer")
	owner := db.PoolAs(t, "mc_owner")
	admin := db.Pool(t)
	mirror := db.PoolAs(t, "mc_mirror")

	writers := []writerCase{
		{
			name: "mc_app",
			pool: app,
			allowed: func(typ string) bool {
				return !strings.HasPrefix(typ, "signer.")
			},
			deniedCode: "23514",
		},
		{
			name: "mc_worker",
			pool: worker,
			allowed: func(typ string) bool {
				return typ == "run.recorded" || typ == "verdict.recorded"
			},
			deniedCode: "23514",
		},
		{
			name: "mc_signer",
			pool: signer,
			allowed: func(typ string) bool {
				return strings.HasPrefix(typ, "signer.")
			},
			deniedCode: "23514",
		},
		{
			name:       "mc_owner",
			pool:       owner,
			allowed:    func(string) bool { return false },
			deniedCode: "23514",
		},
		{
			name:       "superuser",
			pool:       admin,
			allowed:    func(string) bool { return false },
			deniedCode: "23514",
		},
		{
			name:       "mc_mirror",
			pool:       mirror,
			allowed:    func(string) bool { return false },
			deniedCode: "42501",
		},
	}

	for _, w := range writers {
		t.Run(w.name, func(t *testing.T) {
			for _, typ := range knownEventTypes {
				allowed := w.allowed(typ)
				expected := "refused"
				if allowed {
					expected = "allowed"
				}
				t.Run(typ+"_"+expected, func(t *testing.T) {
					org := "org_" + w.name + "_" + strings.NewReplacer(".", "_").Replace(typ)
					tx, err := w.pool.Begin(ctx)
					if err != nil {
						t.Fatalf("begin: %v", err)
					}
					defer tx.Rollback(context.Background())
					_, err = events.NewLog().Append(ctx, tx, org, events.Draft{
						Type:    typ,
						Actor:   "tester",
						Subject: "s",
						Payload: map[string]any{},
					})
					if allowed {
						if err != nil {
							t.Fatalf("%s append %s refused: %v", w.name, typ, err)
						}
						if err := tx.Commit(ctx); err != nil {
							t.Fatalf("commit: %v", err)
						}
						return
					}
					if err == nil {
						t.Fatalf("%s append %s succeeded, want refused", w.name, typ)
					}
					var pgErr *pgconn.PgError
					if !errors.As(err, &pgErr) || pgErr.Code != w.deniedCode {
						t.Fatalf("%s append %s error = %v, want SQLSTATE %s", w.name, typ, err, w.deniedCode)
					}
					if w.deniedCode == "23514" && pgErr.Message == "" {
						t.Errorf("%s append %s refusal has empty message", w.name, typ)
					}
				})
			}
		})
	}
}

// TestS_199_9_TriggerRefusesEmptySignerSuffix covers the edge that signer.*
// requires a non-empty suffix and that writer spoofing is still refused.
func TestS_199_9_TriggerRefusesEmptySignerSuffix(t *testing.T) {
	db := pgtest.NewDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	signer := db.PoolAs(t, "mc_signer")
	app := db.PoolAs(t, "mc_app")
	admin := db.Pool(t)

	makeBody := func(typ, writer string) []byte {
		body, err := events.CanonicalBody(events.Envelope{
			V:       events.Version,
			Org:     "acme",
			Seq:     1,
			At:      fixedTime.Format(events.AtLayout),
			Type:    typ,
			Actor:   "tester",
			Subject: "s",
			Writer:  writer,
			Payload: map[string]any{},
		})
		if err != nil {
			t.Fatalf("CanonicalBody(%s): %v", typ, err)
		}
		return body
	}
	rawInsert := func(pool *pgxpool.Pool, typ, writer string) error {
		body := makeBody(typ, writer)
		var prev [32]byte
		hash := events.Hash(prev, body)
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, `
			INSERT INTO public.events (org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash)
			VALUES ('acme', 1, $1, $2, 'tester', 's', $3, $4, $5, $6)`,
			fixedTime, typ, writer, body, prev[:], hash[:])
		if err != nil {
			return err
		}
		return tx.Commit(ctx)
	}

	// A valid signer type works directly as signer.
	if err := rawInsert(signer, "signer.fact", "mc_signer"); err != nil {
		t.Fatalf("valid signer.event insert: %v", err)
	}
	// A spoofed writer column still fails the session_user check.
	if err := rawInsert(app, "fixture.added", "mc_signer"); err == nil || !strings.Contains(err.Error(), "session_user") {
		t.Fatalf("spoofed writer error = %v, want session_user mismatch", err)
	}
	// An app append cannot use signer.* (checked with a fresh org in case the
	// first insert advanced acme).
	body := makeBody("signer.fact", "mc_app")
	var prev [32]byte
	hash := events.Hash(prev, body)
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO public.events (org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash)
		VALUES ('apporg', 1, $1, 'signer.fact', 'tester', 's', 'mc_app', $2, $3, $4)`,
		fixedTime, body, prev[:], hash[:])
	_ = tx.Rollback(context.Background())
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || !strings.Contains(pgErr.Message, "not allowed for writer") {
		t.Fatalf("mc_app signer.* insert error = %v, want trigger 23514", err)
	}
	// Direct trigger check for a signer row with an empty suffix: build the
	// canonical body from a valid type and rewrite the type without changing
	// the envelope layout, then recompute the hash.
	valid := makeBody("signer.fact", "mc_signer")
	emptyType := []byte(strings.Replace(string(valid), `"type":"signer.fact"`, `"type":"signer."`, 1))
	if string(emptyType) == string(valid) {
		t.Fatal("failed to rewrite signer type")
	}
	h2 := events.Hash(prev, emptyType)
	tx2, err := signer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx2.Exec(ctx, `
		INSERT INTO public.events (org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash)
		VALUES ('empty', 1, $1, 'signer.', 'tester', 's', 'mc_signer', $2, $3, $4)`,
		fixedTime, emptyType, prev[:], h2[:])
	_ = tx2.Rollback(context.Background())
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("signer empty-suffix insert error = %v, want trigger 23514", err)
	}
	_ = admin
}
