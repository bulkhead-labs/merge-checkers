package events_test

import (
	"bytes"
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
)

func TestS_10_3_ReplayMatchesProjections(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, roleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	createFixtureProjection(t, ctx, db)

	log := newLog(fixtureProjector{})
	appendDrafts(t, ctx, app, log, "acme",
		events.Draft{Type: "fixture.added", Actor: "tester", Subject: "s1", Payload: map[string]any{"i": 1}},
		events.Draft{Type: "fixture.added", Actor: "tester", Subject: "s1", Payload: map[string]any{"i": 2}},
		events.Draft{Type: "fixture.added", Actor: "tester", Subject: "s2", Payload: map[string]any{"i": 3}},
		events.Draft{Type: "other.event", Actor: "tester", Subject: "ignored", Payload: map[string]any{}},
	)
	before := snapshotFixture(t, ctx, app)
	if len(before) != 2 {
		t.Fatalf("fixture rows = %+v, want 2", before)
	}
	headSeq, headHash, _ := headRow(t, ctx, admin, "acme")

	if _, err := app.Exec(ctx, `DELETE FROM public.fixture_projection`); err != nil {
		t.Fatalf("clear fixture: %v", err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin replay tx: %v", err)
	}
	if err := events.Replay(ctx, tx, "acme", fixtureProjector{}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("Replay: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit replay: %v", err)
	}
	after := snapshotFixture(t, ctx, app)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("replayed projection = %+v, want %+v", after, before)
	}
	if n := eventCount(t, ctx, admin, "acme"); n != 4 {
		t.Errorf("event count after replay = %d, want 4", n)
	}
	if seq, hash, ok := headRow(t, ctx, admin, "acme"); !ok || seq != headSeq || !bytes.Equal(hash, headHash) {
		t.Errorf("head changed by replay: seq=%d ok=%v", seq, ok)
	}

	// A tampered log fails replay and the caller's rollback leaves the
	// projection empty, including any rows applied before the bad row.
	disableTriggers(t, ctx, admin)
	row := getStored(t, ctx, admin, "acme", 2)
	tampered := append([]byte(nil), row.Body...)
	tampered[len(tampered)-1] ^= 1
	if _, err := admin.Exec(ctx, `UPDATE public.events SET body = $1 WHERE org_id = $2 AND seq = $3`, tampered, "acme", 2); err != nil {
		t.Fatalf("tamper event: %v", err)
	}
	if _, err := app.Exec(ctx, `DELETE FROM public.fixture_projection`); err != nil {
		t.Fatalf("clear fixture: %v", err)
	}
	tx2, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin replay tx: %v", err)
	}
	err = events.Replay(ctx, tx2, "acme", fixtureProjector{})
	if err == nil {
		_ = tx2.Rollback(ctx)
		t.Fatal("Replay accepted a tampered log")
	}
	if rbErr := tx2.Rollback(ctx); rbErr != nil {
		t.Fatalf("rollback replay tx: %v", rbErr)
	}
	if rows := snapshotFixture(t, ctx, app); len(rows) != 0 {
		t.Errorf("fixture rows after failed replay rollback = %+v, want empty", rows)
	}
}

func TestS_10_3_ProjectionSameTransaction(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, roleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	createFixtureProjection(t, ctx, db)

	appendDrafts(t, ctx, app, newLog(fixtureProjector{}), "acme", draftFixture(1))
	before := snapshotFixture(t, ctx, app)
	headSeq, headHash, _ := headRow(t, ctx, admin, "acme")

	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	_, err = newLog(failingProjector{}).Append(ctx, tx, "acme", draftFixture(2))
	if err == nil {
		_ = tx.Rollback(ctx)
		t.Fatal("Append succeeded despite projector error")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if n := eventCount(t, ctx, admin, "acme"); n != 1 {
		t.Errorf("event count = %d, want 1", n)
	}
	if seq, hash, ok := headRow(t, ctx, admin, "acme"); !ok || seq != headSeq || !bytes.Equal(hash, headHash) {
		t.Errorf("head changed after projector error: seq=%d ok=%v", seq, ok)
	}
	if after := snapshotFixture(t, ctx, app); !reflect.DeepEqual(before, after) {
		t.Errorf("projection changed after projector error: %+v, want %+v", after, before)
	}
}

func TestS_10_3_SignerAppendsButCannotProject(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	signer := db.PoolAs(t, roleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	createFixtureProjection(t, ctx, db)

	tx, err := signer.Begin(ctx)
	if err != nil {
		t.Fatalf("begin signer tx: %v", err)
	}
	evs, err := newLog().Append(ctx, tx, "acme", events.Draft{
		Type:    "signer.fact",
		Actor:   "signer",
		Subject: "s",
		Payload: map[string]any{"kind": "settled"},
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("signer append without projector: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit signer append: %v", err)
	}
	if len(evs) != 1 || evs[0].Writer != roleSigner {
		t.Fatalf("signer event = %+v, want writer %s", evs, roleSigner)
	}

	tx2, err := signer.Begin(ctx)
	if err != nil {
		t.Fatalf("begin signer tx: %v", err)
	}
	_, err = newLog(fixtureProjector{}).Append(ctx, tx2, "acme", draftFixture(2))
	if err == nil {
		_ = tx2.Rollback(ctx)
		t.Fatal("signer Append with a table projector succeeded")
	}
	if rbErr := tx2.Rollback(ctx); rbErr != nil {
		t.Fatalf("rollback signer projector tx: %v", rbErr)
	}
	if n := eventCount(t, ctx, admin, "acme"); n != 1 {
		t.Errorf("event count = %d, want 1 (projector failure must roll back event)", n)
	}
	if seq, _, ok := headRow(t, ctx, admin, "acme"); !ok || seq != 1 {
		t.Errorf("head seq = %d ok=%v, want 1", seq, ok)
	}
	var count int
	if err := signer.QueryRow(ctx, `SELECT count(*) FROM public.fixture_projection`).Scan(&count); err != nil {
		t.Fatalf("count fixture as signer: %v", err)
	}
	if count != 0 {
		t.Errorf("fixture rows = %d, want 0", count)
	}

	for _, stmt := range []string{
		`INSERT INTO public.fixture_projection (org_id, subject, n, last_seq) VALUES ('acme', 's', 1, 1)`,
		`UPDATE public.fixture_projection SET n = n`,
		`DELETE FROM public.fixture_projection`,
	} {
		_, err := signer.Exec(ctx, stmt)
		expectPgCode(t, err, "42501")
	}
}

func TestS_10_3_SignerFactsView(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, roleApp)
	signer := db.PoolAs(t, roleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	createFixtureProjection(t, ctx, db)

	appendDrafts(t, ctx, app, newLog(fixtureProjector{}), "acme",
		events.Draft{Type: "fixture.added", Actor: "app", Subject: "a1", Payload: map[string]any{}})
	appendDrafts(t, ctx, signer, newLog(), "acme",
		events.Draft{Type: "signer.fact", Actor: "signer", Subject: "sf", Payload: map[string]any{"kind": "settled", "n": 7}})
	appendDrafts(t, ctx, app, newLog(fixtureProjector{}), "acme",
		events.Draft{Type: "fixture.added", Actor: "app", Subject: "a2", Payload: map[string]any{}})

	var relopts []string
	if err := admin.QueryRow(ctx,
		`SELECT reloptions FROM pg_catalog.pg_class WHERE oid = 'public.signer_facts'::regclass`,
	).Scan(&relopts); err != nil {
		t.Fatalf("read signer_facts reloptions: %v", err)
	}
	optSet := map[string]bool{}
	for _, o := range relopts {
		optSet[o] = true
	}
	for _, want := range []string{"security_invoker=true", "security_barrier=true"} {
		if !optSet[want] {
			t.Errorf("signer_facts reloptions = %v, missing %s", relopts, want)
		}
	}

	var org, typ, subject, kind string
	var seq, n int64
	if err := app.QueryRow(ctx, `
		SELECT org_id, seq, type, subject, payload->>'kind', (payload->>'n')::bigint
		FROM public.signer_facts`).Scan(&org, &seq, &typ, &subject, &kind, &n); err != nil {
		t.Fatalf("read signer_facts as app: %v", err)
	}
	if org != "acme" || seq != 2 || typ != "signer.fact" || subject != "sf" || kind != "settled" || n != 7 {
		t.Errorf("signer_facts row = org=%q seq=%d type=%q subject=%q kind=%q n=%d", org, seq, typ, subject, kind, n)
	}
	var count int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM public.signer_facts`).Scan(&count); err != nil {
		t.Fatalf("count signer_facts as app: %v", err)
	}
	if count != 1 {
		t.Errorf("app sees %d signer facts, want 1", count)
	}
	if err := app.QueryRow(ctx, `SELECT count(*) FROM public.signer_facts WHERE type <> 'signer.fact'`).Scan(&count); err != nil {
		t.Fatalf("count app events in signer_facts: %v", err)
	}
	if count != 0 {
		t.Errorf("signer_facts exposes %d app events, want 0", count)
	}
	if err := signer.QueryRow(ctx, `SELECT count(*) FROM public.signer_facts`).Scan(&count); err != nil {
		t.Fatalf("count signer_facts as signer: %v", err)
	}
	if count != 1 {
		t.Errorf("signer sees %d signer facts, want 1", count)
	}

	mutations := []string{
		`INSERT INTO public.signer_facts (org_id, seq, at, type, subject, payload, body) VALUES ('acme', 99, now(), 'x.y', 's', '{}'::jsonb, '{}'::bytea)`,
		`UPDATE public.signer_facts SET subject = 'x'`,
		`DELETE FROM public.signer_facts`,
	}
	for name, pool := range map[string]*pgxpool.Pool{
		roleApp:    app,
		roleSigner: signer,
	} {
		for _, stmt := range mutations {
			t.Run(name+"/"+stmt[:6], func(t *testing.T) {
				_, err := pool.Exec(ctx, stmt)
				if err == nil {
					t.Errorf("%s mutated signer_facts with %q", name, stmt)
				}
			})
		}
	}

	before := snapshotFixture(t, ctx, app)
	if _, err := app.Exec(ctx, `DELETE FROM public.fixture_projection`); err != nil {
		t.Fatalf("clear fixture: %v", err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin replay tx: %v", err)
	}
	if err := events.Replay(ctx, tx, "acme", fixtureProjector{}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("Replay with signer events: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit replay: %v", err)
	}
	after := snapshotFixture(t, ctx, app)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("replayed projection after signer events = %+v, want %+v", after, before)
	}
}
