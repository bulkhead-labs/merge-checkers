package ingest_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/ingest"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
)

func TestS_236_6_RepoIdentifiedIngestRenameAndReconciler(t *testing.T) {
	env := newEnv(t, envOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	env.appendPolicy(env.basePolicy())
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"feature.txt": "one\n"}, "feature")
	pr := env.createPR("alice", "repo ids", "body", "feature", "main")

	appRepo, err := env.fake.Fake.GetRepo("acme", "app")
	if err != nil {
		t.Fatalf("GetRepo: %v", err)
	}
	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
		t.Fatalf("IngestPR: %v", err)
	}

	// repo.identified comes before the first pr.snapshot and names the current
	// GitHub repo ID and repo name.
	read := func() (facts.RepoIdentified, bool, facts.RepoIndex, error) {
		tx, err := env.appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		id, found, err := facts.LatestRepoIdentity(ctx, tx, "acme", "app")
		if err != nil {
			return facts.RepoIdentified{}, false, facts.RepoIndex{}, err
		}
		idx, err := facts.LoadRepoIndex(ctx, tx, "acme")
		return id, found, idx, err
	}
	id, found, idx, err := read()
	if err != nil {
		t.Fatalf("read repo identity: %v", err)
	}
	if !found || id.ID != appRepo.ID || id.Name != "app" {
		t.Fatalf("repo.identified = %+v (found %v), want id %d name app", id, found, appRepo.ID)
	}
	if got, ok := idx.LookupID("App"); !ok || got != appRepo.ID {
		t.Errorf("LookupID(App) = %d,%v; want %d,true", got, ok, appRepo.ID)
	}
	var identitySeq, snapSeq int64
	if err := env.adminPool.QueryRow(ctx, `
		SELECT
			(SELECT seq FROM public.events WHERE org_id='acme' AND type=$1 AND subject='app' ORDER BY seq LIMIT 1),
			(SELECT seq FROM public.events WHERE org_id='acme' AND type=$2 AND subject='app#1' ORDER BY seq LIMIT 1)`,
		facts.TypeRepoIdentified, facts.TypePRSnapshot).Scan(&identitySeq, &snapSeq); err != nil {
		t.Fatal(err)
	}
	if identitySeq == 0 || snapSeq == 0 || identitySeq >= snapSeq {
		t.Errorf("repo.identified seq %d must precede pr.snapshot seq %d", identitySeq, snapSeq)
	}

	// A second ingest of the same facts appends no duplicate repo.identified.
	env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"feature.txt": "two\n"}, "move")
	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
		t.Fatalf("IngestPR move: %v", err)
	}
	var identCount int
	if err := env.adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1`, facts.TypeRepoIdentified).Scan(&identCount); err != nil {
		t.Fatal(err)
	}
	if identCount != 1 {
		t.Errorf("repo.identified events after same-ID ingest = %d, want 1", identCount)
	}

	// Rename keeps the ID; ingesting through the new name records it and the
	// old name no longer resolves as current.
	renamed, err := env.fake.Fake.RenameRepo("acme", "app", "web")
	if err != nil {
		t.Fatalf("RenameRepo: %v", err)
	}
	if renamed.ID != appRepo.ID || renamed.Name != "web" {
		t.Fatalf("renamed repo = %+v, want same ID %d", renamed, appRepo.ID)
	}
	if err := env.svc.IngestPR(ctx, "acme/web", int64(pr.GetNumber())); err != nil {
		t.Fatalf("IngestPR renamed: %v", err)
	}
	webID, found, idx, err := readWeb(ctx, env)
	if err != nil {
		t.Fatalf("read renamed identity: %v", err)
	}
	if !found || webID.ID != appRepo.ID || webID.Name != "web" {
		t.Fatalf("renamed repo.identified = %+v (found %v), want id %d name web", webID, found, appRepo.ID)
	}
	if got, ok := idx.LookupID("WEB"); !ok || got != appRepo.ID {
		t.Errorf("LookupID(WEB) = %d,%v; want %d,true", got, ok, appRepo.ID)
	}
	if _, ok := idx.LookupID("app"); ok {
		t.Error("old repo name app still resolves after rename")
	}

	// Reconciler writes repo.identified when the stored ID is stale even though
	// the snapshot/input are current.
	bad := facts.RepoIdentified{ID: 999, Name: "web"}
	draft, err := keys.DraftRepoIdentified("ingest", bad)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tryAppendIngest(env, draft)
	if err != nil {
		t.Fatalf("append stale identity: %v", err)
	}
	var snapsBefore int
	if err := env.adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1`, facts.TypePRSnapshot).Scan(&snapsBefore); err != nil {
		t.Fatal(err)
	}
	rec, err := ingest.NewReconciler(ingest.ReconcilerOptions{
		Service: env.svc,
		Repos:   []string{"acme/web"},
	})
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("Reconciler.Tick: %v", err)
	}
	webID, found, _, err = readWeb(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	if !found || webID.ID != appRepo.ID || webID.Name != "web" {
		t.Fatalf("reconciler repo.identified = %+v (found %v), want id %d", webID, found, appRepo.ID)
	}
	var snapsAfter int
	if err := env.adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1`, facts.TypePRSnapshot).Scan(&snapsAfter); err != nil {
		t.Fatal(err)
	}
	if snapsAfter != snapsBefore {
		t.Errorf("reconciler appended %d snapshots for unchanged PR facts, want 0", snapsAfter-snapsBefore)
	}

	// A new repo reusing the old name gets a new ID; ghfake keeps the renamed
	// repo's ID.
	reused, err := env.fake.Fake.CreateRepo("acme", "app", true)
	if err != nil {
		t.Fatalf("CreateRepo reused name: %v", err)
	}
	if reused.ID == appRepo.ID {
		t.Errorf("new repo reusing old name got old ID %d", reused.ID)
	}
	stillWeb, err := env.fake.Fake.GetRepo("acme", "web")
	if err != nil || stillWeb.ID != appRepo.ID {
		t.Errorf("renamed repo after reuse = %+v, %v", stillWeb, err)
	}
}

func readWeb(ctx context.Context, env *testEnv) (facts.RepoIdentified, bool, facts.RepoIndex, error) {
	tx, err := env.appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return facts.RepoIdentified{}, false, facts.RepoIndex{}, err
	}
	defer tx.Rollback(context.Background())
	id, found, err := facts.LatestRepoIdentity(ctx, tx, "acme", "web")
	if err != nil {
		return facts.RepoIdentified{}, false, facts.RepoIndex{}, err
	}
	idx, err := facts.LoadRepoIndex(ctx, tx, "acme")
	return id, found, idx, err
}

func tryAppendIngest(env *testEnv, drafts ...events.Draft) ([]events.Event, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tx, err := env.appPool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	evs, err := keys.NewLog().Append(ctx, tx, "acme", drafts...)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return evs, nil
}
