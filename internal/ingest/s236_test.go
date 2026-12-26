package ingest_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/ingest"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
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
	id, found, idx, err := readIdentity(ctx, env, "app")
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
	webID, found, idx, err := readIdentity(ctx, env, "web")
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
	webID, found, _, err = readIdentity(ctx, env, "web")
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

	// Rename round trip app -> web -> app: the old app event has the same ID,
	// but the latest event for the ID names web, so ingest must write a fresh
	// app identity and app resolves again while web stops resolving.
	if _, err := env.fake.Fake.RenameRepo("acme", "web", "app"); err != nil {
		t.Fatalf("RenameRepo back to app: %v", err)
	}
	beforeRoundTrip := countRepoIdentified(t, ctx, env)
	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
		t.Fatalf("IngestPR renamed back: %v", err)
	}
	if got := countRepoIdentified(t, ctx, env); got != beforeRoundTrip+1 {
		t.Errorf("repo.identified events after app->web->app ingest = %d, want %d", got, beforeRoundTrip+1)
	}
	appID, found, idx, err := readIdentity(ctx, env, "app")
	if err != nil {
		t.Fatalf("read identity after rename back: %v", err)
	}
	if !found || appID.ID != appRepo.ID || appID.Name != "app" {
		t.Fatalf("identity after rename back = %+v (found %v), want id %d name app", appID, found, appRepo.ID)
	}
	if got, ok := idx.LookupID("app"); !ok || got != appRepo.ID {
		t.Errorf("LookupID(app) = %d,%v; want %d,true after rename back", got, ok, appRepo.ID)
	}
	if _, ok := idx.LookupID("web"); ok {
		t.Error("old repo name web still resolves after rename back to app")
	}
	if name, ok := idx.CurrentName(appRepo.ID); !ok || name != "app" {
		t.Errorf("CurrentName(%d) = %q,%v; want app,true after rename back", appRepo.ID, name, ok)
	}

	// The reconciler must repair the same round trip: rename back to web
	// without ingesting. The latest event for the name web is the old one
	// with the same ID, but the latest event for the ID names app, so the
	// reconciler writes a new web identity before considering the PR current.
	if _, err := env.fake.Fake.RenameRepo("acme", "app", "web"); err != nil {
		t.Fatalf("RenameRepo back to web: %v", err)
	}
	beforeReconcile := countRepoIdentified(t, ctx, env)
	snapsBefore = snapsAfter
	rec, err = ingest.NewReconciler(ingest.ReconcilerOptions{
		Service: env.svc,
		Repos:   []string{"acme/web"},
	})
	if err != nil {
		t.Fatalf("NewReconciler round trip: %v", err)
	}
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("Reconciler.Tick round trip: %v", err)
	}
	if got := countRepoIdentified(t, ctx, env); got != beforeReconcile+1 {
		t.Errorf("reconciler repo.identified events after app->web rename = %d, want %d", got, beforeReconcile+1)
	}
	webID, found, idx, err = readIdentity(ctx, env, "web")
	if err != nil {
		t.Fatalf("read identity after reconciler round trip: %v", err)
	}
	if !found || webID.ID != appRepo.ID || webID.Name != "web" {
		t.Fatalf("reconciler round-trip identity = %+v (found %v), want id %d name web", webID, found, appRepo.ID)
	}
	if _, ok := idx.LookupID("app"); ok {
		t.Error("old repo name app still resolves after reconciler rename to web")
	}
	if got, ok := idx.LookupID("web"); !ok || got != appRepo.ID {
		t.Errorf("LookupID(web) = %d,%v; want %d,true after reconciler rename", got, ok, appRepo.ID)
	}
	if err := env.adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1`, facts.TypePRSnapshot).Scan(&snapsAfter); err != nil {
		t.Fatal(err)
	}
	if snapsAfter != snapsBefore {
		t.Errorf("reconciler round trip appended %d snapshots for unchanged PR facts, want 0", snapsAfter-snapsBefore)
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

// TestS_236_7_ServeLiveLogProjectsRepoIdentities exercises the production
// serve ingest log (flow.LiveLog: flow projections, key projections and the
// pr.input enqueuer) through ingest and LoadRepoIndex, and checks that
// ingest.New refuses a log without a repo.identified projector so this wiring
// cannot silently regress.
func TestS_236_7_ServeLiveLogProjectsRepoIdentities(t *testing.T) {
	env := newEnv(t, envOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	env.appendPolicy(env.basePolicy())
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"feature.txt": "one\n"}, "feature")
	pr := env.createPR("alice", "serve log wiring", "body", "feature", "main")

	producer, err := queue.NewProducer(env.appPool)
	if err != nil {
		t.Fatalf("queue.NewProducer: %v", err)
	}
	liveLog := flow.LiveLog(producer)
	svc, err := ingest.New(ingest.Options{
		Org:    "acme",
		Github: env.ghClient,
		Tokens: ingest.SignerTokenSource{Client: env.signerHTTP},
		Blobs:  env.blobs,
		Pool:   env.appPool,
		Log:    liveLog,
	})
	if err != nil {
		t.Fatalf("ingest.New with serve LiveLog: %v", err)
	}
	if err := svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
		t.Fatalf("IngestPR with serve LiveLog: %v", err)
	}
	appRepo, err := env.fake.Fake.GetRepo("acme", "app")
	if err != nil {
		t.Fatalf("GetRepo: %v", err)
	}
	var projected int
	if err := env.adminPool.QueryRow(ctx, `
		SELECT count(*) FROM public.repo_identities
		WHERE org_id = 'acme' AND repo_id = $1 AND name = 'app'`, appRepo.ID).Scan(&projected); err != nil {
		t.Fatal(err)
	}
	if projected != 1 {
		t.Errorf("repo_identities rows for app id %d = %d, want 1", appRepo.ID, projected)
	}
	tx, err := env.appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	idx, err := facts.LoadRepoIndex(ctx, tx, "acme")
	if err != nil {
		t.Fatalf("LoadRepoIndex with serve LiveLog: %v", err)
	}
	if got, ok := idx.LookupID("app"); !ok || got != appRepo.ID {
		t.Errorf("LookupID(app) = %d,%v; want %d,true", got, ok, appRepo.ID)
	}
	// A log with flow projections but no key projector must be refused at
	// construction rather than writing unprojected repo.identified events.
	if _, err := ingest.New(ingest.Options{
		Org:    "acme",
		Github: env.ghClient,
		Tokens: ingest.SignerTokenSource{Client: env.signerHTTP},
		Blobs:  env.blobs,
		Pool:   env.appPool,
		Log:    events.NewLog(flow.Projectors()...),
	}); err == nil {
		t.Error("ingest.New accepted a log with no repo.identified projector")
	}
}

func countRepoIdentified(t *testing.T, ctx context.Context, env *testEnv) int {
	t.Helper()
	var n int
	if err := env.adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1`, facts.TypeRepoIdentified).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func readIdentity(ctx context.Context, env *testEnv, name string) (facts.RepoIdentified, bool, facts.RepoIndex, error) {
	tx, err := env.appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return facts.RepoIdentified{}, false, facts.RepoIndex{}, err
	}
	defer tx.Rollback(context.Background())
	id, found, err := facts.LatestRepoIdentity(ctx, tx, "acme", name)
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
