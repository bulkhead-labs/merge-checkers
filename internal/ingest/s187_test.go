package ingest_test

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/ingest"
)

func TestS1879_OpenPRReingestedAndRetargetAtSameSHANoticed(t *testing.T) {
	env := newEnv(t, envOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	env.appendPolicy(env.basePolicy())
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	head := env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"docs/a.md": "a\n"}, "feature")
	// dev and dev2 point at the same base commit as main.
	for _, b := range []string{"dev", "dev2"} {
		if out := env.fake.PushExisting(t, "alice", "acme", "app", "main", b, false); out.Rejected || out.Err != nil {
			t.Fatalf("create %s: rejected=%v err=%v out=%s", b, out.Rejected, out.Err, out.Output)
		}
	}
	pr := env.createPR("alice", "retarget", "body", "feature", "dev")
	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
		t.Fatalf("IngestPR: %v", err)
	}
	snap := env.latestSnapshot(int64(pr.GetNumber()))
	if snap.BaseRef != "dev" || snap.Head != head {
		t.Fatalf("initial snapshot base_ref=%q head=%s, want dev/%s", snap.BaseRef, snap.Head, head)
	}

	// Simulate an open PR from before the upgrade: append old-format snapshot
	// and input events lacking base_ref.
	in := env.latestInput(int64(pr.GetNumber()))
	oldSnap := map[string]any{
		"repo": "app", "pr": int64(pr.GetNumber()), "head": head, "base": snap.Base,
		"entries": []any{}, "links": []any{}, "complete": true,
		"initiators": []any{}, "initiators_complete": true,
	}
	oldInput := map[string]any{
		"repo": "app", "pr": int64(pr.GetNumber()), "head": head, "base": snap.Base,
		"input_hash": in.InputHash, "complete": true, "readable": true, "reasons": []any{},
	}
	tx, err := env.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := events.NewLog().Append(ctx, tx, env.org,
		events.Draft{Type: facts.TypePRSnapshot, Actor: "ingest", Subject: fmt.Sprintf("app#%d", pr.GetNumber()), Payload: oldSnap},
		events.Draft{Type: facts.TypePRInput, Actor: "ingest", Subject: fmt.Sprintf("app#%d", pr.GetNumber()), Payload: oldInput},
	); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("append old open PR facts: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := env.latestSnapshot(int64(pr.GetNumber())); got.BaseRef != "" {
		t.Fatalf("old snapshot base_ref = %q, want empty", got.BaseRef)
	}

	// The reconciler notices the missing base_ref and re-ingests the open PR.
	rec, err := ingest.NewReconciler(ingest.ReconcilerOptions{Service: env.svc, Repos: []string{"acme/app"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("reconcile tick: %v", err)
	}
	reingested := env.latestSnapshot(int64(pr.GetNumber()))
	if reingested.BaseRef != "dev" {
		t.Fatalf("reconciled snapshot base_ref = %q, want dev", reingested.BaseRef)
	}
	gotIn := env.latestInput(int64(pr.GetNumber()))
	if gotIn.BaseRef != "dev" {
		t.Fatalf("reconciled input = %+v, want base_ref dev", gotIn)
	}

	// Retarget dev -> dev2 at the identical base SHA: the API base_ref change
	// is recorded even though head and base SHAs did not move. Use the REST
	// API directly so ingest tests keep their no-go-github import boundary.
	retargetURL := env.fake.APIURL + "repos/acme/app/pulls/" + strconv.Itoa(pr.GetNumber())
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, retargetURL, strings.NewReader(`{"base":"dev2"}`))
	if err != nil {
		t.Fatalf("build retarget request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+env.fake.Token(t, "alice"))
	req.Header.Set("Content-Type", "application/json")
	resp, err := env.fake.Server.Client().Do(req)
	if err != nil {
		t.Fatalf("retarget PR: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retarget PR status = %d, want 200", resp.StatusCode)
	}
	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
		t.Fatalf("IngestPR after retarget: %v", err)
	}
	after := env.latestSnapshot(int64(pr.GetNumber()))
	if after.BaseRef != "dev2" || after.Base != snap.Base || after.Head != head {
		t.Fatalf("retargeted snapshot = base_ref %q base %s head %s, want dev2/%s/%s", after.BaseRef, after.Base, after.Head, snap.Base, head)
	}
}
