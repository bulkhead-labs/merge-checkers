package api_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func workflowFindingsOutput(t *testing.T, paths ...string) ([]byte, pathrule.Result) {
	t.Helper()
	entries := make([]pathrule.Entry, 0, len(paths))
	for _, p := range paths {
		entries = append(entries, pathrule.Entry{Status: "modified", Path: p})
	}
	res := pathrule.Workflows().Evaluate(pathrule.Input{Entries: entries, Complete: true})
	raw, err := jcs.Marshal(res)
	if err != nil {
		t.Fatalf("marshal pathrule result: %v", err)
	}
	return raw, res
}

type pgtestDB struct {
	admin  *pgxpool.Pool
	app    *pgxpool.Pool
	signer *pgxpool.Pool
	ctx    context.Context
}

func TestS_59_1_GetPRContentVerifiedContentAndAccess(t *testing.T) {
	hostileTitle := `<script>alert("title")</script> & "title"`
	hostileBody := `<img src=x onerror=alert(1)>` + "\nline two & more"
	diffText := "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n+run: evil\n"
	output, res := workflowFindingsOutput(t, ".github/workflows/ci.yml")
	if len(res.Findings) != 1 {
		t.Fatalf("expected one finding, got %+v", res.Findings)
	}
	f := res.Findings[0]
	db, admin, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
	fx := seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
		Org: "acme", Repo: "app", PR: 7,
		Head: strings.Repeat("1", 40), Base: strings.Repeat("2", 40),
		Title: hostileTitle, Body: hostileBody,
		DiffData: []byte(diffText), Output: output,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
		Provider: "test-provider", Model: "test-model",
	})
	clock := newTestClock(time.Now().UTC().Add(time.Minute).Truncate(time.Second))
	storeBlobs, err := pgblob.New(app)
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithOptions(app, api.Options{Now: clock.Now, Blobs: storeBlobs})
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
	_, proposeP := issueAndAuth(t, ctx, app, "acme", api.ScopePropose)

	world := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{
		GitHubLogin: "alice", GitHubID: 42, CounterStep: 1, UsableAfter: 0,
	})
	signIn := api.NewSignInService(app, api.SignInOptions{Now: clock.Now})
	auth := api.NewAuthenticatorWithClock(app, clock.Now)
	sessionP, err := auth.AuthenticateSession(ctx, beginAndSignIn(t, ctx, app, signIn, world).Token)
	if err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}

	var beforeCount int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events`).Scan(&beforeCount); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		p    api.Principal
		own  string
		rep  string
	}{
		{"read bearer", readP, "ACME", "APP"},
		{"propose bearer", proposeP, "acme", "app"},
		{"session", sessionP, "acme", "app"},
	} {
		got, err := svc.GetPRContent(ctx, tc.p, api.GetPRParams{Owner: tc.own, Repo: tc.rep, Number: 7})
		if err != nil {
			t.Fatalf("%s GetPRContent: %v", tc.name, err)
		}
		if got.Owner != "acme" || got.Repo != "app" || got.Number != 7 ||
			got.InputHash != fx.InputHash || got.Head != fx.Manifest.Head || got.Base != fx.Manifest.Base {
			t.Errorf("%s header = %+v", tc.name, got)
		}
		if got.Title != hostileTitle || got.Body != hostileBody || got.TitleTruncated || got.BodyTruncated {
			t.Errorf("%s text = title %q body %q truncated %v/%v", tc.name, got.Title, got.Body, got.TitleTruncated, got.BodyTruncated)
		}
		if got.Diff.State != apigen.Ok || got.Diff.Text != diffText || got.Diff.Truncated {
			t.Errorf("%s diff = %+v", tc.name, got.Diff)
		}
		if len(got.Runs) != 1 {
			t.Fatalf("%s runs = %+v", tc.name, got.Runs)
		}
		run := got.Runs[0]
		if run.Check != pathrule.CheckName || run.RunId != fx.RunID || string(run.Output) != string(output) ||
			run.Truncated || run.FindingsTruncated {
			t.Errorf("%s run = %+v", tc.name, run)
		}
		if len(run.Findings) != 1 {
			t.Fatalf("%s findings = %+v", tc.name, run.Findings)
		}
		rf := run.Findings[0]
		if rf.Check != f.Check || rf.Kind != f.Kind || rf.Side != f.Side || rf.Status != f.Status ||
			rf.Path != f.Path || rf.Normalized != f.Normalized || rf.Protected != f.Protected ||
			rf.Line != int64(f.Line) || rf.Message != f.Message {
			t.Errorf("%s finding = %+v, want %+v", tc.name, rf, f)
		}
	}
	var afterCount int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events`).Scan(&afterCount); err != nil {
		t.Fatal(err)
	}
	if afterCount != beforeCount {
		t.Errorf("GetPRContent appended events: before=%d after=%d", beforeCount, afterCount)
	}

	// Other org owner is 404 and never reveals data; unknown PRs are 404.
	if _, err := svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "other", Repo: "app", Number: 7}); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("owner mismatch = %v, want ErrNotFound", err)
	}
	if _, err := svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 999}); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("unknown PR = %v, want ErrNotFound", err)
	}
	// Malformed parameters and missing principal.
	for _, params := range []api.GetPRParams{
		{Owner: "bad/owner", Repo: "app", Number: 1},
		{Owner: "acme", Repo: "bad/repo", Number: 1},
		{Owner: "acme", Repo: "app", Number: 0},
	} {
		if _, err := svc.GetPRContent(ctx, readP, params); !errors.Is(err, api.ErrInvalidParameter) {
			t.Errorf("params %+v = %v, want ErrInvalidParameter", params, err)
		}
	}
	if _, err := svc.GetPRContent(ctx, api.Principal{}, api.GetPRParams{Owner: "acme", Repo: "app", Number: 7}); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("zero principal = %v, want ErrUnauthenticated", err)
	}

	// Another org can only read its own PRs.
	_, otherReadP := issueAndAuth(t, ctx, app, "other", api.ScopeRead)
	if _, err := svc.GetPRContent(ctx, otherReadP, api.GetPRParams{Owner: "other", Repo: "app", Number: 7}); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("other org PR = %v, want ErrNotFound", err)
	}
}

func TestS_59_1_GetPRContentDiffStates(t *testing.T) {
	db, _, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
	blobStore, err := pgblob.New(app)
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithOptions(app, api.Options{Blobs: blobStore})
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)

	models := []struct {
		pr     int64
		state  string
		data   []byte
		want   apigen.PRContentDiffState
		text   string
		readab bool
	}{
		{1, prinput.DiffStateOK, []byte("diff ok\n"), apigen.Ok, "diff ok\n", true},
		{2, prinput.DiffStateBinary, []byte("Binary files a/x and b/x differ\n"), apigen.Binary, "Binary files a/x and b/x differ\n", false},
		{3, prinput.DiffStateTooLarge, nil, apigen.TooLarge, "", false},
		{4, prinput.DiffStateUnavailable, nil, apigen.Unavailable, "", false},
	}
	for _, m := range models {
		seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
			Org: "acme", Repo: "app", PR: m.pr, DiffState: m.state, DiffData: m.data,
		})
		got, err := svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: m.pr})
		if err != nil {
			t.Fatalf("%s GetPRContent: %v", m.state, err)
		}
		if got.Diff.State != m.want || got.Diff.Text != m.text || got.Diff.Truncated {
			t.Errorf("%s diff = %+v, want state=%q text=%q", m.state, got.Diff, m.want, m.text)
		}
	}
}

func TestS_59_1_GetPRContentCapsSanitizesFindingsAndFallback(t *testing.T) {
	// Findings cap and output truncation.
	var findings []pathrule.Finding
	for i := 0; i < MaxFindingsForTest+5; i++ {
		findings = append(findings, pathrule.Finding{
			Check: pathrule.CheckName, Kind: pathrule.KindProtectedPath, Side: pathrule.SideNew,
			Status: "modified", Path: fmt.Sprintf(".github/workflows/f-%03d.yml", i),
			Normalized: ".github/workflows", Protected: ".github/workflows", Line: 0,
			Message: fmt.Sprintf("path matches protected path %d", i),
		})
	}
	bigOutput, err := jcs.Marshal(pathrule.Result{Outcome: pathrule.Deny, Findings: findings})
	if err != nil {
		t.Fatal(err)
	}
	bigTitle := strings.Repeat("t", api.MaxPRTitleBytes+100)
	bigBody := strings.Repeat("b", api.MaxPRBodyBytes+100)
	bigDiff := []byte(strings.Repeat("d", api.MaxPRDiffBytes+100))
	bigRunOutput := []byte(strings.Repeat("o", api.MaxPRRunOutput+100))

	db, _, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
	blobStore, err := pgblob.New(app)
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithOptions(app, api.Options{Blobs: blobStore})
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)

	seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
		Org: "acme", Repo: "app", PR: 1,
		Title: bigTitle, Body: bigBody, DiffData: bigDiff, Output: bigOutput,
	})
	seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
		Org: "acme", Repo: "app", PR: 2, Output: bigRunOutput,
	})
	got, err := svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1})
	if err != nil {
		t.Fatalf("capped GetPRContent: %v", err)
	}
	if len(got.Title) != api.MaxPRTitleBytes || !got.TitleTruncated {
		t.Errorf("title len=%d truncated=%v, want %d true", len(got.Title), got.TitleTruncated, api.MaxPRTitleBytes)
	}
	if len(got.Body) != api.MaxPRBodyBytes || !got.BodyTruncated {
		t.Errorf("body len=%d truncated=%v, want %d true", len(got.Body), got.BodyTruncated, api.MaxPRBodyBytes)
	}
	if len(got.Diff.Text) != api.MaxPRDiffBytes || !got.Diff.Truncated || got.Diff.State != apigen.Ok {
		t.Errorf("diff len=%d truncated=%v state=%s", len(got.Diff.Text), got.Diff.Truncated, got.Diff.State)
	}
	if len(got.Runs) != 1 || len(got.Runs[0].Findings) != api.MaxPRRunFindings || !got.Runs[0].FindingsTruncated {
		t.Errorf("findings len=%d truncated=%v", len(got.Runs[0].Findings), got.Runs[0].FindingsTruncated)
	}
	got, err = svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 2})
	if err != nil {
		t.Fatalf("truncated output GetPRContent: %v", err)
	}
	if len(got.Runs) != 1 || len(got.Runs[0].Output) != api.MaxPRRunOutput || !got.Runs[0].Truncated {
		t.Errorf("run output len=%d truncated=%v", len(got.Runs[0].Output), got.Runs[0].Truncated)
	}

	// Invalid UTF-8 in raw diff and raw run output is replaced, not dropped.
	seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
		Org: "acme", Repo: "app", PR: 3,
		DiffData: []byte("diff \xff\xfe ok"), Output: []byte("raw \xff output"),
	})
	got, err = svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 3})
	if err != nil {
		t.Fatalf("sanitize GetPRContent: %v", err)
	}
	if got.Diff.Text != "diff \uFFFD ok" {
		t.Errorf("sanitized diff = %q", got.Diff.Text)
	}
	if len(got.Runs) != 1 || got.Runs[0].Output != "raw \uFFFD output" || len(got.Runs[0].Findings) != 0 {
		t.Errorf("sanitized run = %+v", got.Runs)
	}

	// Generic non-path-rule output keeps raw text with no findings.
	seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
		Org: "acme", Repo: "app", PR: 4,
		Output: []byte(`{"summary":"an LLM review","findings":[{"path":"x"}]}`),
	})
	got, err = svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 4})
	if err != nil {
		t.Fatalf("fallback GetPRContent: %v", err)
	}
	if got.Runs[0].Output != `{"summary":"an LLM review","findings":[{"path":"x"}]}` ||
		len(got.Runs[0].Findings) != 0 || got.Runs[0].FindingsTruncated {
		t.Errorf("fallback run = %+v", got.Runs[0])
	}
}

const MaxFindingsForTest = 200

func TestS_59_1_GetPRContentMissingInputAndManifestMismatch(t *testing.T) {
	db, _, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
	blobStore, err := pgblob.New(app)
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithOptions(app, api.Options{Blobs: blobStore})
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)

	// A snapshot without any pr.input is 404 (no recorded input).
	head := strings.Repeat("a", 40)
	base := strings.Repeat("b", 40)
	appendAPIApp(t, ctx, app, "acme", events.Draft{
		Type: facts.TypePRSnapshot, Actor: "ingest", Subject: "app#9",
		Payload: facts.PRSnapshot{
			Repo: "app", PR: 9, Head: head, Base: base,
			Entries: []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}},
			Links:   []facts.SnapshotLink{}, Complete: true,
			Initiators: []int64{101}, InitiatorsComplete: true,
			BaseRef: "main",
		},
	})
	if _, err := svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 9}); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("snapshot-only GetPRContent = %v, want ErrNotFound", err)
	}

	// A decision whose pr.input names an input hash with no stored manifest is 500 chain_invalid.
	seedDecision(t, ctx, app, signer, decisionSeed{
		Org: "acme", Repo: "app", PR: 10, Policy: policy, PolicyHash: policyHash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	if _, err := svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 10}); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("missing manifest GetPRContent = %v, want ErrChainInvalid", err)
	}

	// Manifest that disagrees with pr.input (Repo) fails closed.
	seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
		Org: "acme", Repo: "app", PR: 11,
		ManifestHook: func(m *prinput.Manifest) { m.Repo = "other" },
	})
	if _, err := svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 11}); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("manifest repo mismatch = %v, want ErrChainInvalid", err)
	}
	// Manifest diff byte count disagreeing with the fetched blob fails closed.
	seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
		Org: "acme", Repo: "app", PR: 12,
		ManifestHook: func(m *prinput.Manifest) { m.Diff.Bytes++ },
	})
	if _, err := svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 12}); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("manifest diff size mismatch = %v, want ErrChainInvalid", err)
	}
	// Manifest readable/complete mismatch fails closed.
	seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
		Org: "acme", Repo: "app", PR: 13,
		ManifestHook: func(m *prinput.Manifest) { m.Readable = false },
	})
	if _, err := svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 13}); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("manifest readable mismatch = %v, want ErrChainInvalid", err)
	}
	// Malformed manifest blob fails closed.
	raw := []byte(`{"v":1}`)
	d := blob.DigestOf(raw)
	if _, err := blobStore.Put(ctx, "acme", raw); err != nil {
		t.Fatal(err)
	}
	seedDecision(t, ctx, app, signer, decisionSeed{
		Org: "acme", Repo: "app", PR: 14, Policy: policy, PolicyHash: policyHash,
		InputHash: d.Hex(), Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	if _, err := svc.GetPRContent(ctx, readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 14}); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("malformed manifest = %v, want ErrChainInvalid", err)
	}
}

func TestS_59_1_GetPRContentFailsClosedOnTamper(t *testing.T) {
	setup := func(t *testing.T, opts contentSeedOpts) (*pgtestDB, *api.Service, api.Principal, contentFixture) {
		t.Helper()
		db, admin, app, ctx := testDB(t)
		signer := db.PoolAs(t, store.RoleSigner)
		policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
		fx := seedPRContentFixture(t, ctx, app, signer, policy, policyHash, opts)
		blobStore, err := pgblob.New(app)
		if err != nil {
			t.Fatal(err)
		}
		svc := api.NewServiceWithOptions(app, api.Options{Blobs: blobStore})
		_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
		return &pgtestDB{admin: admin, app: app, signer: signer, ctx: ctx}, svc, readP, fx
	}
	corruptBlob := func(t *testing.T, db *pgtestDB, digestHex string, oldLen int) {
		t.Helper()
		if _, err := db.admin.Exec(db.ctx, `ALTER TABLE public.blobs DISABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
		// Same byte length, different bytes: stored digest no longer matches.
		if _, err := db.admin.Exec(db.ctx, `UPDATE public.blobs SET data = $1 WHERE org_id = 'acme' AND digest = $2`,
			[]byte(strings.Repeat("x", oldLen)), mustDigest(t, digestHex)); err != nil {
			t.Fatal(err)
		}
	}
	restoreTriggers := func(t *testing.T, db *pgtestDB) {
		if _, err := db.admin.Exec(db.ctx, `ALTER TABLE public.blobs ENABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
	}

	opts := contentSeedOpts{Org: "acme", Repo: "app", PR: 1}
	for _, tc := range []struct {
		name  string
		which string
		len   func(contentFixture) int
	}{
		{"manifest blob", "manifest", func(fx contentFixture) int { return len(fx.ManifestRaw) }},
		{"text blob", "text", func(fx contentFixture) int {
			return len(mustJCS(t, prinput.PRText{Title: "Add docs", Body: "Updates the readme."}))
		}},
		{"diff blob", "diff", func(fx contentFixture) int { return len("diff --git a/docs/readme.md b/docs/readme.md\n+hello\n") }},
		{"output blob", "output", func(fx contentFixture) int { return len(mustJCS(t, pathrule.Result{Outcome: pathrule.Pass})) }},
	} {
		t.Run("corrupt "+tc.name, func(t *testing.T) {
			db, svc, p, fx := setup(t, opts)
			var digest string
			switch tc.which {
			case "manifest":
				digest = fx.InputHash
			case "text":
				digest = fx.TextDigest
			case "diff":
				digest = fx.DiffBlob
			case "output":
				digest = fx.OutputDigest
			}
			corruptBlob(t, db, digest, tc.len(fx))
			if _, err := svc.GetPRContent(db.ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1}); !errors.Is(err, api.ErrChainInvalid) {
				t.Errorf("corrupt %s = %v, want ErrChainInvalid", tc.which, err)
			}
			restoreTriggers(t, db)
		})
	}

	t.Run("missing blob", func(t *testing.T) {
		db, svc, p, fx := setup(t, opts)
		if _, err := db.admin.Exec(db.ctx, `ALTER TABLE public.blobs DISABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.admin.Exec(db.ctx, `DELETE FROM public.blobs WHERE org_id = 'acme' AND digest = $1`, mustDigest(t, fx.InputHash)); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.GetPRContent(db.ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1}); !errors.Is(err, api.ErrChainInvalid) {
			t.Errorf("missing blob = %v, want ErrChainInvalid", err)
		}
	})

	tamperEvent := func(t *testing.T, db *pgtestDB, typ, subject string) {
		t.Helper()
		if _, err := db.admin.Exec(db.ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.admin.Exec(db.ctx, `UPDATE public.events SET body = $1 WHERE org_id = 'acme' AND type = $2 AND subject = $3`,
			[]byte(`{}`), typ, subject); err != nil {
			t.Fatal(err)
		}
		if _, err := db.admin.Exec(db.ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		typ     string
		subject func(contentFixture) string
	}{
		{"pr.input", facts.TypePRInput, func(fx contentFixture) string { return "app#1" }},
		{"run.recorded", facts.TypeRunRecorded, func(fx contentFixture) string { return fx.DecisionID }},
		{"decision.opened", facts.TypeDecisionOpened, func(fx contentFixture) string { return fx.DecisionID }},
	} {
		t.Run("tampered event "+tc.name, func(t *testing.T) {
			db, svc, p, fx := setup(t, opts)
			tamperEvent(t, db, tc.typ, tc.subject(fx))
			if _, err := svc.GetPRContent(db.ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1}); !errors.Is(err, api.ErrChainInvalid) {
				t.Errorf("tampered %s event = %v, want ErrChainInvalid", tc.name, err)
			}
		})
	}

	t.Run("tampered decisions projection", func(t *testing.T) {
		db, svc, p, _ := setup(t, opts)
		if _, err := db.admin.Exec(db.ctx, `UPDATE public.decisions SET head_sha = repeat('f', 40) WHERE org_id = 'acme'`); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.GetPRContent(db.ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1}); !errors.Is(err, api.ErrChainInvalid) {
			t.Errorf("tampered decisions row = %v, want ErrChainInvalid", err)
		}
	})

	t.Run("stray run fact not in decision checks", func(t *testing.T) {
		db, svc, p, fx := setup(t, opts)
		strayRunID := facts.RunID(fx.DecisionID, "other-check", fx.InputHash)
		if strayRunID == "" {
			t.Fatal("RunID empty")
		}
		appendAPIApp(t, db.ctx, db.app, "acme", events.Draft{
			Type: facts.TypeRunRecorded, Actor: "worker", Subject: fx.DecisionID,
			Payload: facts.RunRecorded{
				Run: strayRunID, Decision: fx.DecisionID, Check: "other-check",
				InputHash: fx.InputHash, Attempts: 1, Outcome: engine.VerdictError,
				Error: "no_implementation", Provider: "", Model: "",
				Output: fx.OutputDigest, CostMicros: 0, TokensIn: 0, TokensOut: 0, LatencyMS: 1,
			},
		})
		if _, err := svc.GetPRContent(db.ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1}); !errors.Is(err, api.ErrChainInvalid) {
			t.Errorf("stray run fact = %v, want ErrChainInvalid", err)
		}
	})
}

func mustDigest(t *testing.T, hexDigest string) []byte {
	t.Helper()
	d, err := blob.ParseDigest(hexDigest)
	if err != nil {
		t.Fatal(err)
	}
	return d[:]
}

func mustJCS(t *testing.T, v any) []byte {
	t.Helper()
	b, err := jcs.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
