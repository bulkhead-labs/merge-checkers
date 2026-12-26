package httpapi_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

type httpContentOpts struct {
	Org                string
	Repo               string
	PR                 int64
	Title              string
	Body               string
	DiffState          string
	DiffData           []byte
	Output             []byte
	Outcome            engine.Outcome
	VerdictKind        engine.VerdictKind
	Policy             engine.Policy
	PolicyHash         string
	InitiatorsComplete bool
	ManifestHook       func(*prinput.Manifest)
}

// seedHTTPPRContent seeds one PR decision with verified manifest, text, diff
// and run output blobs so getPRContent returns 200 for route/contract tests.
func seedHTTPPRContent(t *testing.T, ctx context.Context, appPool, signerPool *pgxpool.Pool, opts httpContentOpts) (decisionID string, manifest prinput.Manifest) {
	t.Helper()
	if opts.Org == "" {
		opts.Org = "acme"
	}
	if opts.Repo == "" {
		opts.Repo = "app"
	}
	if opts.PR == 0 {
		opts.PR = 1
	}
	if opts.Title == "" {
		opts.Title = "Add docs"
	}
	if opts.Body == "" {
		opts.Body = "Updates the readme."
	}
	if opts.DiffState == "" {
		opts.DiffState = prinput.DiffStateOK
	}
	if opts.DiffData == nil && (opts.DiffState == prinput.DiffStateOK || opts.DiffState == prinput.DiffStateBinary) {
		opts.DiffData = []byte("diff --git a/docs/readme.md b/docs/readme.md\n+hello\n")
	}
	if opts.Output == nil {
		out, err := jcs.Marshal(pathrule.Result{Outcome: pathrule.Deny})
		if err != nil {
			t.Fatal(err)
		}
		opts.Output = out
	}
	if opts.VerdictKind == engine.VerdictError {
		opts.VerdictKind = engine.VerdictDeny
	}
	if opts.PolicyHash == "" {
		opts.PolicyHash = engine.HashPolicy(opts.Policy)
	}
	head := strings.Repeat("1", 40)
	base := strings.Repeat("2", 40)
	store, err := pgblob.New(appPool)
	if err != nil {
		t.Fatal(err)
	}
	textRaw, err := jcs.Marshal(prinput.PRText{Title: opts.Title, Body: opts.Body})
	if err != nil {
		t.Fatal(err)
	}
	textDigest, err := store.Put(ctx, opts.Org, textRaw)
	if err != nil {
		t.Fatalf("put text: %v", err)
	}
	diffRef := prinput.DiffRef{State: opts.DiffState}
	if opts.DiffState == prinput.DiffStateOK || opts.DiffState == prinput.DiffStateBinary {
		d, err := store.Put(ctx, opts.Org, opts.DiffData)
		if err != nil {
			t.Fatalf("put diff: %v", err)
		}
		hexDigest := d.Hex()
		diffRef.Blob = &hexDigest
		diffRef.Bytes = int64(len(opts.DiffData))
	}
	manifest = prinput.Manifest{
		V:             prinput.ManifestV,
		Repo:          opts.Repo,
		PR:            opts.PR,
		Head:          head,
		Base:          base,
		MergeBase:     strings.Repeat("9", 40),
		PolicyHash:    opts.PolicyHash,
		Snapshot:      strings.Repeat("c", 64),
		Diff:          diffRef,
		Text:          prinput.TextRef{Blob: textDigest.Hex(), Untrusted: true},
		Files:         []prinput.FileRef{},
		LinksPrefixes: []string{},
		Limits: prinput.Limits{
			MaxFiles: 3000, MaxDiffBytes: 1 << 20, MaxFileBytes: 1 << 20, MaxBaseFiles: 300,
			MaxBaseBytes: 8 << 20, MaxLinks: 10000, MaxLinkHops: 40, MaxCommits: 250,
		},
		Complete: true,
		Readable: opts.DiffState == prinput.DiffStateOK,
		Reasons:  []string{},
	}
	if opts.ManifestHook != nil {
		opts.ManifestHook(&manifest)
	}
	manifestRaw, err := jcs.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest, err := store.Put(ctx, opts.Org, manifestRaw)
	if err != nil {
		t.Fatalf("put manifest: %v", err)
	}
	outputDigest, err := store.Put(ctx, opts.Org, opts.Output)
	if err != nil {
		t.Fatalf("put output: %v", err)
	}
	decisionID = seedHTTPDecision(t, ctx, appPool, signerPool, httpDecisionOpts{
		Org: opts.Org, Repo: opts.Repo, PR: opts.PR, Head: head, Base: base,
		Policy: opts.Policy, PolicyHash: opts.PolicyHash,
		InputHash: manifestDigest.Hex(), OutputDigest: outputDigest.Hex(),
		Outcome: opts.Outcome, VerdictKind: opts.VerdictKind, Recorded: true,
		InitiatorsComplete: opts.InitiatorsComplete,
	})
	return decisionID, manifest
}
