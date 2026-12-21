package api_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

type contentSeedOpts struct {
	Org          string
	Repo         string
	PR           int64
	Head         string
	Base         string
	Title        string
	Body         string
	DiffState    string
	DiffData     []byte
	Output       []byte
	Outcome      engine.Outcome
	VerdictKind  engine.VerdictKind
	Provider     string
	Model        string
	PolicyHash   string
	SnapshotDig  string
	ManifestHook func(*prinput.Manifest)
	TextRaw      []byte
}

type contentFixture struct {
	DecisionID   string
	RunID        string
	InputHash    string
	OutputDigest string
	TextDigest   string
	DiffBlob     string
	Manifest     prinput.Manifest
	ManifestRaw  []byte
}

func defaultContentManifest(repo string, pr int64, head, base, textDigest string, diff prinput.DiffRef, readable bool) prinput.Manifest {
	return prinput.Manifest{
		V:             prinput.ManifestV,
		Repo:          repo,
		PR:            pr,
		Head:          head,
		Base:          base,
		MergeBase:     strings.Repeat("9", 40),
		PolicyHash:    strings.Repeat("b", 64),
		Snapshot:      strings.Repeat("c", 64),
		Diff:          diff,
		Text:          prinput.TextRef{Blob: textDigest, Untrusted: true},
		Files:         []prinput.FileRef{},
		LinksPrefixes: []string{},
		Limits: prinput.Limits{
			MaxFiles: 3000, MaxDiffBytes: 1 << 20, MaxFileBytes: 1 << 20, MaxBaseFiles: 300,
			MaxBaseBytes: 8 << 20, MaxLinks: 10000, MaxLinkHops: 40, MaxCommits: 250,
		},
		Complete: true,
		Readable: readable,
		Reasons:  []string{},
	}
}

func seedPRContentFixture(t *testing.T, ctx context.Context, appPool, signerPool *pgxpool.Pool, policy engine.Policy, policyHash string, opts contentSeedOpts) contentFixture {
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
	if opts.Head == "" {
		opts.Head = fmt.Sprintf("%040x", opts.PR)
	}
	if opts.Base == "" {
		opts.Base = strings.Repeat("b", 40)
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
		out, err := jcs.Marshal(pathrule.Result{Outcome: pathrule.Pass})
		if err != nil {
			t.Fatal(err)
		}
		opts.Output = out
	}
	if opts.VerdictKind == engine.VerdictError {
		opts.VerdictKind = engine.VerdictDeny
	}
	if opts.PolicyHash == "" {
		opts.PolicyHash = policyHash
	}
	store, err := pgblob.New(appPool)
	if err != nil {
		t.Fatal(err)
	}
	textRaw := opts.TextRaw
	if textRaw == nil {
		textRaw, err = jcs.Marshal(prinput.PRText{Title: opts.Title, Body: opts.Body})
		if err != nil {
			t.Fatal(err)
		}
	}
	textDigest, err := store.Put(ctx, opts.Org, textRaw)
	if err != nil {
		t.Fatalf("put text blob: %v", err)
	}
	diffRef := prinput.DiffRef{State: opts.DiffState}
	if opts.DiffState == prinput.DiffStateOK || opts.DiffState == prinput.DiffStateBinary {
		d, err := store.Put(ctx, opts.Org, opts.DiffData)
		if err != nil {
			t.Fatalf("put diff blob: %v", err)
		}
		hexDigest := d.Hex()
		diffRef.Blob = &hexDigest
		diffRef.Bytes = int64(len(opts.DiffData))
	}
	manifest := defaultContentManifest(opts.Repo, opts.PR, opts.Head, opts.Base, textDigest.Hex(), diffRef, opts.DiffState == prinput.DiffStateOK)
	manifest.PolicyHash = opts.PolicyHash
	if opts.SnapshotDig != "" {
		manifest.Snapshot = opts.SnapshotDig
	}
	if opts.ManifestHook != nil {
		opts.ManifestHook(&manifest)
	}
	manifestRaw, err := jcs.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	manifestDigest, err := store.Put(ctx, opts.Org, manifestRaw)
	if err != nil {
		t.Fatalf("put manifest blob: %v", err)
	}
	outputDigest, err := store.Put(ctx, opts.Org, opts.Output)
	if err != nil {
		t.Fatalf("put output blob: %v", err)
	}
	decisionID, runID, inputHash, _ := seedDecision(t, ctx, appPool, signerPool, decisionSeed{
		Org: opts.Org, Repo: opts.Repo, PR: opts.PR, Head: opts.Head, Base: opts.Base,
		Policy: policy, PolicyHash: opts.PolicyHash,
		InputHash: manifestDigest.Hex(), OutputDigest: outputDigest.Hex(),
		Outcome: opts.Outcome, VerdictKind: opts.VerdictKind,
		Provider: opts.Provider, Model: opts.Model,
		NotReadable: opts.DiffState != prinput.DiffStateOK,
	})
	if inputHash != manifestDigest.Hex() {
		t.Fatalf("input hash = %s, want %s", inputHash, manifestDigest.Hex())
	}
	diffBlob := ""
	if diffRef.Blob != nil {
		diffBlob = *diffRef.Blob
	}
	return contentFixture{
		DecisionID:   decisionID,
		RunID:        runID,
		InputHash:    inputHash,
		OutputDigest: outputDigest.Hex(),
		TextDigest:   textDigest.Hex(),
		DiffBlob:     diffBlob,
		Manifest:     manifest,
		ManifestRaw:  manifestRaw,
	}
}

func blobDigestHex(data []byte) string {
	d := blob.DigestOf(data)
	return hex.EncodeToString(d[:])
}
