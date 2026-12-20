package ingest_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/ingest"
)

func TestS_15_5_ContentAddressedReuse(t *testing.T) {
	env := newEnv(t, envOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	env.appendPolicy(env.basePolicy())
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{
		"README.md":  "base readme\n",
		"shared.txt": "shared content\n",
	}, "base")
	env.fake.Push(t, "alice", "acme", "app", "feature1", map[string]any{"README.md": "one\n"}, "feature1")
	pr1 := env.createPR("alice", "pr1", "body one", "feature1", "main")
	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr1.GetNumber())); err != nil {
		t.Fatal(err)
	}
	events1 := env.eventCount()
	blobs1 := env.blobCount()
	in1 := env.latestInput(int64(pr1.GetNumber()))
	m1 := env.manifest(in1)

	// Second pass over the same content appends zero events, adds no blobs and
	// has the same input hash.
	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr1.GetNumber())); err != nil {
		t.Fatal(err)
	}
	if got := env.eventCount(); got != events1 {
		t.Errorf("second pass events = %d, want %d", got, events1)
	}
	if got := env.blobCount(); got != blobs1 {
		t.Errorf("second pass blobs = %d, want %d", got, blobs1)
	}
	in2 := env.latestInput(int64(pr1.GetNumber()))
	if in2.InputHash != in1.InputHash {
		t.Errorf("second pass input hash = %s, want %s", in2.InputHash, in1.InputHash)
	}

	// Another PR with an identical base file reuses the blob digest and does
	// not create a duplicate row.
	env.fake.Push(t, "alice", "acme", "app", "feature2", map[string]any{"README.md": "two\n"}, "feature2")
	pr2 := env.createPR("alice", "pr2", "body two", "feature2", "main")
	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr2.GetNumber())); err != nil {
		t.Fatal(err)
	}
	inP2 := env.latestInput(int64(pr2.GetNumber()))
	m2 := env.manifest(inP2)
	var readme1, readme2 *string
	for _, f := range m1.Files {
		if f.Path == "README.md" {
			readme1 = f.Blob
		}
	}
	for _, f := range m2.Files {
		if f.Path == "README.md" {
			readme2 = f.Blob
		}
	}
	if readme1 == nil || readme2 == nil {
		t.Fatalf("base README blobs missing: m1=%+v m2=%+v", m1.Files, m2.Files)
	}
	if *readme1 != *readme2 {
		t.Errorf("identical base file blob not reused: %s vs %s", *readme1, *readme2)
	}
	unique := map[string]bool{in1.InputHash: true, inP2.InputHash: true}
	addManifest := func(m ingest.Manifest) {
		if m.Diff.Blob != nil {
			unique[*m.Diff.Blob] = true
		}
		unique[m.Text.Blob] = true
		for _, f := range m.Files {
			if f.Blob != nil {
				unique[*f.Blob] = true
			}
		}
	}
	addManifest(m1)
	addManifest(m2)
	if got := env.blobCount(); got != len(unique) {
		t.Errorf("blob rows = %d, want %d unique content addresses", got, len(unique))
	}

	// Changed content gives a new blob and a new input hash.
	var oldDiff string
	if m2.Diff.Blob != nil {
		oldDiff = *m2.Diff.Blob
	}
	env.fake.Push(t, "alice", "acme", "app", "feature2", map[string]any{"README.md": "three, different\n"}, "feature2 push")
	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr2.GetNumber())); err != nil {
		t.Fatal(err)
	}
	in3 := env.latestInput(int64(pr2.GetNumber()))
	m3 := env.manifest(in3)
	if in3.InputHash == inP2.InputHash {
		t.Error("changed content kept the same input hash")
	}
	if m3.Diff.Blob == nil || *m3.Diff.Blob == oldDiff {
		t.Errorf("changed content diff blob = %v, want new blob (old %s)", m3.Diff.Blob, oldDiff)
	}
	if m3.Diff.Blob != nil {
		if got := blob.DigestOf(env.blobData(*m3.Diff.Blob)).Hex(); got != *m3.Diff.Blob {
			t.Errorf("new diff blob digest %s mismatch %s", *m3.Diff.Blob, got)
		}
		if !bytes.Contains(env.blobData(*m3.Diff.Blob), []byte("three, different")) {
			t.Errorf("new diff blob does not contain changed content")
		}
	}
}
