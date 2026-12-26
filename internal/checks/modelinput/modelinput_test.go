package modelinput_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/modelinput"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

type memStore struct {
	data map[blob.Digest][]byte
	err  error
	fail map[blob.Digest]error
}

func newMemStore() *memStore {
	return &memStore{data: map[blob.Digest][]byte{}, fail: map[blob.Digest]error{}}
}

func (m *memStore) Put(_ context.Context, _ string, data []byte) (blob.Digest, error) {
	if m.err != nil {
		return blob.Digest{}, m.err
	}
	d := blob.DigestOf(data)
	m.data[d] = append([]byte(nil), data...)
	return d, nil
}

func (m *memStore) Get(_ context.Context, _ string, d blob.Digest) ([]byte, error) {
	if m.err != nil {
		return nil, m.err
	}
	if err := m.fail[d]; err != nil {
		return nil, err
	}
	b, ok := m.data[d]
	if !ok {
		return nil, blob.ErrNotFound
	}
	return append([]byte(nil), b...), nil
}

func mustPut(t *testing.T, s *memStore, data []byte) string {
	t.Helper()
	d, err := s.Put(context.Background(), "org", data)
	if err != nil {
		t.Fatalf("put blob: %v", err)
	}
	return d.Hex()
}

type fixture struct {
	t          *testing.T
	store      *memStore
	req        modelinput.Request
	manifest   prinput.Manifest
	snap       facts.PRSnapshot
	title      string
	body       string
	diff       []byte
	basePath   string
	baseData   []byte
	textDigest string
	diffDigest string
	baseDigest string
	fileDigest string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	store := newMemStore()
	f := &fixture{
		t:        t,
		store:    store,
		title:    "PR title",
		body:     "PR body",
		diff:     []byte("diff --git a/a.txt b/a.txt\n+base\n"),
		basePath: "a.txt",
		baseData: []byte("base\n"),
	}
	textRaw, err := jcs.Marshal(prinput.PRText{Title: f.title, Body: f.body})
	if err != nil {
		t.Fatal(err)
	}
	f.textDigest = mustPut(t, store, textRaw)
	f.diffDigest = mustPut(t, store, f.diff)
	f.baseDigest = mustPut(t, store, f.baseData)
	f.fileDigest = mustPut(t, store, []byte("binary-ish"))
	f.snap = facts.PRSnapshot{
		Repo: "app", PR: 7, Head: "headsha", Base: "basesha",
		Entries: []facts.SnapshotEntry{{Status: "modified", Path: "a.txt"}},
		Links:   []facts.SnapshotLink{}, Complete: true,
		Initiators: []int64{1}, InitiatorsComplete: true,
	}
	snapRaw, err := jcs.Marshal(f.snap)
	if err != nil {
		t.Fatal(err)
	}
	diffBlob := f.diffDigest
	textBlob := f.textDigest
	baseBlob := f.baseDigest
	fileBlob := f.fileDigest
	f.manifest = prinput.Manifest{
		V: 1, Repo: "app", PR: 7, Head: "headsha", Base: "basesha", MergeBase: "mb",
		PolicyHash: strings.Repeat("a", 64),
		Snapshot:   blob.DigestOf(snapRaw).Hex(),
		Diff:       prinput.DiffRef{Blob: &diffBlob, Bytes: int64(len(f.diff)), State: prinput.DiffStateOK},
		Text:       prinput.TextRef{Blob: textBlob, Untrusted: true},
		Files: []prinput.FileRef{
			{Path: "a.txt", Blob: &baseBlob, Bytes: int64(len(f.baseData)), State: prinput.FileStateOK},
			{Path: "bin.dat", Blob: &fileBlob, Bytes: 11, State: prinput.FileStateBinary},
		},
		LinksPrefixes: []string{},
		Limits: prinput.Limits{
			MaxFiles: 10, MaxDiffBytes: 1000, MaxFileBytes: 1000, MaxBaseFiles: 10,
			MaxBaseBytes: 1000, MaxLinks: 10, MaxLinkHops: 4, MaxCommits: 10,
		},
		Complete: true, Readable: true, Reasons: []string{},
	}
	manifestHex := f.rewriteManifest(nil)
	f.req = modelinput.Request{
		Org: "org", Repo: "app", PR: 7, Head: "headsha", Base: "basesha",
		DecisionID: "dec-1", InputHash: manifestHex, Snapshot: f.snap,
		Check: engine.Check{
			ID: "first-check", Kind: engine.CheckKindLLM,
			LLM: &engine.LLMCheck{
				Prompt: "system prompt", Model: "m", MaxInputBytes: 1 << 20,
				MaxOutputTokens: 64, MaxCostMicros: 1000, TimeoutSeconds: 30,
			},
		},
		Endpoint: engine.ModelEndpoint{
			Provider: engine.ProviderOpenAICompatible, Model: "fake-model",
			BaseURL: "http://127.0.0.1:1/v1", KeyName: "worker_model_api_key",
			Price: engine.TokenPrice{InputMicrosPerMTok: 10, OutputMicrosPerMTok: 20},
		},
	}
	return f
}

func (f *fixture) rewriteManifest(mutate func(*prinput.Manifest)) string {
	f.t.Helper()
	if mutate != nil {
		mutate(&f.manifest)
	}
	raw, err := jcs.Marshal(f.manifest)
	if err != nil {
		f.t.Fatalf("marshal manifest: %v", err)
	}
	h := mustPut(f.t, f.store, raw)
	f.req.InputHash = h
	return h
}

func (f *fixture) refreshSnapshot() {
	f.t.Helper()
	snapRaw, err := jcs.Marshal(f.snap)
	if err != nil {
		f.t.Fatal(err)
	}
	f.req.Snapshot = f.snap
	f.rewriteManifest(func(m *prinput.Manifest) {
		m.Snapshot = blob.DigestOf(snapRaw).Hex()
	})
}

func wantCode(t *testing.T, err error, want string) *modelinput.Error {
	t.Helper()
	var me *modelinput.Error
	if !errors.As(err, &me) {
		t.Fatalf("err = %v (%T), want *modelinput.Error code %q", err, err, want)
	}
	if me.Code != want {
		t.Fatalf("code = %q, want %q", me.Code, want)
	}
	return me
}

func TestModelInputLoadBuildsVerifiedSanitizedInput(t *testing.T) {
	f := newFixture(t)
	in, err := modelinput.Load(context.Background(), f.store, f.req)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if in.CheckID != "first-check" || in.ModelRef != "m" || in.DecisionID != "dec-1" ||
		in.Repo != "app" || in.PR != 7 || in.Head != "headsha" || in.Base != "basesha" ||
		in.InputHash != f.req.InputHash || in.Title != "PR title" || in.Body != "PR body" ||
		in.Diff != string(f.diff) || in.Check.Prompt != "system prompt" || in.Model.Model != "fake-model" {
		t.Errorf("model input = %+v", in)
	}
	if len(in.BaseFiles) != 1 || in.BaseFiles[0].Path != "a.txt" || in.BaseFiles[0].Content != "base\n" {
		t.Errorf("base files = %+v, want only the ok base file", in.BaseFiles)
	}

	wantPayload, err := llmcheck.BuildUntrustedPayload(
		[]llmcheck.BaseFile{{Path: "a.txt", Content: "base\n"}}, string(f.diff), f.title, f.body)
	if err != nil {
		t.Fatal(err)
	}
	gotBytes, err := modelinput.RequestBytes(in)
	if err != nil {
		t.Fatalf("RequestBytes: %v", err)
	}
	wantBytes := int64(len(in.Check.Prompt)) + int64(len(wantPayload))
	if gotBytes != wantBytes {
		t.Errorf("RequestBytes = %d, want %d", gotBytes, wantBytes)
	}
}

func TestModelInputLoadSanitizesInvalidUTF8(t *testing.T) {
	f := newFixture(t)
	f.diff = []byte("diff \xff\xfe")
	f.diffDigest = mustPut(t, f.store, f.diff)
	f.baseData = []byte("base \xff")
	f.baseDigest = mustPut(t, f.store, f.baseData)
	f.refreshSnapshot()
	f.rewriteManifest(func(m *prinput.Manifest) {
		blobHex := f.diffDigest
		m.Diff.Blob = &blobHex
		m.Diff.Bytes = int64(len(f.diff))
		baseHex := f.baseDigest
		m.Files[0].Blob = &baseHex
		m.Files[0].Bytes = int64(len(f.baseData))
	})
	in, err := modelinput.Load(context.Background(), f.store, f.req)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !strings.Contains(in.Diff, "\uFFFD") || strings.ContainsRune(in.Diff, '\xff') {
		t.Errorf("diff = %q, want U+FFFD replacement", in.Diff)
	}
	if len(in.BaseFiles) != 1 || !strings.Contains(in.BaseFiles[0].Content, "\uFFFD") ||
		strings.ContainsRune(in.BaseFiles[0].Content, '\xff') {
		t.Errorf("base files = %+v, want sanitized content", in.BaseFiles)
	}
}

func TestModelInputLoadFailClosedCodes(t *testing.T) {
	ctx := context.Background()

	t.Run("nil store", func(t *testing.T) {
		f := newFixture(t)
		_, err := modelinput.Load(ctx, nil, f.req)
		if err == nil {
			t.Fatal("Load with nil store succeeded")
		}
		var me *modelinput.Error
		if errors.As(err, &me) {
			t.Errorf("nil store err = %v, want plain infrastructure error", err)
		}
	})

	t.Run("missing LLM config", func(t *testing.T) {
		f := newFixture(t)
		f.req.Check.LLM = nil
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputInvalid)
	})

	t.Run("missing manifest blob", func(t *testing.T) {
		f := newFixture(t)
		_, err := modelinput.Load(ctx, f.store, f.req)
		if err != nil {
			t.Fatal(err)
		}
		d, _ := blob.ParseDigest(f.req.InputHash)
		delete(f.store.data, d)
		_, err = modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputInvalid)
	})

	t.Run("malformed manifest", func(t *testing.T) {
		f := newFixture(t)
		f.req.InputHash = mustPut(t, f.store, []byte(`{"v":1}`))
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputInvalid)
	})

	t.Run("malformed manifest digest", func(t *testing.T) {
		f := newFixture(t)
		f.req.InputHash = "short"
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputInvalid)
	})

	t.Run("manifest digest mismatch", func(t *testing.T) {
		f := newFixture(t)
		d, _ := blob.ParseDigest(f.req.InputHash)
		f.store.fail[d] = blob.ErrDigestMismatch
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputInvalid)
	})

	for _, mutate := range []struct {
		name string
		fn   func(*prinput.Manifest)
	}{
		{"repo", func(m *prinput.Manifest) { m.Repo = "other" }},
		{"pr", func(m *prinput.Manifest) { m.PR = 8 }},
		{"head", func(m *prinput.Manifest) { m.Head = "otherhead" }},
		{"base", func(m *prinput.Manifest) { m.Base = "otherbase" }},
		{"snapshot", func(m *prinput.Manifest) { m.Snapshot = strings.Repeat("b", 64) }},
	} {
		t.Run("manifest identity mismatch "+mutate.name, func(t *testing.T) {
			f := newFixture(t)
			f.rewriteManifest(mutate.fn)
			_, err := modelinput.Load(ctx, f.store, f.req)
			wantCode(t, err, modelinput.CodeInputInvalid)
		})
	}

	t.Run("unreadable manifest flag", func(t *testing.T) {
		f := newFixture(t)
		f.rewriteManifest(func(m *prinput.Manifest) { m.Readable = false })
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputUnreadable)
	})

	t.Run("incomplete manifest", func(t *testing.T) {
		f := newFixture(t)
		f.rewriteManifest(func(m *prinput.Manifest) { m.Complete = false })
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputUnreadable)
	})

	t.Run("incomplete snapshot", func(t *testing.T) {
		f := newFixture(t)
		f.snap.Complete = false
		f.refreshSnapshot()
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputUnreadable)
	})

	t.Run("binary diff state", func(t *testing.T) {
		f := newFixture(t)
		f.rewriteManifest(func(m *prinput.Manifest) { m.Diff.State = prinput.DiffStateBinary })
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputUnreadable)
	})

	t.Run("missing text blob", func(t *testing.T) {
		f := newFixture(t)
		d, _ := blob.ParseDigest(f.textDigest)
		delete(f.store.data, d)
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputUnreadable)
	})

	t.Run("malformed text blob", func(t *testing.T) {
		f := newFixture(t)
		d, _ := blob.ParseDigest(f.textDigest)
		f.store.data[d] = []byte(`{}`)
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputUnreadable)
	})

	t.Run("diff blob nil", func(t *testing.T) {
		f := newFixture(t)
		f.rewriteManifest(func(m *prinput.Manifest) {
			m.Diff = prinput.DiffRef{Blob: nil, Bytes: 0, State: prinput.DiffStateOK}
		})
		// DecodeManifest rejects an ok diff without a blob; the manifest is
		// invalid rather than merely unreadable.
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputInvalid)
	})

	t.Run("missing diff blob", func(t *testing.T) {
		f := newFixture(t)
		d, _ := blob.ParseDigest(f.diffDigest)
		delete(f.store.data, d)
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputUnreadable)
	})

	t.Run("diff size mismatch", func(t *testing.T) {
		f := newFixture(t)
		f.rewriteManifest(func(m *prinput.Manifest) { m.Diff.Bytes++ })
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputUnreadable)
	})

	t.Run("diff blob digest mismatch", func(t *testing.T) {
		f := newFixture(t)
		d, _ := blob.ParseDigest(f.diffDigest)
		f.store.fail[d] = blob.ErrDigestMismatch
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputUnreadable)
	})

	t.Run("ok base file without blob", func(t *testing.T) {
		f := newFixture(t)
		f.rewriteManifest(func(m *prinput.Manifest) { m.Files[0].Blob = nil; m.Files[0].Bytes = 0 })
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputUnreadable)
	})

	t.Run("base file size mismatch", func(t *testing.T) {
		f := newFixture(t)
		f.rewriteManifest(func(m *prinput.Manifest) { m.Files[0].Bytes++ })
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputUnreadable)
	})

	t.Run("missing base file blob", func(t *testing.T) {
		f := newFixture(t)
		d, _ := blob.ParseDigest(f.baseDigest)
		delete(f.store.data, d)
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputUnreadable)
	})

	t.Run("raw input over cap", func(t *testing.T) {
		f := newFixture(t)
		f.req.Check.LLM.MaxInputBytes = 1
		_, err := modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputTooLarge)
	})

	t.Run("prompt plus payload over cap", func(t *testing.T) {
		f := newFixture(t)
		in, err := modelinput.Load(ctx, f.store, f.req)
		if err != nil {
			t.Fatal(err)
		}
		raw := int64(len(in.Check.Prompt) + len(in.Title) + len(in.Body) + len(in.Diff))
		for _, bf := range in.BaseFiles {
			raw += int64(len(bf.Path) + len(bf.Content))
		}
		payloadBytes, err := modelinput.RequestBytes(in)
		if err != nil {
			t.Fatal(err)
		}
		if payloadBytes <= raw {
			t.Fatalf("RequestBytes %d <= raw bytes %d; adjust fixture", payloadBytes, raw)
		}
		// Set the cap between raw bytes and canonical payload bytes so only
		// the second (payload) cap catches it.
		f.req.Check.LLM.MaxInputBytes = raw
		_, err = modelinput.Load(ctx, f.store, f.req)
		wantCode(t, err, modelinput.CodeInputTooLarge)
	})

	t.Run("infrastructure blob error is plain", func(t *testing.T) {
		f := newFixture(t)
		boom := errors.New("blob backend down")
		f.store.err = boom
		_, err := modelinput.Load(ctx, f.store, f.req)
		if !errors.Is(err, boom) {
			t.Fatalf("err = %v, want wrapped backend error", err)
		}
		var me *modelinput.Error
		if errors.As(err, &me) {
			t.Errorf("infrastructure error classified as fail-closed input error: %v", err)
		}
	})

	t.Run("RequestBytes invalid payload", func(t *testing.T) {
		_, err := modelinput.RequestBytes(checks.ModelInput{
			Check: engine.LLMCheck{Prompt: "p"},
			Diff:  string([]byte{0xff}),
		})
		if err == nil {
			t.Fatal("RequestBytes with invalid UTF-8 payload succeeded")
		}
	})
}
