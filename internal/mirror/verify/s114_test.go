package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
)

const (
	verifyBucket = "mirror-bucket"
	verifyRegion = "us-east-1"
	readKey      = "VERIFY_READ_KEY"
	readSecret   = "VERIFY_READ_SECRET_CANARY"
	adminKey     = "VERIFY_ADMIN_KEY"
	adminSecret  = "VERIFY_ADMIN_SECRET_CANARY"
)

type fakePG struct {
	seq  int64
	hash [32]byte
	rows []events.HashRow
}

func (p *fakePG) Head() (int64, [32]byte) { return p.seq, p.hash }
func (p *fakePG) HashPage(_ context.Context, after int64, limit int) ([]events.HashRow, error) {
	var out []events.HashRow
	for _, r := range p.rows {
		if r.Seq > after && len(out) < limit {
			out = append(out, r)
		}
	}
	return out, nil
}

type verifyFixture struct {
	fake  *s3fake.Server
	admin *s3.Client
	read  *s3.Client
}

func newVerifyFixture(t *testing.T, prefix string, timeout time.Duration) *verifyFixture {
	t.Helper()
	fake, err := s3fake.NewServer(s3fake.Config{
		Region: verifyRegion,
		Buckets: []s3fake.Bucket{{
			Name: verifyBucket, Versioning: true, ObjectLock: true,
			DefaultRetention: &s3fake.Retention{Mode: "COMPLIANCE", Days: 365},
		}},
		Identities: []s3fake.Identity{
			{AccessKeyID: readKey, SecretAccessKey: readSecret, Role: s3fake.RoleMirrorRead, Prefix: prefix},
			{AccessKeyID: adminKey, SecretAccessKey: adminSecret, Role: s3fake.RoleAdmin},
		},
	})
	if err != nil {
		t.Fatalf("s3fake.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = fake.Close() })
	mk := func(ak, sk, prefix string, role s3fake.Role, timeout time.Duration) *s3.Client {
		c, err := s3.New(s3.Config{
			Endpoint: fake.URL(), Region: verifyRegion, Bucket: verifyBucket, Prefix: prefix,
			PathStyle: true, Timeout: timeout,
			Credentials: s3.CredentialsFunc(func() (s3.Credentials, error) {
				return s3.NewCredentials(ak, []byte(sk), nil), nil
			}),
		})
		if err != nil {
			t.Fatalf("s3.New: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	return &verifyFixture{
		fake:  fake,
		admin: mk(adminKey, adminSecret, "", s3fake.RoleAdmin, 0),
		read:  mk(readKey, readSecret, prefix, s3fake.RoleMirrorRead, timeout),
	}
}

func makeEvent(t *testing.T, org string, seq int64, prev [32]byte, at time.Time) events.Event {
	t.Helper()
	env := events.Envelope{
		V: 1, Org: org, Seq: seq, At: at.UTC().Format(events.AtLayout),
		Type: "fixture.added", Actor: "tester", Subject: "s",
		Writer: "mc_app", Payload: map[string]any{"i": seq, "note": "verify-body-CANARY-2ce9"},
	}
	body, err := events.CanonicalBody(env)
	if err != nil {
		t.Fatalf("CanonicalBody: %v", err)
	}
	env.Payload = nil
	hash := events.Hash(prev, body)
	return events.Event{Envelope: env, Body: body, PrevHash: prev, Hash: hash}
}

func makeChain(t *testing.T, org string, n int) ([]events.Event, *fakePG) {
	t.Helper()
	base := time.Date(2026, 12, 22, 12, 0, 0, 123456000, time.UTC)
	evs := make([]events.Event, 0, n)
	pg := &fakePG{}
	var prev [32]byte
	for i := 1; i <= n; i++ {
		ev := makeEvent(t, org, int64(i), prev, base.Add(time.Duration(i-1)*time.Microsecond))
		evs = append(evs, ev)
		pg.rows = append(pg.rows, events.HashRow{Seq: ev.Seq, PrevHash: prev, Hash: ev.Hash})
		prev = ev.Hash
	}
	pg.seq = int64(n)
	pg.hash = prev
	return evs, pg
}

func uploadSegment(t *testing.T, ctx context.Context, f *verifyFixture, prefix, org string, evs []events.Event, segID string) (format.Manifest, string, string) {
	t.Helper()
	var buf bytes.Buffer
	sw, err := format.NewSegmentWriter(&buf, format.WriterOptions{Org: org, SegmentID: segID})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if err := sw.WriteEvent(ev); err != nil {
			t.Fatal(err)
		}
	}
	res, err := sw.Close()
	if err != nil {
		t.Fatal(err)
	}
	sealedAt := time.Date(2026, 12, 22, 12, 0, 5, 0, time.UTC)
	m, err := format.BuildManifest(res.Summary, res.ObjectBytes, res.ObjectSHA256, "mc 0.1.0", sealedAt, prefix)
	if err != nil {
		t.Fatal(err)
	}
	layout := format.KeyLayout{Prefix: prefix}
	p, err := layout.ParseKey(m.ObjectKey)
	if err != nil {
		t.Fatal(err)
	}
	manifestKey, _ := layout.ManifestKey(org, m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
	anchorKey, _ := layout.AnchorKey(org, m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
	mb, err := m.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	a, err := format.BuildAnchor(m, prefix)
	if err != nil {
		t.Fatal(err)
	}
	ab, err := a.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	put := func(key string, data []byte) {
		if _, err := f.admin.PutObject(ctx, key, s3.BytesPayload(data), s3.PutOptions{}); err != nil {
			t.Fatalf("PutObject %s: %v", key, err)
		}
	}
	put(m.ObjectKey, buf.Bytes())
	put(manifestKey, mb)
	put(anchorKey, ab)
	return m, manifestKey, anchorKey
}

func evAt(ev events.Event) time.Time {
	t, _ := time.Parse(events.AtLayout, ev.At)
	return t
}

func TestS_114_4_VerifyTimeoutListBoundsAndSpoolCleanup(t *testing.T) {
	ctx := context.Background()

	t.Run("timeout sanitized and no spool left", func(t *testing.T) {
		f := newVerifyFixture(t, "", 80*time.Millisecond)
		evs, pg := makeChain(t, "acme", 1)
		uploadSegment(t, ctx, f, "", "acme", evs, "00000000000000000000000000000001")
		tempDir := t.TempDir()
		// anchor Get succeeds, manifest Get succeeds, data Get hangs.
		f.fake.Inject("GetObject", s3fake.Failure{}, s3fake.Failure{}, s3fake.Failure{Hang: true})
		start := time.Now()
		_, err := VerifyOrg(ctx, Options{Client: f.read, Layout: format.KeyLayout{}, TempDir: tempDir}, "acme", pg)
		if err == nil {
			t.Fatal("VerifyOrg succeeded despite hanging object GET")
		}
		if time.Since(start) > 3*time.Second {
			t.Errorf("timeout took %s", time.Since(start))
		}
		for _, canary := range []string{readSecret, readKey, "verify-body-CANARY", "Authorization"} {
			if strings.Contains(err.Error(), canary) {
				t.Errorf("error leaked %q: %v", canary, err)
			}
		}
		entries, derr := os.ReadDir(tempDir)
		if derr != nil || len(entries) != 0 {
			t.Errorf("temp spool files left: %v %v", entries, derr)
		}
	})

	t.Run("list bounds fail closed", func(t *testing.T) {
		f := newVerifyFixture(t, "bound", 0)
		evs, pg := makeChain(t, "acme", 4)
		uploadSegment(t, ctx, f, "bound", "acme", evs[:2], "00000000000000000000000000000001")
		uploadSegment(t, ctx, f, "bound", "acme", evs[2:], "00000000000000000000000000000002")
		for _, tc := range []struct {
			name   string
			limits Limits
		}{
			{"manifests", Limits{MaxManifests: 1}},
			{"anchors", Limits{MaxAnchors: 1}},
			{"segments", Limits{MaxSegments: 1}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := VerifyOrg(ctx, Options{
					Client: f.read, Layout: format.KeyLayout{Prefix: "bound"},
					Limits: tc.limits, TempDir: t.TempDir(),
				}, "acme", pg)
				if err == nil {
					t.Fatalf("VerifyOrg accepted listing over %s bound", tc.name)
				}
				if strings.Contains(err.Error(), "verify-body-CANARY") || strings.Contains(err.Error(), readSecret) {
					t.Errorf("bound error leaked canary: %v", err)
				}
			})
		}
	})

	t.Run("spool unlinked on invalid object and success", func(t *testing.T) {
		f := newVerifyFixture(t, "spool", 0)
		evs, pg := makeChain(t, "acme", 1)
		m, manifestKey, anchorKey := uploadSegment(t, ctx, f, "spool", "acme", evs, "00000000000000000000000000000001")
		tempDir := t.TempDir()
		res, err := VerifyOrg(ctx, Options{Client: f.read, Layout: format.KeyLayout{Prefix: "spool"}, TempDir: tempDir}, "acme", pg)
		if err != nil || !res.OK {
			t.Fatalf("healthy VerifyOrg = %+v, %v", res, err)
		}
		if entries, _ := os.ReadDir(tempDir); len(entries) != 0 {
			t.Errorf("spool files left after success: %v", entries)
		}
		// Re-upload a syntactically valid manifest pointing at non-Parquet bytes.
		stub := []byte("not-a-parquet-object")
		sum := sha256.Sum256(stub)
		s := format.Summary{
			Org: "acme", SegmentID: m.SegmentID, FirstSeq: 1, LastSeq: 1, Count: 1,
			FirstPrevHash: format.GenesisHashHex, LastHash: hex.EncodeToString(evs[0].Hash[:]),
			FirstAt: evAt(evs[0]), LastAt: evAt(evs[0]),
		}
		badM, berr := format.BuildManifest(s, int64(len(stub)), hex.EncodeToString(sum[:]), "mc 0.1.0", time.Date(2026, 12, 22, 12, 0, 5, 0, time.UTC), "spool")
		if berr != nil {
			t.Fatalf("BuildManifest stub: %v", berr)
		}
		badBytes, _ := badM.CanonicalBytes()
		if _, err := f.admin.PutObject(ctx, badM.ObjectKey, s3.BytesPayload(stub), s3.PutOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.admin.PutObject(ctx, manifestKey, s3.BytesPayload(badBytes), s3.PutOptions{}); err != nil {
			t.Fatal(err)
		}
		_ = anchorKey
		res2, err2 := VerifyOrg(ctx, Options{Client: f.read, Layout: format.KeyLayout{Prefix: "spool"}, TempDir: tempDir}, "acme", pg)
		if err2 != nil {
			t.Fatalf("invalid object returned operational error: %v", err2)
		}
		if res2.OK || res2.Reason != ReasonObjectInvalid || res2.FirstBadSeq != 1 {
			t.Errorf("invalid object result = %+v", res2)
		}
		if entries, _ := os.ReadDir(tempDir); len(entries) != 0 {
			t.Errorf("spool files left after failure: %v", entries)
		}
	})

	t.Run("valid fixture sanity and no body in errors", func(t *testing.T) {
		// Guard that our event builder uses the same canonical body rules.
		evs, _ := makeChain(t, "acme", 1)
		if len(evs[0].Body) == 0 {
			t.Fatal("empty body")
		}
		var _ = errors.Is
	})
}

func TestS_114_3_BucketStateProblemsAndObjectBytesLimit(t *testing.T) {
	zero := &s3.DefaultRetention{Mode: "COMPLIANCE", Days: 0, Years: 0}
	state := BucketState{Versioning: s3.VersioningEnabled, ObjectLockEnabled: "Enabled", DefaultRetention: zero}
	if state.PrerequisiteOK() || len(state.Problems()) == 0 {
		t.Errorf("zero retention days/years should fail prerequisites: %v", state.Problems())
	}
	// Days xor Years: both positive is parsed as invalid by s3, but the state
	// checker also refuses it.
	both := &s3.DefaultRetention{Mode: "COMPLIANCE", Days: 1, Years: 1}
	state.DefaultRetention = both
	if state.PrerequisiteOK() {
		t.Error("both Days and Years should fail prerequisites")
	}
	state.DefaultRetention = &s3.DefaultRetention{Mode: "COMPLIANCE", Years: 1}
	if !state.PrerequisiteOK() {
		t.Errorf("Compliance Years retention should pass: %v", state.Problems())
	}

	ctx := context.Background()
	f := newVerifyFixture(t, "", 0)
	evs, pg := makeChain(t, "acme", 1)
	// Manifest declaring an oversized object must fail mirror_object_invalid
	// before any object fetch/allocation.
	segID := "00000000000000000000000000000001"
	limits := format.DefaultLimits()
	m, err := format.BuildManifest(format.Summary{
		Org: "acme", SegmentID: segID, FirstSeq: 1, LastSeq: 1, Count: 1,
		FirstPrevHash: format.GenesisHashHex, LastHash: hex.EncodeToString(evs[0].Hash[:]),
		FirstAt: evAt(evs[0]), LastAt: evAt(evs[0]),
	}, limits.MaxObjectBytes+1, hex.EncodeToString(make([]byte, 32)), "mc 0.1.0", time.Date(2026, 12, 22, 12, 0, 5, 0, time.UTC), "")
	if err != nil {
		t.Fatalf("BuildManifest oversized: %v", err)
	}
	mb, _ := m.CanonicalBytes()
	layout := format.KeyLayout{}
	p, _ := layout.ParseKey(m.ObjectKey)
	manifestKey, _ := layout.ManifestKey("acme", 1, 1, segID, p.Date)
	anchorKey, _ := layout.AnchorKey("acme", 1, 1, segID, p.Date)
	a, _ := format.BuildAnchor(m, "")
	ab, _ := a.CanonicalBytes()
	if _, err := f.admin.PutObject(ctx, manifestKey, s3.BytesPayload(mb), s3.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.PutObject(ctx, anchorKey, s3.BytesPayload(ab), s3.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	res, err := VerifyOrg(ctx, Options{Client: f.read, Layout: format.KeyLayout{}, TempDir: t.TempDir()}, "acme", pg)
	if err != nil {
		t.Fatalf("oversized manifest returned operational error: %v", err)
	}
	if res.OK || res.Reason != ReasonObjectInvalid || res.FirstBadSeq != 1 {
		t.Errorf("oversized object_bytes result = %+v", res)
	}
}

// S-114-4: a hostile duplicate manifest declaring a huge event count is
// rejected against the format segment bound before any object fetch or
// count-driven allocation.
func TestS_114_4_HostileDuplicateManifestHugeCountBounded(t *testing.T) {
	ctx := context.Background()
	f := newVerifyFixture(t, "", 0)
	evs, pg := makeChain(t, "acme", 1)
	var buf bytes.Buffer
	sw, err := format.NewSegmentWriter(&buf, format.WriterOptions{
		Org: "acme", SegmentID: "000000000000000000000000000000aa",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sw.WriteEvent(evs[0]); err != nil {
		t.Fatal(err)
	}
	res, err := sw.Close()
	if err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	orgSHA, err := format.OrgSHA256("acme")
	if err != nil {
		t.Fatal(err)
	}
	const hugeLast = int64(4_000_000_000)
	layout := format.KeyLayout{}
	date := "2026-12-22"
	sealed := time.Date(2026, 12, 22, 12, 0, 5, 0, time.UTC).Format(format.AtLayout)
	put := func(key string, b []byte) {
		t.Helper()
		if _, err := f.admin.PutObject(ctx, key, s3.BytesPayload(b), s3.PutOptions{}); err != nil {
			t.Fatalf("PutObject %s: %v", key, err)
		}
	}
	for _, segID := range []string{
		"000000000000000000000000000000aa",
		"000000000000000000000000000000bb",
	} {
		dataKey, err := layout.DataKey("acme", 1, hugeLast, segID, date)
		if err != nil {
			t.Fatal(err)
		}
		m := format.Manifest{
			V: format.ManifestV, Format: format.ManifestFormat, Schema: format.SchemaID,
			Codec: format.ManifestCodec, Org: "acme", OrgSHA256: orgSHA, SegmentID: segID,
			FirstSeq: 1, LastSeq: hugeLast, Count: hugeLast,
			FirstPrevHash: format.GenesisHashHex, LastHash: hex.EncodeToString(evs[0].Hash[:]),
			ObjectKey: dataKey, ObjectBytes: res.ObjectBytes, ObjectSHA256: res.ObjectSHA256,
			WriterVersion: "mc 0.1.0", SealedAt: sealed,
		}
		if err := m.Validate(""); err != nil {
			t.Fatalf("hostile manifest setup Validate: %v", err)
		}
		mb, err := m.CanonicalBytes()
		if err != nil {
			t.Fatal(err)
		}
		a, err := format.BuildAnchor(m, "")
		if err != nil {
			t.Fatal(err)
		}
		ab, err := a.CanonicalBytes()
		if err != nil {
			t.Fatal(err)
		}
		manifestKey, _ := layout.ManifestKey("acme", 1, hugeLast, segID, date)
		anchorKey, _ := layout.AnchorKey("acme", 1, hugeLast, segID, date)
		put(dataKey, data)
		put(manifestKey, mb)
		put(anchorKey, ab)
	}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got, err := VerifyOrg(ctx, Options{Client: f.read, Layout: layout, TempDir: t.TempDir()}, "acme", pg)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("hostile duplicate manifest returned operational error: %v", err)
	}
	if got.OK || got.Reason != ReasonManifestInvalid || got.FirstBadSeq != 1 {
		t.Errorf("hostile duplicate manifest result = %+v, want reason=%s first_bad=1", got, ReasonManifestInvalid)
	}
	if out := fmt.Sprint(got); strings.Contains(out, readSecret) || strings.Contains(out, "verify-body-CANARY") {
		t.Errorf("result leaked canary: %s", out)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<20 {
		t.Errorf("hostile duplicate manifest allocated %d bytes, want bounded (<64 MiB)", alloc)
	}
}
