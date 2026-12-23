package mirror

// S-72-1: pool-capacity multi-org progress, bounded-memory streaming of large
// bodies and fail-closed planned-range mismatches.
import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func (e *mirrorEnv) mirrorPoolWithMaxConns(t *testing.T, maxConns int32) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(e.db.DSNAs(store.RoleMirror))
	if err != nil {
		t.Fatalf("parse mirror pool config: %v", err)
	}
	cfg.MaxConns = maxConns
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open mirror pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestS_72_1_PoolBoundMultiOrgDiscovery(t *testing.T) {
	env := newMirrorEnv(t, "")
	ctx := context.Background()
	pool := env.mirrorPoolWithMaxConns(t, 2)
	orgs := []string{"org1", "org2", "org3"}
	for i, org := range orgs {
		appendEvents(t, ctx, env.app, org, 1, testBaseTime.Add(time.Duration(i)*time.Second))
	}
	m := testMirrorSettings(t, "", func(m *settings.Mirror) {
		m.PollInterval = time.Second
		m.SegmentMaxEvents = 1
	})
	exp := env.exporter(t, m, func(o *Options) {
		o.Pool = pool
		o.Sleep = nil // real poll sleep; discovery must keep making progress
	})
	startExporter(t, exp)

	allCaughtUp := func() bool {
		for _, org := range orgs {
			if readState(t, ctx, env.admin, org).lastSeq != 1 {
				return false
			}
		}
		return true
	}
	waitFor(t, "all orgs mirror with MaxConns=2", allCaughtUp)

	// Discovery and backfill must continue for already-mirrored orgs and a
	// newly appearing org while the pool stays at MaxConns=2.
	appendEvents(t, ctx, env.app, "org1", 1, testBaseTime.Add(time.Minute))
	appendEvents(t, ctx, env.app, "org4", 1, testBaseTime.Add(time.Minute))
	waitFor(t, "post-backfill discovery continues", func() bool {
		return readState(t, ctx, env.admin, "org1").lastSeq == 2 &&
			readState(t, ctx, env.admin, "org4").lastSeq == 1
	})
	for _, org := range []string{"org1", "org2", "org3", "org4"} {
		st := readState(t, ctx, env.admin, org)
		if st.lastSeq < 1 || st.consecutiveFailures != 0 || st.lastErrorValid || !st.lastSuccessAt.Valid {
			t.Errorf("%s state = %+v", org, st)
		}
	}
	objs := listAllObjects(t, ctx, env.adminClient, "v1/orgs/")
	manifests, anchors := 0, 0
	for key := range objs {
		switch {
		case strings.Contains(key, "/manifests/"):
			manifests++
		case strings.Contains(key, "/anchors/"):
			anchors++
		}
	}
	if manifests != 5 || anchors != 5 {
		t.Errorf("manifests=%d anchors=%d, want 5/5 across 4 orgs", manifests, anchors)
	}
}

func appendLargeEvents(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string, n, payloadBytes int, start time.Time) {
	t.Helper()
	// Bodies are ~1 MiB as in production, but mostly repetitive with sparse
	// incompressible chunks so the zstd segment still exceeds the 64 KiB
	// multipart part size without making the in-process s3fake store a huge
	// object in the heap measurement.
	rng := rand.New(rand.NewSource(120))
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	payloadBuf := bytes.Repeat([]byte{'a'}, payloadBytes)
	for i := 0; i+16 <= len(payloadBuf); i += 1024 {
		for j := 0; j < 16; j++ {
			payloadBuf[i+j] = alphabet[rng.Intn(len(alphabet))]
		}
	}
	payload := string(payloadBuf)
	drafts := make([]events.Draft, n)
	for i := range drafts {
		drafts[i] = events.Draft{
			Type:    "fixture.added",
			Actor:   "tester",
			Subject: fmt.Sprintf("s-%d", i+1),
			Payload: map[string]any{"blob": payload},
			At:      start.Add(time.Duration(i) * time.Microsecond),
		}
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin large append: %v", err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog()
	log.Clock = func() time.Time { return start }
	if _, err := log.Append(ctx, tx, org, drafts...); err != nil {
		t.Fatalf("append large events: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit large append: %v", err)
	}
}

func TestS_72_1_StreamingExportBoundedMemoryLargeBodies(t *testing.T) {
	env := newMirrorEnv(t, "")
	ctx := context.Background()
	const (
		rows             = 52
		payloadSize      = events.MaxBodyBytes - 1024 // canonical body just under 1 MiB
		partBytes        = 64 * 1024
		rowGroupMaxBytes = 3 * 1024 * 1024
		segmentMaxBytes  = 64 * 1024 * 1024
		// The format writer's zstd encoder allocates a fixed history buffer
		// (~16 MiB) the first time it compresses a page larger than 128 KiB,
		// so the streaming peak floor is ~25-29 MiB regardless of row count.
		// Keep the limit above that fixed floor while full-page
		// materialization (rows * ~1 MiB) exceeds 1.5x the limit.
		memoryLimit = 32 * 1024 * 1024
	)
	appendLargeEvents(t, ctx, env.app, "acme", rows, payloadSize, testBaseTime)
	var maxBody int64
	if err := env.admin.QueryRow(ctx, `SELECT max(octet_length(body)) FROM public.events WHERE org_id='acme'`).Scan(&maxBody); err != nil {
		t.Fatal(err)
	}
	if maxBody < 1024*1024-2048 || maxBody > events.MaxBodyBytes {
		t.Fatalf("large fixture body = %d bytes, want ~1 MiB", maxBody)
	}
	// Non-vacuity guard: a full-page materialization of the planned segment
	// must clearly exceed the memory limit so streaming is actually proven.
	fullPageBytes := int64(rows) * maxBody
	if fullPageBytes < memoryLimit*3/2 {
		t.Fatalf("fixture not non-vacuous: full-page %d bytes < 1.5x limit %d", fullPageBytes, memoryLimit)
	}

	m := testMirrorSettings(t, "", func(m *settings.Mirror) {
		m.SegmentMaxEvents = rows
		m.SegmentMaxBytes = segmentMaxBytes
		m.RowGroupMaxRows = 1
		m.RowGroupMaxBytes = rowGroupMaxBytes
		m.PartBytes = partBytes
		m.PollInterval = time.Second
	})
	// Run the export on one P: the format writer's zstd codec pools its
	// ~16 MiB-history encoder in a sync.Pool. A GC clears pooled encoders, and
	// if the exporter goroutine migrates between Ps a new encoder can be
	// allocated while the old one is still reachable from another P's pooled
	// slot, temporarily holding multiple encoders (~17 MiB each). That made the
	// peak vary with CPU/scheduler conditions and exceed the limit on CI. One P
	// keeps reusing the single pooled encoder.
	oldProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(oldProcs)
	readLive := func() uint64 {
		samples := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
		metrics.Read(samples)
		return samples[0].Value.Uint64()
	}
	var baseLive, peak atomic.Uint64
	var measured atomic.Int64
	// Measure only while the exporter is blocked waiting for an UploadPart
	// response (the ~831 KiB object takes ~13 parts at 64 KiB). An asynchronous
	// sampler also catches transient per-row JSON decode buffers that are live
	// only while a row is being decoded, making the measured peak depend on
	// timing. /gc/heap/live:bytes is the live heap marked by the completed GC,
	// so it excludes unreachable garbage and allocations after the GC returns.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Query().Has("partNumber") {
			runtime.GC()
			live := readLive()
			measured.Add(1)
			if base := baseLive.Load(); live > base {
				delta := live - base
				for {
					old := peak.Load()
					if delta <= old || peak.CompareAndSwap(old, delta) {
						break
					}
				}
			}
		}
		env.fake.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	uploadClient, err := s3.New(s3.Config{
		Endpoint: proxy.URL, Region: testRegion, Bucket: testBucket, PathStyle: true,
		Credentials: s3.CredentialsFunc(func() (s3.Credentials, error) {
			return s3.NewCredentials(testMirrorKey, []byte(testMirrorSecret), nil), nil
		}),
	})
	if err != nil {
		t.Fatalf("s3.New upload proxy client: %v", err)
	}
	t.Cleanup(func() { _ = uploadClient.Close() })
	exp := env.exporter(t, m, func(o *Options) { o.Client = uploadClient })

	runtime.GC()
	baseLive.Store(readLive())

	started := time.Now()
	runExporterCancelTimeout(t, exp, 60*time.Second, 30*time.Second, func() bool {
		return readState(t, ctx, env.admin, "acme").lastSeq == rows
	})
	elapsed := time.Since(started)
	peakDelta := peak.Load()

	st := readState(t, ctx, env.admin, "acme")
	if st.lastSeq != rows || st.consecutiveFailures != 0 || st.lastErrorValid {
		t.Fatalf("state = %+v", st)
	}
	raw := objectBytes(t, ctx, env.adminClient, st.lastManifestKey)
	mf, err := format.DecodeManifest(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	if mf.Count != rows || mf.FirstSeq != 1 || mf.LastSeq != rows {
		t.Fatalf("manifest = count %d range %d..%d, want %d rows 1..%d", mf.Count, mf.FirstSeq, mf.LastSeq, rows, rows)
	}
	if mf.ObjectBytes <= int64(m.PartBytes) {
		t.Errorf("object bytes = %d, want > part bytes %d (multipart)", mf.ObjectBytes, m.PartBytes)
	}
	counts := operationCounts(env.fake)
	if counts["CreateMultipartUpload"] < 1 || counts["UploadPart"] < 2 || counts["ListMultipartUploads"] != 0 {
		t.Errorf("multipart operations = %v", counts)
	}
	if got := measured.Load(); got < 2 || got != int64(counts["UploadPart"]) {
		t.Errorf("measured %d UploadPart live-heap samples, want %d (>=2)", got, counts["UploadPart"])
	}
	data := objectBytes(t, ctx, env.adminClient, mf.ObjectKey)
	summary, err := format.VerifySegment(bytes.NewReader(data), int64(len(data)), format.Limits{
		SegmentMaxEvents:    rows,
		SegmentMaxBodyBytes: segmentMaxBytes,
		RowGroupMaxRows:     1,
		RowGroupMaxBytes:    rowGroupMaxBytes,
	})
	if err != nil {
		t.Fatalf("VerifySegment large bodies: %v", err)
	}
	if summary.Count != rows || summary.LastSeq != rows || summary.LastHash != mf.LastHash {
		t.Errorf("summary = %+v, want %d rows", summary, rows)
	}
	// A full-page materialization would hold rows * ~1 MiB (~52 MiB) live in
	// planSegment/exportSegment. Streaming must stay well below the limit
	// while keeping multipart parts and row groups tiny.
	if peakDelta > memoryLimit {
		t.Errorf("peak live heap delta = %d bytes, want <= %d bytes (rows=%d, body=%d)", peakDelta, memoryLimit, rows, maxBody)
	}
	t.Logf("measured peak heap delta: %d bytes (limit %d, full page ~%d, runtime %s, object %d bytes, uploaded parts %d) for %d rows of ~%d bytes",
		peakDelta, memoryLimit, fullPageBytes, elapsed, mf.ObjectBytes, counts["UploadPart"], rows, maxBody)
}

func TestS_72_1_StreamingRangeMismatchFailsClosed(t *testing.T) {
	env := newMirrorEnv(t, "")
	ctx := context.Background()
	appendEvents(t, ctx, env.app, "acme", 2, testBaseTime)
	m := testMirrorSettings(t, "", func(m *settings.Mirror) { m.SegmentMaxEvents = 2 })
	exp := env.exporter(t, m, nil)
	conn, ok, err := exp.tryLock(ctx, "acme")
	if err != nil || !ok {
		t.Fatalf("tryLock: ok=%v err=%v", ok, err)
	}
	defer releaseOrgLock("acme", conn)
	r := &orgRunner{
		exp:    exp,
		org:    "acme",
		db:     conn,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if err := r.ensureAndLoad(ctx); err != nil {
		t.Fatal(err)
	}
	plan, err := r.planSegment(ctx, r.state.lastSeq, r.state.lastHash)
	if err != nil {
		t.Fatal(err)
	}
	if plan == nil || plan.firstSeq != 1 || plan.lastSeq != 2 || plan.count != 2 || !plan.caughtUp || plan.dataKey == "" {
		t.Fatalf("plan = %+v", plan)
	}
	// Remove the last planned row after planning; export must fail closed on
	// the planned range instead of exporting a mismatched/short segment.
	if _, err := env.admin.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = env.admin.Exec(context.Background(), `ALTER TABLE public.events ENABLE TRIGGER ALL`)
	}()
	if _, err := env.admin.Exec(ctx, `DELETE FROM public.events WHERE org_id = 'acme' AND seq = 2`); err != nil {
		t.Fatal(err)
	}
	err = r.exportSegment(ctx, plan)
	if err == nil {
		t.Fatal("exportSegment succeeded despite missing planned row")
	}
	var ve *verifyError
	if !errors.As(err, &ve) || ve.reason != events.ReasonTailTruncated || ve.seq != 2 {
		t.Errorf("exportSegment error = %v, want tail_truncated seq 2", err)
	}
	if objs := listAllObjects(t, ctx, env.adminClient, "v1/orgs/"); len(objs) != 0 {
		t.Errorf("mismatched range exported objects: %v", objs)
	}
	if uploads := env.fake.Uploads(); len(uploads) != 0 {
		t.Errorf("mismatched range left uploads: %+v", uploads)
	}
}
