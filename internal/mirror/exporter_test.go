package mirror

// S-72-1: mirror exporter backfill/segments/multipart/abort, tamper fail-closed, crash-window reconcile, conditional compare, CAS/duplicates and advisory lock.
import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

func TestS_72_1_BackfillMultiOrgMultiSegment(t *testing.T) {
	env := newMirrorEnv(t, "mirror-root")
	ctx := context.Background()
	start := testBaseTime
	acmeEvs := appendEvents(t, ctx, env.app, "acme", 7, start)
	betaEvs := appendEvents(t, ctx, env.app, "beta", 3, start.Add(10*time.Second))
	m := testMirrorSettings(t, "mirror-root", func(m *settings.Mirror) {
		m.SegmentMaxEvents = 3
		m.RowGroupMaxRows = 2
		m.RowGroupMaxBytes = 4 * 1024 * 1024
	})
	var logBuf syncLogBuffer
	exp := env.exporter(t, m, func(o *Options) {
		o.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))
	})
	runExporterCancel(t, exp, func() bool {
		return readState(t, ctx, env.admin, "acme").lastSeq == 7 &&
			readState(t, ctx, env.admin, "beta").lastSeq == 3
	})

	for org, evs := range map[string][]events.Event{"acme": acmeEvs, "beta": betaEvs} {
		st := readState(t, ctx, env.admin, org)
		if st.lastSeq != int64(len(evs)) || !bytes.Equal(st.lastHash, evs[len(evs)-1].Hash[:]) {
			t.Errorf("%s state = seq %d hash %x, want seq %d hash %x", org, st.lastSeq, st.lastHash, len(evs), evs[len(evs)-1].Hash)
		}
		if st.consecutiveFailures != 0 || st.lastErrorValid || !st.lastSuccessAt.Valid || !st.lastAttemptAt.Valid {
			t.Errorf("%s state failure/success fields = %+v", org, st)
		}
		if st.lastManifestKey == "" || st.lastAnchorKey == "" {
			t.Errorf("%s state missing keys: %+v", org, st)
		}
	}

	root := orgRootFor(env, "acme")
	prefix := env.prefix + "/"
	all := listAllObjects(t, ctx, env.adminClient, prefix)
	var segCount, manifestCount, anchorCount int
	for key := range all {
		switch {
		case strings.Contains(key, "/segments/"):
			segCount++
		case strings.Contains(key, "/manifests/"):
			manifestCount++
		case strings.Contains(key, "/anchors/"):
			anchorCount++
		default:
			t.Errorf("unexpected key %s", key)
		}
	}
	if segCount != 4 || manifestCount != 4 || anchorCount != 4 {
		t.Fatalf("objects segments=%d manifests=%d anchors=%d, want 4/4/4", segCount, manifestCount, anchorCount)
	}

	limits := format.Limits{SegmentMaxEvents: 3, RowGroupMaxRows: 2, RowGroupMaxBytes: 4 * 1024 * 1024}
	layout := format.KeyLayout{Prefix: "mirror-root"}
	manifests := listAllObjects(t, ctx, env.adminClient, env.prefix+"/v1/orgs/")
	verified := map[string]int{}
	for key := range manifests {
		if !strings.Contains(key, "/manifests/") {
			continue
		}
		raw := objectBytes(t, ctx, env.adminClient, key)
		mf, err := format.DecodeManifest(raw, layout.Prefix)
		if err != nil {
			t.Fatalf("DecodeManifest %s: %v", key, err)
		}
		mk, ak, err := manifestObjectKeys(mf, layout)
		if err != nil || mk != key {
			t.Fatalf("manifest key layout %s -> %s, %v", key, mk, err)
		}
		anchorRaw := objectBytes(t, ctx, env.adminClient, ak)
		anchor, err := format.DecodeAnchor(anchorRaw, layout.Prefix)
		if err != nil {
			t.Fatalf("DecodeAnchor %s: %v", ak, err)
		}
		if err := anchor.MatchesManifest(mf, layout.Prefix); err != nil {
			t.Fatalf("anchor mismatch: %v", err)
		}
		data := objectBytes(t, ctx, env.adminClient, mf.ObjectKey)
		if int64(len(data)) != mf.ObjectBytes || sha256Hex(data) != mf.ObjectSHA256 {
			t.Errorf("data object size/sha mismatch for %s", mf.ObjectKey)
		}
		summary, err := format.VerifySegment(bytes.NewReader(data), int64(len(data)), limits)
		if err != nil {
			t.Fatalf("VerifySegment %s: %v", mf.ObjectKey, err)
		}
		if summary.Org != mf.Org || summary.FirstSeq != mf.FirstSeq || summary.LastSeq != mf.LastSeq ||
			summary.Count != mf.Count || summary.FirstPrevHash != mf.FirstPrevHash || summary.LastHash != mf.LastHash {
			t.Errorf("summary %+v does not match manifest %+v", summary, mf)
		}
		if mf.WriterVersion != WriterVersion {
			t.Errorf("writer_version = %q, want %q", mf.WriterVersion, WriterVersion)
		}
		sealedAt, err := time.Parse(format.AtLayout, mf.SealedAt)
		if err != nil || sealedAt.Before(summary.LastAt.UTC()) {
			t.Errorf("sealed_at %q before last event at %s (err %v)", mf.SealedAt, summary.LastAt, err)
		}
		verified[mf.Org]++
	}
	if verified["acme"] != 3 || verified["beta"] != 1 {
		t.Errorf("verified manifests by org = %v, want acme 3 beta 1", verified)
	}
	// Small segments used single conditional PutObject, not multipart.
	counts := operationCounts(env.fake)
	if counts["CreateMultipartUpload"] != 0 || counts["UploadPart"] != 0 || counts["CompleteMultipartUpload"] != 0 {
		t.Errorf("small-segment run used multipart: %v", counts)
	}
	if counts["PutObject"] != 12 {
		t.Errorf("PutObject count = %d, want 12 (4 data + 4 manifest + 4 anchor)", counts["PutObject"])
	}
	_ = root
	logs := logBuf.String()
	if logs == "" || !strings.Contains(logs, "mirror segment committed") {
		t.Errorf("exporter log missing committed segment events: %q", logs)
	}
	for _, forbidden := range []string{"event-body-CANARY", testMirrorSecret, testMirrorKey, "Authorization"} {
		if strings.Contains(logs, forbidden) {
			t.Errorf("exporter log leaked %q: %s", forbidden, logs)
		}
	}
}

func TestS_72_1_SegmentBoundsBytesAndOpenTime(t *testing.T) {
	t.Run("segment byte bound seals before exceeding", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		evs := appendEvents(t, ctx, env.app, "acme", 3, testBaseTime)
		m := testMirrorSettings(t, "", func(m *settings.Mirror) {
			m.SegmentMaxEvents = 100
			m.SegmentMaxBytes = int64(len(evs[0].Body)) + 1
		})
		exp := env.exporter(t, m, nil)
		runExporterCancel(t, exp, func() bool { return readState(t, ctx, env.admin, "acme").lastSeq == 3 })
		objs := listAllObjects(t, ctx, env.adminClient, "v1/orgs/")
		manifests := 0
		for key := range objs {
			if !strings.Contains(key, "/manifests/") {
				continue
			}
			manifests++
			mf, err := format.DecodeManifest(objectBytes(t, ctx, env.adminClient, key), "")
			if err != nil {
				t.Fatal(err)
			}
			if mf.Count != 1 {
				t.Errorf("manifest %s count = %d, want 1 under byte bound", key, mf.Count)
			}
		}
		if manifests != 3 {
			t.Errorf("manifest count = %d, want 3", manifests)
		}
	})

	t.Run("segment open time bound seals non-empty segments", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		appendEvents(t, ctx, env.app, "acme", 3, testBaseTime)
		m := testMirrorSettings(t, "", func(m *settings.Mirror) {
			m.SegmentMaxEvents = 100
			m.SegmentMaxOpen = 100 * time.Millisecond
		})
		var mu sync.Mutex
		now := testBaseTime
		exp := env.exporter(t, m, func(o *Options) {
			o.Now = func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				now = now.Add(time.Second)
				return now
			}
		})
		runExporterCancel(t, exp, func() bool { return readState(t, ctx, env.admin, "acme").lastSeq == 3 })
		objs := listAllObjects(t, ctx, env.adminClient, "v1/orgs/")
		manifests := 0
		for key := range objs {
			if !strings.Contains(key, "/manifests/") {
				continue
			}
			manifests++
			mf, err := format.DecodeManifest(objectBytes(t, ctx, env.adminClient, key), "")
			if err != nil {
				t.Fatal(err)
			}
			if mf.Count < 1 {
				t.Errorf("empty manifest %s", key)
			}
		}
		if manifests < 2 {
			t.Errorf("manifest count = %d, want time bound to split into at least 2 non-empty segments", manifests)
		}
	})
}

func operationCounts(srv *s3fake.Server) map[string]int {
	out := map[string]int{}
	for _, rec := range srv.Requests() {
		out[rec.Operation]++
	}
	return out
}

func TestS_72_1_MultipartStreamingSinglePutAndAbort(t *testing.T) {
	t.Run("multipart streaming", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		appendEvents(t, ctx, env.app, "acme", 5, testBaseTime)
		m := testMirrorSettings(t, "", func(m *settings.Mirror) {
			m.SegmentMaxEvents = 5
			m.PartBytes = 512
			m.RowGroupMaxRows = 2
		})
		exp := env.exporter(t, m, nil)
		runExporterCancel(t, exp, func() bool { return readState(t, ctx, env.admin, "acme").lastSeq == 5 })
		st := readState(t, ctx, env.admin, "acme")
		if st.lastSeq != 5 || st.consecutiveFailures != 0 {
			t.Fatalf("state = %+v", st)
		}
		counts := operationCounts(env.fake)
		if counts["CreateMultipartUpload"] < 1 || counts["CompleteMultipartUpload"] < 1 {
			t.Errorf("multipart operations missing: %v", counts)
		}
		if counts["UploadPart"] < 2 {
			t.Errorf("UploadPart count = %d, want >=2", counts["UploadPart"])
		}
		if counts["ListMultipartUploads"] != 0 {
			t.Errorf("exporter called ListMultipartUploads: %v", counts)
		}
		for _, rec := range env.fake.Requests() {
			if rec.Operation == "UploadPart" {
				if rec.BodyBytes <= 0 || rec.BodyBytes > 512 {
					t.Errorf("UploadPart body bytes = %d, want 1..512", rec.BodyBytes)
				}
			}
		}
		if uploads := env.fake.Uploads(); len(uploads) != 0 {
			t.Errorf("incomplete uploads remain: %+v", uploads)
		}
		raw := objectBytes(t, ctx, env.adminClient, st.lastManifestKey)
		mf, err := format.DecodeManifest(raw, "")
		if err != nil {
			t.Fatal(err)
		}
		if mf.ObjectBytes <= 512 {
			t.Errorf("object bytes = %d, want > part size 512 to force multipart", mf.ObjectBytes)
		}
		data := objectBytes(t, ctx, env.adminClient, mf.ObjectKey)
		if _, err := format.VerifySegment(bytes.NewReader(data), int64(len(data)), format.Limits{SegmentMaxEvents: 5, RowGroupMaxRows: 2}); err != nil {
			t.Fatalf("VerifySegment multipart object: %v", err)
		}
	})

	t.Run("part failure aborts and records failure", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		appendEvents(t, ctx, env.app, "acme", 3, testBaseTime)
		m := testMirrorSettings(t, "", func(m *settings.Mirror) {
			m.SegmentMaxEvents = 3
			m.PartBytes = 128
		})
		env.fake.Inject("UploadPart", s3fake.Failure{Status: http.StatusServiceUnavailable, Code: "SlowDown"})
		var logBuf syncLogBuffer
		sleepCh := make(chan time.Duration, 4)
		exp := env.exporter(t, m, func(o *Options) {
			o.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))
			o.Sleep = func(ctx context.Context, d time.Duration) error {
				select {
				case sleepCh <- d:
				default:
				}
				<-ctx.Done()
				return ctx.Err()
			}
		})
		// Wait for the retry backoff Sleep call before canceling: the failure
		// state is committed before Run handles the session result, so
		// canceling on the state alone can win the Run select and skip the
		// backoff path, leaving sleepCh empty forever.
		run := startExporter(t, exp)
		delay := recvWithin(t, 15*time.Second, "mirror backoff sleep delay", sleepCh)
		if err := run.stop(10 * time.Second); err != nil {
			failWithDump(t, fmt.Sprintf("exporter Run returned %v", err))
		}
		st := readState(t, ctx, env.admin, "acme")
		if st.lastSeq != 0 || !st.lastErrorValid || !strings.Contains(st.lastError, "SlowDown") || st.consecutiveFailures != 1 {
			t.Errorf("failure state = %+v", st)
		}
		if delay < time.Second || delay > 5*time.Minute {
			t.Errorf("backoff delay = %v, want 1s..5m", delay)
		}
		counts := operationCounts(env.fake)
		if counts["AbortMultipartUpload"] < 1 {
			t.Errorf("UploadPart failure did not abort multipart: %v", counts)
		}
		if counts["PutObject"] != 0 {
			t.Errorf("failed segment published objects (PutObject=%d)", counts["PutObject"])
		}
		if uploads := env.fake.Uploads(); len(uploads) != 0 {
			t.Errorf("incomplete uploads remain after abort: %+v", uploads)
		}
		if objs := listAllObjects(t, ctx, env.adminClient, "v1/orgs/"); len(objs) != 0 {
			t.Errorf("objects exist after failed segment: %v", objs)
		}
		logs := logBuf.String()
		if logs == "" || !strings.Contains(logs, "mirror failure") {
			t.Errorf("part failure log missing sanitized event: %q", logs)
		}
		for _, forbidden := range []string{"event-body-CANARY", testMirrorSecret, testMirrorKey} {
			if strings.Contains(st.lastError, forbidden) || strings.Contains(logs, forbidden) {
				t.Errorf("leaked %q in state/log", forbidden)
			}
		}
	})
}

func TestS_72_1_TamperFailClosedSanitizedState(t *testing.T) {
	env := newMirrorEnv(t, "mirror")
	ctx := context.Background()
	appendEvents(t, ctx, env.app, "acme", 5, testBaseTime)
	tamperEventBody(t, ctx, env.admin, "acme", 3)
	m := testMirrorSettings(t, "mirror", func(m *settings.Mirror) {
		m.SegmentMaxEvents = 2
	})
	var logBuf syncLogBuffer
	exp := env.exporter(t, m, func(o *Options) {
		o.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))
		o.Sleep = func(ctx context.Context, _ time.Duration) error {
			<-ctx.Done()
			return ctx.Err()
		}
	})
	runExporterCancel(t, exp, func() bool {
		st := readState(t, ctx, env.admin, "acme")
		return st.consecutiveFailures >= 1
	})
	st := readState(t, ctx, env.admin, "acme")
	if st.lastSeq != 2 {
		t.Errorf("state last_seq = %d, want 2 (earlier committed segment stays, invalid row not exported)", st.lastSeq)
	}
	if !st.lastErrorValid || !strings.Contains(st.lastError, "verify:"+events.ReasonHashMismatch) ||
		!strings.Contains(st.lastError, "first_bad_seq=3") {
		t.Errorf("last_error = %q, want hash_mismatch seq 3", st.lastError)
	}
	if st.consecutiveFailures != 1 || !st.lastSuccessAt.Valid {
		t.Errorf("failure fields = %+v", st)
	}
	objs := listAllObjects(t, ctx, env.adminClient, env.prefix+"/v1/orgs/")
	manifests := 0
	for key := range objs {
		if strings.Contains(key, "/manifests/") {
			manifests++
			raw := objectBytes(t, ctx, env.adminClient, key)
			mf, err := format.DecodeManifest(raw, env.prefix)
			if err != nil {
				t.Fatal(err)
			}
			if mf.LastSeq >= 3 {
				t.Errorf("manifest %s exported invalid sequence range %d..%d", key, mf.FirstSeq, mf.LastSeq)
			}
		}
	}
	if manifests != 1 {
		t.Errorf("manifest count = %d, want 1 (only seq 1..2)", manifests)
	}
	logs := logBuf.String()
	if logs == "" || !strings.Contains(logs, "mirror failure") {
		t.Errorf("tamper failure log missing sanitized event: %q", logs)
	}
	for _, forbidden := range []string{"event-body-CANARY", testMirrorSecret, testMirrorKey} {
		if strings.Contains(st.lastError, forbidden) || strings.Contains(logs, forbidden) {
			t.Errorf("leaked %q in failure state/log", forbidden)
		}
	}
}

func TestS_72_1_CrashWindowsReconciliation(t *testing.T) {
	t.Run("data-only orphan ignored and re-exported", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		evs := appendEvents(t, ctx, env.app, "acme", 3, testBaseTime)
		layout := format.KeyLayout{}
		data, _, _, _, _, _, _ := buildFixtureSegment(t, "acme", evs, "0123456789abcdef0123456789abcdef", testBaseTime.Add(time.Hour), layout, format.DefaultLimits())
		_, orphanManifest, _, _, _, _, _ := buildFixtureSegment(t, "acme", evs, "0123456789abcdef0123456789abcdef", testBaseTime.Add(time.Hour), layout, format.DefaultLimits())
		putAdminObject(t, ctx, env, orphanManifest.ObjectKey, data)
		m := testMirrorSettings(t, "", func(m *settings.Mirror) { m.SegmentMaxEvents = 3 })
		exp := env.exporter(t, m, nil)
		runExporterCancel(t, exp, func() bool { return readState(t, ctx, env.admin, "acme").lastSeq == 3 })
		objs := listAllObjects(t, ctx, env.adminClient, "v1/orgs/")
		if _, ok := objs[orphanManifest.ObjectKey]; !ok {
			t.Errorf("orphan data object was deleted")
		}
		manifests := 0
		for key := range objs {
			if strings.Contains(key, "/manifests/") {
				manifests++
				raw := objectBytes(t, ctx, env.adminClient, key)
				mf, err := format.DecodeManifest(raw, "")
				if err != nil {
					t.Fatal(err)
				}
				if mf.ObjectKey == orphanManifest.ObjectKey {
					t.Errorf("orphan data object was committed with a manifest")
				}
			}
		}
		if manifests != 1 {
			t.Errorf("manifest count = %d, want 1", manifests)
		}
	})

	t.Run("manifest without anchor repaired then advance and continue", func(t *testing.T) {
		env := newMirrorEnv(t, "p")
		ctx := context.Background()
		evs := appendEvents(t, ctx, env.app, "acme", 4, testBaseTime)
		layout := format.KeyLayout{Prefix: "p"}
		data, mf, manifestKey, anchorKey, manifestBytes, _, anchorBytes := buildFixtureSegment(
			t, "acme", evs[:2], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			testBaseTime.Add(time.Hour), layout, format.Limits{SegmentMaxEvents: 2})
		putAdminObject(t, ctx, env, mf.ObjectKey, data)
		putAdminObject(t, ctx, env, manifestKey, manifestBytes)
		// Sanity: expected anchor derived from manifest matches the fixture key.
		if !strings.Contains(anchorKey, "/anchors/") || !strings.Contains(manifestKey, "/manifests/") {
			t.Fatal("bad fixture keys")
		}
		m := testMirrorSettings(t, "p", func(m *settings.Mirror) { m.SegmentMaxEvents = 4 })
		exp := env.exporter(t, m, nil)
		runExporterCancel(t, exp, func() bool { return readState(t, ctx, env.admin, "acme").lastSeq == 4 })
		gotAnchor := objectBytes(t, ctx, env.adminClient, anchorKey)
		if !bytes.Equal(gotAnchor, anchorBytes) {
			t.Errorf("repaired anchor bytes differ from derived anchor")
		}
		objs := listAllObjects(t, ctx, env.adminClient, "p/v1/orgs/")
		manifests, anchors := 0, 0
		for key := range objs {
			switch {
			case strings.Contains(key, "/manifests/"):
				manifests++
			case strings.Contains(key, "/anchors/"):
				anchors++
			}
		}
		if manifests != 2 || anchors != 2 {
			t.Errorf("manifests=%d anchors=%d, want 2/2", manifests, anchors)
		}
		st := readState(t, ctx, env.admin, "acme")
		if st.lastSeq != 4 || st.consecutiveFailures != 0 {
			t.Errorf("state = %+v", st)
		}
	})

	t.Run("anchor without state advances without duplicate", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		evs := appendEvents(t, ctx, env.app, "acme", 2, testBaseTime)
		layout := format.KeyLayout{}
		data, mf, manifestKey, anchorKey, manifestBytes, _, anchorBytes := buildFixtureSegment(
			t, "acme", evs, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			testBaseTime.Add(time.Hour), layout, format.Limits{SegmentMaxEvents: 2})
		putAdminObject(t, ctx, env, mf.ObjectKey, data)
		putAdminObject(t, ctx, env, manifestKey, manifestBytes)
		putAdminObject(t, ctx, env, anchorKey, anchorBytes)
		before := len(env.fake.Requests())
		m := testMirrorSettings(t, "", func(m *settings.Mirror) { m.SegmentMaxEvents = 2 })
		slept := make(chan struct{}, 1)
		exp := env.exporter(t, m, func(o *Options) {
			o.Sleep = func(ctx context.Context, _ time.Duration) error {
				select {
				case slept <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return ctx.Err()
			}
		})
		run := startExporter(t, exp)
		select {
		case <-slept:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for reconcile pass")
		}
		if err := run.stop(10 * time.Second); err != nil {
			t.Fatalf("Run: %v", err)
		}
		st := readState(t, ctx, env.admin, "acme")
		if st.lastSeq != 2 || st.lastManifestKey != manifestKey || st.lastAnchorKey != anchorKey {
			t.Errorf("state = %+v, want seq2 keys fixture", st)
		}
		newReqs := env.fake.Requests()[before:]
		for _, rec := range newReqs {
			switch rec.Operation {
			case "PutObject", "CreateMultipartUpload", "UploadPart", "CompleteMultipartUpload", "AbortMultipartUpload":
				t.Errorf("reconcile issued write operation %s for already committed segment", rec.Operation)
			}
		}
		if objs := listAllObjects(t, ctx, env.adminClient, "v1/orgs/"); len(objs) != 3 {
			t.Errorf("object count = %d, want 3 (data/manifest/anchor)", len(objs))
		}
	})

	t.Run("incomplete multipart ignored", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		appendEvents(t, ctx, env.app, "acme", 2, testBaseTime)
		partialKey := "v1/orgs/822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757/segments/date=2026-12-22/seg-00000000000000000001-00000000000000000002-cccccccccccccccccccccccccccccccc.parquet"
		uploadID, err := env.mirror.CreateMultipartUpload(ctx, partialKey, s3.PutOptions{IfNoneMatch: "*"})
		if err != nil {
			t.Fatalf("create partial upload: %v", err)
		}
		if _, err := env.mirror.UploadPart(ctx, partialKey, uploadID, 1, s3.BytesPayload([]byte("partial-upload-data"))); err != nil {
			t.Fatalf("upload partial part: %v", err)
		}
		m := testMirrorSettings(t, "", func(m *settings.Mirror) { m.SegmentMaxEvents = 2 })
		exp := env.exporter(t, m, nil)
		runExporterCancel(t, exp, func() bool { return readState(t, ctx, env.admin, "acme").lastSeq == 2 })
		if objs := listAllObjects(t, ctx, env.adminClient, "v1/orgs/"); len(objs) != 3 {
			t.Errorf("object count = %d, want 3", len(objs))
		}
		if _, ok := listAllObjects(t, ctx, env.adminClient, "v1/orgs/")[partialKey]; ok {
			t.Errorf("incomplete upload produced a complete object")
		}
		uploads := env.fake.Uploads()
		if len(uploads) != 1 || uploads[0].UploadID != uploadID {
			t.Errorf("exporter did not leave incomplete upload untouched: %+v", uploads)
		}
	})
}

func TestS_72_1_WriteOnceConditionalCompareNoOverwrite(t *testing.T) {
	t.Run("manifest bytes equal/different on 412/409 and ambiguous after-store", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		key := "v1/orgs/test/manifests/date=2026-12-22/seg-manifest.json"
		expected := []byte(`{"canonical":"bytes-equal"}`)
		putAdminObject(t, ctx, env, key, expected)

		for _, fail := range []s3fake.Failure{
			{Status: http.StatusPreconditionFailed, Code: "PreconditionFailed"},
			{Status: http.StatusConflict, Code: "ConditionalRequestConflict"},
		} {
			env.fake.Inject("PutObject", fail)
			if err := putWriteOnce(ctx, env.mirror, key, expected, "application/json", format.MaxManifestBytes); err != nil {
				t.Fatalf("equal existing on conditional %d: %v", fail.Status, err)
			}
			if got := objectBytes(t, ctx, env.adminClient, key); !bytes.Equal(got, expected) {
				t.Fatalf("existing bytes changed")
			}
			if versions := env.fake.Versions(key); len(versions) != 1 {
				t.Errorf("conditional equal produced version count %d, want 1", len(versions))
			}
		}

		different := []byte(`{"canonical":"different-content"}`)
		for _, fail := range []s3fake.Failure{
			{Status: http.StatusPreconditionFailed, Code: "PreconditionFailed"},
			{Status: http.StatusConflict, Code: "ConditionalRequestConflict"},
		} {
			env.fake.Inject("PutObject", fail)
			err := putWriteOnce(ctx, env.mirror, key, different, "application/json", format.MaxManifestBytes)
			if err == nil || !strings.Contains(err.Error(), "conflict") {
				t.Fatalf("different existing on conditional %d: err=%v, want conflict", fail.Status, err)
			}
			if got := objectBytes(t, ctx, env.adminClient, key); !bytes.Equal(got, expected) {
				t.Fatalf("different existing was overwritten")
			}
			if versions := env.fake.Versions(key); len(versions) != 1 {
				t.Errorf("conditional different produced version count %d, want 1", len(versions))
			}
		}

		// Ambiguous AfterStore 500: object lands despite the error; compare succeeds.
		ambiguousKey := "v1/orgs/test/manifests/date=2026-12-22/seg-ambiguous.json"
		env.fake.Inject("PutObject", s3fake.Failure{AfterStore: true, Status: http.StatusInternalServerError, Code: "InternalError"})
		if err := putWriteOnce(ctx, env.mirror, ambiguousKey, expected, "application/json", format.MaxManifestBytes); err != nil {
			t.Fatalf("ambiguous after-store equal compare: %v", err)
		}
		if got := objectBytes(t, ctx, env.adminClient, ambiguousKey); !bytes.Equal(got, expected) {
			t.Fatalf("ambiguous object bytes = %q", got)
		}
	})

	t.Run("anchor conditional equal continues and different fails without overwrite", func(t *testing.T) {
		equalEnv := newMirrorEnv(t, "")
		ctx := context.Background()
		evs := appendEvents(t, ctx, equalEnv.app, "acme", 2, testBaseTime)
		layout := format.KeyLayout{}
		_, mf, manifestKey, anchorKey, _, _, anchorBytes := buildFixtureSegment(
			t, "acme", evs, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			testBaseTime.Add(2*time.Hour), layout, format.Limits{SegmentMaxEvents: 2})
		putAdminObject(t, ctx, equalEnv, anchorKey, anchorBytes)
		m := testMirrorSettings(t, "", func(m *settings.Mirror) { m.SegmentMaxEvents = 2 })
		exp := equalEnv.exporter(t, m, func(o *Options) {
			o.SegmentID = func() (string, error) { return "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nil }
		})
		runExporterCancel(t, exp, func() bool { return readState(t, ctx, equalEnv.admin, "acme").lastSeq == 2 })
		st := readState(t, ctx, equalEnv.admin, "acme")
		if st.lastSeq != 2 || st.lastManifestKey != manifestKey {
			t.Errorf("equal anchor state = %+v, want seq2 manifest %s", st, manifestKey)
		}
		if got := objectBytes(t, ctx, equalEnv.adminClient, anchorKey); !bytes.Equal(got, anchorBytes) {
			t.Errorf("equal anchor bytes changed")
		}
		_ = mf

		diffEnv := newMirrorEnv(t, "")
		diffEvs := appendEvents(t, ctx, diffEnv.app, "acme", 2, testBaseTime)
		_, _, diffManifestKey, diffAnchorKey, _, diffAnchor, _ := buildFixtureSegment(
			t, "acme", diffEvs, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			testBaseTime.Add(2*time.Hour), layout, format.Limits{SegmentMaxEvents: 2})
		// A valid canonical anchor object with different bytes at the expected key.
		diffAnchor.SealedAt = "2026-12-22T11:00:00.000000Z"
		diffBytes, err := diffAnchor.CanonicalBytes()
		if err != nil {
			t.Fatal(err)
		}
		putAdminObject(t, ctx, diffEnv, diffAnchorKey, diffBytes)
		var logBuf syncLogBuffer
		diffExp := diffEnv.exporter(t, m, func(o *Options) {
			o.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))
			o.SegmentID = func() (string, error) { return "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nil }
			o.Sleep = func(ctx context.Context, _ time.Duration) error {
				<-ctx.Done()
				return ctx.Err()
			}
		})
		runExporterCancel(t, diffExp, func() bool {
			return readState(t, ctx, diffEnv.admin, "acme").consecutiveFailures >= 1
		})
		diffState := readState(t, ctx, diffEnv.admin, "acme")
		if diffState.lastSeq != 0 || !diffState.lastErrorValid || !strings.Contains(diffState.lastError, "conflict") {
			t.Errorf("different anchor failure state = %+v", diffState)
		}
		if got := objectBytes(t, ctx, diffEnv.adminClient, diffAnchorKey); !bytes.Equal(got, diffBytes) {
			t.Errorf("different existing anchor was overwritten")
		}
		if versions := diffEnv.fake.Versions(diffAnchorKey); len(versions) != 1 {
			t.Errorf("different anchor version count = %d, want 1", len(versions))
		}
		logs := logBuf.String()
		if logs == "" || !strings.Contains(logs, "mirror failure") {
			t.Errorf("anchor conflict log missing sanitized event: %q", logs)
		}
		if strings.Contains(logs, "different") && strings.Contains(logs, "event-body-CANARY") {
			t.Errorf("log leaked body")
		}
		if strings.Contains(logs, "event-body-CANARY") {
			t.Errorf("log leaked body marker: %q", logs)
		}
		_ = diffManifestKey
	})
}

func TestS_72_1_CASNoRegressionAndDuplicateSegments(t *testing.T) {
	t.Run("AdvanceMirrorState CAS never regresses", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		q := queries.New(env.mirrorPool)
		if err := q.EnsureMirrorState(ctx, "cas-org"); err != nil {
			t.Fatal(err)
		}
		hash5 := bytes.Repeat([]byte{5}, 32)
		now := pgtype.Timestamptz{Time: testBaseTime, Valid: true}
		rows, err := q.AdvanceMirrorState(ctx, queries.AdvanceMirrorStateParams{
			OrgID: "cas-org", LastSeq: 5, LastHash: hash5,
			LastManifestKey: pgtype.Text{String: "m", Valid: true},
			LastAnchorKey:   pgtype.Text{String: "a", Valid: true},
			LastSuccessAt:   now, LastSeq_2: 0,
		})
		if err != nil || rows != 1 {
			t.Fatalf("first advance rows=%d err=%v", rows, err)
		}
		rows, err = q.AdvanceMirrorState(ctx, queries.AdvanceMirrorStateParams{
			OrgID: "cas-org", LastSeq: 2, LastHash: bytes.Repeat([]byte{2}, 32),
			LastManifestKey: pgtype.Text{String: "m2", Valid: true},
			LastAnchorKey:   pgtype.Text{String: "a2", Valid: true},
			LastSuccessAt:   now, LastSeq_2: 0,
		})
		if err != nil || rows != 0 {
			t.Fatalf("stale CAS rows=%d err=%v, want 0", rows, err)
		}
		st := readState(t, ctx, env.admin, "cas-org")
		if st.lastSeq != 5 || !bytes.Equal(st.lastHash, hash5) || st.lastManifestKey != "m" {
			t.Errorf("state after stale CAS = %+v", st)
		}
	})

	t.Run("duplicate overlapping segments after checkpoint regression never overwrite", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		evs := appendEvents(t, ctx, env.app, "acme", 5, testBaseTime)
		layout := format.KeyLayout{}
		data, oldManifest, oldManifestKey, oldAnchorKey, oldManifestBytes, _, oldAnchorBytes := buildFixtureSegment(
			t, "acme", evs, "dddddddddddddddddddddddddddddddd",
			testBaseTime.Add(time.Hour), layout, format.Limits{SegmentMaxEvents: 5})
		putAdminObject(t, ctx, env, oldManifest.ObjectKey, data)
		putAdminObject(t, ctx, env, oldManifestKey, oldManifestBytes)
		putAdminObject(t, ctx, env, oldAnchorKey, oldAnchorBytes)
		if _, err := env.admin.Exec(ctx, `
			INSERT INTO public.mirror_state (org_id, last_seq, last_hash, last_success_at)
			VALUES ('acme', 3, $1, $2)`, evs[2].Hash[:], testBaseTime); err != nil {
			t.Fatalf("seed regressed state: %v", err)
		}
		m := testMirrorSettings(t, "", func(m *settings.Mirror) { m.SegmentMaxEvents = 5 })
		exp := env.exporter(t, m, nil)
		runExporterCancel(t, exp, func() bool { return readState(t, ctx, env.admin, "acme").lastSeq == 5 })
		st := readState(t, ctx, env.admin, "acme")
		if st.lastSeq != 5 || !bytes.Equal(st.lastHash, evs[4].Hash[:]) {
			t.Errorf("state = seq %d hash %x, want 5/%x", st.lastSeq, st.lastHash, evs[4].Hash)
		}
		objs := listAllObjects(t, ctx, env.adminClient, "v1/orgs/")
		var manifests []string
		for key := range objs {
			if strings.Contains(key, "/manifests/") {
				manifests = append(manifests, key)
			}
		}
		if len(manifests) != 2 {
			t.Fatalf("manifest count = %d, want 2 (old 1..5 plus duplicate 4..5): %v", len(manifests), manifests)
		}
		if got := objectBytes(t, ctx, env.adminClient, oldManifestKey); !bytes.Equal(got, oldManifestBytes) {
			t.Errorf("existing manifest was overwritten")
		}
		if got := objectBytes(t, ctx, env.adminClient, oldAnchorKey); !bytes.Equal(got, oldAnchorBytes) {
			t.Errorf("existing anchor was overwritten")
		}
		// The new manifest covers 4..5 chained from the regressed seq 3 hash.
		foundNew := false
		for _, key := range manifests {
			if key == oldManifestKey {
				continue
			}
			mf, err := format.DecodeManifest(objectBytes(t, ctx, env.adminClient, key), "")
			if err != nil {
				t.Fatalf("decode duplicate manifest: %v", err)
			}
			if mf.FirstSeq != 4 || mf.LastSeq != 5 || mf.FirstPrevHash != fmt.Sprintf("%x", evs[2].Hash) {
				t.Errorf("duplicate manifest range = %d..%d prev=%s", mf.FirstSeq, mf.LastSeq, mf.FirstPrevHash)
			}
			foundNew = true
		}
		if !foundNew {
			t.Error("new duplicate segment manifest not found")
		}
	})

	t.Run("checkpoint never moves backward when S3 is behind", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		evs := appendEvents(t, ctx, env.app, "acme", 3, testBaseTime)
		layout := format.KeyLayout{}
		data, oldManifest, oldManifestKey, oldAnchorKey, oldManifestBytes, _, oldAnchorBytes := buildFixtureSegment(
			t, "acme", evs[:2], "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
			testBaseTime.Add(time.Hour), layout, format.Limits{SegmentMaxEvents: 2})
		putAdminObject(t, ctx, env, oldManifest.ObjectKey, data)
		putAdminObject(t, ctx, env, oldManifestKey, oldManifestBytes)
		putAdminObject(t, ctx, env, oldAnchorKey, oldAnchorBytes)
		if _, err := env.admin.Exec(ctx, `
			INSERT INTO public.mirror_state (org_id, last_seq, last_hash, last_success_at)
			VALUES ('acme', 3, $1, $2)`, evs[2].Hash[:], testBaseTime); err != nil {
			t.Fatalf("seed ahead state: %v", err)
		}
		m := testMirrorSettings(t, "", func(m *settings.Mirror) { m.SegmentMaxEvents = 2 })
		slept := make(chan struct{}, 1)
		exp := env.exporter(t, m, func(o *Options) {
			o.Sleep = func(ctx context.Context, _ time.Duration) error {
				select {
				case slept <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return ctx.Err()
			}
		})
		run := startExporter(t, exp)
		select {
		case <-slept:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for exporter pass")
		}
		if err := run.stop(10 * time.Second); err != nil {
			t.Fatal(err)
		}
		st := readState(t, ctx, env.admin, "acme")
		if st.lastSeq != 3 || !bytes.Equal(st.lastHash, evs[2].Hash[:]) {
			t.Errorf("state moved from seq3: %+v", st)
		}
		objs := listAllObjects(t, ctx, env.adminClient, "v1/orgs/")
		manifests := 0
		for key := range objs {
			if strings.Contains(key, "/manifests/") {
				manifests++
			}
		}
		if manifests != 1 {
			t.Errorf("manifest count = %d, want 1", manifests)
		}
		if got := objectBytes(t, ctx, env.adminClient, oldManifestKey); !bytes.Equal(got, oldManifestBytes) {
			t.Errorf("old manifest overwritten")
		}
		if got := objectBytes(t, ctx, env.adminClient, oldAnchorKey); !bytes.Equal(got, oldAnchorBytes) {
			t.Errorf("old anchor overwritten")
		}
	})
}

func TestS_72_1_AdvisoryLockTwoExporters(t *testing.T) {
	t.Run("lock held skips, release and crash takeover", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		appendEvents(t, ctx, env.app, "acme", 2, testBaseTime)

		// Hold the org advisory lock on a dedicated session connection like
		// another exporter does.
		hold, err := pgx.Connect(ctx, env.db.DSNAs(store.RoleMirror))
		if err != nil {
			t.Fatal(err)
		}
		defer hold.Close(context.Background())
		var held bool
		if err := hold.QueryRow(ctx,
			`SELECT pg_try_advisory_lock(hashtextextended('mc_mirror:' || $1::text, 0))`, "acme").Scan(&held); err != nil || !held {
			t.Fatalf("hold advisory lock: %v held=%v", err, held)
		}
		m := testMirrorSettings(t, "", nil)
		m.PollInterval = time.Second
		m.SegmentMaxEvents = 2
		exp := env.exporter(t, m, func(o *Options) { o.Sleep = nil })
		run := startExporter(t, exp)
		stop := func() error { return run.stop(10 * time.Second) }
		time.Sleep(1200 * time.Millisecond)
		if st := readState(t, ctx, env.admin, "acme"); st.lastSeq != 0 {
			t.Fatalf("exporter advanced state while lock held: seq=%d", st.lastSeq)
		}
		if objs := listAllObjects(t, ctx, env.adminClient, "v1/orgs/"); len(objs) != 0 {
			t.Fatalf("exporter wrote objects while lock held: %v", objs)
		}
		// Release the lock; the exporter takes over on its next discovery.
		if _, err := hold.Exec(ctx,
			`SELECT pg_advisory_unlock(hashtextextended('mc_mirror:' || $1::text, 0))`, "acme"); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "exporter commits after lock release", func() bool {
			return readState(t, ctx, env.admin, "acme").lastSeq == 2
		})
		// Simulate a crashed exporter: hold the lock, verify it blocks, then
		// close the session connection (crash releases the advisory lock).
		hold2, err := pgx.Connect(ctx, env.db.DSNAs(store.RoleMirror))
		if err != nil {
			t.Fatal(err)
		}
		if err := hold2.QueryRow(ctx,
			`SELECT pg_try_advisory_lock(hashtextextended('mc_mirror:' || $1::text, 0))`, "acme").Scan(&held); err != nil || !held {
			t.Fatalf("hold2 advisory lock: %v held=%v", err, held)
		}
		appendEvents(t, ctx, env.app, "acme", 1, testBaseTime.Add(time.Minute))
		time.Sleep(1200 * time.Millisecond)
		if st := readState(t, ctx, env.admin, "acme"); st.lastSeq != 2 {
			t.Fatalf("exporter advanced state while crash-lock held: seq=%d", st.lastSeq)
		}
		_ = hold2.Close(ctx)
		waitFor(t, "exporter takes over after crashed session closes", func() bool {
			return readState(t, ctx, env.admin, "acme").lastSeq == 3
		})
		objs := listAllObjects(t, ctx, env.adminClient, "v1/orgs/")
		manifests := 0
		for key := range objs {
			if strings.Contains(key, "/manifests/") {
				manifests++
			}
		}
		if manifests != 2 {
			t.Errorf("manifest count after takeover = %d, want 2", manifests)
		}
		// Stop and verify the exporter leaked no advisory lock.
		if err := stop(); err != nil {
			t.Fatal(err)
		}
		checkConn, ok, err := exp.tryLock(ctx, "acme")
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Fatal("exporter left its advisory lock held after stop")
		}
		releaseOrgLock("acme", checkConn)
	})

	t.Run("releaseOrgLock destroys session on false or error", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		m := testMirrorSettings(t, "", nil)
		exp := env.exporter(t, m, nil)

		// Unlock false path: lock already unlocked manually on the same session.
		conn, ok, err := exp.tryLock(ctx, "acme")
		if err != nil || !ok {
			t.Fatalf("tryLock: ok=%v err=%v", ok, err)
		}
		var unlocked bool
		if err := conn.QueryRow(ctx,
			`SELECT pg_advisory_unlock(hashtextextended('mc_mirror:' || $1::text, 0))`, "acme").Scan(&unlocked); err != nil || !unlocked {
			t.Fatalf("manual unlock: %v %v", err, unlocked)
		}
		releaseOrgLock("acme", conn)
		if !conn.IsClosed() {
			t.Error("releaseOrgLock returned connection open after unlock=false")
		}
		conn2, ok, err := exp.tryLock(ctx, "acme")
		if err != nil || !ok {
			t.Fatalf("tryLock after false unlock: ok=%v err=%v", ok, err)
		}

		// Unlock error path: terminate the backend session so pg_advisory_unlock
		// fails; releaseOrgLock must still close/destroy the connection.
		var pid int32
		if err := conn2.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		if _, err := env.admin.Exec(ctx, `SELECT pg_terminate_backend($1)`, pid); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
		releaseOrgLock("acme", conn2)
		if !conn2.IsClosed() {
			t.Error("releaseOrgLock returned connection open after unlock error")
		}
		conn3, ok, err := exp.tryLock(ctx, "acme")
		if err != nil || !ok {
			t.Fatalf("tryLock after terminated session: ok=%v err=%v", ok, err)
		}
		releaseOrgLock("acme", conn3)
		if !conn3.IsClosed() {
			t.Error("releaseOrgLock returned connection open after normal release")
		}
	})
}

var (
	_ = io.Discard
	_ = errors.Is
	_ = sync.Mutex{}
)
