package mirror

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/store/storetest"
)

func TestMain(m *testing.M) { pgtest.Main(m, storetest.Options()) }

const (
	testBucket       = "mirror-bucket"
	testRegion       = "us-east-1"
	testMirrorKey    = "FAKE_MIRROR_ACCESS_KEY"
	testMirrorSecret = "FAKE_MIRROR_SECRET_CANARY"
	testAdminKey     = "FAKE_ADMIN_ACCESS_KEY"
	testAdminSecret  = "FAKE_ADMIN_SECRET_CANARY"
)

var testBaseTime = time.Date(2026, 12, 22, 12, 0, 0, 123456000, time.UTC)

type mirrorEnv struct {
	db          *pgtest.DB
	admin       *pgxpool.Pool
	app         *pgxpool.Pool
	signer      *pgxpool.Pool
	mirrorPool  *pgxpool.Pool
	fake        *s3fake.Server
	mirror      *s3.Client
	adminClient *s3.Client
	prefix      string
}

func newMirrorEnv(t *testing.T, prefix string) *mirrorEnv {
	t.Helper()
	db := pgtest.NewDB(t)
	fake, err := s3fake.NewServer(s3fake.Config{
		Region: testRegion,
		Buckets: []s3fake.Bucket{{
			Name: testBucket, Versioning: true, ObjectLock: true,
			DefaultRetention: &s3fake.Retention{Mode: "COMPLIANCE", Days: 365},
		}},
		Identities: []s3fake.Identity{
			{AccessKeyID: testMirrorKey, SecretAccessKey: testMirrorSecret, Role: s3fake.RoleMirror, Prefix: prefix},
			{AccessKeyID: testAdminKey, SecretAccessKey: testAdminSecret, Role: s3fake.RoleAdmin},
		},
	})
	if err != nil {
		t.Fatalf("s3fake.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = fake.Close() })
	newClient := func(access, secret, clPrefix string) *s3.Client {
		c, err := s3.New(s3.Config{
			Endpoint: fake.URL(), Region: testRegion, Bucket: testBucket, Prefix: clPrefix, PathStyle: true,
			Credentials: s3.CredentialsFunc(func() (s3.Credentials, error) {
				return s3.NewCredentials(access, []byte(secret), nil), nil
			}),
		})
		if err != nil {
			t.Fatalf("s3.New(%s): %v", access, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	return &mirrorEnv{
		db:          db,
		admin:       db.Pool(t),
		app:         db.PoolAs(t, store.RoleApp),
		signer:      db.PoolAs(t, store.RoleSigner),
		mirrorPool:  db.PoolAs(t, store.RoleMirror),
		fake:        fake,
		mirror:      newClient(testMirrorKey, testMirrorSecret, prefix),
		adminClient: newClient(testAdminKey, testAdminSecret, ""),
		prefix:      prefix,
	}
}

func testMirrorSettings(t *testing.T, prefix string, tweaks func(*settings.Mirror)) settings.Mirror {
	t.Helper()
	env := map[string]string{
		settings.EnvMirrorS3Endpoint:   "https://s3.example.invalid",
		settings.EnvMirrorS3Region:     testRegion,
		settings.EnvMirrorS3Bucket:     testBucket,
		settings.EnvMirrorS3Prefix:     prefix,
		settings.EnvMirrorS3PathStyle:  "true",
		settings.EnvMirrorPollInterval: "60s",
		settings.EnvSecretsDir:         "/tmp/nonexistent-secrets",
		settings.EnvAgeIdentityFile:    "/tmp/nonexistent-age",
	}
	m, err := settings.LoadMirror(func(name string) string { return env[name] })
	if err != nil {
		t.Fatalf("settings.LoadMirror: %v", err)
	}
	if tweaks != nil {
		tweaks(&m)
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("settings validate: %v", err)
	}
	return m
}

func defaultTestOptions(t *testing.T) Options {
	var n atomic.Int64
	return Options{
		Now:    func() time.Time { return testBaseTime.Add(2 * time.Hour) },
		Jitter: func() float64 { return 0 },
		Sleep:  func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() },
		SegmentID: func() (string, error) {
			v := n.Add(1)
			return fmt.Sprintf("%032x", v), nil
		},
	}
}

func (e *mirrorEnv) exporter(t *testing.T, m settings.Mirror, modify func(*Options)) *Exporter {
	t.Helper()
	opts := defaultTestOptions(t)
	opts.Pool = e.mirrorPool
	opts.Client = e.mirror
	opts.Layout = format.KeyLayout{Prefix: m.S3Prefix}
	opts.Settings = m
	opts.WriterVersion = WriterVersion
	if modify != nil {
		modify(&opts)
	}
	exp, err := New(opts)
	if err != nil {
		t.Fatalf("mirror.New: %v", err)
	}
	return exp
}

func appendEvents(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string, n int, start time.Time) []events.Event {
	t.Helper()
	drafts := make([]events.Draft, n)
	for i := range drafts {
		drafts[i] = events.Draft{
			Type:    "fixture.added",
			Actor:   "tester",
			Subject: fmt.Sprintf("s-%d", i+1),
			Payload: map[string]any{"i": i + 1, "note": "event-body-CANARY-4f1c"},
			At:      start.Add(time.Duration(i) * time.Microsecond),
		}
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin append: %v", err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog()
	log.Clock = func() time.Time { return start }
	evs, err := log.Append(ctx, tx, org, drafts...)
	if err != nil {
		t.Fatalf("append %d events to %s: %v", n, org, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit append: %v", err)
	}
	return evs
}

func tamperEventBody(t *testing.T, ctx context.Context, admin *pgxpool.Pool, org string, seq int64) {
	t.Helper()
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatalf("disable triggers: %v", err)
	}
	defer func() {
		_, _ = admin.Exec(ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`)
	}()
	var body []byte
	if err := admin.QueryRow(ctx, `SELECT body FROM public.events WHERE org_id=$1 AND seq=$2`, org, seq).Scan(&body); err != nil {
		t.Fatalf("read event body: %v", err)
	}
	body[len(body)-1] ^= 1
	if _, err := admin.Exec(ctx, `UPDATE public.events SET body=$1 WHERE org_id=$2 AND seq=$3`, body, org, seq); err != nil {
		t.Fatalf("tamper event body: %v", err)
	}
}

type stateData struct {
	lastSeq             int64
	lastHash            []byte
	lastManifestKey     string
	lastAnchorKey       string
	lastError           string
	lastErrorValid      bool
	lastSuccessAt       pgtype.Timestamptz
	lastAttemptAt       pgtype.Timestamptz
	consecutiveFailures int
}

func readState(t *testing.T, ctx context.Context, admin *pgxpool.Pool, org string) stateData {
	t.Helper()
	var s stateData
	if err := admin.QueryRow(ctx, `
		SELECT last_seq, last_hash, coalesce(last_manifest_key, ''), coalesce(last_anchor_key, ''),
		       coalesce(last_error, ''), last_error IS NOT NULL, last_success_at, last_attempt_at, consecutive_failures
		FROM public.mirror_state WHERE org_id = $1`, org).
		Scan(&s.lastSeq, &s.lastHash, &s.lastManifestKey, &s.lastAnchorKey, &s.lastError, &s.lastErrorValid, &s.lastSuccessAt, &s.lastAttemptAt, &s.consecutiveFailures); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return stateData{}
		}
		t.Fatalf("read mirror_state %s: %v", org, err)
	}
	return s
}

func objectBytes(t *testing.T, ctx context.Context, c *s3.Client, key string) []byte {
	t.Helper()
	obj, err := c.GetObject(ctx, key, 64*1024*1024)
	if err != nil {
		t.Fatalf("GetObject %s: %v", key, err)
	}
	data, err := io.ReadAll(obj.Body)
	_ = obj.Body.Close()
	if err != nil {
		t.Fatalf("read %s: %v", key, err)
	}
	return data
}

func putAdminObject(t *testing.T, ctx context.Context, e *mirrorEnv, key string, data []byte) {
	t.Helper()
	if _, err := e.adminClient.PutObject(ctx, key, s3.BytesPayload(data), s3.PutOptions{ContentType: "application/json"}); err != nil {
		t.Fatalf("admin PutObject %s: %v", key, err)
	}
}

type listedMap map[string]s3.ListedObject

func listAllObjects(t *testing.T, ctx context.Context, c *s3.Client, prefix string) listedMap {
	t.Helper()
	out := listedMap{}
	objs, err := listPrefix(ctx, c, prefix)
	if err != nil {
		t.Fatalf("list %s: %v", prefix, err)
	}
	for _, o := range objs {
		out[o.Key] = o
	}
	return out
}

func orgRootFor(e *mirrorEnv, org string) string {
	sha, _ := format.OrgSHA256(org)
	return orgObjectRoot(format.KeyLayout{Prefix: e.prefix}, sha)
}

func buildFixtureSegment(t *testing.T, org string, evs []events.Event, segID string, sealedAt time.Time, layout format.KeyLayout, limits format.Limits) (data []byte, manifest format.Manifest, manifestKey, anchorKey string, manifestBytes []byte, anchor format.Anchor, anchorBytes []byte) {
	t.Helper()
	var buf bytes.Buffer
	sw, err := format.NewSegmentWriter(&buf, format.WriterOptions{Org: org, SegmentID: segID, Limits: limits})
	if err != nil {
		t.Fatalf("NewSegmentWriter: %v", err)
	}
	for _, ev := range evs {
		if err := sw.WriteEvent(ev); err != nil {
			t.Fatalf("WriteEvent seq %d: %v", ev.Seq, err)
		}
	}
	res, err := sw.Close()
	if err != nil {
		t.Fatalf("segment Close: %v", err)
	}
	data = append([]byte(nil), buf.Bytes()...)
	manifest, err = format.BuildManifest(res.Summary, res.ObjectBytes, res.ObjectSHA256, WriterVersion, sealedAt, layout.Prefix)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	manifestBytes, err = manifest.CanonicalBytes()
	if err != nil {
		t.Fatalf("manifest canonical: %v", err)
	}
	manifestKey, anchorKey, err = manifestObjectKeys(manifest, layout)
	if err != nil {
		t.Fatalf("manifestObjectKeys: %v", err)
	}
	anchor, err = format.BuildAnchor(manifest, layout.Prefix)
	if err != nil {
		t.Fatalf("BuildAnchor: %v", err)
	}
	anchorBytes, err = anchor.CanonicalBytes()
	if err != nil {
		t.Fatalf("anchor canonical: %v", err)
	}
	return data, manifest, manifestKey, anchorKey, manifestBytes, anchor, anchorBytes
}

func sha256Hex(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// syncLogBuffer is a concurrency-safe io.Writer for capturing test logs. slog
// serializes writes through its handler, but test goroutines may read String()
// while an exporter goroutine is still logging.
type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// goroutineDump returns every goroutine stack so a timed-out wait fails with
// the blocked point instead of only a timeout message.
func goroutineDump() string {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return string(buf[:n])
}

// failWithDump fails the test with msg and the current goroutine dump.
func failWithDump(t *testing.T, msg string) {
	t.Helper()
	t.Fatalf("%s\n\ngoroutine dump:\n%s", msg, goroutineDump())
}

// recvWithin waits up to timeout for one value from ch and fails the test with
// a goroutine dump on timeout, so a missing signal cannot hang the package.
func recvWithin[T any](t *testing.T, timeout time.Duration, desc string, ch <-chan T) T {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v := <-ch:
		return v
	case <-timer.C:
		failWithDump(t, fmt.Sprintf("timed out waiting for %s after %s", desc, timeout))
		var zero T
		return zero
	}
}

// exporterRun owns a running Exporter and guarantees it is canceled and
// drained before the test finishes.
type exporterRun struct {
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	err    error
}

// startExporter starts exp.Run in a goroutine and registers a bounded cleanup
// so the exporter goroutine cannot outlive the test.
func startExporter(t *testing.T, exp *Exporter) *exporterRun {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &exporterRun{cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- exp.Run(ctx) }()
	t.Cleanup(func() {
		if err := r.stop(10 * time.Second); err != nil {
			t.Errorf("exporter cleanup: %v\n\ngoroutine dump:\n%s", err, goroutineDump())
		}
	})
	return r
}

// stop cancels the exporter and waits up to timeout for Run to return. It is
// safe to call more than once; the first result is cached.
func (r *exporterRun) stop(timeout time.Duration) error {
	r.once.Do(func() {
		r.cancel()
		select {
		case r.err = <-r.done:
		case <-time.After(timeout):
			r.err = fmt.Errorf("exporter did not stop after cancel within %s", timeout)
		}
	})
	return r.err
}

func pollFor(timeout time.Duration, fn func() bool) bool {
	deadline := time.Now().Add(timeout)
	for {
		if fn() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitForTimeout(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	if !pollFor(timeout, fn) {
		failWithDump(t, fmt.Sprintf("timed out waiting for %s after %s", desc, timeout))
	}
}

func waitFor(t *testing.T, desc string, fn func() bool) {
	t.Helper()
	waitForTimeout(t, 15*time.Second, desc, fn)
}

func runExporterCancelTimeout(t *testing.T, exp *Exporter, conditionTimeout, stopTimeout time.Duration, until func() bool) {
	t.Helper()
	r := startExporter(t, exp)
	if !pollFor(conditionTimeout, until) {
		err := r.stop(stopTimeout)
		if err != nil {
			failWithDump(t, fmt.Sprintf("timed out waiting for exporter condition after %s; %v", conditionTimeout, err))
		}
		failWithDump(t, fmt.Sprintf("timed out waiting for exporter condition after %s", conditionTimeout))
	}
	if err := r.stop(stopTimeout); err != nil {
		failWithDump(t, fmt.Sprintf("exporter Run returned %v", err))
	}
}

func runExporterCancel(t *testing.T, exp *Exporter, until func() bool) {
	t.Helper()
	runExporterCancelTimeout(t, exp, 15*time.Second, 10*time.Second, until)
}
