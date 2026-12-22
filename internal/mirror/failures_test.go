package mirror

// S-72-2: bounded backoff/recovery, sanitized failure state/logs and gate unaffected by S3 failures/unreachable loopback.
import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

func TestS_72_2_BackoffRecoveryAndSanitizedFailureState(t *testing.T) {
	t.Run("exponential bounded jittered backoff with recovery reset", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		appendEvents(t, ctx, env.app, "acme", 2, testBaseTime)
		env.fake.Inject("ListObjectsV2",
			s3fake.Failure{Status: http.StatusServiceUnavailable, Code: "SlowDown"},
			s3fake.Failure{Status: http.StatusInternalServerError, Code: "InternalError"},
			s3fake.Failure{Status: http.StatusBadGateway, Code: "InternalError"},
			s3fake.Failure{Status: http.StatusGatewayTimeout, Code: "InternalError"},
		)
		m := testMirrorSettings(t, "", func(m *settings.Mirror) { m.SegmentMaxEvents = 2 })
		var mu sync.Mutex
		var delays []time.Duration
		var logBuf syncLogBuffer
		exp := env.exporter(t, m, func(o *Options) {
			o.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))
			o.Jitter = func() float64 { return 0 }
			o.Sleep = func(ctx context.Context, d time.Duration) error {
				if d == m.PollInterval {
					<-ctx.Done()
					return ctx.Err()
				}
				mu.Lock()
				delays = append(delays, d)
				mu.Unlock()
				return nil
			}
		})
		runExporterCancel(t, exp, func() bool {
			st := readState(t, ctx, env.admin, "acme")
			return st.lastSeq == 2 && st.consecutiveFailures == 0
		})
		mu.Lock()
		gotDelays := append([]time.Duration(nil), delays...)
		mu.Unlock()
		want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
		if len(gotDelays) != len(want) {
			t.Fatalf("backoff delays = %v, want %v", gotDelays, want)
		}
		for i := range want {
			if gotDelays[i] != want[i] {
				t.Errorf("delay[%d] = %v, want %v (all %v)", i, gotDelays[i], want[i], gotDelays)
			}
		}
		st := readState(t, ctx, env.admin, "acme")
		if st.lastSeq != 2 || st.lastErrorValid || st.consecutiveFailures != 0 || !st.lastSuccessAt.Valid || !st.lastAttemptAt.Valid {
			t.Errorf("recovered state = %+v", st)
		}
		logs := logBuf.String()
		if logs == "" || !strings.Contains(logs, "mirror failure") || !strings.Contains(logs, "mirror retry") ||
			!strings.Contains(logs, "mirror segment committed") {
			t.Errorf("recovery log missing expected events: %q", logs)
		}
		for _, forbidden := range []string{"event-body-CANARY", testMirrorSecret, testMirrorKey} {
			if strings.Contains(st.lastError, forbidden) || strings.Contains(logs, forbidden) {
				t.Errorf("leaked %q in state/log", forbidden)
			}
		}
		// Jitter and bounds: every delay stays within 1s..5m for any attempt.
		for _, attempt := range []int{0, 1, 2, 5, 10, 30} {
			for _, jitter := range []float64{0, 0.25, 0.5, 0.99} {
				d := backoffDelay(attempt, jitter)
				if d < time.Second || d > 5*time.Minute {
					t.Errorf("backoffDelay(%d,%v) = %v outside 1s..5m", attempt, jitter, d)
				}
			}
		}
	})

	t.Run("S3 403 failure sanitized and gate appends continue", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		appendEvents(t, ctx, env.app, "acme", 2, testBaseTime)
		env.fake.Inject("PutObject", s3fake.Failure{Status: http.StatusForbidden, Code: "AccessDenied"})
		m := testMirrorSettings(t, "", func(m *settings.Mirror) { m.SegmentMaxEvents = 2 })
		var logBuf syncLogBuffer
		exp := env.exporter(t, m, func(o *Options) {
			o.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))
			o.Sleep = func(ctx context.Context, _ time.Duration) error {
				<-ctx.Done()
				return ctx.Err()
			}
		})
		run := startExporter(t, exp)
		waitFor(t, "403 failure recorded", func() bool {
			return readState(t, ctx, env.admin, "acme").consecutiveFailures >= 1
		})
		st := readState(t, ctx, env.admin, "acme")
		if st.lastSeq != 0 || !st.lastErrorValid || !strings.Contains(st.lastError, "AccessDenied") ||
			!strings.Contains(st.lastError, "status=403") || st.lastSuccessAt.Valid {
			t.Errorf("403 failure state = %+v", st)
		}
		// The gate is unaffected: new events append and verify while the
		// exporter is failing/backing off.
		more := appendEvents(t, ctx, env.app, "acme", 2, testBaseTime.Add(time.Minute))
		if len(more) != 2 || more[0].Seq != 3 || more[1].Seq != 4 {
			t.Fatalf("appends during S3 failure = %+v", more)
		}
		reports, err := events.Verify(ctx, env.app, "acme")
		if err != nil || len(reports) != 1 || !reports[0].OK() || reports[0].Events != 4 {
			t.Errorf("event log verify during mirror failure = %+v, %v", reports, err)
		}
		if st2 := readState(t, ctx, env.admin, "acme"); st2.lastSeq != 0 {
			t.Errorf("mirror checkpoint advanced on failed upload: %d", st2.lastSeq)
		}
		if err := run.stop(10 * time.Second); err != nil {
			t.Fatalf("exporter Run returned %v", err)
		}
		logs := logBuf.String()
		if logs == "" || !strings.Contains(logs, "mirror failure") || !strings.Contains(logs, `"org":"acme"`) {
			t.Errorf("403 failure log missing sanitized event: %q", logs)
		}
		if strings.Contains(st.lastError, testMirrorSecret) || strings.Contains(st.lastError, testMirrorKey) ||
			strings.Contains(logs, testMirrorSecret) || strings.Contains(logs, testMirrorKey) {
			t.Error("secret leaked in failure state/log")
		}
	})

	t.Run("unreachable loopback S3 sanitized and gate unaffected", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		appendEvents(t, ctx, env.app, "acme", 1, testBaseTime)
		// Close the loopback fake so the exporter gets transport errors.
		if err := env.fake.Close(); err != nil {
			t.Fatal(err)
		}
		m := testMirrorSettings(t, "", nil)
		var logBuf syncLogBuffer
		exp := env.exporter(t, m, func(o *Options) {
			o.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))
			o.Sleep = func(ctx context.Context, _ time.Duration) error {
				<-ctx.Done()
				return ctx.Err()
			}
		})
		run := startExporter(t, exp)
		waitFor(t, "transport failure recorded", func() bool {
			return readState(t, ctx, env.admin, "acme").consecutiveFailures >= 1
		})
		st := readState(t, ctx, env.admin, "acme")
		if st.lastSeq != 0 || !st.lastErrorValid || !strings.Contains(st.lastError, "kind=transport") {
			t.Errorf("transport failure state = %+v", st)
		}
		if got := appendEvents(t, ctx, env.app, "acme", 1, testBaseTime.Add(time.Minute)); len(got) != 1 || got[0].Seq != 2 {
			t.Errorf("append during unreachable S3 = %+v", got)
		}
		reports, err := events.Verify(ctx, env.app, "acme")
		if err != nil || len(reports) != 1 || !reports[0].OK() || reports[0].Events != 2 {
			t.Errorf("verify after unreachable S3 = %+v, %v", reports, err)
		}
		if err := run.stop(10 * time.Second); err != nil {
			t.Fatalf("exporter Run returned %v", err)
		}
		logs := logBuf.String()
		if logs == "" || !strings.Contains(logs, "mirror failure") || !strings.Contains(logs, `"org":"acme"`) {
			t.Errorf("transport failure log missing sanitized event: %q", logs)
		}
		if strings.Contains(st.lastError, testMirrorSecret) || strings.Contains(logs, testMirrorSecret) {
			t.Error("secret leaked in transport failure")
		}
	})

	t.Run("verification failure records alert fields and leaves checkpoint", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		appendEvents(t, ctx, env.app, "acme", 1, testBaseTime)
		tamperEventBody(t, ctx, env.admin, "acme", 1)
		// Seed an existing successful checkpoint to ensure failure does not
		// clear success fields or regress the checkpoint.
		if _, err := env.admin.Exec(ctx, `
			INSERT INTO public.mirror_state (org_id, last_seq, last_hash, last_manifest_key, last_anchor_key, last_success_at)
			VALUES ('acme', 0, decode(repeat('00', 32), 'hex'), 'm-old', 'a-old', $1)`, testBaseTime); err != nil {
			t.Fatal(err)
		}
		if err := queriesEnsureAndReset(t, env, "acme"); err != nil {
			t.Fatal(err)
		}
		m := testMirrorSettings(t, "", nil)
		exp := env.exporter(t, m, func(o *Options) {
			o.Sleep = func(ctx context.Context, _ time.Duration) error {
				<-ctx.Done()
				return ctx.Err()
			}
		})
		runExporterCancel(t, exp, func() bool {
			return readState(t, ctx, env.admin, "acme").consecutiveFailures >= 1
		})
		st := readState(t, ctx, env.admin, "acme")
		if st.lastSeq != 0 || !strings.Contains(st.lastError, "verify:"+events.ReasonHashMismatch) ||
			st.lastManifestKey != "m-old" || st.lastAnchorKey != "a-old" || !st.lastSuccessAt.Valid ||
			st.consecutiveFailures != 1 {
			t.Errorf("failure state mutated checkpoint/success fields: %+v", st)
		}
		if st.lastErrorValid && strings.Contains(st.lastError, "event-body-CANARY") {
			t.Error("last_error leaked body")
		}
	})

	t.Run("caught-up recovery clears failure state without new segment", func(t *testing.T) {
		env := newMirrorEnv(t, "")
		ctx := context.Background()
		appendEvents(t, ctx, env.app, "acme", 2, testBaseTime)
		m := testMirrorSettings(t, "", func(m *settings.Mirror) {
			m.PollInterval = 7 * time.Second
			m.SegmentMaxEvents = 2
		})
		first := env.exporter(t, m, nil)
		runExporterCancel(t, first, func() bool {
			return readState(t, ctx, env.admin, "acme").lastSeq == 2
		})
		before := readState(t, ctx, env.admin, "acme")
		if before.lastSeq != 2 || before.lastManifestKey == "" || before.lastAnchorKey == "" || !before.lastSuccessAt.Valid {
			t.Fatalf("initial state = %+v", before)
		}
		manifestCount := func() int {
			n := 0
			for key := range listAllObjects(t, ctx, env.adminClient, "v1/orgs/") {
				if strings.Contains(key, "/manifests/") {
					n++
				}
			}
			return n
		}
		if got := manifestCount(); got != 1 {
			t.Fatalf("manifest count before recovery = %d, want 1", got)
		}
		// S3 fails during startup reconcile even though the org is caught up.
		env.fake.Inject("ListObjectsV2", s3fake.Failure{Status: http.StatusServiceUnavailable, Code: "SlowDown"})
		var mu sync.Mutex
		var delays []time.Duration
		failureSeen := make(chan struct{}, 1)
		allowRetry := make(chan struct{})
		second := env.exporter(t, m, func(o *Options) {
			o.Now = func() time.Time { return testBaseTime.Add(3 * time.Hour) }
			o.Sleep = func(ctx context.Context, d time.Duration) error {
				if d == m.PollInterval {
					<-ctx.Done()
					return ctx.Err()
				}
				mu.Lock()
				delays = append(delays, d)
				mu.Unlock()
				select {
				case failureSeen <- struct{}{}:
				default:
				}
				select {
				case <-allowRetry:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		})
		run := startExporter(t, second)
		select {
		case <-failureSeen:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for failure before recovery")
		}
		failed := readState(t, ctx, env.admin, "acme")
		if failed.consecutiveFailures != 1 || !failed.lastErrorValid || failed.lastSeq != before.lastSeq {
			t.Fatalf("caught-up failure state = %+v", failed)
		}
		close(allowRetry)
		waitFor(t, "caught-up recovery clears failure", func() bool {
			st := readState(t, ctx, env.admin, "acme")
			return !st.lastErrorValid && st.consecutiveFailures == 0 && st.lastSuccessAt.Time.After(before.lastSuccessAt.Time)
		})
		if err := run.stop(10 * time.Second); err != nil {
			t.Fatalf("exporter Run: %v", err)
		}
		mu.Lock()
		gotDelays := append([]time.Duration(nil), delays...)
		mu.Unlock()
		if len(gotDelays) < 1 || gotDelays[0] != time.Second {
			t.Errorf("recovery backoff delays = %v, want first 1s", gotDelays)
		}
		after := readState(t, ctx, env.admin, "acme")
		if after.lastSeq != before.lastSeq || !bytes.Equal(after.lastHash, before.lastHash) ||
			after.lastManifestKey != before.lastManifestKey || after.lastAnchorKey != before.lastAnchorKey {
			t.Errorf("recovery changed checkpoint: before=%+v after=%+v", before, after)
		}
		if after.lastErrorValid || after.consecutiveFailures != 0 ||
			!after.lastSuccessAt.Valid || !after.lastAttemptAt.Valid ||
			!after.lastSuccessAt.Time.After(before.lastSuccessAt.Time) {
			t.Errorf("recovery did not clear/update failure timestamps: %+v", after)
		}
		if got := manifestCount(); got != 1 {
			t.Errorf("caught-up recovery committed a new manifest: count=%d, want 1", got)
		}
	})
}

func queriesEnsureAndReset(t *testing.T, env *mirrorEnv, org string) error {
	t.Helper()
	// Keep the seeded row as-is; EnsureMirrorState ON CONFLICT DO NOTHING.
	_, err := env.admin.Exec(context.Background(), `UPDATE public.mirror_state SET consecutive_failures = 0 WHERE org_id = $1`, org)
	if err != nil {
		return err
	}
	if _, err := env.admin.Exec(context.Background(), `UPDATE public.mirror_state SET last_seq = 0, last_hash = decode(repeat('00', 32), 'hex') WHERE org_id = $1`, org); err != nil {
		return err
	}
	return nil
}

var _ = bytes.Equal
