package watch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/alerts"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

type fakeSender struct {
	mu      sync.Mutex
	calls   []alerts.Payload
	failN   int
	failErr error
}

func (f *fakeSender) Send(_ context.Context, p alerts.Payload) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, p)
	if f.failN > 0 {
		f.failN--
		if f.failErr != nil {
			return f.failErr
		}
		return &alerts.SendError{Kind: "status", Status: 500}
	}
	return nil
}

func (f *fakeSender) snapshot() []alerts.Payload {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]alerts.Payload(nil), f.calls...)
}

type watchFixture struct {
	db    *pgtest.DB
	admin *pgxpool.Pool
	app   *pgxpool.Pool
	base  time.Time
}

func newWatchFixture(t *testing.T) *watchFixture {
	t.Helper()
	db := pgtest.NewDB(t)
	return &watchFixture{
		db: db, admin: db.Pool(t), app: db.PoolAs(t, store.RoleApp),
		base: time.Date(2026, 12, 22, 12, 0, 0, 123456000, time.UTC),
	}
}

func (f *watchFixture) appendEvents(t *testing.T, ctx context.Context, org string, times ...time.Time) []events.Event {
	t.Helper()
	drafts := make([]events.Draft, len(times))
	for i, at := range times {
		drafts[i] = events.Draft{
			Type: "fixture.added", Actor: "tester", Subject: fmt.Sprintf("s-%d", i+1),
			Payload: map[string]any{"i": i + 1, "note": "WATCH-BODY-CANARY-54f0"}, At: at,
		}
	}
	tx, err := f.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	log := events.NewLog()
	evs, err := log.Append(ctx, tx, org, drafts...)
	if err != nil {
		t.Fatalf("append events: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return evs
}

func (f *watchFixture) setState(t *testing.T, ctx context.Context, org string, lastSeq int64, lastHash []byte, success *time.Time, lastErr *string, failures int) {
	t.Helper()
	if len(lastHash) != 32 {
		lastHash = make([]byte, 32)
	}
	var succ, le any
	if success != nil {
		succ = success.UTC()
	}
	if lastErr != nil {
		le = *lastErr
	}
	if _, err := f.admin.Exec(ctx, `
		INSERT INTO public.mirror_state (org_id, last_seq, last_hash, last_success_at, last_error, consecutive_failures)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (org_id) DO UPDATE SET
			last_seq=EXCLUDED.last_seq, last_hash=EXCLUDED.last_hash,
			last_success_at=EXCLUDED.last_success_at, last_error=EXCLUDED.last_error,
			consecutive_failures=EXCLUDED.consecutive_failures`,
		org, lastSeq, lastHash, succ, le, failures); err != nil {
		t.Fatalf("set mirror_state: %v", err)
	}
}

func (f *watchFixture) dropState(t *testing.T, ctx context.Context, orgs ...string) {
	t.Helper()
	for _, org := range orgs {
		if _, err := f.admin.Exec(ctx, `DELETE FROM public.mirror_state WHERE org_id=$1`, org); err != nil {
			t.Fatalf("drop mirror_state: %v", err)
		}
	}
}

type idSeq struct {
	mu sync.Mutex
	n  int
}

func (s *idSeq) next() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	return fmt.Sprintf("%032x", s.n), nil
}

func newTestWatcher(t *testing.T, pool *pgxpool.Pool, sender Sender, failures int, lag time.Duration, now func() time.Time, ids *idSeq) (*Watcher, *bytes.Buffer) {
	t.Helper()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	w, err := New(Options{
		Pool: pool, Sender: sender, AlertFailures: failures, AlertLag: lag,
		Now: now, Logger: logger, IDFunc: ids.next,
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	return w, &logBuf
}

func TestS_114_5_WatchThresholdsLagVerifyAndInconsistency(t *testing.T) {
	ctx := context.Background()
	f := newWatchFixture(t)

	t.Run("consecutive failure thresholds 2 vs 3", func(t *testing.T) {
		t.Cleanup(func() { f.dropState(t, ctx, "fail3", "fail2") })
		for _, tc := range []struct {
			org       string
			threshold int
			first     int
			second    int
		}{
			{"fail3", 3, 2, 3},
			{"fail2", 2, 1, 2},
		} {
			evs := f.appendEvents(t, ctx, tc.org, f.base)
			f.setState(t, ctx, tc.org, 1, evs[0].Hash[:], &f.base, nil, tc.first)
			sender := &fakeSender{}
			w, _ := newTestWatcher(t, f.app, sender, tc.threshold, 5*time.Minute, func() time.Time { return f.base.Add(time.Minute) }, &idSeq{})
			if err := w.RunOnce(ctx); err != nil {
				t.Fatal(err)
			}
			if len(sender.snapshot()) != 0 {
				t.Errorf("%s: alert fired below threshold %d", tc.org, tc.threshold)
			}
			f.setState(t, ctx, tc.org, 1, evs[0].Hash[:], &f.base, nil, tc.second)
			if err := w.RunOnce(ctx); err != nil {
				t.Fatal(err)
			}
			got := sender.snapshot()
			if len(got) != 1 || got[0].Trigger != alerts.TriggerConsecutiveFailures || got[0].VerificationFailure ||
				got[0].ConsecutiveFailures != int64(tc.second) {
				t.Errorf("%s: alerts = %+v", tc.org, got)
			}
			if err := w.RunOnce(ctx); err != nil {
				t.Fatal(err)
			}
			if len(sender.snapshot()) != 1 {
				t.Errorf("%s: repeated tick duplicated alert", tc.org)
			}
			// Reset to clean so later subtests sharing the DB see no active state.
			f.setState(t, ctx, tc.org, 1, evs[0].Hash[:], &f.base, nil, 0)
		}
	})

	t.Run("lag strict greater boundary", func(t *testing.T) {
		org := "lagboundary"
		t.Cleanup(func() { f.dropState(t, ctx, org) })
		t0 := f.base
		t1 := f.base.Add(10 * time.Second)
		evs := f.appendEvents(t, ctx, org, t0, t1)
		f.setState(t, ctx, org, 1, evs[0].Hash[:], &t0, nil, 0)
		sender := &fakeSender{}
		ids := &idSeq{}
		now := t1.Add(5 * time.Minute)
		w, _ := newTestWatcher(t, f.app, sender, 3, 5*time.Minute, func() time.Time { return now }, ids)
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if len(sender.snapshot()) != 0 {
			t.Fatalf("lag alert fired at exact boundary: %+v", sender.snapshot())
		}
		now = now.Add(time.Second)
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		got := sender.snapshot()
		if len(got) != 1 || got[0].Trigger != alerts.TriggerLag || got[0].HeadSeq != 2 || got[0].MirroredSeq != 1 ||
			got[0].BehindBy != 1 || got[0].LagSeconds != 301 || got[0].VerificationFailure {
			t.Errorf("lag alert = %+v", got)
		}
		f.setState(t, ctx, org, 2, evs[1].Hash[:], &t1, nil, 0)
	})

	t.Run("verify prefix immediate and closed reason", func(t *testing.T) {
		org := "verifynow"
		t.Cleanup(func() { f.dropState(t, ctx, "verifynow", "verifyunknown") })
		evs := f.appendEvents(t, ctx, org, f.base)
		lastErr := "verify:hash_mismatch first_bad_seq=1 SECRET-LAST-ERROR-CANARY"
		f.setState(t, ctx, org, 1, evs[0].Hash[:], nil, &lastErr, 1)
		sender := &fakeSender{}
		var logBuf bytes.Buffer
		w, err := New(Options{
			Pool: f.app, Sender: sender, AlertFailures: 3, AlertLag: 5 * time.Minute,
			Now: func() time.Time { return f.base }, IDFunc: (&idSeq{}).next,
			Logger: slog.New(slog.NewJSONHandler(&logBuf, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		got := sender.snapshot()
		if len(got) != 1 || got[0].Trigger != alerts.TriggerVerificationFailure || !got[0].VerificationFailure ||
			got[0].VerifyReason != "hash_mismatch" || got[0].ConsecutiveFailures != 1 {
			t.Errorf("verify alert = %+v", got)
		}
		if got[0].LastSuccessAt != nil {
			t.Errorf("last_success_at = %v, want nil", *got[0].LastSuccessAt)
		}
		out := logBuf.String()
		for _, canary := range []string{"SECRET-LAST-ERROR-CANARY", "WATCH-BODY-CANARY"} {
			if strings.Contains(out, canary) || (len(got) > 0 && strings.Contains(fmt.Sprint(got[0]), canary)) {
				t.Errorf("watch leaked %q", canary)
			}
		}
		// Clear the first org so the second watcher only sees the new org.
		f.dropState(t, ctx, org)
		// Unknown verify suffix keeps verification_failure trigger but omits reason.
		org2 := "verifyunknown"
		evs2 := f.appendEvents(t, ctx, org2, f.base)
		bad := "verify:not_a_closed_reason"
		f.setState(t, ctx, org2, 1, evs2[0].Hash[:], nil, &bad, 0)
		sender2 := &fakeSender{}
		w2, _ := newTestWatcher(t, f.app, sender2, 3, 5*time.Minute, func() time.Time { return f.base }, &idSeq{})
		if err := w2.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		got2 := sender2.snapshot()
		if len(got2) != 1 || got2[0].Trigger != alerts.TriggerVerificationFailure || got2[0].VerifyReason != "" {
			t.Errorf("unknown verify reason alert = %+v", got2)
		}
		clean := ""
		for _, o := range []string{org, org2} {
			var evsOrg []events.Event
			if o == org {
				evsOrg = evs
			} else {
				evsOrg = evs2
			}
			f.setState(t, ctx, o, 1, evsOrg[0].Hash[:], nil, &clean, 0)
		}
	})

	t.Run("inconsistent state and missing first unmirrored event", func(t *testing.T) {
		org := "inconsistent"
		t.Cleanup(func() { f.dropState(t, ctx, "inconsistent", "missingevent") })
		evs := f.appendEvents(t, ctx, org, f.base)
		f.setState(t, ctx, org, 2, evs[0].Hash[:], nil, nil, 0)
		sender := &fakeSender{}
		w, _ := newTestWatcher(t, f.app, sender, 3, 5*time.Minute, func() time.Time { return f.base }, &idSeq{})
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		got := sender.snapshot()
		if len(got) != 1 || got[0].Trigger != alerts.TriggerVerificationFailure || !got[0].VerificationFailure ||
			got[0].VerifyReason != "mirror_state_inconsistent" || got[0].HeadSeq != 1 || got[0].MirroredSeq != 2 || got[0].BehindBy != 0 {
			t.Errorf("inconsistent alert = %+v", got)
		}

		f.dropState(t, ctx, org)
		org2 := "missingevent"
		evs2 := f.appendEvents(t, ctx, org2, f.base, f.base.Add(time.Microsecond))
		if _, err := f.admin.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
			t.Fatal(err)
		}
		if _, err := f.admin.Exec(ctx, `DELETE FROM public.events WHERE org_id=$1 AND seq=2`, org2); err != nil {
			t.Fatal(err)
		}
		f.setState(t, ctx, org2, 1, evs2[0].Hash[:], nil, nil, 0)
		sender2 := &fakeSender{}
		w2, _ := newTestWatcher(t, f.app, sender2, 3, 5*time.Minute, func() time.Time { return f.base.Add(time.Hour) }, &idSeq{})
		if err := w2.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		got2 := sender2.snapshot()
		if len(got2) != 1 || got2[0].VerifyReason != "mirror_state_inconsistent" {
			t.Errorf("missing event alert = %+v", got2)
		}
	})

	t.Run("orgs without mirror_state skipped", func(t *testing.T) {
		org := "nomirror"
		t.Cleanup(func() { f.dropState(t, ctx, org) })
		f.appendEvents(t, ctx, org, f.base)
		// Only this org has no mirror_state row but all earlier orgs are clean now.
		sender := &fakeSender{}
		w, _ := newTestWatcher(t, f.app, sender, 3, 5*time.Minute, func() time.Time { return f.base.Add(time.Hour) }, &idSeq{})
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if len(sender.snapshot()) != 0 {
			t.Errorf("org without mirror_state alerted: %+v", sender.snapshot())
		}
	})
}

func TestS_114_5_WatchEpisodesTriggerChangeResetAndRetry(t *testing.T) {
	ctx := context.Background()
	f := newWatchFixture(t)

	t.Run("episode dedupe trigger change reset re-breach", func(t *testing.T) {
		org := "episode"
		t.Cleanup(func() { f.dropState(t, ctx, org) })
		t0 := f.base
		t1 := f.base.Add(10 * time.Second)
		evs := f.appendEvents(t, ctx, org, t0, t1)
		f.setState(t, ctx, org, 1, evs[0].Hash[:], &t0, nil, 0)
		sender := &fakeSender{}
		ids := &idSeq{}
		now := t1.Add(6 * time.Minute)
		var logBuf bytes.Buffer
		w, err := New(Options{
			Pool: f.app, Sender: sender, AlertFailures: 3, AlertLag: 5 * time.Minute,
			Now: func() time.Time { return now }, IDFunc: ids.next,
			Logger: slog.New(slog.NewJSONHandler(&logBuf, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		calls := sender.snapshot()
		if len(calls) != 1 || calls[0].Trigger != alerts.TriggerLag {
			t.Fatalf("first alert = %+v", calls)
		}
		firstID := calls[0].AlertID
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if len(sender.snapshot()) != 1 {
			t.Fatal("same active state repeated alert")
		}
		// Trigger change: verification failure outranks lag and failures.
		le := "verify:hash_mismatch first_bad_seq=2"
		f.setState(t, ctx, org, 1, evs[0].Hash[:], &t0, &le, 9)
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		calls = sender.snapshot()
		if len(calls) != 2 || calls[1].Trigger != alerts.TriggerVerificationFailure ||
			!calls[1].VerificationFailure || calls[1].VerifyReason != "hash_mismatch" ||
			calls[1].ConsecutiveFailures != 9 || calls[1].BehindBy != 1 || calls[1].LagSeconds == 0 ||
			calls[1].AlertID == firstID {
			t.Errorf("trigger change alert = %+v", calls)
		}
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if len(sender.snapshot()) != 2 {
			t.Fatal("new trigger repeated while active")
		}
		// Clean resets the episode without sending.
		clean := ""
		f.setState(t, ctx, org, 2, evs[1].Hash[:], &t1, &clean, 0)
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		// Same trigger breach after clean alerts again with a new id.
		f.setState(t, ctx, org, 1, evs[0].Hash[:], &t0, &le, 0)
		now = now.Add(time.Minute)
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		calls = sender.snapshot()
		if len(calls) != 3 || calls[2].AlertID == firstID || calls[2].AlertID == calls[1].AlertID {
			t.Errorf("re-breach alert = %+v", calls)
		}
		if strings.Contains(logBuf.String(), "WATCH-BODY-CANARY") {
			t.Error("watch logs leaked event body marker")
		}
	})

	t.Run("failed delivery retries same id with bounded backoff", func(t *testing.T) {
		org := "retry"
		t.Cleanup(func() { f.dropState(t, ctx, org) })
		evs := f.appendEvents(t, ctx, org, f.base)
		f.setState(t, ctx, org, 1, evs[0].Hash[:], &f.base, nil, 3)
		sender := &fakeSender{failN: 2}
		now := f.base.Add(time.Minute)
		w, _ := newTestWatcher(t, f.app, sender, 3, 5*time.Minute, func() time.Time { return now }, &idSeq{})
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		calls := sender.snapshot()
		if len(calls) != 1 {
			t.Fatalf("first attempt calls = %d", len(calls))
		}
		id := calls[0].AlertID
		now = now.Add(29 * time.Second)
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if len(sender.snapshot()) != 1 {
			t.Fatal("retry happened before 30s backoff")
		}
		now = now.Add(time.Second) // +30s from first attempt
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		calls = sender.snapshot()
		if len(calls) != 2 || calls[1].AlertID != id || calls[1] != calls[0] {
			t.Errorf("second attempt = %+v, want same id/body %q", calls, id)
		}
		now = now.Add(59 * time.Second)
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if len(sender.snapshot()) != 2 {
			t.Fatal("retry happened before 60s second backoff")
		}
		now = now.Add(time.Second) // +90s from first attempt
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		calls = sender.snapshot()
		if len(calls) != 3 || calls[2] != calls[0] {
			t.Errorf("third attempt = %+v, want same id/body", calls)
		}
		now = now.Add(time.Second)
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if len(sender.snapshot()) != 3 {
			t.Fatal("delivered episode repeated after success")
		}
		// A restart (fresh watcher with empty in-memory episode state) may
		// resend one alert for an active episode (at-least-once), never a loop.
		restartedSender := &fakeSender{}
		w2, _ := newTestWatcher(t, f.app, restartedSender, 3, 5*time.Minute, func() time.Time { return now.Add(time.Second) }, &idSeq{})
		if err := w2.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if got := restartedSender.snapshot(); len(got) != 1 || got[0].Trigger != alerts.TriggerConsecutiveFailures {
			t.Errorf("restart alert = %+v", got)
		}
		if err := w2.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if len(restartedSender.snapshot()) != 1 {
			t.Error("restarted watcher repeated alert in a tight loop")
		}
		if delay := retryDelay(0); delay != 30*time.Second {
			t.Errorf("retryDelay(0) = %s", delay)
		}
		wantDelays := []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second, 240 * time.Second, 300 * time.Second, 300 * time.Second}
		for i, want := range wantDelays {
			if got := retryDelay(i + 1); got != want {
				t.Errorf("retryDelay(%d) = %s, want %s", i+1, got, want)
			}
		}
	})

	t.Run("log-only mode and gate isolation", func(t *testing.T) {
		org := "logonly"
		t.Cleanup(func() { f.dropState(t, ctx, org) })
		evs := f.appendEvents(t, ctx, org, f.base)
		le := "verify:hash_mismatch"
		f.setState(t, ctx, org, 1, evs[0].Hash[:], &f.base, &le, 0)
		w, logBuf := newTestWatcher(t, f.app, nil, 3, 5*time.Minute, func() time.Time { return f.base }, &idSeq{})
		if err := w.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(logBuf.String(), "mirror alert log-only") {
			t.Errorf("log-only warning missing: %s", logBuf.String())
		}
		// Gate append and verification remain unaffected.
		more := f.appendEvents(t, ctx, org, f.base.Add(time.Microsecond))
		if len(more) != 1 || more[0].Seq != 2 {
			t.Fatalf("append during watcher tick = %+v", more)
		}
		reps, err := events.Verify(ctx, f.app, org)
		if err != nil || len(reps) != 1 || !reps[0].OK() {
			t.Errorf("event verify after watcher tick = %+v, %v", reps, err)
		}
	})

	t.Run("worker error path never fails serve", func(t *testing.T) {
		sender := &fakeSender{failN: 1_000_000, failErr: errors.New("sender canary error")}
		w, _ := newTestWatcher(t, f.app, sender, 3, 5*time.Minute, func() time.Time { return f.base }, &idSeq{})
		worker := &Worker{Watcher: w}
		if err := worker.Work(ctx, nil); err != nil {
			t.Errorf("Worker.Work returned error: %v", err)
		}
		// nil watcher and DB failure path return nil.
		if err := (&Worker{}).Work(ctx, nil); err != nil {
			t.Errorf("nil Worker.Work returned error: %v", err)
		}
		bad, _ := New(Options{Pool: f.app, AlertFailures: 3, AlertLag: 5 * time.Minute})
		// Close the pool used by a separate watcher to force a read error.
		db2 := pgtest.NewDB(t)
		pool2 := db2.PoolAs(t, store.RoleApp)
		w2, _ := New(Options{Pool: pool2, AlertFailures: 3, AlertLag: 5 * time.Minute})
		pool2.Close()
		worker2 := &Worker{Watcher: w2}
		if err := worker2.Work(ctx, nil); err != nil {
			t.Errorf("Worker.Work on DB error returned error: %v", err)
		}
		if err := w2.RunOnce(ctx); err == nil {
			t.Error("RunOnce returned nil on closed pool")
		}
		_ = bad
		// Args/periodic wiring metadata.
		if (Args{}).Kind() != "mirror.watch" {
			t.Errorf("Args.Kind = %q", (Args{}).Kind())
		}
		job := NewPeriodicJob()
		if job == nil || Interval != 30*time.Second {
			t.Errorf("periodic job/interval invalid: %v %s", job, Interval)
		}
		var _ = json.Marshal
	})
}
