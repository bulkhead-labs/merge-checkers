package queue_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
)

func TestS_181_ExponentialRetryPolicyScheduleAndBounds(t *testing.T) {
	if queue.DefaultRetryDelay != time.Second {
		t.Errorf("DefaultRetryDelay = %s, want 1s", queue.DefaultRetryDelay)
	}
	if queue.DefaultMaxRetryDelay != 5*time.Minute {
		t.Errorf("DefaultMaxRetryDelay = %s, want 5m", queue.DefaultMaxRetryDelay)
	}
	policy := queue.ExponentialRetryPolicy{
		BaseDelay: queue.DefaultRetryDelay,
		MaxDelay:  queue.DefaultMaxRetryDelay,
	}
	wantDelays := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		32 * time.Second,
		64 * time.Second,
		128 * time.Second,
		256 * time.Second,
		5 * time.Minute,
		5 * time.Minute,
		5 * time.Minute,
	}
	// AttemptedAt is deliberately far in the past: the delay must be measured
	// from now (attempt completion), never from the attempt's start, so a slow
	// attempt still yields a future retry time for River.
	oldStart := time.Now().UTC().Add(-10 * time.Minute)
	for i, want := range wantDelays {
		attempt := i + 1
		job := &rivertype.JobRow{
			Attempt:     attempt,
			AttemptedAt: &oldStart,
			Errors:      make([]rivertype.AttemptError, attempt-1),
		}
		before := time.Now().UTC()
		got := policy.NextRetry(job)
		delay := got.Sub(before)
		if got.Before(before) {
			t.Errorf("attempt %d retry time %s is in the past (before %s)", attempt, got, before)
		}
		if delay < want-100*time.Millisecond || delay > want+2*time.Second {
			t.Errorf("attempt %d retry delay = %s, want about %s from now", attempt, delay, want)
		}
	}
	// Zero values fall back to the defaults instead of scheduling instantly or
	// overflowing, and a MaxDelay below BaseDelay clamps to BaseDelay.
	defaults := queue.ExponentialRetryPolicy{}
	job := &rivertype.JobRow{Attempt: 1, AttemptedAt: &oldStart, Errors: []rivertype.AttemptError{}}
	before := time.Now().UTC()
	if got := defaults.NextRetry(job).Sub(before); got < queue.DefaultRetryDelay-100*time.Millisecond || got > queue.DefaultRetryDelay+2*time.Second {
		t.Errorf("default policy attempt 1 = %s, want about %s", got, queue.DefaultRetryDelay)
	}
	clamped := queue.ExponentialRetryPolicy{BaseDelay: 10 * time.Second, MaxDelay: time.Second}
	job.Attempt = 5
	before = time.Now().UTC()
	if got := clamped.NextRetry(job).Sub(before); got < 10*time.Second-100*time.Millisecond || got > 10*time.Second+2*time.Second {
		t.Errorf("clamped max-below-base policy = %s, want about 10s", got)
	}
	// A huge attempt count stays bounded and does not loop or overflow.
	job.Attempt = 1_000_000
	before = time.Now().UTC()
	if got := policy.NextRetry(job).Sub(before); got < 5*time.Minute-100*time.Millisecond || got > 5*time.Minute+2*time.Second {
		t.Errorf("high attempt retry delay = %s, want about 5m", got)
	}
	// An attempt that outlasted its own delay is still scheduled in the
	// future: River treats a past NextRetry as invalid and falls back to its
	// attempt^4 default (about 16s after the second attempt).
	short := queue.ExponentialRetryPolicy{BaseDelay: 50 * time.Millisecond, MaxDelay: 200 * time.Millisecond}
	slowJob := &rivertype.JobRow{
		Attempt:     2,
		AttemptedAt: ptrTime(time.Now().UTC().Add(-10 * time.Second)),
		Errors:      []rivertype.AttemptError{{}},
	}
	now := time.Now().UTC()
	got := short.NextRetry(slowJob)
	if !got.After(now) {
		t.Fatalf("slow attempt retry time %s is not after now %s", got, now)
	}
	if delay := got.Sub(now); delay < 50*time.Millisecond || delay > 2*time.Second {
		t.Errorf("slow attempt retry delay = %s, want about 100ms", delay)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

type slowRetryArgs struct {
	MaxAttempts int `json:"max_attempts"`
}

func (slowRetryArgs) Kind() string { return "queue_test.slow_retry" }

func (a slowRetryArgs) InsertOpts() river.InsertOpts {
	max := a.MaxAttempts
	if max <= 0 {
		max = 2
	}
	return river.InsertOpts{MaxAttempts: max}
}

type slowRetryWorker struct {
	river.WorkerDefaults[slowRetryArgs]
	calls       atomic.Int32
	firstDone   chan time.Time
	secondStart chan time.Time
	sleep       time.Duration
}

func (w *slowRetryWorker) Work(ctx context.Context, _ *river.Job[slowRetryArgs]) error {
	if w.calls.Add(1) == 1 {
		select {
		case <-time.After(w.sleep):
		case <-ctx.Done():
			return ctx.Err()
		}
		w.firstDone <- time.Now()
		return errors.New("slow first attempt failed")
	}
	w.secondStart <- time.Now()
	return nil
}

// TestS_181_SlowAttemptRetryUsesBoundedPolicy proves that an attempt which
// outlasts its retry delay still schedules the next attempt on the bounded
// exponential schedule instead of River's attempt^4 fallback.
func TestS_181_SlowAttemptRetryUsesBoundedPolicy(t *testing.T) {
	db := pgtest.NewDB(t)
	worker := &slowRetryWorker{
		firstDone:   make(chan time.Time, 1),
		secondStart: make(chan time.Time, 1),
		sleep:       700 * time.Millisecond,
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, worker)
	client, err := queue.NewClient(db.Pool(t), queue.Config{
		Queues:            map[string]river.QueueConfig{"default": {MaxWorkers: 1}},
		Workers:           workers,
		RetryDelay:        500 * time.Millisecond,
		MaxRetryDelay:     time.Second,
		FetchPollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = client.Stop(stopCtx)
	}()
	if _, err := client.Insert(ctx, slowRetryArgs{MaxAttempts: 2}, nil); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	var firstDone time.Time
	select {
	case firstDone = <-worker.firstDone:
	case <-time.After(10 * time.Second):
		t.Fatal("first attempt did not finish")
	}
	var secondStart time.Time
	select {
	case secondStart = <-worker.secondStart:
	case <-time.After(8 * time.Second):
		t.Fatal("second attempt did not start within 8s; River likely fell back to its default retry policy")
	}
	elapsed := secondStart.Sub(firstDone)
	if elapsed < 300*time.Millisecond {
		t.Errorf("retry delay = %s, want about 500ms (delay honored from attempt completion)", elapsed)
	}
	if elapsed > 5*time.Second {
		t.Errorf("retry delay = %s, want bounded policy delay (about 500ms), not River default", elapsed)
	}
	if got := worker.calls.Load(); got != 2 {
		t.Errorf("worker calls = %d, want 2", got)
	}
}

type capRetryArgs struct {
	MaxAttempts int `json:"max_attempts"`
}

func (capRetryArgs) Kind() string { return "queue_test.retry_cap" }

func (a capRetryArgs) InsertOpts() river.InsertOpts {
	max := a.MaxAttempts
	if max <= 0 {
		max = 3
	}
	return river.InsertOpts{MaxAttempts: max}
}

type capRetryWorker struct {
	river.WorkerDefaults[capRetryArgs]
	calls atomic.Int32
}

func (w *capRetryWorker) Work(context.Context, *river.Job[capRetryArgs]) error {
	w.calls.Add(1)
	return errors.New("always fails")
}

// TestS_181_AttemptCapDiscardsJob proves River stops retrying at MaxAttempts.
func TestS_181_AttemptCapDiscardsJob(t *testing.T) {
	db := pgtest.NewDB(t)
	worker := &capRetryWorker{}
	workers := river.NewWorkers()
	river.AddWorker(workers, worker)
	client, err := queue.NewClient(db.Pool(t), queue.Config{
		Queues:            map[string]river.QueueConfig{"default": {MaxWorkers: 1}},
		Workers:           workers,
		RetryDelay:        30 * time.Millisecond,
		MaxRetryDelay:     60 * time.Millisecond,
		FetchPollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = client.Stop(stopCtx)
	}()
	if _, err := client.Insert(ctx, capRetryArgs{MaxAttempts: 3}, nil); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		var state string
		var attempt int
		err := db.Pool(t).QueryRow(ctx, `SELECT state::text, attempt FROM public.river_job WHERE kind = $1 ORDER BY id DESC LIMIT 1`,
			(capRetryArgs{}).Kind()).Scan(&state, &attempt)
		if err != nil {
			t.Fatalf("read job: %v", err)
		}
		if state == "discarded" {
			if attempt != 3 {
				t.Errorf("discarded attempt = %d, want 3", attempt)
			}
			break
		}
		if state == "completed" || state == "cancelled" {
			t.Fatalf("job final state = %q, want discarded", state)
		}
		if time.Now().After(deadline) {
			t.Fatalf("job not discarded within 8s (state=%s attempt=%d)", state, attempt)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := worker.calls.Load(); got != 3 {
		t.Errorf("worker calls = %d, want 3", got)
	}
}

func TestS_181_NewClientAcceptsBoundedRetryConfig(t *testing.T) {
	db := pgtest.NewDB(t)
	client, err := queue.NewClient(db.Pool(t), queue.Config{
		RetryDelay:    50 * time.Millisecond,
		MaxRetryDelay: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient with bounded retry config: %v", err)
	}
	if client == nil {
		t.Fatal("NewClient returned nil client")
	}
}
