package queue_test

import (
	"testing"
	"time"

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
	base := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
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
	for i, want := range wantDelays {
		attempt := i + 1
		job := &rivertype.JobRow{
			Attempt:     attempt,
			AttemptedAt: &base,
			Errors:      make([]rivertype.AttemptError, attempt-1),
		}
		got := policy.NextRetry(job).Sub(base)
		if got != want {
			t.Errorf("attempt %d retry delay = %s, want %s", attempt, got, want)
		}
	}
	// Zero values fall back to the defaults instead of scheduling instantly or
	// overflowing, and a MaxDelay below BaseDelay clamps to BaseDelay.
	defaults := queue.ExponentialRetryPolicy{}
	job := &rivertype.JobRow{Attempt: 1, AttemptedAt: &base, Errors: []rivertype.AttemptError{}}
	if got := defaults.NextRetry(job).Sub(base); got != queue.DefaultRetryDelay {
		t.Errorf("default policy attempt 1 = %s, want %s", got, queue.DefaultRetryDelay)
	}
	clamped := queue.ExponentialRetryPolicy{BaseDelay: 10 * time.Second, MaxDelay: time.Second}
	job.Attempt = 5
	if got := clamped.NextRetry(job).Sub(base); got != 10*time.Second {
		t.Errorf("clamped max-below-base policy = %s, want 10s", got)
	}
	// A huge attempt count stays bounded and does not loop or overflow.
	job.Attempt = 1_000_000
	if got := policy.NextRetry(job).Sub(base); got != 5*time.Minute {
		t.Errorf("high attempt retry delay = %s, want 5m", got)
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
