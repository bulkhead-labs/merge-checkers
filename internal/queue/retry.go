package queue

import (
	"time"

	"github.com/riverqueue/river/rivertype"
)

// FixedRetryPolicy retries a failed job after a fixed delay. Jobs still stop
// at their MaxAttempts. It is retained for callers that need a constant delay;
// the gate's client uses ExponentialRetryPolicy.
type FixedRetryPolicy struct {
	Delay time.Duration
}

// NextRetry schedules the next attempt Delay after now.
func (p FixedRetryPolicy) NextRetry(*rivertype.JobRow) time.Time {
	delay := p.Delay
	if delay <= 0 {
		delay = DefaultRetryDelay
	}
	return time.Now().UTC().Add(delay)
}

// ExponentialRetryPolicy retries a failed job after
// BaseDelay*2^(attempt-1), bounded by MaxDelay. Jobs still stop at their
// MaxAttempts; the recovery sweep re-enqueues critical flow work after a
// discarded attempt run. The schedule is deterministic so retry timing tests
// are exact and there is no random source in the queue layer.
type ExponentialRetryPolicy struct {
	BaseDelay time.Duration
	MaxDelay  time.Duration
}

// NextRetry schedules the next attempt after now (or the job's AttemptedAt
// when set) using the bounded exponential schedule.
func (p ExponentialRetryPolicy) NextRetry(job *rivertype.JobRow) time.Time {
	base := p.BaseDelay
	if base <= 0 {
		base = DefaultRetryDelay
	}
	limit := p.MaxDelay
	if limit <= 0 {
		limit = DefaultMaxRetryDelay
	}
	if limit < base {
		limit = base
	}
	attempt := 1
	now := time.Time{}
	if job != nil {
		if job.Attempt > 0 {
			attempt = job.Attempt
		} else if len(job.Errors) > 0 {
			attempt = len(job.Errors) + 1
		}
		if job.AttemptedAt != nil && !job.AttemptedAt.IsZero() {
			now = job.AttemptedAt.UTC()
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	delay := base
	for i := 1; i < attempt; i++ {
		if delay >= limit {
			delay = limit
			break
		}
		if delay > limit/2 {
			delay = limit
			break
		}
		delay *= 2
	}
	if delay > limit {
		delay = limit
	}
	return now.Add(delay)
}
