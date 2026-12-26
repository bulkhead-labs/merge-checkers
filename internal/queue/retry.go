package queue

import (
	"time"

	"github.com/riverqueue/river/rivertype"
)

// ExponentialRetryPolicy retries a failed job after
// BaseDelay*2^(attempt-1), bounded by MaxDelay. Jobs still stop at their
// MaxAttempts; the recovery sweep re-enqueues critical flow work after a
// discarded attempt run. The delay is measured from the completion of the
// failed attempt (time.Now), never from its start: an attempt that outlasts
// its own delay must still schedule a future retry, because River falls back
// to its own attempt^4 policy when a retry policy returns a past time. The
// schedule is deterministic (no jitter) so retry timing tests are exact and
// there is no random source in the queue layer.
type ExponentialRetryPolicy struct {
	BaseDelay time.Duration
	MaxDelay  time.Duration
}

// NextRetry schedules the next attempt Delay after now using the bounded
// exponential schedule.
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
	if job != nil {
		if job.Attempt > 0 {
			attempt = job.Attempt
		} else if len(job.Errors) > 0 {
			attempt = len(job.Errors) + 1
		}
	}
	now := time.Now().UTC()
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
