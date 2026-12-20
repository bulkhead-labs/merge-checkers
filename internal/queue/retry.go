package queue

import (
	"time"

	"github.com/riverqueue/river/rivertype"
)

// FixedRetryPolicy retries a failed job after a fixed delay. Jobs still stop
// at their MaxAttempts.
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
