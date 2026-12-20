package queue_test

import (
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
)

// TestS_16_3_StuckRunningJobIsRescued guards the production rescue defaults
// and the test-only RescueAfter tunable that makes rescuing a job left running
// by a dead client possible. River's rescuer interval is not configurable
// through its public API, so the e2e restart scenario proves the behaviour and
// this test proves the configuration cannot regress to River's one-hour
// default.
func TestS_16_3_StuckRunningJobIsRescued(t *testing.T) {
	if queue.DefaultJobTimeout != time.Minute {
		t.Errorf("DefaultJobTimeout = %s, want 1m", queue.DefaultJobTimeout)
	}
	if queue.DefaultRescueAfter != 2*time.Minute {
		t.Errorf("DefaultRescueAfter = %s, want 2m", queue.DefaultRescueAfter)
	}
	if queue.DefaultRescueAfter <= queue.DefaultJobTimeout {
		t.Errorf("DefaultRescueAfter %s must be greater than DefaultJobTimeout %s",
			queue.DefaultRescueAfter, queue.DefaultJobTimeout)
	}
	if queue.DefaultRescueAfter >= flow.DefaultRunDeadline {
		t.Errorf("DefaultRescueAfter %s must be well below flow.DefaultRunDeadline %s",
			queue.DefaultRescueAfter, flow.DefaultRunDeadline)
	}
	if flow.DefaultRunDeadline < 4*queue.DefaultRescueAfter {
		t.Errorf("flow.DefaultRunDeadline %s is not well above DefaultRescueAfter %s",
			flow.DefaultRunDeadline, queue.DefaultRescueAfter)
	}

	db := pgtest.NewDB(t)
	pool := db.Pool(t)

	// The default RescueAfter is wired into River's config: River rejects a
	// rescue horizon below JobTimeout, so a huge JobTimeout with the default
	// rescue horizon must fail to build the client instead of silently
	// accepting River's one-hour default rescue gap.
	_, err := queue.NewClient(pool, queue.Config{JobTimeout: 7 * 24 * time.Hour})
	if err == nil || !strings.Contains(err.Error(), "RescueStuckJobsAfter cannot be less than JobTimeout") {
		t.Fatalf("NewClient with only JobTimeout set = %v, want RescueStuckJobsAfter validation error", err)
	}

	// The RescueAfter tunable is wired too.
	_, err = queue.NewClient(pool, queue.Config{
		JobTimeout:  2 * time.Minute,
		RescueAfter: time.Minute,
	})
	if err == nil || !strings.Contains(err.Error(), "RescueStuckJobsAfter cannot be less than JobTimeout") {
		t.Fatalf("NewClient with RescueAfter below JobTimeout = %v, want RescueStuckJobsAfter validation error", err)
	}

	// The production defaults are accepted.
	client, err := queue.NewClient(pool, queue.Config{})
	if err != nil {
		t.Fatalf("NewClient with production defaults: %v", err)
	}
	if client == nil {
		t.Fatal("NewClient returned nil client")
	}
}
