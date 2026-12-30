package mcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// TestS_402_1_TokenLeakLikePatternIgnoresRandomBase64URLText is the regression
// test for the flaky mct_ leak check: the shared tokenLeakLikePattern must not
// match random base64url text such as a signature containing "mctA...", where
// the old "%mct_%" pattern matched the A through LIKE's single-character
// wildcard "_", and it must still count an event body with a real mct_ token.
func TestS_402_1_TokenLeakLikePatternIgnoresRandomBase64URLText(t *testing.T) {
	db := pgtest.NewDB(t)
	pool := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	log := events.NewLog()
	appendEvent := func(payload map[string]any) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin append: %v", err)
		}
		defer tx.Rollback(context.Background())
		if _, err := log.Append(ctx, tx, "acme", events.Draft{
			Type:    "fixture.added",
			Actor:   "tester",
			Subject: "fixture",
			Payload: payload,
		}); err != nil {
			t.Fatalf("append fixture: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit fixture: %v", err)
		}
	}
	leakedEvents := func() int {
		t.Helper()
		var leaked int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND convert_from(body,'UTF8') LIKE $1`,
			tokenLeakLikePattern).Scan(&leaked); err != nil {
			t.Fatal(err)
		}
		return leaked
	}

	// Random base64url signature text containing "mct" followed by a
	// non-underscore character is not a token and must not match.
	appendEvent(map[string]any{"signature": "MEUCIQDmctAbcdefghijklmnopqrstuvwxyz0123456789"})
	if got := leakedEvents(); got != 0 {
		t.Errorf("leak check matched random base64url text: %d events, want 0", got)
	}

	// A real mct_ token in an event body must still fail the leak check.
	appendEvent(map[string]any{"token": "mct_" + strings.Repeat("A", 43)})
	if got := leakedEvents(); got != 1 {
		t.Errorf("leak check missed a real mct_ token: %d events, want 1", got)
	}
}
