package signer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
)

// A deny is being written while the signer is about to post a success. The signer
// waits for it and posts nothing.
func TestS386_SuccessWaitsForADenyBeingWritten(t *testing.T) {
	e := newS356Env(t, nil)
	e.deny(e.decide(2, strings.Repeat("5", 40), e.base, engine.VerdictPass))
	req := e.decide(1, e.head, e.base, engine.VerdictPass)
	_, drafts := e.denyDrafts(req)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	// Appending holds the org's log until this commits.
	if _, err := events.NewLog().Append(ctx, tx, e.org, drafts...); err != nil {
		t.Fatal(err)
	}
	done := make(chan *APIError, 1)
	go func() {
		_, apiErr := e.service.Settle(ctx, req)
		done <- apiErr
	}()
	for {
		var waiting bool
		if err := e.adminPool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case apiErr := <-done:
			t.Fatalf("settle did not wait for the log: %v", apiErr)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := tx.Commit(ctx); err != nil && err != pgx.ErrTxClosed {
		t.Fatal(err)
	}
	if apiErr := <-done; apiErr == nil || apiErr.Status != 500 {
		t.Errorf("settle = %v, want an error the job retries", apiErr)
	}
	e.assertNoSuccessEver(e.head)
	if apiErr := e.settle(req); apiErr != nil {
		t.Fatal(apiErr)
	}
	e.wantLatest(e.head, "failure", "Denied")
}
