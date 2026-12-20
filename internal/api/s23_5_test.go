package api_test

import (
	"errors"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
)

func TestS_23_5_CursorPagingThroughService(t *testing.T) {
	_, _, app, ctx := testDB(t)
	token, err := apitest.IssueToken(ctx, app, "acme", api.ScopeRead, "alice", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	for i := 1; i <= 4; i++ {
		appendFixture(t, ctx, app, "acme", i)
	}
	auth := api.NewAuthenticator(app)
	p, err := auth.Authenticate(ctx, token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	svc := api.NewService(app)

	var seqs []int64
	cursor := int64(0)
	pages := 0
	for {
		page, err := svc.ListEvents(ctx, p, cursor, 2)
		if err != nil {
			t.Fatalf("ListEvents after %d: %v", cursor, err)
		}
		pages++
		if len(page.Events) == 0 {
			if page.Next != cursor {
				t.Errorf("empty page next = %d, want cursor %d", page.Next, cursor)
			}
			break
		}
		for _, ev := range page.Events {
			seqs = append(seqs, ev.Seq)
			if len(ev.Hash) != 64 || len(ev.PrevHash) != 64 {
				t.Errorf("seq %d hashes lengths %d/%d", ev.Seq, len(ev.Hash), len(ev.PrevHash))
			}
		}
		if page.Next != page.Events[len(page.Events)-1].Seq {
			t.Errorf("next = %d, want last seq %d", page.Next, page.Events[len(page.Events)-1].Seq)
		}
		cursor = page.Next
		if pages > 10 {
			t.Fatal("paging did not terminate")
		}
	}
	if len(seqs) != 5 {
		t.Fatalf("seqs = %v, want 1..5 (token issue + 4 fixtures)", seqs)
	}
	for i, seq := range seqs {
		if seq != int64(i+1) {
			t.Errorf("seqs[%d] = %d, want %d", i, seq, i+1)
		}
	}
	if _, err := svc.ListEvents(ctx, p, 6, 2); !errors.Is(err, api.ErrInvalidCursor) {
		t.Errorf("after beyond head = %v, want ErrInvalidCursor", err)
	}
	if _, err := svc.ListEvents(ctx, p, -1, 2); !errors.Is(err, api.ErrInvalidCursor) {
		t.Errorf("negative cursor = %v, want ErrInvalidCursor", err)
	}
}
