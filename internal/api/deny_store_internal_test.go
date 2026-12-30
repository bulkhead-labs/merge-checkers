package api

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func TestS386_3_DenyStore(t *testing.T) {
	now := time.Unix(1800000000, 0)
	entry := func(pr int64, ttl time.Duration) denyEntry {
		return denyEntry{action: engine.DenyAction{PR: pr}, expiresAt: now.Add(ttl)}
	}
	s := newDenyStore(2)
	for i := range 2 {
		if err := s.put(fmt.Sprint(i), entry(int64(i), time.Duration(i+1)*time.Minute), now); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.put("2", entry(2, time.Minute), now); !errors.Is(err, ErrInternal) {
		t.Errorf("a full store = %v, want ErrInternal", err)
	}
	if err := s.put("1", entry(7, 2*time.Minute), now); err != nil {
		t.Errorf("replacing an entry in a full store = %v", err)
	}
	if err := s.put("2", entry(2, time.Hour), now.Add(time.Minute)); err != nil {
		t.Errorf("an expired entry still takes room: %v", err)
	}
	if len(s.entries) != 2 {
		t.Errorf("entries = %d, want 2", len(s.entries))
	}
	if got, ok := s.take("1"); !ok || got.action.PR != 7 {
		t.Errorf("take = %+v %v, want the replacement", got, ok)
	}
	if _, ok := s.take("1"); ok {
		t.Error("an entry was taken twice")
	}
	if _, ok := s.take("2"); !ok {
		t.Error("taking one session's entry removed another's")
	}
}
