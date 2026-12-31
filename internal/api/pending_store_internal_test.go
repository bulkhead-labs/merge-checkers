package api

import (
	"fmt"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func TestS386_3_DenyStore(t *testing.T) {
	now := time.Unix(1800000000, 0)
	entry := func(person string, pr int64, ttl time.Duration) pendingEntry[engine.DenyAction] {
		return pendingEntry[engine.DenyAction]{personID: person, action: engine.DenyAction{PR: pr}, expiresAt: now.Add(ttl)}
	}
	s := newPendingStore[engine.DenyAction]()
	s.put("bob", entry("bob", 1, time.Minute), now)
	// One person with far more sessions than fit only loses their own oldest ones.
	const sessions = 2000
	for i := range sessions {
		s.put(fmt.Sprint(i), entry("alice", int64(i), time.Minute+time.Duration(i)*time.Second), now)
	}
	if len(s.entries) != maxPending+1 {
		t.Errorf("entries = %d, want %d of alice's and bob's", len(s.entries), maxPending)
	}
	first, last := fmt.Sprint(sessions-maxPending), fmt.Sprint(sessions-1)
	// Replacing an entry takes no more room.
	s.put(last, entry("alice", 7, time.Hour), now)
	if _, ok := s.entries[first]; !ok {
		t.Error("replacing an entry pushed out another")
	}
	if got, ok := s.take(last); !ok || got.action.PR != 7 {
		t.Errorf("take = %+v %v, want the replacement", got, ok)
	}
	if _, ok := s.take(last); ok {
		t.Error("an entry was taken twice")
	}
	if got, ok := s.take("bob"); !ok || got.action.PR != 1 {
		t.Errorf("bob's entry = %+v %v; alice's sessions pushed it out", got, ok)
	}
	// Entries that ran out go away.
	s.put("carol", entry("carol", 3, 3*time.Hour), now.Add(2*time.Hour))
	if len(s.entries) != 1 {
		t.Errorf("entries = %d, want only the one that hasn't run out", len(s.entries))
	}
}
