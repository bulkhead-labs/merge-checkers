package api

import (
	"fmt"
	"sync"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

const defaultMaxPendingDenies = 1024

// denyEntry is one session's begun deny. action is exactly what the person was
// shown and asked to sign. Entries are never changed after they are stored.
type denyEntry struct {
	action    engine.DenyAction
	expiresAt time.Time
}

// denyStore keeps at most one begun deny per session, in memory only: after a
// restart the person starts again. It decides nothing alone; finishDeny checks
// everything against the event log under the org lock. It is separate from
// addKeyStore, so denying never cancels adding a key.
type denyStore struct {
	mu      sync.Mutex
	max     int
	entries map[string]denyEntry
}

func newDenyStore(limit int) *denyStore {
	return &denyStore{max: limit, entries: make(map[string]denyEntry)}
}

// put replaces the session's entry.
func (c *denyStore) put(sessionID string, entry denyEntry, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, e := range c.entries {
		if !e.expiresAt.After(now) {
			delete(c.entries, id)
		}
	}
	if _, replaces := c.entries[sessionID]; !replaces && len(c.entries) >= c.max {
		return fmt.Errorf("api: deny store is full: %w", ErrInternal)
	}
	c.entries[sessionID] = entry
	return nil
}

// take removes and returns the session's entry, so only the first attempt can use
// it.
func (c *denyStore) take(sessionID string) (denyEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[sessionID]
	delete(c.entries, sessionID)
	return entry, ok
}
