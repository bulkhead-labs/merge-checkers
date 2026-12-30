package api

import (
	"sync"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// maxPendingDenies is how many begun denies one person may have, over all their
// sessions.
const maxPendingDenies = 16

// denyEntry is one session's begun deny. action is exactly what the person was
// shown and asked to sign. Entries are never changed after they are stored.
type denyEntry struct {
	personID  string
	action    engine.DenyAction
	expiresAt time.Time
}

// denyStore keeps at most one begun deny per session, in memory only: after a
// restart the person starts again. It decides nothing alone; finishDeny checks
// everything against the event log under the org lock. It is separate from
// addKeyStore, so denying never cancels adding a key.
//
// It never refuses an entry, so nobody can fill it for others. Only people on the
// release list get here, and each has a limited number of entries.
type denyStore struct {
	mu      sync.Mutex
	entries map[string]denyEntry
}

func newDenyStore() *denyStore {
	return &denyStore{entries: make(map[string]denyEntry)}
}

// put replaces the session's entry. A person who has too many loses their own
// oldest one.
func (c *denyStore) put(sessionID string, entry denyEntry, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, sessionID)
	own, oldest := 0, ""
	for id, e := range c.entries {
		switch {
		case !e.expiresAt.After(now):
			delete(c.entries, id)
		case e.personID == entry.personID:
			own++
			if oldest == "" || e.expiresAt.Before(c.entries[oldest].expiresAt) {
				oldest = id
			}
		}
	}
	if own >= maxPendingDenies {
		delete(c.entries, oldest)
	}
	c.entries[sessionID] = entry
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
