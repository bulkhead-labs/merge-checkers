package api

import (
	"sync"
	"time"
)

// maxPending is how many begun actions one person may have in one store, over
// all their sessions.
const maxPending = 16

// pendingEntry is one session's begun action. action is exactly what the person
// was shown and asked to sign. Entries are never changed after they are stored.
type pendingEntry[A any] struct {
	personID  string
	action    A
	expiresAt time.Time
}

// pendingStore keeps at most one begun action per session, in memory only: after
// a restart the person starts again. It decides nothing alone; the finish call
// checks everything against the event log under the org lock. Each kind of action
// has its own store, so denying never cancels a reject or adding a key.
//
// It never refuses an entry, so nobody can fill it for others. Only people who
// may sign the action get here, and each has a limited number of entries.
type pendingStore[A any] struct {
	mu      sync.Mutex
	entries map[string]pendingEntry[A]
}

func newPendingStore[A any]() *pendingStore[A] {
	return &pendingStore[A]{entries: make(map[string]pendingEntry[A])}
}

// put replaces the session's entry. A person who has too many loses their own
// oldest one.
func (c *pendingStore[A]) put(sessionID string, entry pendingEntry[A], now time.Time) {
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
	if own >= maxPending {
		delete(c.entries, oldest)
	}
	c.entries[sessionID] = entry
}

// take removes and returns the session's entry, so only the first attempt can use
// it.
func (c *pendingStore[A]) take(sessionID string) (pendingEntry[A], bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[sessionID]
	delete(c.entries, sessionID)
	return entry, ok
}
