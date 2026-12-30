package api

import (
	"fmt"
	"sync"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
)

const (
	// addKeyTTL is how long each step of adding a key stays open: first to
	// confirm with a key the person has, then to add the new one.
	addKeyTTL         = 5 * time.Minute
	defaultMaxAddKeys = 1024
)

// addKeyEntry is one session's open step: a confirmation waiting for its
// signature (challenge is nil), or the window that signature opened. Entries
// are never changed after they are stored.
type addKeyEntry struct {
	proposalID string
	expiresAt  time.Time
	// action is what the confirmation signs. Nil means the signature is the last
	// approval of the proposal itself, over the proposal's own digest.
	action *enroll.KeyAddAction
	// challenge is the registration challenge of an open window.
	challenge []byte
}

// addKeyStore keeps at most one entry per session, in memory only: after a
// restart the person confirms again. It decides nothing alone; every use is
// checked against the event log under the org lock.
type addKeyStore struct {
	mu      sync.Mutex
	max     int
	entries map[string]*addKeyEntry
}

func newAddKeyStore(limit int) *addKeyStore {
	return &addKeyStore{max: limit, entries: make(map[string]*addKeyEntry)}
}

// put replaces the session's entry.
func (c *addKeyStore) put(sessionID string, entry *addKeyEntry, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, e := range c.entries {
		if !e.expiresAt.After(now) {
			delete(c.entries, id)
		}
	}
	if _, replaces := c.entries[sessionID]; !replaces && len(c.entries) >= c.max {
		return fmt.Errorf("api: add-key store is full: %w", ErrInternal)
	}
	c.entries[sessionID] = entry
	return nil
}

// takeConfirmation removes and returns the session's waiting confirmation, so
// only the first attempt can use it. An open window is left alone.
func (c *addKeyStore) takeConfirmation(sessionID string) (*addKeyEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[sessionID]
	if !ok || entry.challenge != nil {
		return nil, false
	}
	delete(c.entries, sessionID)
	return entry, true
}

// window returns the session's open window without removing it.
func (c *addKeyStore) window(sessionID string, now time.Time) (*addKeyEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[sessionID]
	if !ok || entry.challenge == nil || !entry.expiresAt.After(now) {
		return nil, false
	}
	return entry, true
}

// drop removes the session's entry, whatever step it is at.
func (c *addKeyStore) drop(sessionID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, sessionID)
}

// dropWindow removes entry if it is still the session's entry.
func (c *addKeyStore) dropWindow(sessionID string, entry *addKeyEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries[sessionID] == entry {
		delete(c.entries, sessionID)
	}
}
