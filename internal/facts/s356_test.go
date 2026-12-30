package facts_test

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// A caller that has no list of denies must not look like one that found none.
func TestS356_16_NilDeniesAreUnknown(t *testing.T) {
	if s := facts.NewSubject(engine.Key{}, 1, engine.ClassOrdinary, facts.PRSnapshot{}, nil); s.DeniesKnown {
		t.Error("a nil list counts as known")
	}
	if s := facts.NewSubject(engine.Key{}, 1, engine.ClassOrdinary, facts.PRSnapshot{}, []engine.Deny{}); !s.DeniesKnown {
		t.Error("an empty list counts as unknown")
	}
}
