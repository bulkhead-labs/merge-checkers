package proposals

import (
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
)

// NewFullLog returns an event log with the flow, key and proposal projectors
// registered and its clock fixed at now. Proposal writes that also emit
// policy.version, person.added or credential.revoked use it so every
// projection updates in the same transaction.
func NewFullLog(now time.Time) *events.Log {
	projectors := make([]events.Projector, 0, len(flow.Projectors())+len(keys.Projectors())+len(Projectors()))
	projectors = append(projectors, flow.Projectors()...)
	projectors = append(projectors, keys.Projectors()...)
	projectors = append(projectors, Projectors()...)
	log := events.NewLog(projectors...)
	at := now.UTC().Truncate(time.Microsecond)
	log.Clock = func() time.Time { return at }
	return log
}

// logAt returns a copy of log with its clock fixed at now, or NewFullLog(now)
// when log is nil.
func logAt(log *events.Log, now time.Time) *events.Log {
	if log == nil {
		return NewFullLog(now)
	}
	cp := *log
	at := now.UTC().Truncate(time.Microsecond)
	cp.Clock = func() time.Time { return at }
	return &cp
}
