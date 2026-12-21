package proposals

import (
	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/queue"
)

// KindProposalSweep is the periodic proposals.sweep job kind.
const KindProposalSweep = "proposals.sweep"

// SweepArgs has no identifiers: the periodic sweep scans every org with
// proposals. It is unique by args among pending jobs so overlapping sweeps
// coalesce without blocking later periodic runs.
type SweepArgs struct{}

// Kind returns the River job kind.
func (SweepArgs) Kind() string { return KindProposalSweep }

// InsertOpts returns the River insert options for the proposals sweep.
func (SweepArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queue.QueueDecide,
		MaxAttempts: 3,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: queue.PendingStates(),
		},
	}
}
