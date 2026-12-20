package flow

import (
	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/queue"
)

// River job kinds of the M1 flow.
const (
	KindDecisionOpen    = "decision.open"
	KindCheckRun        = "check.run"
	KindDecisionCombine = "decision.combine"
	KindSettle          = "settle"
	KindRunsSweep       = "runs.sweep"
)

// DecisionOpenArgs opens a decision for the latest snapshot and policy of a
// PR. Unique by args while pending.
type DecisionOpenArgs struct {
	Org  string `json:"org"`
	Repo string `json:"repo"`
	PR   int64  `json:"pr"`
}

func (DecisionOpenArgs) Kind() string { return KindDecisionOpen }

func (DecisionOpenArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queue.QueueDecide,
		MaxAttempts: 5,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: queue.PendingStates(),
		},
	}
}

// CheckRunArgs asks the worker to run one check for one decision. There is
// one run per (decision, check).
type CheckRunArgs struct {
	Org        string `json:"org"`
	DecisionID string `json:"decision_id"`
	Check      string `json:"check"`
}

func (CheckRunArgs) Kind() string { return KindCheckRun }

func (CheckRunArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queue.QueueChecks,
		MaxAttempts: 2,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: queue.AllStates(),
		},
	}
}

// DecisionCombineArgs combines the verdicts recorded so far for a decision.
type DecisionCombineArgs struct {
	Org        string `json:"org"`
	DecisionID string `json:"decision_id"`
}

func (DecisionCombineArgs) Kind() string { return KindDecisionCombine }

func (DecisionCombineArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queue.QueueDecide,
		MaxAttempts: 5,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: queue.PendingStates(),
		},
	}
}

// SettleArgs carries only the seven identifiers the signer needs.
type SettleArgs struct {
	Org        string `json:"org"`
	Repo       string `json:"repo"`
	PR         int64  `json:"pr"`
	Head       string `json:"head"`
	Base       string `json:"base"`
	PolicyHash string `json:"policy_hash"`
	DecisionID string `json:"decision_id"`
}

func (SettleArgs) Kind() string { return KindSettle }

func (SettleArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queue.QueueSettle,
		MaxAttempts: 5,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: queue.AllStates(),
		},
	}
}

// SweepArgs has no identifiers: the periodic sweep scans every org.
type SweepArgs struct{}

func (SweepArgs) Kind() string { return KindRunsSweep }

func (SweepArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queue.QueueDecide,
		MaxAttempts: 3,
	}
}
