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
	KindDenyApply       = "deny.apply"
	KindSettle          = "settle"
	KindRunsSweep       = "runs.sweep"
)

// DefaultFlowMaxAttempts is the attempt budget for critical flow jobs
// (decision.open, decision.combine, deny.apply and settle). With the queue's bounded
// exponential backoff (1s doubling to 5m) the 19 retry delays add up to about
// 58.5 minutes (1+2+...+256s plus 10 x 300s), plus attempt time, before the
// job is discarded; the periodic recovery sweep re-enqueues any discarded work
// because uniqueness is over pending states only. check.run intentionally
// keeps its one-infrastructure-retry budget.
const DefaultFlowMaxAttempts = 20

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
		MaxAttempts: DefaultFlowMaxAttempts,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: queue.PendingStates(),
		},
	}
}

// CheckRunArgs asks the worker to run one check for one decision. There is
// one verdict per (decision, check): the deterministic run id, the unique
// verdict projection and the worker's completed-verdict check preserve that
// even when a discarded job is re-enqueued while pending states prevent
// duplicates. The check.run attempt budget stays 2 (one infrastructure retry).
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
			ByState: queue.PendingStates(),
		},
	}
}

// DecisionCombineArgs combines the verdicts recorded so far for a decision.
// Trigger is empty for verdict/sweep combines (which coalesce while in
// flight) and is set to a unique value for a release approval or a deny, so one
// committing while another combine job is running still enqueues a fresh
// combine and is never missed. It is app-only and never sent to the signer.
type DecisionCombineArgs struct {
	Org        string `json:"org"`
	DecisionID string `json:"decision_id"`
	Trigger    string `json:"trigger,omitempty"`
}

func (DecisionCombineArgs) Kind() string { return KindDecisionCombine }

func (DecisionCombineArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queue.QueueDecide,
		MaxAttempts: DefaultFlowMaxAttempts,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: queue.PendingStates(),
		},
	}
}

// DenyApplyArgs applies the denies on a PR to every commit it has pointed at.
// Trigger is unique per cause, so a second deny is never swallowed by a job
// that is already running.
type DenyApplyArgs struct {
	Org     string `json:"org"`
	Repo    string `json:"repo"`
	PR      int64  `json:"pr"`
	Trigger string `json:"trigger"`
}

func (DenyApplyArgs) Kind() string { return KindDenyApply }

func (DenyApplyArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queue.QueueDecide,
		MaxAttempts: DefaultFlowMaxAttempts,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: queue.PendingStates(),
		},
	}
}

// SettleTarget carries only the eight identifiers the signer needs. It is the
// type the Settler seam receives and never contains the passes discriminator.
type SettleTarget struct {
	Org        string `json:"org"`
	Repo       string `json:"repo"`
	PR         int64  `json:"pr"`
	Head       string `json:"head"`
	Base       string `json:"base"`
	BaseRef    string `json:"base_ref"`
	PolicyHash string `json:"policy_hash"`
	DecisionID string `json:"decision_id"`
}

// SettleArgs carries the eight signer identifiers plus two app-only fields that
// are never sent to the signer. Passes lets a held settle and a released settle
// for the same decision coexist under River's unique-by-args constraint. Trigger
// is unique per cause (the record or the deny it is for), so a settle queued
// while an identical one is already running, and may have read older facts, is
// never dropped. Only the recovery sweep leaves it empty or repeats it.
type SettleArgs struct {
	Org        string `json:"org"`
	Repo       string `json:"repo"`
	PR         int64  `json:"pr"`
	Head       string `json:"head"`
	Base       string `json:"base"`
	BaseRef    string `json:"base_ref"`
	PolicyHash string `json:"policy_hash"`
	DecisionID string `json:"decision_id"`
	Passes     bool   `json:"passes"`
	Trigger    string `json:"trigger,omitempty"`
}

// Target drops the app-only fields and returns the eight
// identifiers sent to the signer.
func (a SettleArgs) Target() SettleTarget {
	return SettleTarget{
		Org:        a.Org,
		Repo:       a.Repo,
		PR:         a.PR,
		Head:       a.Head,
		Base:       a.Base,
		BaseRef:    a.BaseRef,
		PolicyHash: a.PolicyHash,
		DecisionID: a.DecisionID,
	}
}

func (SettleArgs) Kind() string { return KindSettle }

func (SettleArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queue.QueueSettle,
		MaxAttempts: DefaultFlowMaxAttempts,
		UniqueOpts: river.UniqueOpts{
			ByArgs:  true,
			ByState: queue.PendingStates(),
		},
	}
}

// SweepArgs has no identifiers: the periodic recovery sweep scans every org.
type SweepArgs struct{}

func (SweepArgs) Kind() string { return KindRunsSweep }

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
