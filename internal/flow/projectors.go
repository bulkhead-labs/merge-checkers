package flow

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Actor names for flow-written facts.
const (
	ActorApp    = "app"
	ActorWorker = "worker"
)

// Projectors returns the projections of flow events. Register them on the live
// event log and use the same set for Replay.
func Projectors() []events.Projector {
	return []events.Projector{
		policyVersionProjector{},
		decisionOpenedProjector{},
		runRecordedProjector{},
		verdictRecordedProjector{},
		decisionRecordedProjector{},
	}
}

func verdictKindString(k engine.VerdictKind) (string, error) {
	switch k {
	case engine.VerdictError:
		return "error", nil
	case engine.VerdictPass:
		return "pass", nil
	case engine.VerdictDeny:
		return "deny", nil
	case engine.VerdictGrey:
		return "grey", nil
	default:
		return "", fmt.Errorf("unknown verdict kind %d", uint8(k))
	}
}

func outcomeString(o engine.Outcome) (string, error) {
	switch o {
	case engine.OutcomeHeld:
		return "held", nil
	case engine.OutcomePending:
		return "pending", nil
	case engine.OutcomeApproved:
		return "approved", nil
	default:
		return "", fmt.Errorf("unknown outcome %d", uint8(o))
	}
}

type policyVersionProjector struct{}

func (policyVersionProjector) Types() []string { return []string{facts.TypePolicyVersion} }

func (policyVersionProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	var pv facts.PolicyVersion
	if err := facts.DecodePayload(ev.Body, []string{"policy"}, &pv); err != nil {
		return fmt.Errorf("policy.version payload: %w", err)
	}
	if err := engine.ValidatePolicy(pv.Policy); err != nil {
		return fmt.Errorf("policy.version invalid policy: %w", err)
	}
	if got := engine.HashPolicy(pv.Policy); got == "" || got != ev.Subject {
		return errors.New("policy.version subject does not match policy hash")
	}
	return queries.New(tx).InsertPolicyVersion(ctx, queries.InsertPolicyVersionParams{
		OrgID:      ev.Org,
		PolicyHash: ev.Subject,
		Seq:        ev.Seq,
		Body:       ev.Body,
	})
}

type decisionOpenedProjector struct{}

func (decisionOpenedProjector) Types() []string { return []string{facts.TypeDecisionOpened} }

func (decisionOpenedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	d, err := facts.DecodeDecisionOpened(ev.Body)
	if err != nil {
		return fmt.Errorf("decision.opened payload: %w", err)
	}
	if d.DecisionID != ev.Subject {
		return errors.New("decision.opened subject does not match payload decision_id")
	}
	if d.Key.Org != ev.Org {
		return errors.New("decision.opened key org does not match event org")
	}
	return queries.New(tx).InsertDecision(ctx, queries.InsertDecisionParams{
		OrgID:       ev.Org,
		DecisionID:  d.DecisionID,
		Repo:        d.Key.Repo,
		Pr:          d.PR,
		HeadSha:     d.Key.Head,
		BaseSha:     d.Key.Base,
		BaseRef:     d.Key.BaseRef,
		PolicyHash:  d.Key.PolicyHash,
		Class:       string(d.Class),
		SnapshotSeq: d.SnapshotSeq,
		InputHash:   d.InputHash,
		OpenedSeq:   ev.Seq,
	})
}

type runRecordedProjector struct{}

func (runRecordedProjector) Types() []string { return []string{facts.TypeRunRecorded} }

func (runRecordedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	r, err := facts.DecodeRunRecorded(ev.Body)
	if err != nil {
		return fmt.Errorf("run.recorded payload: %w", err)
	}
	if r.Decision != ev.Subject {
		return errors.New("run.recorded subject does not match payload decision")
	}
	kind, err := verdictKindString(r.Outcome)
	if err != nil {
		return err
	}
	return queries.New(tx).InsertRun(ctx, queries.InsertRunParams{
		OrgID:        ev.Org,
		RunID:        r.Run,
		DecisionID:   r.Decision,
		CheckID:      r.Check,
		InputHash:    r.InputHash,
		Attempts:     r.Attempts,
		Outcome:      kind,
		Error:        r.Error,
		Provider:     r.Provider,
		Model:        r.Model,
		OutputDigest: r.Output,
		CostMicros:   r.CostMicros,
		TokensIn:     r.TokensIn,
		TokensOut:    r.TokensOut,
		LatencyMs:    r.LatencyMS,
		Seq:          ev.Seq,
	})
}

type verdictRecordedProjector struct{}

func (verdictRecordedProjector) Types() []string { return []string{facts.TypeVerdictRecorded} }

func (verdictRecordedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	v, err := facts.DecodeVerdictRecorded(ev.Body)
	if err != nil {
		return fmt.Errorf("verdict.recorded payload: %w", err)
	}
	if v.Decision != ev.Subject {
		return errors.New("verdict.recorded subject does not match payload decision")
	}
	kind, err := verdictKindString(v.Kind)
	if err != nil {
		return err
	}
	return queries.New(tx).InsertVerdict(ctx, queries.InsertVerdictParams{
		OrgID:      ev.Org,
		DecisionID: v.Decision,
		CheckID:    v.Check,
		Kind:       kind,
		RunID:      v.Run,
		At:         v.At,
		Seq:        ev.Seq,
	})
}

type decisionRecordedProjector struct{}

func (decisionRecordedProjector) Types() []string { return []string{facts.TypeDecisionRecorded} }

func (decisionRecordedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	d, err := facts.DecodeDecisionRecorded(ev.Body)
	if err != nil {
		return fmt.Errorf("decision.recorded payload: %w", err)
	}
	if d.DecisionID != ev.Subject {
		return errors.New("decision.recorded subject does not match payload decision_id")
	}
	outcome, err := outcomeString(d.Outcome)
	if err != nil {
		return err
	}
	rows, err := queries.New(tx).MarkDecisionRecorded(ctx, queries.MarkDecisionRecordedParams{
		OrgID:       ev.Org,
		DecisionID:  d.DecisionID,
		Outcome:     pgText(outcome),
		Complete:    d.Complete,
		Valid:       d.Valid,
		RecordedSeq: pgInt8(ev.Seq),
	})
	if err != nil {
		return err
	}
	if rows != 1 {
		return errors.New("decision is missing or was already recorded at a later seq")
	}
	return nil
}
