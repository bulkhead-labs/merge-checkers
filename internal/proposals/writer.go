package proposals

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// Writer appends proposal facts through events.Log with validation.
type Writer struct {
	Log *events.Log
}

// NewWriter returns a Writer appending through log. A nil log gets NewLog.
func NewWriter(log *events.Log) *Writer {
	if log == nil {
		log = NewLog()
	}
	return &Writer{Log: log}
}

func (w *Writer) eventLog() *events.Log {
	if w == nil || w.Log == nil {
		return NewLog()
	}
	return w.Log
}

func (w *Writer) appendOne(ctx context.Context, tx pgx.Tx, org string, draft events.Draft) (events.Event, error) {
	evs, err := w.eventLog().Append(ctx, tx, org, draft)
	if err != nil {
		return events.Event{}, err
	}
	if len(evs) != 1 {
		return events.Event{}, fmt.Errorf("proposals: appended %d events, want 1", len(evs))
	}
	return evs[0], nil
}

// AppendProposalCreated validates p against org and at, appends
// proposal.created at at and returns the event.
func (w *Writer) AppendProposalCreated(ctx context.Context, tx pgx.Tx, org, actor string, p facts.ProposalCreated, at time.Time) (events.Event, error) {
	if at.IsZero() {
		return events.Event{}, errors.New("proposals: proposal.created event time is required")
	}
	at = at.UTC().Truncate(time.Microsecond)
	if err := facts.ValidateProposalCreated(p, org, at); err != nil {
		return events.Event{}, fmt.Errorf("proposals: proposal.created: %w", err)
	}
	basePolicy, err := facts.PolicyByHash(ctx, tx, org, p.Action.BasePolicyHash)
	if err != nil {
		return events.Event{}, fmt.Errorf("proposals: proposal.created base policy: %w", err)
	}
	if err := facts.ValidateProposalClock(p, basePolicy, at); err != nil {
		return events.Event{}, fmt.Errorf("proposals: proposal.created clock: %w", err)
	}
	draft, err := DraftProposalCreated(actor, p)
	if err != nil {
		return events.Event{}, err
	}
	draft.At = at
	return w.appendOne(ctx, tx, org, draft)
}

// AppendProposalApproved validates p and appends proposal.approved at at.
func (w *Writer) AppendProposalApproved(ctx context.Context, tx pgx.Tx, org, actor string, p facts.ProposalApproved, at time.Time) (events.Event, error) {
	if at.IsZero() {
		return events.Event{}, errors.New("proposals: proposal.approved event time is required")
	}
	draft, err := DraftProposalApproved(actor, p)
	if err != nil {
		return events.Event{}, err
	}
	draft.At = at.UTC().Truncate(time.Microsecond)
	return w.appendOne(ctx, tx, org, draft)
}

// AppendProposalApplied validates p and appends proposal.applied at at.
func (w *Writer) AppendProposalApplied(ctx context.Context, tx pgx.Tx, org, actor string, p facts.ProposalApplied, at time.Time) (events.Event, error) {
	if at.IsZero() {
		return events.Event{}, errors.New("proposals: proposal.applied event time is required")
	}
	draft, err := DraftProposalApplied(actor, p)
	if err != nil {
		return events.Event{}, err
	}
	draft.At = at.UTC().Truncate(time.Microsecond)
	return w.appendOne(ctx, tx, org, draft)
}

// AppendProposalSuperseded validates p and appends proposal.superseded at at.
func (w *Writer) AppendProposalSuperseded(ctx context.Context, tx pgx.Tx, org, actor string, p facts.ProposalSuperseded, at time.Time) (events.Event, error) {
	if at.IsZero() {
		return events.Event{}, errors.New("proposals: proposal.superseded event time is required")
	}
	draft, err := DraftProposalSuperseded(actor, p)
	if err != nil {
		return events.Event{}, err
	}
	draft.At = at.UTC().Truncate(time.Microsecond)
	return w.appendOne(ctx, tx, org, draft)
}

// AppendProposalRejected appends proposal.rejected at at (the signing time) and
// then verifies it exactly as every later reader will. A reject that does not
// verify makes the whole proposal unreadable, so one must never be committed: on
// an error the caller must roll tx back. The matching credential.asserted must
// already be in tx.
func (w *Writer) AppendProposalRejected(ctx context.Context, tx pgx.Tx, org, actor string, p facts.ProposalRejected, at time.Time) (events.Event, error) {
	if at.IsZero() {
		return events.Event{}, errors.New("proposals: proposal.rejected event time is required")
	}
	draft, err := DraftProposalRejected(actor, p)
	if err != nil {
		return events.Event{}, err
	}
	draft.At = at.UTC().Truncate(time.Microsecond)
	ev, err := w.appendOne(ctx, tx, org, draft)
	if err != nil {
		return events.Event{}, err
	}
	v, err := LoadVerified(ctx, tx, org, p.Action.ProposalID)
	if err != nil {
		return events.Event{}, fmt.Errorf("proposals: proposal.rejected does not verify: %w", err)
	}
	if v.Rejected == nil || v.Rejected.Seq != ev.Seq {
		return events.Event{}, errors.New("proposals: proposal.rejected did not close the proposal")
	}
	return ev, nil
}
