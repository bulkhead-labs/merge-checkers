package release

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// Writer appends release facts through events.Log with validation.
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
		return events.Event{}, fmt.Errorf("release: appended %d events, want 1", len(evs))
	}
	return evs[0], nil
}

// AppendReleaseRequested validates p against org and at, appends
// release.requested at at and returns the event.
func (w *Writer) AppendReleaseRequested(ctx context.Context, tx pgx.Tx, org, actor string, p facts.ReleaseRequested, at time.Time) (events.Event, error) {
	if at.IsZero() {
		return events.Event{}, errors.New("release: release.requested event time is required")
	}
	at = at.UTC().Truncate(time.Microsecond)
	if err := facts.ValidateReleaseRequested(p, org, at); err != nil {
		return events.Event{}, fmt.Errorf("release: release.requested: %w", err)
	}
	draft, err := DraftReleaseRequested(actor, p)
	if err != nil {
		return events.Event{}, err
	}
	draft.At = at
	return w.appendOne(ctx, tx, org, draft)
}

// AppendReleaseRecorded validates the action binding and one assertion, and
// appends release.recorded at at (the signing time signed_at).
func (w *Writer) AppendReleaseRecorded(ctx context.Context, tx pgx.Tx, org, actor, decisionID string, action engine.ReleaseAction, assertion facts.ReleaseAssertion, at time.Time) (events.Event, error) {
	if at.IsZero() {
		return events.Event{}, errors.New("release: release.recorded event time is required")
	}
	if err := facts.ValidateReleaseAction(action); err != nil {
		return events.Event{}, fmt.Errorf("release: release.recorded: %w", err)
	}
	if action.Org != org {
		return events.Event{}, errors.New("release: release.recorded action org does not match event org")
	}
	draft, err := DraftReleaseRecorded(actor, decisionID, action, assertion)
	if err != nil {
		return events.Event{}, err
	}
	draft.At = at.UTC().Truncate(time.Microsecond)
	return w.appendOne(ctx, tx, org, draft)
}
