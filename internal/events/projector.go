package events

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Projector derives a projection table from events inside the append or
// replay transaction.
type Projector interface {
	// Types lists the event types this projector handles.
	Types() []string
	// Apply updates the projection for one verified event.
	Apply(ctx context.Context, tx pgx.Tx, ev Event) error
}

// BatchFinalizer is an optional interface a Projector may implement. Finalize
// runs once after all drafts of an Append call, or after the last event of a
// Replay, in the same transaction. A failure rolls back the whole append or
// replay. Projectors use it for rules that can only be checked once a
// transaction's full event set is known (for example a v2 person.added that
// must be followed by person.roles_set in the same transaction).
type BatchFinalizer interface {
	// Finalize receives the events appended by this Append call, or nil when
	// called after a full Replay of the org log.
	Finalize(ctx context.Context, tx pgx.Tx, org string, batch []Event) error
}

func applyProjectors(ctx context.Context, tx pgx.Tx, ev Event, projectors []Projector) error {
	for _, p := range projectors {
		for _, typ := range p.Types() {
			if typ != ev.Type {
				continue
			}
			if err := p.Apply(ctx, tx, ev); err != nil {
				return fmt.Errorf("events: projector for %q: %w", ev.Type, err)
			}
			break
		}
	}
	return nil
}

func finalizeProjectors(ctx context.Context, tx pgx.Tx, org string, projectors []Projector, batch []Event) error {
	for _, p := range projectors {
		f, ok := p.(BatchFinalizer)
		if !ok {
			continue
		}
		if err := f.Finalize(ctx, tx, org, batch); err != nil {
			return fmt.Errorf("events: finalize projector: %w", err)
		}
	}
	return nil
}
