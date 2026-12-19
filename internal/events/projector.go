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
