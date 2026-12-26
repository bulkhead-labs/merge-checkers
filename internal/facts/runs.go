package facts

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// RunFact is one verified run.recorded fact with the event sequence number
// that recorded it.
type RunFact struct {
	RunRecorded
	Seq int64
}

// RunsForDecision loads and verifies every run.recorded event for decisionID
// in log order. Any hash, writer, copied-column or strict payload mismatch
// returns an error wrapping ErrInvalid; callers fail closed.
func RunsForDecision(ctx context.Context, tx pgx.Tx, org, decisionID string) ([]RunFact, error) {
	rows, err := queries.New(tx).EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeRunRecorded,
		Subject: decisionID,
	})
	if err != nil {
		return nil, fmt.Errorf("facts: load run.recorded: %w", err)
	}
	runs := make([]RunFact, 0, len(rows))
	for _, row := range rows {
		if err := verifyRowAny(row, org, TypeRunRecorded, decisionID, WriterApp, WriterWorker); err != nil {
			return nil, fmt.Errorf("facts: run.recorded seq %d: %w", row.Seq, err)
		}
		r, err := DecodeRunRecorded(row.Body)
		if err != nil {
			return nil, fmt.Errorf("%w: facts: run.recorded seq %d payload: %v", ErrInvalid, row.Seq, err)
		}
		if r.Decision != decisionID {
			return nil, fmt.Errorf("%w: facts: run.recorded seq %d decision id does not match subject", ErrInvalid, row.Seq)
		}
		runs = append(runs, RunFact{RunRecorded: r, Seq: row.Seq})
	}
	return runs, nil
}
