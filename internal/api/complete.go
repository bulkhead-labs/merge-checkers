package api

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// checksComplete reports whether every check in the decision's policy has a verdict
// now. recorded is row's verified decision.recorded fact, or nil while it is still
// deciding, and rows are the verdicts that the same answer shows.
//
// A check can hold a pull request before the others finish, and decision.combine
// doesn't record that hold again when they do. So the recorded value only settles it
// when it is true: verdicts are never taken back. Otherwise the verified verdicts are
// compared with the verified policy, in the caller's transaction. Whatever is missing
// or doesn't match is ErrChainInvalid, never true.
func checksComplete(ctx context.Context, tx pgx.Tx, row queries.Decision, recorded *facts.DecisionRecorded, rows []queries.ListVerdictsWithRunsRow) (bool, error) {
	if recorded == nil || !recorded.Valid {
		return false, nil
	}
	if recorded.Complete {
		return true, nil
	}
	// The policy hash comes from the row, so the row must be the one its id was made from.
	if engine.DecisionID(rowKey(row)) != row.DecisionID {
		return false, ErrChainInvalid
	}
	policy, err := facts.PolicyByHash(ctx, tx, row.OrgID, row.PolicyHash)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return false, ErrChainInvalid
		}
		return false, fmt.Errorf("api: load decision policy: %w", err)
	}
	verdicts, err := facts.VerdictsForDecision(ctx, tx, row.OrgID, row.DecisionID)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) {
			return false, ErrChainInvalid
		}
		return false, fmt.Errorf("api: load verdict facts: %w", err)
	}
	if len(rows) != len(verdicts) {
		return false, ErrChainInvalid
	}
	shown := make(map[string]queries.ListVerdictsWithRunsRow, len(rows))
	for _, r := range rows {
		shown[r.CheckID] = r
	}
	waiting := make(map[string]bool, len(policy.Checks))
	for _, c := range policy.Checks {
		waiting[c.ID] = true
	}
	for _, v := range verdicts {
		kind, ok := explainVerdictName(v.Kind)
		r := shown[v.Check]
		// A check outside the policy, or one that already has a verdict, isn't waiting.
		if !ok || !waiting[v.Check] || v.Decision != row.DecisionID ||
			r.Kind != string(kind) || r.RunID != v.Run || r.At != v.At {
			return false, ErrChainInvalid
		}
		delete(waiting, v.Check)
	}
	return len(waiting) == 0, nil
}
