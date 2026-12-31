package api

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// buildDecision assembles the full Decision body from the decisions
// projection and verified facts: decision.recorded for passes/reasons and
// complete, or the verdicts for a hold recorded before they were all in (see
// checksComplete), the latest signer.settled for settlement and the denies now on
// its commit. A fact read here that fails verification is ErrChainInvalid, never
// a partial body.
func (s *Service) buildDecision(ctx context.Context, tx pgx.Tx, q *queries.Queries, views *denyViews, org string, row queries.Decision) (apigen.Decision, error) {
	summaryStatus, status, err := outcomeStatus(rowOutcome(row))
	if err != nil {
		return apigen.Decision{}, err
	}
	_ = summaryStatus

	verdictRows, err := q.ListVerdictsWithRuns(ctx, queries.ListVerdictsWithRunsParams{
		OrgID:      org,
		DecisionID: row.DecisionID,
	})
	if err != nil {
		return apigen.Decision{}, fmt.Errorf("api: list verdicts with runs: %w", err)
	}
	recorded, err := loadRecorded(ctx, tx, org, row)
	if err != nil {
		return apigen.Decision{}, err
	}
	complete, err := checksComplete(ctx, tx, row, recorded, verdictRows)
	if err != nil {
		return apigen.Decision{}, err
	}
	verdicts := make([]apigen.DecisionVerdict, 0, len(verdictRows))
	for _, v := range verdictRows {
		item := apigen.DecisionVerdict{
			Check: v.CheckID,
			Kind:  apigen.DecisionVerdictKind(v.Kind),
			At:    v.At,
			Seq:   v.Seq,
		}
		if v.RunRunID.Valid {
			item.Run = &apigen.DecisionRun{
				RunId:        v.RunRunID.String,
				Attempts:     v.RunAttempts.Int64,
				Outcome:      apigen.DecisionRunOutcome(v.RunOutcome.String),
				Error:        v.RunError.String,
				Provider:     v.RunProvider.String,
				Model:        v.RunModel.String,
				OutputDigest: v.RunOutputDigest.String,
				CostMicros:   v.RunCostMicros.Int64,
				TokensIn:     v.RunTokensIn.Int64,
				TokensOut:    v.RunTokensOut.Int64,
				LatencyMs:    v.RunLatencyMs.Int64,
			}
		}
		verdicts = append(verdicts, item)
	}

	var recordedSeq *int64
	if row.RecordedSeq.Valid {
		v := row.RecordedSeq.Int64
		recordedSeq = &v
	}

	var passes *bool
	var reasons *[]apigen.Reason
	if recorded != nil {
		p := recorded.Passes
		passes = &p
		list := make([]apigen.Reason, 0, len(recorded.Reasons))
		for _, r := range recorded.Reasons {
			item := apigen.Reason{Code: r.Code}
			if r.Subject != "" {
				subj := r.Subject
				item.Subject = &subj
			}
			if r.Run != "" {
				run := r.Run
				item.Run = &run
			}
			list = append(list, item)
		}
		reasons = &list
	}

	var settlement *apigen.Settlement
	settled, settledSeq, err := facts.LatestSettled(ctx, tx, org, row.DecisionID)
	switch {
	case err == nil:
		settlement = &apigen.Settlement{
			Conclusion: apigen.SettlementConclusion(settled.Conclusion),
			CheckRunId: settled.CheckRunID,
			Seq:        settledSeq,
		}
	case errors.Is(err, facts.ErrNotFound):
	case errors.Is(err, facts.ErrInvalid):
		return apigen.Decision{}, ErrChainInvalid
	default:
		return apigen.Decision{}, err
	}

	denies, _, err := views.decision(ctx, row)
	if err != nil {
		return apigen.Decision{}, err
	}

	return apigen.Decision{
		DecisionId:  row.DecisionID,
		Repo:        row.Repo,
		Number:      row.Pr,
		HeadSha:     row.HeadSha,
		BaseSha:     row.BaseSha,
		BaseRef:     row.BaseRef,
		PolicyHash:  row.PolicyHash,
		Class:       apigen.DecisionClass(row.Class),
		Status:      status,
		Complete:    complete,
		Valid:       row.Valid,
		OpenedSeq:   row.OpenedSeq,
		RecordedSeq: recordedSeq,
		InputHash:   row.InputHash,
		SnapshotSeq: row.SnapshotSeq,
		Passes:      passes,
		Reasons:     reasons,
		Verdicts:    verdicts,
		Settlement:  settlement,
		Denies:      denies,
	}, nil
}

// GetDecision returns one decision in the caller's org with verdicts, runs,
// verified passes/reasons and verified settlement. Another org's decision is
// ErrNotFound.
func (s *Service) GetDecision(ctx context.Context, p Principal, decisionID string) (apigen.Decision, error) {
	if err := authorize(p, authz.PermissionGateRead); err != nil {
		return apigen.Decision{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.Decision{}, fmt.Errorf("api: begin decision read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	q := queries.New(tx)
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.Decision{}, err
	}
	if !decisionPattern.MatchString(decisionID) {
		return apigen.Decision{}, ErrInvalidParameter
	}
	row, err := q.GetDecisionByID(ctx, queries.GetDecisionByIDParams{OrgID: p.Org, DecisionID: decisionID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return apigen.Decision{}, ErrNotFound
		}
		return apigen.Decision{}, fmt.Errorf("api: get decision: %w", err)
	}
	views, err := newDenyViews(ctx, tx, p.Org, s.now())
	if err != nil {
		return apigen.Decision{}, err
	}
	return s.buildDecision(ctx, tx, q, views, p.Org, row)
}
