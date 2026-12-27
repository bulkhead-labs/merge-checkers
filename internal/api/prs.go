package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

var (
	ownerPattern    = regexp.MustCompile(`^[A-Za-z0-9-]{1,39}$`)
	repoPattern     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	decisionPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

const (
	prCursorPrefix = "prs.v1."
	defaultPRLimit = 50
	maxPRLimit     = 100
	prHistoryLimit = 20
)

// ListPRsParams are the validated inputs to ListPRs. Limit must be 1..100;
// the HTTP layer applies the default of 50 before calling.
type ListPRsParams struct {
	Limit  int
	Cursor string
	Repo   string
	Status string
}

// GetPRParams are the inputs to GetPR.
type GetPRParams struct {
	Owner  string
	Repo   string
	Number int64
}

func encodePRCursor(seq int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(prCursorPrefix + strconv.FormatInt(seq, 10)))
}

func decodePRCursor(raw string) (int64, error) {
	if raw == "" {
		return 0, ErrInvalidCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return 0, ErrInvalidCursor
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return 0, ErrInvalidCursor
	}
	s := string(decoded)
	if !strings.HasPrefix(s, prCursorPrefix) {
		return 0, ErrInvalidCursor
	}
	digits := strings.TrimPrefix(s, prCursorPrefix)
	if digits == "" {
		return 0, ErrInvalidCursor
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, ErrInvalidCursor
		}
	}
	if len(digits) > 1 && digits[0] == '0' {
		return 0, ErrInvalidCursor
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || n < 1 {
		return 0, ErrInvalidCursor
	}
	return n, nil
}

func outcomeStatus(outcome string) (apigen.DecisionSummaryStatus, apigen.DecisionStatus, error) {
	switch outcome {
	case "":
		return apigen.DecisionSummaryStatusDeciding, apigen.DecisionStatusDeciding, nil
	case "held":
		return apigen.DecisionSummaryStatusHeld, apigen.DecisionStatusHeld, nil
	case "pending":
		return apigen.DecisionSummaryStatusPending, apigen.DecisionStatusPending, nil
	case "approved":
		return apigen.DecisionSummaryStatusApproved, apigen.DecisionStatusApproved, nil
	default:
		return "", "", fmt.Errorf("api: unknown decision outcome %q", outcome)
	}
}

func rowOutcome(row queries.Decision) string {
	if !row.Outcome.Valid {
		return ""
	}
	return row.Outcome.String
}

func verdictSummaryKind(kind string) apigen.VerdictSummaryKind {
	return apigen.VerdictSummaryKind(kind)
}

func buildDecisionSummary(ctx context.Context, q *queries.Queries, org string, row queries.Decision) (apigen.DecisionSummary, error) {
	summaryStatus, _, err := outcomeStatus(rowOutcome(row))
	if err != nil {
		return apigen.DecisionSummary{}, err
	}
	verdictRows, err := q.ListVerdictsWithRuns(ctx, queries.ListVerdictsWithRunsParams{
		OrgID:      org,
		DecisionID: row.DecisionID,
	})
	if err != nil {
		return apigen.DecisionSummary{}, fmt.Errorf("api: list verdicts: %w", err)
	}
	verdicts := make([]apigen.VerdictSummary, 0, len(verdictRows))
	for _, v := range verdictRows {
		verdicts = append(verdicts, apigen.VerdictSummary{
			Check: v.CheckID,
			Kind:  verdictSummaryKind(v.Kind),
		})
	}
	var recordedSeq *int64
	if row.RecordedSeq.Valid {
		v := row.RecordedSeq.Int64
		recordedSeq = &v
	}
	return apigen.DecisionSummary{
		DecisionId:  row.DecisionID,
		HeadSha:     row.HeadSha,
		BaseSha:     row.BaseSha,
		BaseRef:     row.BaseRef,
		PolicyHash:  row.PolicyHash,
		Class:       apigen.DecisionSummaryClass(row.Class),
		Status:      summaryStatus,
		Complete:    row.Complete,
		Valid:       row.Valid,
		OpenedSeq:   row.OpenedSeq,
		RecordedSeq: recordedSeq,
		Verdicts:    verdicts,
	}, nil
}

func decisionFromPageRow(r queries.ListLatestDecisionPerPRPageRow) queries.Decision {
	return queries.Decision{
		OrgID:       r.OrgID,
		DecisionID:  r.DecisionID,
		Repo:        r.Repo,
		Pr:          r.Pr,
		HeadSha:     r.HeadSha,
		BaseSha:     r.BaseSha,
		BaseRef:     r.BaseRef,
		PolicyHash:  r.PolicyHash,
		Class:       r.Class,
		SnapshotSeq: r.SnapshotSeq,
		InputHash:   r.InputHash,
		OpenedSeq:   r.OpenedSeq,
		Outcome:     r.Outcome,
		Complete:    r.Complete,
		Valid:       r.Valid,
		RecordedSeq: r.RecordedSeq,
	}
}

// ListPRs lists one item per (repo, PR) that has at least one decision, using
// each PR's latest decision, newest first. It revalidates the caller's token
// inside one REPEATABLE READ, READ ONLY transaction.
func (s *Service) ListPRs(ctx context.Context, p Principal, params ListPRsParams) (apigen.PRList, error) {
	if err := authorize(p, authz.PermissionGateRead); err != nil {
		return apigen.PRList{}, err
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.PRList{}, fmt.Errorf("api: begin prs read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	q := queries.New(tx)
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.PRList{}, err
	}
	if params.Limit < 1 || params.Limit > maxPRLimit {
		return apigen.PRList{}, ErrInvalidParameter
	}
	if params.Repo != "" && !repoPattern.MatchString(params.Repo) {
		return apigen.PRList{}, ErrInvalidParameter
	}
	switch params.Status {
	case "", "deciding", "held", "pending", "approved":
	default:
		return apigen.PRList{}, ErrInvalidParameter
	}
	var beforeSeq int64
	if params.Cursor != "" {
		seq, err := decodePRCursor(params.Cursor)
		if err != nil {
			return apigen.PRList{}, ErrInvalidCursor
		}
		beforeSeq = seq
	}

	rows, err := q.ListLatestDecisionPerPRPage(ctx, queries.ListLatestDecisionPerPRPageParams{
		OrgID:   p.Org,
		Column2: beforeSeq,
		Column3: params.Repo,
		Column4: params.Status,
		Column5: int32(params.Limit + 1),
	})
	if err != nil {
		return apigen.PRList{}, fmt.Errorf("api: list latest decisions: %w", err)
	}
	hasMore := len(rows) > params.Limit
	if hasMore {
		rows = rows[:params.Limit]
	}
	items := make([]apigen.PRSummary, 0, len(rows))
	for _, row := range rows {
		summary, err := buildDecisionSummary(ctx, q, p.Org, decisionFromPageRow(row))
		if err != nil {
			return apigen.PRList{}, err
		}
		items = append(items, apigen.PRSummary{
			Owner:    p.Org,
			Repo:     row.Repo,
			Number:   row.Pr,
			Decision: summary,
		})
	}
	var next *string
	if hasMore && len(rows) > 0 {
		cursor := encodePRCursor(rows[len(rows)-1].OpenedSeq)
		next = &cursor
	}
	return apigen.PRList{Items: items, NextCursor: next}, nil
}

// GetPR returns one PR's latest verified snapshot, input and decision plus the
// newest 20 decision summaries. Owner must match the token's org
// case-insensitively; any mismatch is ErrNotFound.
func (s *Service) GetPR(ctx context.Context, p Principal, params GetPRParams) (apigen.PRDetail, error) {
	if err := authorize(p, authz.PermissionGateRead); err != nil {
		return apigen.PRDetail{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.PRDetail{}, fmt.Errorf("api: begin pr read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	q := queries.New(tx)
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.PRDetail{}, err
	}
	if params.Number < 1 || !ownerPattern.MatchString(params.Owner) || !repoPattern.MatchString(params.Repo) {
		return apigen.PRDetail{}, ErrInvalidParameter
	}
	if !strings.EqualFold(params.Owner, p.Org) {
		return apigen.PRDetail{}, ErrNotFound
	}

	latestDecision, err := q.GetLatestDecisionForPR(ctx, queries.GetLatestDecisionForPRParams{
		OrgID:   p.Org,
		Column2: params.Repo,
		Column3: params.Number,
	})
	hasDecision := false
	switch {
	case err == nil:
		hasDecision = true
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return apigen.PRDetail{}, fmt.Errorf("api: get latest decision for pr: %w", err)
	}

	canonicalRepo := ""
	if hasDecision {
		canonicalRepo = latestDecision.Repo
	}

	var snap facts.PRSnapshot
	var snapSeq int64
	hasSnap := false
	if canonicalRepo != "" {
		snap, snapSeq, err = facts.LatestSnapshotWithSeq(ctx, tx, p.Org, canonicalRepo, params.Number)
	} else {
		snap, snapSeq, err = facts.LatestSnapshotFoldWithSeq(ctx, tx, p.Org, params.Repo, params.Number)
	}
	switch {
	case err == nil:
		hasSnap = true
		if canonicalRepo == "" {
			canonicalRepo = snap.Repo
		}
	case errors.Is(err, facts.ErrNotFound):
	case errors.Is(err, facts.ErrInvalid):
		return apigen.PRDetail{}, ErrChainInvalid
	default:
		return apigen.PRDetail{}, err
	}
	if !hasDecision && !hasSnap {
		return apigen.PRDetail{}, ErrNotFound
	}

	var input facts.PRInput
	hasInput := false
	if canonicalRepo != "" {
		input, err = facts.LatestInput(ctx, tx, p.Org, canonicalRepo, params.Number)
		switch {
		case err == nil:
			hasInput = true
		case errors.Is(err, facts.ErrNotFound):
		case errors.Is(err, facts.ErrInvalid):
			return apigen.PRDetail{}, ErrChainInvalid
		default:
			return apigen.PRDetail{}, err
		}
	}

	var policyHash string
	hasPolicy := false
	_, policyHash, err = facts.LatestPolicy(ctx, tx, p.Org)
	switch {
	case err == nil:
		hasPolicy = true
	case errors.Is(err, facts.ErrNotFound):
	case errors.Is(err, facts.ErrInvalid):
		return apigen.PRDetail{}, ErrChainInvalid
	default:
		return apigen.PRDetail{}, err
	}

	current := hasSnap && hasDecision && hasPolicy &&
		latestDecision.HeadSha == snap.Head &&
		latestDecision.BaseSha == snap.Base &&
		latestDecision.BaseRef == snap.BaseRef &&
		latestDecision.PolicyHash == policyHash

	detail := apigen.PRDetail{
		Owner:   p.Org,
		Repo:    canonicalRepo,
		Number:  params.Number,
		Current: current,
		History: make([]apigen.DecisionSummary, 0),
	}
	if hasSnap {
		detail.Snapshot = &apigen.PRSnapshotSummary{
			Seq:      snapSeq,
			HeadSha:  snap.Head,
			BaseSha:  snap.Base,
			BaseRef:  snap.BaseRef,
			Complete: snap.Complete,
		}
	}
	if hasInput {
		reasons := append([]string(nil), input.Reasons...)
		if reasons == nil {
			reasons = []string{}
		}
		detail.Input = &apigen.PRInputSummary{
			InputHash: input.InputHash,
			Readable:  input.Readable,
			Reasons:   reasons,
		}
	}
	if hasDecision {
		full, err := s.buildDecision(ctx, tx, q, p.Org, latestDecision)
		if err != nil {
			return apigen.PRDetail{}, err
		}
		detail.Decision = &full
	}

	historyRows, err := q.ListDecisionsForPR(ctx, queries.ListDecisionsForPRParams{
		OrgID:   p.Org,
		Column2: params.Repo,
		Column3: params.Number,
		Column4: int32(prHistoryLimit + 1),
	})
	if err != nil {
		return apigen.PRDetail{}, fmt.Errorf("api: list decisions for pr: %w", err)
	}
	if len(historyRows) > prHistoryLimit {
		historyRows = historyRows[:prHistoryLimit]
		detail.HistoryTruncated = true
	}
	for _, row := range historyRows {
		summary, err := buildDecisionSummary(ctx, q, p.Org, row)
		if err != nil {
			return apigen.PRDetail{}, err
		}
		detail.History = append(detail.History, summary)
	}
	return detail, nil
}
