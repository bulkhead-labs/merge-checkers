package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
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

	// statusNeedsRelease is the listPRs status filter for recorded decisions that
	// don't pass: held, pending or denied by a person, and not released.
	statusNeedsRelease = "needs_release"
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

func buildDecisionSummary(ctx context.Context, tx pgx.Tx, q *queries.Queries, views *denyViews, org string, row queries.Decision) (apigen.DecisionSummary, error) {
	recorded, err := loadRecorded(ctx, tx, org, row)
	if err != nil {
		return apigen.DecisionSummary{}, err
	}
	denyState, err := views.state(ctx, row)
	if err != nil {
		return apigen.DecisionSummary{}, err
	}
	return buildDecisionSummaryWithState(ctx, tx, q, org, row, recorded, denyState)
}

// buildDecisionSummaryWithState needs row's verified decision.recorded fact, nil while
// it is deciding: loadRecorded returns it.
func buildDecisionSummaryWithState(ctx context.Context, tx pgx.Tx, q *queries.Queries, org string, row queries.Decision, recorded *facts.DecisionRecorded, denyState apigen.DenyState) (apigen.DecisionSummary, error) {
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
	complete, err := checksComplete(ctx, tx, row, recorded, verdictRows)
	if err != nil {
		return apigen.DecisionSummary{}, err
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
		Complete:    complete,
		Valid:       row.Valid,
		OpenedSeq:   row.OpenedSeq,
		RecordedSeq: recordedSeq,
		Verdicts:    verdicts,
		DenyState:   denyState,
	}, nil
}

// outdatedBy compares a decision with the latest verified snapshot and policy
// hash, as GetPR's current flag does. A changed pull request wins over changed
// rules. Null means the decision is current.
func outdatedBy(row queries.Decision, hasSnap bool, snap facts.PRSnapshot, hasPolicy bool, policyHash string) *apigen.PRSummaryOutdatedBy {
	if hasSnap && (row.HeadSha != snap.Head || row.BaseSha != snap.Base || row.BaseRef != snap.BaseRef) {
		v := apigen.PullRequest
		return &v
	}
	if hasPolicy && row.PolicyHash != policyHash {
		v := apigen.Rules
		return &v
	}
	return nil
}

// decidedInPR is the other pull request that the decision for row's PR now was
// opened for, or nil. A decision is fixed for its commit, base and rules, so when two
// pull requests have the same ones only the first to be checked gets it. No new checks
// will come for the other. The one it names may have moved on since: nothing here says
// which version that one has now. It asks only for a row that is outdated.
func decidedInPR(ctx context.Context, q *queries.Queries, org string, row queries.Decision, snap facts.PRSnapshot, policyHash string) (*int64, error) {
	key := engine.Key{Org: org, Repo: row.Repo, Head: snap.Head, Base: snap.Base, BaseRef: snap.BaseRef, PolicyHash: policyHash}
	other, err := q.GetDecisionByID(ctx, queries.GetDecisionByIDParams{OrgID: org, DecisionID: engine.DecisionID(key)})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("api: load decision for latest version: %w", err)
	}
	if rowKey(other) != key || other.Pr == row.Pr {
		// The page query returns a PR's own decision for its latest version, so a
		// miss means that the rows and the log disagree.
		return nil, ErrChainInvalid
	}
	return &other.Pr, nil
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

// loadRecorded returns row's verified decision.recorded fact, or nil while the
// decision is still deciding. A row that does not match its fact is
// ErrChainInvalid.
func loadRecorded(ctx context.Context, tx pgx.Tx, org string, row queries.Decision) (*facts.DecisionRecorded, error) {
	if !row.RecordedSeq.Valid {
		if rowOutcome(row) != "" {
			return nil, ErrChainInvalid
		}
		return nil, nil
	}
	recorded, err := facts.LoadDecisionRecorded(ctx, tx, org, row.DecisionID, row.RecordedSeq.Int64)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return nil, ErrChainInvalid
		}
		return nil, fmt.Errorf("api: load decision.recorded: %w", err)
	}
	outcome, ok := explainOutcomeToString(recorded.Outcome)
	if !ok || outcome != rowOutcome(row) || recorded.Valid != row.Valid || recorded.Complete != row.Complete {
		return nil, ErrChainInvalid
	}
	return &recorded, nil
}

// listReleasedBy is the sorted distinct people of the counted releases for a
// list row whose decision passes because of a release, or nil when it wasn't
// released or a deny stops it. An overruled row uses the judgement denyViews
// already made; otherwise the recorded decision is recomputed from what the
// log held when it was recorded, as ExplainHold does, never from JudgeNow.
func listReleasedBy(ctx context.Context, tx pgx.Tx, org string, row queries.Decision, info denyRowInfo, recorded *facts.DecisionRecorded, now time.Time) (*[]string, error) {
	if info.state == apigen.DenyStateStops {
		return nil, nil
	}
	if info.state == apigen.DenyStateOverruled {
		if info.judged == nil {
			return nil, ErrChainInvalid
		}
		people := countedReleasePeople(info.judged.decision)
		return &people, nil
	}
	if recorded == nil || !recorded.Passes || !row.RecordedSeq.Valid {
		return nil, nil
	}
	status, _, err := outcomeStatus(rowOutcome(row))
	if err != nil {
		return nil, err
	}
	if status != apigen.DecisionSummaryStatusHeld && status != apigen.DecisionSummaryStatusPending {
		return nil, nil
	}
	policy, err := facts.PolicyByHash(ctx, tx, org, row.PolicyHash)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return nil, ErrChainInvalid
		}
		return nil, fmt.Errorf("api: load recorded policy: %w", err)
	}
	snap, err := facts.SnapshotBefore(ctx, tx, org, row.Repo, row.Pr, row.RecordedSeq.Int64)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return nil, ErrChainInvalid
		}
		return nil, fmt.Errorf("api: load recorded snapshot: %w", err)
	}
	if !snapshotMatches(snap, row) {
		return nil, ErrChainInvalid
	}
	records, err := facts.ReleaseRecordsForDecision(ctx, tx, org, row.DecisionID)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) {
			return nil, ErrChainInvalid
		}
		return nil, fmt.Errorf("api: load release facts: %w", err)
	}
	deniesBefore := make([]release.CommitDeny, 0, len(info.denies))
	for _, d := range info.denies {
		if d.Record.Seq < row.RecordedSeq.Int64 {
			deniesBefore = append(deniesBefore, d)
		}
	}
	_, d, err := checkRecordedDecision(ctx, tx, rowKey(row), row, policy, snap, *recorded, records, release.EngineDenies(deniesBefore), now)
	if err != nil {
		return nil, err
	}
	people := countedReleasePeople(d)
	return &people, nil
}

// ListPRs lists one item per (repo, PR) that has at least one decision, using
// the PR's decision for its latest snapshot when it has one, else its latest
// decision, newest first. It revalidates the caller's token
// inside one REPEATABLE READ, READ ONLY transaction. Every returned row is
// checked against its verified decision.recorded fact and every title comes
// from the PR's latest verified input; any mismatch fails the whole page with
// ErrChainInvalid.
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
	case "", "deciding", "held", "pending", "approved", statusNeedsRelease:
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
		// The parameters are validated above, so a data exception can only
		// come from a stored event body the needs_release filter cannot read.
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && strings.HasPrefix(pgErr.Code, "22") {
			return apigen.PRList{}, ErrChainInvalid
		}
		return apigen.PRList{}, fmt.Errorf("api: list latest decisions: %w", err)
	}
	views, err := newDenyViews(ctx, tx, p.Org, s.now())
	if err != nil {
		return apigen.PRList{}, err
	}
	var policyHash string
	hasPolicy := false
	_, policyHash, err = facts.LatestPolicy(ctx, tx, p.Org)
	switch {
	case err == nil:
		hasPolicy = true
	case errors.Is(err, facts.ErrNotFound):
	case errors.Is(err, facts.ErrInvalid):
		return apigen.PRList{}, ErrChainInvalid
	default:
		return apigen.PRList{}, fmt.Errorf("api: load latest policy: %w", err)
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	hasMore := len(rows) > params.Limit
	if hasMore {
		rows = rows[:params.Limit]
	}
	items := make([]apigen.PRSummary, 0, len(rows))
	inputs := make([]*facts.PRInput, 0, len(rows))
	for _, row := range rows {
		decision := decisionFromPageRow(row)
		recorded, err := loadRecorded(ctx, tx, p.Org, decision)
		if err != nil {
			return apigen.PRList{}, err
		}
		var passes *bool
		if recorded != nil {
			v := recorded.Passes
			passes = &v
		}
		if params.Status == statusNeedsRelease && (passes == nil || *passes) {
			return apigen.PRList{}, ErrChainInvalid
		}
		snap, _, err := facts.LatestSnapshotWithSeq(ctx, tx, p.Org, row.Repo, row.Pr)
		if err != nil {
			if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
				return apigen.PRList{}, ErrChainInvalid
			}
			return apigen.PRList{}, fmt.Errorf("api: load latest snapshot: %w", err)
		}
		if snap.Repo != row.Repo || snap.PR != row.Pr {
			return apigen.PRList{}, ErrChainInvalid
		}
		info, err := views.row(ctx, decision)
		if err != nil {
			return apigen.PRList{}, err
		}
		summary, err := buildDecisionSummaryWithState(ctx, tx, q, p.Org, decision, recorded, info.state)
		if err != nil {
			return apigen.PRList{}, err
		}
		releasedBy, err := listReleasedBy(ctx, tx, p.Org, decision, info, recorded, now)
		if err != nil {
			return apigen.PRList{}, err
		}
		input, err := facts.LatestInput(ctx, tx, p.Org, row.Repo, row.Pr)
		switch {
		case err == nil:
			inputs = append(inputs, &input)
		case errors.Is(err, facts.ErrNotFound):
			inputs = append(inputs, nil)
		case errors.Is(err, facts.ErrInvalid):
			return apigen.PRList{}, ErrChainInvalid
		default:
			return apigen.PRList{}, fmt.Errorf("api: load latest pr.input: %w", err)
		}
		outdated := outdatedBy(decision, true, snap, hasPolicy, policyHash)
		var decidedIn *int64
		if outdated != nil && hasPolicy {
			if decidedIn, err = decidedInPR(ctx, q, p.Org, decision, snap, policyHash); err != nil {
				return apigen.PRList{}, err
			}
		}
		items = append(items, apigen.PRSummary{
			Owner:       p.Org,
			Repo:        row.Repo,
			Number:      row.Pr,
			Decision:    summary,
			Passes:      passes,
			OutdatedBy:  outdated,
			DecidedInPr: decidedIn,
			ReleasedBy:  releasedBy,
			DeniedBy:    buildDeniedBy(info.denies, info.state),
		})
	}
	// Blob reads take their own pool connection, so end the transaction first:
	// pages of lookups must not hold two connections each. Blobs are immutable
	// and addressed by hash, so reading them later gives the same bytes.
	if err := tx.Rollback(ctx); err != nil {
		return apigen.PRList{}, fmt.Errorf("api: end prs read: %w", err)
	}
	for i, input := range inputs {
		if input == nil {
			continue
		}
		manifest, err := s.loadPRManifest(ctx, p.Org, *input)
		if err != nil {
			return apigen.PRList{}, err
		}
		text, err := s.loadPRText(ctx, p.Org, manifest)
		if err != nil {
			return apigen.PRList{}, err
		}
		title, _ := sanitizeAndCapUTF8(text.Title, MaxPRListTitle)
		items[i].Title = &title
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

	hasPolicy := false
	policy, policyHash, err := facts.LatestPolicy(ctx, tx, p.Org)
	switch {
	case err == nil:
		hasPolicy = true
	case errors.Is(err, facts.ErrNotFound):
	case errors.Is(err, facts.ErrInvalid):
		return apigen.PRDetail{}, ErrChainInvalid
	default:
		return apigen.PRDetail{}, err
	}

	now := s.now().UTC().Truncate(time.Microsecond)
	views, err := newDenyViews(ctx, tx, p.Org, now)
	if err != nil {
		return apigen.PRDetail{}, err
	}
	denyKey := rowKey(latestDecision)
	if hasSnap {
		denyKey = engine.Key{Org: p.Org, Repo: canonicalRepo, Head: snap.Head, Base: snap.Base, BaseRef: snap.BaseRef, PolicyHash: policyHash}
	}
	denies, err := views.commit(ctx, denyKey)
	if err != nil {
		return apigen.PRDetail{}, err
	}
	// Without a policy nobody may deny, and there is nothing to say why.
	var viewer *apigen.ViewerDeny
	if hasPolicy {
		if viewer, err = viewerDeny(ctx, tx, p, params, views, policy, policyHash, now); err != nil {
			return apigen.PRDetail{}, err
		}
	}

	current := hasSnap && hasDecision && hasPolicy &&
		outdatedBy(latestDecision, hasSnap, snap, hasPolicy, policyHash) == nil

	detail := apigen.PRDetail{
		Owner:   p.Org,
		Repo:    canonicalRepo,
		Number:  params.Number,
		Current: current,
		Denies:  denies,
		History: make([]apigen.DecisionSummary, 0),

		ViewerDeny: viewer,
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
		full, err := s.buildDecision(ctx, tx, q, views, p.Org, latestDecision)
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
		summary, err := buildDecisionSummary(ctx, tx, q, views, p.Org, row)
		if err != nil {
			return apigen.PRDetail{}, err
		}
		detail.History = append(detail.History, summary)
	}
	return detail, nil
}
