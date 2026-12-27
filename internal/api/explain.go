package api

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// ExplainHoldParams are the validated inputs to ExplainHold.
type ExplainHoldParams struct {
	Owner  string
	Repo   string
	Number int64
	Detail bool
}

func explainVerdictName(k engine.VerdictKind) (apigen.ExplainHoldReasonVerdict, bool) {
	switch k {
	case engine.VerdictPass:
		return apigen.ExplainHoldReasonVerdictPass, true
	case engine.VerdictDeny:
		return apigen.ExplainHoldReasonVerdictDeny, true
	case engine.VerdictGrey:
		return apigen.ExplainHoldReasonVerdictGrey, true
	case engine.VerdictError:
		return apigen.ExplainHoldReasonVerdictError, true
	default:
		return "", false
	}
}

func explainReleasedSummary(d engine.Decision, approvals []release.Approval) string {
	base := "Released: a person released this decision with a key"
	peopleSet := make(map[string]bool)
	countedNonces := make(map[string]bool)
	for _, r := range d.Releases {
		if !r.Counted {
			continue
		}
		countedNonces[r.Nonce] = true
		for _, person := range r.People {
			peopleSet[person] = true
		}
	}
	people := make([]string, 0, len(peopleSet))
	for person := range peopleSet {
		people = append(people, person)
	}
	sort.Strings(people)
	var signedAt time.Time
	for _, a := range approvals {
		if !countedNonces[a.Action.Nonce] || !peopleSet[a.PersonID] {
			continue
		}
		if a.SignedAt.After(signedAt) {
			signedAt = a.SignedAt
		}
	}
	details := make([]string, 0, 2)
	if len(people) > 0 {
		details = append(details, "by "+strings.Join(people, ", "))
	}
	if !signedAt.IsZero() {
		details = append(details, "at "+signedAt.UTC().Format(time.RFC3339))
	}
	if len(details) == 0 {
		return base + "."
	}
	return base + " (" + strings.Join(details, " ") + ")."
}

func explainSummary(outcome apigen.ExplainHoldOutcome, d engine.Decision, requiredApprovals int, requiresPerson, releaseAllowed bool, pending []string, stale bool, releasedSummary string) string {
	if d.Released {
		return releasedSummary
	}
	switch outcome {
	case apigen.ExplainHoldOutcomeDeciding:
		return "Deciding: no decision has been recorded yet."
	case apigen.ExplainHoldOutcomeApproved:
		return "Passed: the change meets the pass threshold."
	case apigen.ExplainHoldOutcomeHeld:
		base := "Held: the change does not pass the gate"
		if d.Valid && d.Complete {
			base += fmt.Sprintf(" (deny weight %d, hold threshold %d)", d.DenyWeight, d.Thresholds.Hold)
		}
		switch {
		case requiresPerson && releaseAllowed:
			return base + fmt.Sprintf("; a person with a key can release it with %d required approval(s).", requiredApprovals)
		case requiresPerson && stale:
			return base + "; the decision is stale (policy or snapshot changed) and must be re-evaluated before a release is allowed."
		default:
			return base + "; the decision is not releasable."
		}
	case apigen.ExplainHoldOutcomePending:
		base := "Pending: the change is not decided yet"
		if d.Valid && d.Complete {
			base += fmt.Sprintf(" (pass weight %d, pass threshold %d)", d.PassWeight, d.Thresholds.Pass)
		}
		switch {
		case requiresPerson && releaseAllowed:
			return base + fmt.Sprintf("; a person with a key can release it with %d required approval(s).", requiredApprovals)
		case requiresPerson && stale:
			return base + "; the decision is stale (policy or snapshot changed) and must be re-evaluated before a release is allowed."
		case len(pending) > 0:
			return base + fmt.Sprintf("; waiting for %d check verdict(s).", len(pending))
		default:
			return base + "; the decision is not releasable."
		}
	default:
		return "Unknown decision state."
	}
}

// ExplainHold derives a plain explanation of the PR's latest verified
// decision from verified getPR/getDecision/policy facts. Any tampered fact
// fails closed with ErrChainInvalid; unknown or other-org PRs without a
// decision are ErrNotFound. The read is read-only (no events or writes).
func (s *Service) ExplainHold(ctx context.Context, p Principal, params ExplainHoldParams) (apigen.ExplainHold, error) {
	if err := authorize(p, authz.PermissionGateRead); err != nil {
		return apigen.ExplainHold{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.ExplainHold{}, fmt.Errorf("api: begin explain read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	q := queries.New(tx)
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.ExplainHold{}, err
	}
	if params.Number < 1 || !ownerPattern.MatchString(params.Owner) || !repoPattern.MatchString(params.Repo) {
		return apigen.ExplainHold{}, ErrInvalidParameter
	}
	if !strings.EqualFold(params.Owner, p.Org) {
		return apigen.ExplainHold{}, ErrNotFound
	}

	row, err := q.GetLatestDecisionForPR(ctx, queries.GetLatestDecisionForPRParams{
		OrgID:   p.Org,
		Column2: params.Repo,
		Column3: params.Number,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return apigen.ExplainHold{}, ErrNotFound
		}
		return apigen.ExplainHold{}, fmt.Errorf("api: get latest decision for pr: %w", err)
	}
	if row.OrgID != p.Org || row.Pr != params.Number || row.Repo == "" || !strings.EqualFold(row.Repo, params.Repo) {
		return apigen.ExplainHold{}, ErrChainInvalid
	}
	key := engine.Key{Org: p.Org, Repo: row.Repo, Head: row.HeadSha, Base: row.BaseSha, BaseRef: row.BaseRef, PolicyHash: row.PolicyHash}
	if engine.DecisionID(key) != row.DecisionID {
		return apigen.ExplainHold{}, ErrChainInvalid
	}
	opened, err := facts.DecisionOpenedAt(ctx, tx, p.Org, row.OpenedSeq, row.DecisionID)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, pgx.ErrNoRows) {
			return apigen.ExplainHold{}, ErrChainInvalid
		}
		return apigen.ExplainHold{}, fmt.Errorf("api: verify decision.opened: %w", err)
	}
	if opened.DecisionID != row.DecisionID ||
		opened.Key.Org != key.Org || opened.Key.Repo != key.Repo ||
		opened.Key.Head != key.Head || opened.Key.Base != key.Base ||
		opened.Key.BaseRef != key.BaseRef ||
		opened.Key.PolicyHash != key.PolicyHash ||
		opened.PR != row.Pr || opened.SnapshotSeq != row.SnapshotSeq ||
		opened.InputHash != row.InputHash {
		return apigen.ExplainHold{}, ErrChainInvalid
	}

	policy, err := facts.PolicyByHash(ctx, tx, p.Org, row.PolicyHash)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return apigen.ExplainHold{}, ErrChainInvalid
		}
		return apigen.ExplainHold{}, fmt.Errorf("api: load decision policy: %w", err)
	}
	snap, err := facts.SnapshotAtSeq(ctx, tx, p.Org, row.Repo, row.Pr, row.SnapshotSeq)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, pgx.ErrNoRows) || errors.Is(err, facts.ErrNotFound) {
			return apigen.ExplainHold{}, ErrChainInvalid
		}
		return apigen.ExplainHold{}, fmt.Errorf("api: load decision snapshot: %w", err)
	}
	if snap.Repo != row.Repo || snap.PR != row.Pr || snap.Head != row.HeadSha || snap.Base != row.BaseSha || snap.BaseRef != row.BaseRef {
		return apigen.ExplainHold{}, ErrChainInvalid
	}
	verdicts, err := facts.VerdictsForDecision(ctx, tx, p.Org, row.DecisionID)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) {
			return apigen.ExplainHold{}, ErrChainInvalid
		}
		return apigen.ExplainHold{}, fmt.Errorf("api: load verdict facts: %w", err)
	}
	releaseRecords, err := facts.ReleaseRecordsForDecision(ctx, tx, p.Org, row.DecisionID)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) {
			return apigen.ExplainHold{}, ErrChainInvalid
		}
		return apigen.ExplainHold{}, fmt.Errorf("api: load release facts: %w", err)
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	verified, err := release.Verify(ctx, tx, p.Org, row.DecisionID, releaseRecords, now)
	if err != nil {
		return apigen.ExplainHold{}, ErrChainInvalid
	}
	class := changeclass.Classify(policy, snap)
	subject := facts.NewSubject(key, row.Pr, class, snap)
	d := engine.Decide(policy, verdicts, verified.Releases, subject)
	if !d.Valid {
		return apigen.ExplainHold{}, ErrChainInvalid
	}

	outcome, err := explainOutcome(row, d, opened)
	if err != nil {
		return apigen.ExplainHold{}, err
	}

	// A decision is current only when its policy hash and snapshot head/base
	// still match the latest verified facts; a stale decision cannot be
	// released until it is re-evaluated.
	_, latestPolicyHash, err := facts.LatestPolicy(ctx, tx, p.Org)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return apigen.ExplainHold{}, ErrChainInvalid
		}
		return apigen.ExplainHold{}, fmt.Errorf("api: load latest policy: %w", err)
	}
	latestSnap, err := facts.LatestSnapshot(ctx, tx, p.Org, row.Repo, row.Pr)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return apigen.ExplainHold{}, ErrChainInvalid
		}
		return apigen.ExplainHold{}, fmt.Errorf("api: load latest snapshot: %w", err)
	}
	current := latestPolicyHash == row.PolicyHash &&
		latestSnap.Head == row.HeadSha && latestSnap.Base == row.BaseSha && latestSnap.BaseRef == row.BaseRef

	requiresPerson := row.RecordedSeq.Valid && d.Valid && d.Releasable && !d.Passes()
	releaseAllowed := current && requiresPerson

	reasons := make([]apigen.ExplainHoldReason, 0, len(d.Verdicts))
	pending := make([]string, 0)
	for _, vr := range d.Verdicts {
		if !vr.Present {
			pending = append(pending, vr.Check)
			continue
		}
		verdict, ok := explainVerdictName(vr.Kind)
		if !ok {
			return apigen.ExplainHold{}, ErrChainInvalid
		}
		reasons = append(reasons, apigen.ExplainHoldReason{
			CheckId: vr.Check,
			Verdict: verdict,
			Weight:  vr.Weight,
		})
	}
	sort.Slice(reasons, func(i, j int) bool { return reasons[i].CheckId < reasons[j].CheckId })
	sort.Strings(pending)

	initiatorRule := apigen.ExplainHoldReleaseInitiatorRule(apigen.InitiatorsExcluded)
	if policy.Release.AllowInitiators {
		initiatorRule = apigen.InitiatorsAllowed
	}
	releaseInfo := apigen.ExplainHoldRelease{
		Allowed:           releaseAllowed,
		RequiredApprovals: policy.Release.Required,
		InitiatorRule:     initiatorRule,
	}
	if latest, lerr := q.LatestReleaseRequestForDecision(ctx, queries.LatestReleaseRequestForDecisionParams{
		OrgID:      p.Org,
		DecisionID: row.DecisionID,
	}); lerr == nil {
		view, verr := s.loadReleaseRequestViewTx(ctx, tx, p.Org, latest.ReleaseRequestID, now)
		if verr != nil {
			return apigen.ExplainHold{}, verr
		}
		if view.Status == apigen.ReleaseRequestStatusOpen && view.Action.Decision == row.DecisionID {
			url := view.ApproveUrl
			releaseInfo.ApproveUrl = &url
		}
	} else if !errors.Is(lerr, pgx.ErrNoRows) {
		return apigen.ExplainHold{}, fmt.Errorf("api: load latest release request: %w", lerr)
	}

	out := apigen.ExplainHold{
		Repo:           row.Repo,
		Number:         row.Pr,
		DecisionId:     row.DecisionID,
		Outcome:        outcome,
		Held:           outcome == apigen.ExplainHoldOutcomeHeld,
		Passes:         d.Passes(),
		Reasons:        reasons,
		PendingChecks:  pending,
		RequiresPerson: requiresPerson,
		Release:        releaseInfo,
		Summary: explainSummary(outcome, d, policy.Release.Required, requiresPerson, releaseAllowed, pending,
			!current && requiresPerson, explainReleasedSummary(d, verified.Approvals)),
	}
	if row.RecordedSeq.Valid {
		recorded, rerr := facts.LoadDecisionRecorded(ctx, tx, p.Org, row.DecisionID, row.RecordedSeq.Int64)
		if rerr != nil {
			if errors.Is(rerr, facts.ErrInvalid) || errors.Is(rerr, facts.ErrNotFound) {
				return apigen.ExplainHold{}, ErrChainInvalid
			}
			return apigen.ExplainHold{}, fmt.Errorf("api: load decision.recorded: %w", rerr)
		}
		recordedOutcome, ok := explainOutcomeName(recorded.Outcome)
		if !ok || recordedOutcome != outcome || recorded.Valid != d.Valid ||
			recorded.Complete != d.Complete || recorded.Passes != d.Passes() ||
			recorded.DecisionID != row.DecisionID || recorded.Class != class {
			return apigen.ExplainHold{}, ErrChainInvalid
		}
		out.Passes = recorded.Passes
	}

	if params.Detail {
		findings, truncated, ferr := s.explainFindings(ctx, tx, p.Org, opened, row.DecisionID, row.InputHash)
		if ferr != nil {
			return apigen.ExplainHold{}, ferr
		}
		out.Findings = &findings
		out.FindingsTruncated = &truncated
	}
	return out, nil
}

func explainOutcome(row queries.Decision, d engine.Decision, opened facts.DecisionOpened) (apigen.ExplainHoldOutcome, error) {
	outcomeName := rowOutcome(row)
	if !row.RecordedSeq.Valid {
		if outcomeName != "" {
			return "", ErrChainInvalid
		}
		return apigen.ExplainHoldOutcomeDeciding, nil
	}
	status, _, err := outcomeStatus(outcomeName)
	if err != nil {
		return "", ErrChainInvalid
	}
	engOutcome, ok := explainOutcomeToString(d.Outcome)
	if !ok || engOutcome != outcomeName {
		return "", ErrChainInvalid
	}
	_ = opened
	return apigen.ExplainHoldOutcome(status), nil
}

func explainOutcomeToString(o engine.Outcome) (string, bool) {
	switch o {
	case engine.OutcomeHeld:
		return "held", true
	case engine.OutcomePending:
		return "pending", true
	case engine.OutcomeApproved:
		return "approved", true
	default:
		return "", false
	}
}

func explainOutcomeName(o engine.Outcome) (apigen.ExplainHoldOutcome, bool) {
	switch o {
	case engine.OutcomeHeld:
		return apigen.ExplainHoldOutcomeHeld, true
	case engine.OutcomePending:
		return apigen.ExplainHoldOutcomePending, true
	case engine.OutcomeApproved:
		return apigen.ExplainHoldOutcomeApproved, true
	default:
		return "", false
	}
}

// explainFindings loads the latest decision's verified run outputs and decodes
// path-rule findings, bounded to MaxPRRunFindings total. Any tampered run fact
// or blob fails closed.
func (s *Service) explainFindings(ctx context.Context, tx pgx.Tx, org string, opened facts.DecisionOpened, decisionID, inputHash string) ([]apigen.PRContentFinding, bool, error) {
	findings := make([]apigen.PRContentFinding, 0)
	truncated := false
	runFacts, err := facts.RunsForDecision(ctx, tx, org, decisionID)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) {
			return nil, false, ErrChainInvalid
		}
		return nil, false, fmt.Errorf("api: load run.recorded facts: %w", err)
	}
	sort.Slice(runFacts, func(i, j int) bool { return runFacts[i].Check < runFacts[j].Check })
	seenChecks := make(map[string]bool, len(runFacts))
	seenRuns := make(map[string]bool, len(runFacts))
	checkSet := make(map[string]bool, len(opened.Checks))
	for _, c := range opened.Checks {
		checkSet[c] = true
	}
	for _, rf := range runFacts {
		if rf.Decision != decisionID || rf.InputHash != inputHash ||
			seenChecks[rf.Check] || seenRuns[rf.Run] || !checkSet[rf.Check] {
			return nil, false, ErrChainInvalid
		}
		seenChecks[rf.Check] = true
		seenRuns[rf.Run] = true
		if len(findings) >= MaxPRRunFindings {
			truncated = true
			continue
		}
		outputRaw, err := s.verifiedBlob(ctx, org, rf.Output)
		if err != nil {
			return nil, false, err
		}
		decoded, ok := prinput.DecodePathruleOutput(outputRaw)
		if !ok {
			continue
		}
		for _, f := range decoded {
			if len(findings) >= MaxPRRunFindings {
				truncated = true
				break
			}
			findings = append(findings, apigen.PRContentFinding{
				Check:      sanitizeUTF8(f.Check),
				Kind:       sanitizeUTF8(f.Kind),
				Side:       sanitizeUTF8(f.Side),
				Status:     sanitizeUTF8(f.Status),
				Path:       sanitizeUTF8(f.Path),
				Normalized: sanitizeUTF8(f.Normalized),
				Protected:  sanitizeUTF8(f.Protected),
				Line:       f.Line,
				Message:    sanitizeUTF8(f.Message),
			})
		}
	}
	return findings, truncated, nil
}
