package api

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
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

// countedReleasePeople is the sorted distinct people of the releases that
// counted for a decision that passes because of a release.
func countedReleasePeople(d engine.Decision) []string {
	peopleSet := make(map[string]bool)
	for _, r := range d.Releases {
		if !r.Counted {
			continue
		}
		for _, person := range r.People {
			peopleSet[person] = true
		}
	}
	people := make([]string, 0, len(peopleSet))
	for person := range peopleSet {
		people = append(people, person)
	}
	sort.Strings(people)
	return people
}

func explainReleasedSummary(d engine.Decision, approvals []release.Approval) string {
	base := "Released: a person released this decision with a key"
	countedNonces := make(map[string]bool)
	people := countedReleasePeople(d)
	peopleSet := make(map[string]bool, len(people))
	for _, person := range people {
		peopleSet[person] = true
	}
	for _, r := range d.Releases {
		if !r.Counted {
			continue
		}
		countedNonces[r.Nonce] = true
	}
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
	key := rowKey(row)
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
	if !snapshotMatches(snap, row) {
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
	var recorded *facts.DecisionRecorded
	if row.RecordedSeq.Valid {
		rec, err := facts.LoadDecisionRecorded(ctx, tx, p.Org, row.DecisionID, row.RecordedSeq.Int64)
		if err != nil {
			if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
				return apigen.ExplainHold{}, ErrChainInvalid
			}
			return apigen.ExplainHold{}, fmt.Errorf("api: load decision.recorded: %w", err)
		}
		recorded = &rec
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	// The releases the recorded decision was made with; none before that.
	var verified release.Verified
	deniesBefore, passSeq := int64(math.MaxInt64), int64(0)
	if recorded != nil {
		deniesBefore = row.RecordedSeq.Int64
		if recorded.Passes {
			passSeq = row.RecordedSeq.Int64
		}
	}
	recordedDenies, err := loadDenies(ctx, tx, p.Org, row.Repo, row.HeadSha, deniesBefore)
	if err != nil {
		return apigen.ExplainHold{}, err
	}
	denies := release.EngineDenies(recordedDenies)
	views, err := newDenyViews(ctx, tx, p.Org, now)
	if err != nil {
		return apigen.ExplainHold{}, err
	}
	denyView, judged, err := views.decision(ctx, row)
	if err != nil {
		return apigen.ExplainHold{}, err
	}
	if recorded != nil {
		// Later snapshots of the same head can change the change class or who
		// worked on the PR, so a recorded decision is explained with the
		// snapshot that was the latest when it was recorded.
		if snap, err = facts.SnapshotBefore(ctx, tx, p.Org, row.Repo, row.Pr, row.RecordedSeq.Int64); err != nil {
			if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
				return apigen.ExplainHold{}, ErrChainInvalid
			}
			return apigen.ExplainHold{}, fmt.Errorf("api: load recorded snapshot: %w", err)
		}
		if !snapshotMatches(snap, row) {
			return apigen.ExplainHold{}, ErrChainInvalid
		}
		if verified, _, err = checkRecordedDecision(ctx, tx, key, row, policy, snap, *recorded, releaseRecords, denies, now); err != nil {
			return apigen.ExplainHold{}, err
		}
	}
	subject := facts.NewSubject(key, row.Pr, changeclass.Classify(policy, snap), snap, denies)
	d := engine.Decide(policy, verdicts, verified.Releases, subject)
	if !d.Valid {
		return apigen.ExplainHold{}, ErrChainInvalid
	}
	outcome, err := explainOutcome(row, d, opened)
	if err != nil {
		return apigen.ExplainHold{}, err
	}
	if recorded != nil && recorded.Passes != d.Passes() {
		return apigen.ExplainHold{}, ErrChainInvalid
	}

	// What decision.combine would record now. A decision is current only when
	// its policy hash and snapshot head/base still match the latest verified
	// facts; a stale one cannot pass or be released until it is re-evaluated.
	latest, latestVerified, err := release.DecideLatest(ctx, tx, key, row.Pr, now, passSeq)
	current := err == nil
	switch {
	case err == nil:
	case errors.Is(err, facts.ErrStale), errors.Is(err, release.ErrKeyRevoked):
		// A stale key stops DecideLatest before it reads the releases, and every
		// stored release must verify even when none can count. A revoked key is
		// only damage when it was revoked before the recorded pass, or when there
		// is no pass: the pass itself stands, and there is nothing to release.
		if _, err := release.VerifyCounted(ctx, tx, p.Org, row.DecisionID, releaseRecords, now, passSeq); err != nil {
			return apigen.ExplainHold{}, ErrChainInvalid
		}
	case errors.Is(err, release.ErrUnverified), errors.Is(err, facts.ErrInvalid), errors.Is(err, facts.ErrNotFound):
		return apigen.ExplainHold{}, ErrChainInvalid
	default:
		return apigen.ExplainHold{}, fmt.Errorf("api: decide from latest facts: %w", err)
	}
	if current && !latest.Valid {
		return apigen.ExplainHold{}, ErrChainInvalid
	}
	passes := d.Passes()
	switch {
	case recorded == nil:
		// Nothing is recorded yet, so it passes only if combine would say so.
		passes = current && latest.Passes()
	case !recorded.Passes && current && latest.Passes() && latest.Released:
		// Enough people have signed and combine will record the pass.
		d, verified, passes = latest, latestVerified, true
	case recorded.Passes && denyView.State == apigen.DenyStateStops && judged == nil:
		passes = false
	case recorded.Passes && (denyView.State == apigen.DenyStateStops || denyView.State == apigen.DenyStateOverruled):
		// Someone denied it, and maybe released it, since the pass was recorded.
		// The record follows, or for a decision that is no longer current only
		// the check on GitHub does.
		d, verified, passes = judged.decision, judged.verified, judged.decision.Passes()
	}

	requiresPerson := recorded != nil && d.Releasable && !passes
	releaseAllowed := requiresPerson && current && latest.Releasable && !latest.Passes()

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
	var openAction *engine.ReleaseAction
	if latestRequest, lerr := q.LatestReleaseRequestForDecision(ctx, queries.LatestReleaseRequestForDecisionParams{
		OrgID:      p.Org,
		DecisionID: row.DecisionID,
	}); lerr == nil {
		view, verr := s.loadReleaseRequestViewTx(ctx, tx, p.Org, latestRequest.ReleaseRequestID, now)
		if verr != nil {
			return apigen.ExplainHold{}, verr
		}
		if releaseAllowed && view.Status == apigen.ReleaseRequestStatusOpen && view.Action.Decision == row.DecisionID {
			url := view.ApproveUrl
			releaseInfo.ApproveUrl = &url
			_, action, _, aerr := loadVerifiedReleaseRequest(ctx, tx, p.Org, latestRequest.ReleaseRequestID)
			if aerr != nil {
				return apigen.ExplainHold{}, aerr
			}
			openAction = &action
		}
	} else if !errors.Is(lerr, pgx.ErrNoRows) {
		return apigen.ExplainHold{}, fmt.Errorf("api: load latest release request: %w", lerr)
	}

	summary := explainSummary(outcome, d, policy.Release.Required, requiresPerson, releaseAllowed, pending,
		!current && requiresPerson, explainReleasedSummary(d, verified.Approvals))
	switch {
	case passes && d.Released && denyView.State == apigen.DenyStateOverruled:
		summary = explainOverruledSummary(summary)
	case !passes && (denyView.State == apigen.DenyStateStops || d.Deny == engine.DenyStops):
		// d can still say it is stopped when a release came after the decision
		// stopped being current: nothing records that release any more.
		summary = explainDeniedSummary(policy.Release.Required, releaseAllowed, !current, recorded == nil || len(pending) > 0)
	}
	out := apigen.ExplainHold{
		Repo:           row.Repo,
		Number:         row.Pr,
		DecisionId:     row.DecisionID,
		Outcome:        outcome,
		Held:           outcome == apigen.ExplainHoldOutcomeHeld,
		Passes:         passes,
		Reasons:        reasons,
		PendingChecks:  pending,
		RequiresPerson: requiresPerson,
		Release:        releaseInfo,
		Denies:         denyView,
		Summary:        summary,
	}
	if releaseAllowed {
		viewer, err := releaseViewer(ctx, tx, p, row, policy, views, openAction, now)
		if err != nil {
			return apigen.ExplainHold{}, err
		}
		out.Viewer = viewer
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

func snapshotMatches(snap facts.PRSnapshot, row queries.Decision) bool {
	return snap.Repo == row.Repo && snap.PR == row.Pr && snap.Head == row.HeadSha && snap.Base == row.BaseSha && snap.BaseRef == row.BaseRef
}

// checkRecordedDecision recomputes row's decision.recorded fact from what the
// log held when it was appended and returns the releases it was made with. Any
// difference means a fact is wrong: ErrChainInvalid. Releases are verified as
// of the newest one, so a recorded release stays released after its request
// expires. Their keys and GitHub links are judged as they stood when the pass was
// recorded, so revoking a key or linking another account later changes nothing,
// while a key revoked before the pass still fails.
func checkRecordedDecision(ctx context.Context, tx pgx.Tx, key engine.Key, row queries.Decision, policy engine.Policy, snap facts.PRSnapshot, recorded facts.DecisionRecorded, records []facts.ReleaseRecord, denies []engine.Deny, now time.Time) (release.Verified, engine.Decision, error) {
	verdicts, err := facts.VerdictsForDecisionBefore(ctx, tx, key.Org, row.DecisionID, row.RecordedSeq.Int64)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) {
			return release.Verified{}, engine.Decision{}, ErrChainInvalid
		}
		return release.Verified{}, engine.Decision{}, fmt.Errorf("api: load recorded verdicts: %w", err)
	}
	var before []facts.ReleaseRecord
	var newest time.Time
	for _, rec := range records {
		if rec.Seq < row.RecordedSeq.Int64 {
			before = append(before, rec)
			if rec.At.After(newest) {
				newest = rec.At
			}
		}
	}
	if !newest.IsZero() && newest.Before(now) {
		now = newest
	}
	var passSeq int64
	if recorded.Passes {
		passSeq = row.RecordedSeq.Int64
	}
	verified, err := release.VerifyCounted(ctx, tx, key.Org, row.DecisionID, before, now, passSeq)
	if err != nil {
		return release.Verified{}, engine.Decision{}, ErrChainInvalid
	}
	if !engine.DeniesStop(denies) {
		// VerifyCounted keeps every release before the pass, but combine left out
		// one that had expired by then, and so must the people named here. Only on
		// a stopped commit can an earlier pass have kept an expired one counting.
		verified.Releases = slices.DeleteFunc(verified.Releases, func(r engine.Release) bool {
			return now.Unix() > r.Action.Expires
		})
	}
	class := changeclass.Classify(policy, snap)
	d := engine.Decide(policy, verdicts, verified.Releases, facts.NewSubject(key, row.Pr, class, snap, denies))
	if recorded.DecisionID != row.DecisionID || recorded.Class != class || recorded.Outcome != d.Outcome ||
		recorded.Valid != d.Valid || recorded.Complete != d.Complete || recorded.Passes != d.Passes() ||
		recorded.Deny != facts.RecordedDeny(d.Deny) {
		return release.Verified{}, engine.Decision{}, ErrChainInvalid
	}
	return verified, d, nil
}

// releaseViewer tells a signed-in person whether approveReleaseRequest would
// accept their signature on the open request, or on the request they would
// create when openAction is nil. It is a hint only: it writes nothing and
// approval never reads it. It returns nil for bearer tokens and whenever
// approval would refuse for a reason the enum does not describe, and it always
// answers for the session's own person.
func releaseViewer(ctx context.Context, tx pgx.Tx, p Principal, row queries.Decision, policy engine.Policy, views *denyViews, openAction *engine.ReleaseAction, now time.Time) (*apigen.ExplainHoldViewer, error) {
	if p.Kind != KindSession {
		return nil, nil
	}
	var action engine.ReleaseAction
	if openAction != nil {
		action = *openAction
	} else {
		denies, err := views.rowDenies(ctx, row)
		if err != nil {
			return nil, err
		}
		if action, err = newReleaseAction(row, policy, denies, now); err != nil {
			return nil, err
		}
	}
	rc, err := loadReleaseContext(ctx, tx, p.Org, action, now)
	if err != nil {
		if errors.Is(err, ErrInvalidState) {
			return nil, nil
		}
		return nil, err
	}
	for _, a := range rc.verified.Approvals {
		if a.Action == action && a.PersonID == p.PersonID {
			return viewerHint(apigen.AlreadySigned), nil
		}
	}

	link, err := facts.LatestPersonLink(ctx, tx, p.Org, p.PersonID)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return nil, nil
		}
		if errors.Is(err, facts.ErrInvalid) {
			return nil, ErrChainInvalid
		}
		return nil, fmt.Errorf("api: load person link: %w", err)
	}
	digest, err := action.Digest()
	if err != nil {
		return nil, ErrChainInvalid
	}
	own, err := ownKeys(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	keyRefusals := make([][]engine.Reason, 0, 1)
	for _, state := range own {
		reasons, ok := signerRefusals(rc, action, engine.Signature{
			Person:       state.Enrolled.PersonID,
			GitHubID:     link.GitHubID,
			Credential:   state.Enrolled.CredentialID,
			Digest:       digest,
			UserVerified: true,
			// Approval refuses an assertion whose backup flag differs from the
			// enrolled one, so the enrolled flag is the one it would see.
			BackupEligible: state.Enrolled.BackupEligible,
			AAGUID:         state.Enrolled.AAGUID,
			UsableAfter:    state.Enrolled.UsableAfter,
			SignedAt:       now.Unix(),
		})
		if !ok {
			return nil, nil
		}
		keyRefusals = append(keyRefusals, reasons)
	}
	return classifyViewer(p.PersonID, keyRefusals), nil
}

func viewerHint(v apigen.ExplainHoldViewer) *apigen.ExplainHoldViewer { return &v }

// classifyViewer maps the engine's refusals for each of one person's usable
// keys to a hint. A reason about someone else, or one the enum does not
// describe, gives no hint: it must never read as can_sign or be blamed on the
// caller.
func classifyViewer(personID string, keyRefusals [][]engine.Reason) *apigen.ExplainHoldViewer {
	if len(keyRefusals) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	canSign, waiting, typeRefused := false, false, 0
	for _, reasons := range keyRefusals {
		notYet, badType := false, false
		for _, r := range reasons {
			if r.Subject != "" && r.Subject != personID {
				return nil
			}
			switch r.Code {
			case "initiators_incomplete", "not_an_approver", "initiator":
				seen[r.Code] = true
			case "not_yet_usable":
				notYet = true
			case "synced_passkey_not_allowed", "aaguid_not_allowed":
				badType = true
			default:
				return nil
			}
		}
		if len(reasons) == 0 {
			canSign = true
		}
		if badType {
			typeRefused++
		} else if notYet {
			waiting = true
		}
	}
	switch {
	case seen["initiators_incomplete"]:
		return viewerHint(apigen.AuthorsUnknown)
	case seen["not_an_approver"]:
		return viewerHint(apigen.NotOnReleaseList)
	case seen["initiator"]:
		return viewerHint(apigen.WorkedOnPr)
	case canSign:
		return viewerHint(apigen.CanSign)
	case waiting:
		return viewerHint(apigen.KeyWaiting)
	case typeRefused == len(keyRefusals):
		return viewerHint(apigen.KeyTypeRefused)
	default:
		return nil
	}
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
