package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
)

const (
	idempotencyCreateReleaseRequest  = "createReleaseRequest"
	idempotencyApproveReleaseRequest = "approveReleaseRequest"
)

func validReleaseRequestID(id string) bool {
	return facts.ValidateReleaseRequestID(id) == nil
}

func validDecisionID(id string) bool {
	return facts.ValidLowerHex(id, 64)
}

func validIdempotencyKey(key string) bool {
	if key == "" {
		return true
	}
	if len(key) < 1 || len(key) > 128 || !utf8.ValidString(key) {
		return false
	}
	for _, r := range key {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func lockOrgHead(ctx context.Context, tx pgx.Tx, org string) error {
	var seq int64
	var hash []byte
	var writer string
	if err := tx.QueryRow(ctx,
		`SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, org,
	).Scan(&seq, &hash, &writer); err != nil {
		return fmt.Errorf("api: lock org head: %w", err)
	}
	return nil
}

func releaseRequestHash(decisionID string) ([32]byte, error) {
	b, err := jcs.Marshal(struct {
		DecisionID string `json:"decision_id"`
	}{decisionID})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

func releaseApprovalHash(requestID string, assertion facts.ReleaseAssertion) ([32]byte, error) {
	b, err := jcs.Marshal(struct {
		RequestID string                 `json:"request_id"`
		Assertion facts.ReleaseAssertion `json:"assertion"`
	}{requestID, assertion})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

func checkIdempotency(ctx context.Context, tx pgx.Tx, org, operation, key string, hash [32]byte, now time.Time) (string, bool, error) {
	if key == "" {
		return "", false, nil
	}
	row, err := queries.New(tx).GetIdempotency(ctx, queries.GetIdempotencyParams{
		OrgID:          org,
		Operation:      operation,
		IdempotencyKey: key,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("api: load idempotency row: %w", err)
	}
	if !bytes.Equal(row.RequestHash, hash[:]) {
		return "", false, ErrConflict
	}
	return row.ResourceID, true, nil
}

func recordIdempotency(ctx context.Context, tx pgx.Tx, org, operation, key string, hash [32]byte, resourceID string, now time.Time) error {
	if key == "" {
		return nil
	}
	if err := queries.New(tx).InsertIdempotency(ctx, queries.InsertIdempotencyParams{
		OrgID:          org,
		Operation:      operation,
		IdempotencyKey: key,
		RequestHash:    hash[:],
		ResourceID:     resourceID,
		CreatedAt:      now.UTC().Truncate(time.Microsecond),
	}); err != nil {
		return fmt.Errorf("api: insert idempotency row: %w", err)
	}
	return nil
}

// CreateReleaseRequest creates a release request for a held or denied decision or
// returns the current open request for it. The request lists every deny on the
// commit, so an open one that misses a deny is replaced. It accepts propose
// bearers and sessions; created is true only when a new request event was
// appended.
func (s *Service) CreateReleaseRequest(ctx context.Context, p Principal, decisionID, idempotencyKey string) (apigen.ReleaseRequest, bool, error) {
	if err := authorize(p, authz.PermissionReleaseRequest); err != nil {
		return apigen.ReleaseRequest{}, false, err
	}
	if !validDecisionID(decisionID) || !validIdempotencyKey(idempotencyKey) {
		return apigen.ReleaseRequest{}, false, ErrInvalidParameter
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return apigen.ReleaseRequest{}, false, fmt.Errorf("api: begin release request: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionReleaseRequest); err != nil {
		return apigen.ReleaseRequest{}, false, err
	}
	if err := lockOrgHead(ctx, tx, p.Org); err != nil {
		return apigen.ReleaseRequest{}, false, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	hash, err := releaseRequestHash(decisionID)
	if err != nil {
		return apigen.ReleaseRequest{}, false, fmt.Errorf("api: hash release request body: %w", err)
	}
	resourceID, found, err := checkIdempotency(ctx, tx, p.Org, idempotencyCreateReleaseRequest, idempotencyKey, hash, now)
	if err != nil {
		return apigen.ReleaseRequest{}, false, err
	}
	if found {
		view, err := s.loadReleaseRequestViewTx(ctx, tx, p.Org, resourceID, now)
		if err != nil {
			return apigen.ReleaseRequest{}, false, err
		}
		if view.Action.Decision != decisionID {
			return apigen.ReleaseRequest{}, false, ErrInternal
		}
		return view, false, nil
	}

	q := queries.New(tx)
	row, err := q.GetDecisionByID(ctx, queries.GetDecisionByIDParams{OrgID: p.Org, DecisionID: decisionID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return apigen.ReleaseRequest{}, false, ErrNotFound
		}
		return apigen.ReleaseRequest{}, false, fmt.Errorf("api: load decision: %w", err)
	}
	key := engine.Key{Org: row.OrgID, Repo: row.Repo, Head: row.HeadSha, Base: row.BaseSha, BaseRef: row.BaseRef, PolicyHash: row.PolicyHash}
	if row.OrgID != p.Org || engine.DecisionID(key) != row.DecisionID {
		return apigen.ReleaseRequest{}, false, ErrChainInvalid
	}
	if !row.RecordedSeq.Valid {
		return apigen.ReleaseRequest{}, false, ErrInvalidState
	}
	in, err := facts.LoadInput(ctx, tx, p.Org, facts.Request{
		Org:        row.OrgID,
		Repo:       row.Repo,
		PR:         row.Pr,
		Head:       row.HeadSha,
		Base:       row.BaseSha,
		BaseRef:    row.BaseRef,
		PolicyHash: row.PolicyHash,
		DecisionID: row.DecisionID,
	})
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrStale):
			return apigen.ReleaseRequest{}, false, ErrInvalidState
		case errors.Is(err, facts.ErrInvalid):
			return apigen.ReleaseRequest{}, false, ErrChainInvalid
		case errors.Is(err, facts.ErrNotFound):
			return apigen.ReleaseRequest{}, false, ErrInvalidState
		default:
			return apigen.ReleaseRequest{}, false, fmt.Errorf("api: load release facts: %w", err)
		}
	}
	recorded, err := facts.LoadDecisionRecorded(ctx, tx, p.Org, row.DecisionID, row.RecordedSeq.Int64)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return apigen.ReleaseRequest{}, false, ErrChainInvalid
		}
		return apigen.ReleaseRequest{}, false, fmt.Errorf("api: load decision.recorded: %w", err)
	}
	denies, err := loadDenies(ctx, tx, p.Org, row.Repo, row.HeadSha, math.MaxInt64)
	if err != nil {
		return apigen.ReleaseRequest{}, false, err
	}
	passSeq, err := releasePassSeq(recorded, row.RecordedSeq.Int64, denies)
	if err != nil {
		return apigen.ReleaseRequest{}, false, err
	}
	verified, err := release.VerifyCounted(ctx, tx, p.Org, row.DecisionID, in.Releases, now, passSeq)
	if err != nil {
		return apigen.ReleaseRequest{}, false, ErrChainInvalid
	}
	class := changeclass.Classify(in.Policy, in.Snapshot)
	subject := facts.NewSubject(key, row.Pr, class, in.Snapshot, release.EngineDenies(denies))
	d := engine.Decide(in.Policy, in.Verdicts, verified.Releases, subject)
	if !d.Valid || !d.Releasable || d.Passes() {
		return apigen.ReleaseRequest{}, false, ErrInvalidState
	}

	// Return an existing current, unexpired, not-yet-satisfied request instead
	// of issuing a second one, so signatures from different requests can never
	// be collected for one decision while a request is open.
	latest, err := q.LatestReleaseRequestForDecision(ctx, queries.LatestReleaseRequestForDecisionParams{
		OrgID:      p.Org,
		DecisionID: row.DecisionID,
	})
	switch {
	case err == nil:
		_, prevAction, prevCreatedAt, verr := loadVerifiedReleaseRequest(ctx, tx, p.Org, latest.ReleaseRequestID)
		if verr != nil {
			return apigen.ReleaseRequest{}, false, verr
		}
		current := prevAction.Action == "release" &&
			prevAction.Org == row.OrgID &&
			prevAction.Repo == row.Repo &&
			prevAction.PR == row.Pr &&
			prevAction.Head == row.HeadSha &&
			prevAction.Base == row.BaseSha &&
			prevAction.BaseRef == row.BaseRef &&
			prevAction.Decision == row.DecisionID &&
			prevAction.PolicyHash == row.PolicyHash &&
			prevAction.Overrules == release.Overrules(denies)
		if current && now.Unix() <= prevAction.Expires {
			res, ok := releaseResultForAction(prevAction, d)
			if ok && res.Counted {
				return apigen.ReleaseRequest{}, false, ErrInvalidState
			}
			view, err := buildReleaseRequestView(releaseViewInput{
				requestID:  latest.ReleaseRequestID,
				action:     prevAction,
				createdAt:  prevCreatedAt,
				policy:     in.Policy,
				snapshot:   in.Snapshot,
				verdicts:   in.Verdicts,
				verified:   verified,
				denies:     denies,
				now:        now,
				superseded: false,
			})
			if err != nil {
				return apigen.ReleaseRequest{}, false, err
			}
			if err := recordIdempotency(ctx, tx, p.Org, idempotencyCreateReleaseRequest, idempotencyKey, hash, latest.ReleaseRequestID, now); err != nil {
				return apigen.ReleaseRequest{}, false, err
			}
			if err := tx.Commit(ctx); err != nil {
				return apigen.ReleaseRequest{}, false, fmt.Errorf("api: commit release request lookup: %w", err)
			}
			return view, false, nil
		}
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return apigen.ReleaseRequest{}, false, fmt.Errorf("api: load latest release request: %w", err)
	}

	requestID, err := release.NewReleaseRequestID()
	if err != nil {
		return apigen.ReleaseRequest{}, false, err
	}
	action, err := newReleaseAction(row, in.Policy, denies, now)
	if err != nil {
		return apigen.ReleaseRequest{}, false, err
	}
	payload := facts.ReleaseRequested{ReleaseRequestID: requestID, Action: action}
	relWriter := release.NewWriter(release.NewLog())
	if _, err := relWriter.AppendReleaseRequested(ctx, tx, p.Org, actorApp, payload, now); err != nil {
		return apigen.ReleaseRequest{}, false, fmt.Errorf("api: append release.requested: %w", err)
	}
	if err := recordIdempotency(ctx, tx, p.Org, idempotencyCreateReleaseRequest, idempotencyKey, hash, requestID, now); err != nil {
		return apigen.ReleaseRequest{}, false, err
	}
	view, err := buildReleaseRequestView(releaseViewInput{
		requestID:  requestID,
		action:     action,
		createdAt:  now,
		policy:     in.Policy,
		snapshot:   in.Snapshot,
		verdicts:   in.Verdicts,
		verified:   verified,
		denies:     denies,
		now:        now,
		superseded: false,
	})
	if err != nil {
		return apigen.ReleaseRequest{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.ReleaseRequest{}, false, fmt.Errorf("api: commit release request: %w", err)
	}
	return view, true, nil
}

// releasePassSeq returns the recorded pass whose releases keep counting, or 0 when
// the decision isn't recorded as passing (release.VerifyCounted). Without denies a
// recorded pass has nothing left to release: ErrInvalidState. With denies the
// record may be older than a deny, so the caller must judge the decision again and
// refuse it only if it still passes.
func releasePassSeq(recorded facts.DecisionRecorded, seq int64, denies []release.CommitDeny) (int64, error) {
	switch {
	case !recorded.Passes:
		return 0, nil
	case len(denies) == 0:
		return 0, ErrInvalidState
	default:
		return seq, nil
	}
}

// newReleaseAction builds the action a new release request for row signs: the
// decision's exact key, every deny on its commit, a fresh nonce and the policy's
// request expiry.
func newReleaseAction(row queries.Decision, policy engine.Policy, denies []release.CommitDeny, now time.Time) (engine.ReleaseAction, error) {
	nonce, err := release.NewNonce()
	if err != nil {
		return engine.ReleaseAction{}, err
	}
	expires := release.ExpiresAt(policy, now)
	if expires < 1 || expires > facts.MaxSafeInteger {
		return engine.ReleaseAction{}, ErrInternal
	}
	return engine.ReleaseAction{
		Action:     "release",
		Org:        row.OrgID,
		Repo:       row.Repo,
		PR:         row.Pr,
		Head:       row.HeadSha,
		Base:       row.BaseSha,
		BaseRef:    row.BaseRef,
		Decision:   row.DecisionID,
		PolicyHash: row.PolicyHash,
		Nonce:      nonce,
		Expires:    expires,
		Overrules:  release.Overrules(denies),
	}, nil
}

// GetReleaseRequest returns a release request with its derived status,
// verified approvals and quorum state.
func (s *Service) GetReleaseRequest(ctx context.Context, p Principal, requestID string) (apigen.ReleaseRequest, error) {
	if err := authorize(p, authz.PermissionGateRead); err != nil {
		return apigen.ReleaseRequest{}, err
	}
	if !validReleaseRequestID(requestID) {
		return apigen.ReleaseRequest{}, ErrInvalidParameter
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.ReleaseRequest{}, fmt.Errorf("api: begin release request read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.ReleaseRequest{}, err
	}
	return s.loadReleaseRequestViewTx(ctx, tx, p.Org, requestID, s.now().UTC())
}

func (s *Service) loadReleaseRequestViewTx(ctx context.Context, tx pgx.Tx, org, requestID string, now time.Time) (apigen.ReleaseRequest, error) {
	_, action, createdAt, err := loadVerifiedReleaseRequest(ctx, tx, org, requestID)
	if err != nil {
		return apigen.ReleaseRequest{}, err
	}
	q := queries.New(tx)
	_, latestPolicyHash, err := facts.LatestPolicy(ctx, tx, org)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		return apigen.ReleaseRequest{}, fmt.Errorf("api: load latest policy: %w", err)
	}
	snap, _, err := facts.LatestSnapshotWithSeq(ctx, tx, org, action.Repo, action.PR)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		return apigen.ReleaseRequest{}, fmt.Errorf("api: load latest snapshot: %w", err)
	}
	latestDecision, err := q.GetLatestDecisionForPR(ctx, queries.GetLatestDecisionForPRParams{
		OrgID:   org,
		Column2: action.Repo,
		Column3: action.PR,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		return apigen.ReleaseRequest{}, fmt.Errorf("api: load latest decision: %w", err)
	}
	superseded := latestPolicyHash != action.PolicyHash ||
		snap.Head != action.Head || snap.Base != action.Base || snap.BaseRef != action.BaseRef ||
		latestDecision.DecisionID != action.Decision
	verifyNow := now
	if verifyNow.Unix() > action.Expires {
		verifyNow = time.Unix(action.Expires, 0).UTC()
	}
	denies, err := loadDenies(ctx, tx, org, action.Repo, action.Head, math.MaxInt64)
	if err != nil {
		return apigen.ReleaseRequest{}, err
	}
	var passSeq int64
	if len(denies) > 0 {
		// A release that a recorded pass counted keeps counting, as it does for
		// decision.combine, also after its key is revoked.
		if passSeq, err = facts.RecordedPassSeq(ctx, tx, org, action.Decision); err != nil {
			return apigen.ReleaseRequest{}, fmt.Errorf("api: load recorded pass: %w", err)
		}
	}

	if superseded {
		policy, err := facts.PolicyByHash(ctx, tx, org, action.PolicyHash)
		if err != nil {
			if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
				return apigen.ReleaseRequest{}, ErrChainInvalid
			}
			return apigen.ReleaseRequest{}, fmt.Errorf("api: load historical policy: %w", err)
		}
		decRow, err := q.GetDecisionByID(ctx, queries.GetDecisionByIDParams{OrgID: org, DecisionID: action.Decision})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return apigen.ReleaseRequest{}, ErrChainInvalid
			}
			return apigen.ReleaseRequest{}, fmt.Errorf("api: load request decision: %w", err)
		}
		if decRow.DecisionID != action.Decision || decRow.Repo != action.Repo || decRow.Pr != action.PR ||
			decRow.HeadSha != action.Head || decRow.BaseSha != action.Base || decRow.BaseRef != action.BaseRef || decRow.PolicyHash != action.PolicyHash {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		opened, err := facts.DecisionOpenedAt(ctx, tx, org, decRow.OpenedSeq, action.Decision)
		if err != nil {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		if opened.DecisionID != action.Decision || opened.Key.Org != action.Org || opened.Key.Repo != action.Repo ||
			opened.Key.Head != action.Head || opened.Key.Base != action.Base || opened.Key.BaseRef != action.BaseRef || opened.Key.PolicyHash != action.PolicyHash ||
			opened.PR != action.PR || opened.SnapshotSeq != decRow.SnapshotSeq {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		historicalSnap, err := facts.SnapshotAtSeq(ctx, tx, org, action.Repo, action.PR, decRow.SnapshotSeq)
		if err != nil {
			if errors.Is(err, facts.ErrInvalid) || errors.Is(err, pgx.ErrNoRows) {
				return apigen.ReleaseRequest{}, ErrChainInvalid
			}
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		if historicalSnap.Repo != action.Repo || historicalSnap.PR != action.PR ||
			historicalSnap.Head != action.Head || historicalSnap.Base != action.Base || historicalSnap.BaseRef != action.BaseRef {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		verdicts, err := facts.VerdictsForDecision(ctx, tx, org, action.Decision)
		if err != nil {
			if errors.Is(err, facts.ErrInvalid) {
				return apigen.ReleaseRequest{}, ErrChainInvalid
			}
			return apigen.ReleaseRequest{}, fmt.Errorf("api: load historical verdicts: %w", err)
		}
		records, err := facts.ReleaseRecordsForDecision(ctx, tx, org, action.Decision)
		if err != nil {
			if errors.Is(err, facts.ErrInvalid) {
				return apigen.ReleaseRequest{}, ErrChainInvalid
			}
			return apigen.ReleaseRequest{}, fmt.Errorf("api: load historical releases: %w", err)
		}
		verified, err := release.VerifyCounted(ctx, tx, org, action.Decision, records, verifyNow, passSeq)
		if err != nil {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		return buildReleaseRequestView(releaseViewInput{
			requestID:  requestID,
			action:     action,
			createdAt:  createdAt,
			policy:     policy,
			snapshot:   historicalSnap,
			verdicts:   verdicts,
			verified:   verified,
			denies:     denies,
			now:        now,
			superseded: true,
		})
	}

	in, err := facts.LoadInput(ctx, tx, org, facts.Request{
		Org:        action.Org,
		Repo:       action.Repo,
		PR:         action.PR,
		Head:       action.Head,
		Base:       action.Base,
		BaseRef:    action.BaseRef,
		PolicyHash: action.PolicyHash,
		DecisionID: action.Decision,
	})
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) || errors.Is(err, facts.ErrStale) {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		return apigen.ReleaseRequest{}, fmt.Errorf("api: load release request facts: %w", err)
	}
	verified, err := release.VerifyCounted(ctx, tx, org, action.Decision, in.Releases, verifyNow, passSeq)
	if err != nil {
		return apigen.ReleaseRequest{}, ErrChainInvalid
	}
	return buildReleaseRequestView(releaseViewInput{
		requestID:  requestID,
		action:     action,
		createdAt:  createdAt,
		policy:     in.Policy,
		snapshot:   in.Snapshot,
		verdicts:   in.Verdicts,
		verified:   verified,
		denies:     denies,
		now:        now,
		superseded: false,
	})
}

func loadVerifiedReleaseRequest(ctx context.Context, tx pgx.Tx, org, requestID string) (queries.ReleaseRequest, engine.ReleaseAction, time.Time, error) {
	row, err := queries.New(tx).GetReleaseRequestByID(ctx, queries.GetReleaseRequestByIDParams{
		OrgID:            org,
		ReleaseRequestID: requestID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return queries.ReleaseRequest{}, engine.ReleaseAction{}, time.Time{}, ErrNotFound
		}
		return queries.ReleaseRequest{}, engine.ReleaseAction{}, time.Time{}, fmt.Errorf("api: load release request: %w", err)
	}
	p, eventAt, err := facts.LoadReleaseRequested(ctx, tx, org, requestID, row.CreatedSeq)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return queries.ReleaseRequest{}, engine.ReleaseAction{}, time.Time{}, ErrChainInvalid
		}
		return queries.ReleaseRequest{}, engine.ReleaseAction{}, time.Time{}, fmt.Errorf("api: verify release.requested: %w", err)
	}
	if p.ReleaseRequestID != row.ReleaseRequestID || p.Action.Org != org ||
		p.Action.Decision != row.DecisionID || p.Action.Repo != row.Repo || p.Action.PR != row.Pr ||
		p.Action.Head != row.HeadSha || p.Action.Base != row.BaseSha || p.Action.BaseRef != row.BaseRef || p.Action.PolicyHash != row.PolicyHash ||
		p.Action.Nonce != row.Nonce || p.Action.Expires != row.Expires || !row.CreatedAt.Equal(eventAt) {
		return queries.ReleaseRequest{}, engine.ReleaseAction{}, time.Time{}, ErrChainInvalid
	}
	return row, p.Action, eventAt, nil
}

type releaseViewInput struct {
	requestID  string
	action     engine.ReleaseAction
	createdAt  time.Time
	policy     engine.Policy
	snapshot   facts.PRSnapshot
	verdicts   []engine.Verdict
	verified   release.Verified
	denies     []release.CommitDeny
	now        time.Time
	superseded bool
}

func buildReleaseRequestView(in releaseViewInput) (apigen.ReleaseRequest, error) {
	digest, err := release.Digest(in.action)
	if err != nil {
		return apigen.ReleaseRequest{}, ErrChainInvalid
	}
	overruled, err := overruledDenies(in.action, in.denies)
	if err != nil {
		return apigen.ReleaseRequest{}, err
	}
	key := engine.Key{
		Org:        in.action.Org,
		Repo:       in.action.Repo,
		Head:       in.action.Head,
		Base:       in.action.Base,
		BaseRef:    in.action.BaseRef,
		PolicyHash: in.action.PolicyHash,
	}
	class := changeclass.Classify(in.policy, in.snapshot)
	subject := facts.NewSubject(key, in.action.PR, class, in.snapshot, release.EngineDenies(in.denies))
	d := engine.Decide(in.policy, in.verdicts, in.verified.Releases, subject)
	approvedPeople := 0
	satisfied := false
	if res, ok := releaseResultForAction(in.action, d); ok {
		approvedPeople = len(res.People)
		satisfied = res.Counted
	}
	status := apigen.ReleaseRequestStatusOpen
	switch {
	case in.superseded, !satisfied && in.action.Overrules != release.Overrules(in.denies):
		// A deny that the request doesn't list came after it. Once the release has
		// counted, only a deny that stops the commit again takes that away.
		status = apigen.ReleaseRequestStatusSuperseded
	case satisfied:
		status = apigen.ReleaseRequestStatusReleased
	case in.now.Unix() > in.action.Expires:
		status = apigen.ReleaseRequestStatusExpired
	}
	approvals := make([]apigen.Approval, 0)
	for _, a := range in.verified.Approvals {
		if a.Action != in.action {
			continue
		}
		approvals = append(approvals, apigen.Approval{
			PersonId:     a.PersonID,
			CredentialId: a.CredentialID,
			SignedAt:     a.SignedAt.UTC(),
			Seq:          a.Seq,
		})
	}
	slices.SortStableFunc(approvals, func(a, b apigen.Approval) int {
		switch {
		case a.Seq < b.Seq:
			return -1
		case a.Seq > b.Seq:
			return 1
		default:
			return 0
		}
	})
	return apigen.ReleaseRequest{
		ReleaseRequestId: in.requestID,
		Action: apigen.ReleaseAction{
			Action:     apigen.ReleaseActionAction(in.action.Action),
			Org:        in.action.Org,
			Repo:       in.action.Repo,
			Pr:         in.action.PR,
			Head:       in.action.Head,
			Base:       in.action.Base,
			BaseRef:    in.action.BaseRef,
			Decision:   in.action.Decision,
			PolicyHash: in.action.PolicyHash,
			Nonce:      in.action.Nonce,
			Expires:    in.action.Expires,
			Overrules:  in.action.Overrules,
		},
		Digest:     digest,
		Display:    release.Display(in.action),
		ApproveUrl: release.ApproveURL(in.requestID),
		CreatedAt:  in.createdAt.UTC(),
		ExpiresAt:  time.Unix(in.action.Expires, 0).UTC(),
		Status:     status,
		Approvals:  approvals,
		Quorum: apigen.QuorumState{
			RequiredPeople: in.policy.Release.Required,
			ApprovedPeople: approvedPeople,
			Satisfied:      satisfied,
		},
		Overrules: overruled,
	}, nil
}

// overruledDenies returns the denies that action lists, oldest first. The server
// builds that list from the log, so an id that isn't a deny on the commit is
// ErrChainInvalid.
func overruledDenies(action engine.ReleaseAction, denies []release.CommitDeny) ([]apigen.OverruledDeny, error) {
	ids, ok := engine.ParseOverrules(action.Overrules)
	if !ok {
		return nil, ErrChainInvalid
	}
	out := make([]apigen.OverruledDeny, 0, len(ids))
	for _, d := range denies {
		if _, listed := slices.BinarySearch(ids, d.ID); listed {
			out = append(out, apigen.OverruledDeny{
				DenyId: d.ID, Pr: d.Record.Action.PR, PersonId: d.Person, Reason: d.Record.Action.Reason, At: d.Record.At,
			})
		}
	}
	if len(out) != len(ids) {
		return nil, ErrChainInvalid
	}
	return out, nil
}

func releaseResultForAction(action engine.ReleaseAction, d engine.Decision) (engine.ReleaseResult, bool) {
	var found engine.ReleaseResult
	count := 0
	for _, r := range d.Releases {
		if r.Nonce == action.Nonce {
			found = r
			count++
		}
	}
	if count != 1 {
		return engine.ReleaseResult{}, false
	}
	return found, true
}

type decodedReleaseAssertion struct {
	CredentialID      string
	CredentialIDBytes []byte
	AuthenticatorData []byte
	ClientDataJSON    []byte
	Signature         []byte
	UserHandle        []byte
}

func decodeAssertionInput(a facts.ReleaseAssertion) (decodedReleaseAssertion, error) {
	credID, err := facts.DecodeCanonicalBase64URL(a.CredentialID, 1, 1023)
	if err != nil {
		return decodedReleaseAssertion{}, err
	}
	authData, err := facts.DecodeCanonicalBase64URL(a.AuthenticatorData, 1, 4096)
	if err != nil {
		return decodedReleaseAssertion{}, err
	}
	clientData, err := facts.DecodeCanonicalBase64URL(a.ClientDataJSON, 1, 8192)
	if err != nil {
		return decodedReleaseAssertion{}, err
	}
	signature, err := facts.DecodeCanonicalBase64URL(a.Signature, 1, 1024)
	if err != nil {
		return decodedReleaseAssertion{}, err
	}
	var userHandle []byte
	if a.UserHandle != "" {
		userHandle, err = facts.DecodeCanonicalBase64URL(a.UserHandle, 1, 1024)
		if err != nil {
			return decodedReleaseAssertion{}, err
		}
	}
	return decodedReleaseAssertion{
		CredentialID:      a.CredentialID,
		CredentialIDBytes: credID,
		AuthenticatorData: authData,
		ClientDataJSON:    clientData,
		Signature:         signature,
		UserHandle:        userHandle,
	}, nil
}

func mergeCandidateRelease(existing []engine.Release, action engine.ReleaseAction, sig engine.Signature) []engine.Release {
	merged := make([]engine.Release, 0, len(existing)+1)
	found := false
	for _, rel := range existing {
		if rel.Action == action {
			sigs := append(append([]engine.Signature(nil), rel.Signatures...), sig)
			merged = append(merged, engine.Release{Action: rel.Action, Signatures: sigs})
			found = true
			continue
		}
		merged = append(merged, rel)
	}
	if !found {
		merged = append(merged, engine.Release{Action: action, Signatures: []engine.Signature{sig}})
	}
	return merged
}

// releaseContext is the verified state one release action is judged against.
type releaseContext struct {
	policy   engine.Policy
	verdicts []engine.Verdict
	verified release.Verified
	subject  engine.Subject
}

// loadReleaseContext runs every check that does not depend on who signs:
// the action still names the PR's latest, recorded, releasable and not yet
// passing decision under the current policy and snapshot, it lists every deny on
// the commit, it has not expired and it is not already released.
// ErrInvalidState means approval refuses the action for everyone;
// ErrChainInvalid means a stored fact failed verification.
// ApproveReleaseRequest and the explainHold viewer hint both use it, so the hint
// uses the same checks as the approval.
func loadReleaseContext(ctx context.Context, tx pgx.Tx, org string, action engine.ReleaseAction, now time.Time) (releaseContext, error) {
	q := queries.New(tx)
	decRow, err := q.GetDecisionByID(ctx, queries.GetDecisionByIDParams{OrgID: org, DecisionID: action.Decision})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return releaseContext{}, ErrInvalidState
		}
		return releaseContext{}, fmt.Errorf("api: load release decision: %w", err)
	}
	key := engine.Key{Org: action.Org, Repo: action.Repo, Head: action.Head, Base: action.Base, BaseRef: action.BaseRef, PolicyHash: action.PolicyHash}
	if decRow.DecisionID != action.Decision || decRow.Repo != action.Repo || decRow.Pr != action.PR ||
		decRow.HeadSha != action.Head || decRow.BaseSha != action.Base || decRow.BaseRef != action.BaseRef || decRow.PolicyHash != action.PolicyHash ||
		engine.DecisionID(key) != action.Decision {
		return releaseContext{}, ErrChainInvalid
	}
	latest, err := q.GetLatestDecisionForPR(ctx, queries.GetLatestDecisionForPRParams{
		OrgID:   org,
		Column2: action.Repo,
		Column3: action.PR,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return releaseContext{}, ErrInvalidState
		}
		return releaseContext{}, fmt.Errorf("api: load latest decision: %w", err)
	}
	if latest.DecisionID != action.Decision {
		return releaseContext{}, ErrInvalidState
	}
	in, err := facts.LoadInput(ctx, tx, org, facts.Request{
		Org:        action.Org,
		Repo:       action.Repo,
		PR:         action.PR,
		Head:       action.Head,
		Base:       action.Base,
		BaseRef:    action.BaseRef,
		PolicyHash: action.PolicyHash,
		DecisionID: action.Decision,
	})
	if err != nil {
		switch {
		case errors.Is(err, facts.ErrStale):
			return releaseContext{}, ErrInvalidState
		case errors.Is(err, facts.ErrNotFound):
			return releaseContext{}, ErrChainInvalid
		case errors.Is(err, facts.ErrInvalid):
			return releaseContext{}, ErrChainInvalid
		default:
			return releaseContext{}, fmt.Errorf("api: load approval facts: %w", err)
		}
	}
	if !decRow.RecordedSeq.Valid {
		return releaseContext{}, ErrInvalidState
	}
	recorded, err := facts.LoadDecisionRecorded(ctx, tx, org, action.Decision, decRow.RecordedSeq.Int64)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return releaseContext{}, ErrChainInvalid
		}
		return releaseContext{}, fmt.Errorf("api: load decision.recorded: %w", err)
	}
	denies, err := loadDenies(ctx, tx, org, action.Repo, action.Head, math.MaxInt64)
	if err != nil {
		return releaseContext{}, err
	}
	passSeq, err := releasePassSeq(recorded, decRow.RecordedSeq.Int64, denies)
	if err != nil {
		return releaseContext{}, err
	}
	if now.Unix() > action.Expires {
		return releaseContext{}, ErrInvalidState
	}
	// The engine accepts a release that misses a deny which doesn't stop the
	// commit. Nobody may sign one, because they weren't shown that deny.
	if action.Overrules != release.Overrules(denies) {
		return releaseContext{}, ErrInvalidState
	}
	verified, err := release.VerifyCounted(ctx, tx, org, action.Decision, in.Releases, now, passSeq)
	if err != nil {
		return releaseContext{}, ErrChainInvalid
	}
	class := changeclass.Classify(in.Policy, in.Snapshot)
	subject := facts.NewSubject(key, action.PR, class, in.Snapshot, release.EngineDenies(denies))
	d := engine.Decide(in.Policy, in.Verdicts, verified.Releases, subject)
	if !d.Valid || !d.Releasable || d.Passes() {
		return releaseContext{}, ErrInvalidState
	}
	if res, ok := releaseResultForAction(action, d); ok && res.Counted {
		return releaseContext{}, ErrInvalidState
	}
	return releaseContext{policy: in.Policy, verdicts: in.Verdicts, verified: verified, subject: subject}, nil
}

// signerRefusals asks the engine whether adding sig to action would be
// accepted. It returns every reason except too_few_people, which only means
// more people must sign. ok is false when the engine gives no usable result
// for the action. A signature is acceptable only when ok is true and no
// reason comes back.
func signerRefusals(rc releaseContext, action engine.ReleaseAction, sig engine.Signature) (reasons []engine.Reason, ok bool) {
	merged := mergeCandidateRelease(rc.verified.Releases, action, sig)
	d := engine.Decide(rc.policy, rc.verdicts, merged, rc.subject)
	if !d.Valid || !d.Releasable {
		return nil, false
	}
	result, ok := releaseResultForAction(action, d)
	if !ok {
		return nil, false
	}
	for _, r := range result.Reasons {
		if r.Code != "too_few_people" {
			reasons = append(reasons, r)
		}
	}
	return reasons, true
}

// ApproveReleaseRequest verifies a fresh WebAuthn assertion over the stored
// action digest, appends one credential.asserted and one release.recorded in
// one transaction, enqueues decision.combine and returns the updated request.
func (s *Service) ApproveReleaseRequest(ctx context.Context, p Principal, requestID string, assertion facts.ReleaseAssertion, idempotencyKey string) (apigen.ReleaseRequest, error) {
	if err := authorizeSession(p); err != nil {
		return apigen.ReleaseRequest{}, err
	}
	if !validReleaseRequestID(requestID) || !validIdempotencyKey(idempotencyKey) {
		return apigen.ReleaseRequest{}, ErrInvalidParameter
	}
	decoded, err := decodeAssertionInput(assertion)
	if err != nil {
		return apigen.ReleaseRequest{}, ErrInvalidParameter
	}
	hash, err := releaseApprovalHash(requestID, assertion)
	if err != nil {
		return apigen.ReleaseRequest{}, ErrInvalidParameter
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return apigen.ReleaseRequest{}, fmt.Errorf("api: begin release approval: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionNone); err != nil {
		return apigen.ReleaseRequest{}, err
	}
	if err := lockOrgHead(ctx, tx, p.Org); err != nil {
		return apigen.ReleaseRequest{}, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	if idempotencyKey != "" {
		resourceID, found, err := checkIdempotency(ctx, tx, p.Org, idempotencyApproveReleaseRequest, idempotencyKey, hash, now)
		if err != nil {
			return apigen.ReleaseRequest{}, err
		}
		if found {
			if resourceID != requestID {
				return apigen.ReleaseRequest{}, ErrConflict
			}
			return s.loadReleaseRequestViewTx(ctx, tx, p.Org, requestID, now)
		}
	}

	_, action, _, err := loadVerifiedReleaseRequest(ctx, tx, p.Org, requestID)
	if err != nil {
		return apigen.ReleaseRequest{}, err
	}
	q := queries.New(tx)
	// Replay of an already accepted approval is a conflict before any state
	// or verification steps so it never records a counter regression.
	used, err := q.NonceUseExists(ctx, queries.NonceUseExistsParams{
		OrgID:        p.Org,
		CredentialID: decoded.CredentialID,
		Nonce:        action.Nonce,
	})
	if err != nil {
		return apigen.ReleaseRequest{}, fmt.Errorf("api: check nonce use: %w", err)
	}
	if used {
		return apigen.ReleaseRequest{}, ErrConflict
	}
	rc, err := loadReleaseContext(ctx, tx, p.Org, action, now)
	if err != nil {
		return apigen.ReleaseRequest{}, err
	}

	rp, err := facts.LatestRP(ctx, tx, p.Org)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		if errors.Is(err, facts.ErrNotFound) {
			return apigen.ReleaseRequest{}, ErrInternal
		}
		return apigen.ReleaseRequest{}, fmt.Errorf("api: load gate.rp_configured: %w", err)
	}
	state, err := facts.LoadCredentialState(ctx, tx, p.Org, decoded.CredentialID)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return apigen.ReleaseRequest{}, ErrForbidden
		}
		if errors.Is(err, facts.ErrInvalid) {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		return apigen.ReleaseRequest{}, fmt.Errorf("api: load credential state: %w", err)
	}
	if state.Revoked || state.Enrolled.PersonID != p.PersonID {
		return apigen.ReleaseRequest{}, ErrForbidden
	}
	if _, err := facts.LatestPersonAdded(ctx, tx, p.Org, state.Enrolled.PersonID); err != nil {
		if errors.Is(err, facts.ErrInvalid) || errors.Is(err, facts.ErrNotFound) {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		return apigen.ReleaseRequest{}, fmt.Errorf("api: load person: %w", err)
	}
	link, err := facts.LatestPersonLink(ctx, tx, p.Org, state.Enrolled.PersonID)
	if err != nil {
		if errors.Is(err, facts.ErrInvalid) {
			return apigen.ReleaseRequest{}, ErrChainInvalid
		}
		if errors.Is(err, facts.ErrNotFound) {
			return apigen.ReleaseRequest{}, ErrInternal
		}
		return apigen.ReleaseRequest{}, fmt.Errorf("api: load person link: %w", err)
	}
	digestBytes, err := action.Digest()
	if err != nil {
		return apigen.ReleaseRequest{}, ErrChainInvalid
	}
	writer := keyWriterAt(now)
	recAssert, verifyErr := keys.VerifyAndRecordAssertion(ctx, tx, writer, keys.AssertionRequest{
		Org:          p.Org,
		Actor:        actorApp,
		CredentialID: decoded.CredentialID,
		Nonce:        action.Nonce,
		Purpose:      facts.PurposeRelease,
		Action:       action.Decision,
		Expect: webauthn.Expect{
			RPID:      rp.RPID,
			Origin:    rp.Origin,
			Challenge: digestBytes,
		},
		Assertion: webauthn.Assertion{
			CredentialID:      decoded.CredentialIDBytes,
			AuthenticatorData: decoded.AuthenticatorData,
			ClientDataJSON:    decoded.ClientDataJSON,
			Signature:         decoded.Signature,
			UserHandle:        decoded.UserHandle,
		},
		RequireUsable: false,
		SignedAt:      now.Unix(),
	})
	if verifyErr != nil {
		if errors.Is(verifyErr, keys.ErrCounterRegression) {
			if err := tx.Commit(ctx); err != nil {
				return apigen.ReleaseRequest{}, fmt.Errorf("api: commit credential.counter_regression: %w", err)
			}
			return apigen.ReleaseRequest{}, ErrForbidden
		}
		switch {
		case errors.Is(verifyErr, keys.ErrCredentialNotFound),
			errors.Is(verifyErr, keys.ErrCredentialRevoked),
			errors.Is(verifyErr, keys.ErrCredentialNotReady),
			errors.Is(verifyErr, keys.ErrAssertionRejected):
			return apigen.ReleaseRequest{}, ErrForbidden
		case errors.Is(verifyErr, facts.ErrInvalid):
			return apigen.ReleaseRequest{}, ErrChainInvalid
		case errors.Is(verifyErr, facts.ErrNotFound):
			return apigen.ReleaseRequest{}, ErrForbidden
		default:
			return apigen.ReleaseRequest{}, fmt.Errorf("api: verify release assertion: %w", verifyErr)
		}
	}
	candidate := engine.Signature{
		Person:         state.Enrolled.PersonID,
		GitHubID:       link.GitHubID,
		Credential:     decoded.CredentialID,
		Digest:         digestBytes,
		UserVerified:   recAssert.Result.UserVerified,
		BackupEligible: recAssert.Result.BackupEligible,
		AAGUID:         state.Enrolled.AAGUID,
		UsableAfter:    state.Enrolled.UsableAfter,
		SignedAt:       now.Unix(),
	}
	if reasons, ok := signerRefusals(rc, action, candidate); !ok || len(reasons) > 0 {
		return apigen.ReleaseRequest{}, ErrForbidden
	}
	signedAt := time.Unix(now.Unix(), 0).UTC()
	relWriter := release.NewWriter(release.NewLog())
	relEv, err := relWriter.AppendReleaseRecorded(ctx, tx, p.Org, actorApp, action.Decision, action, assertion, signedAt)
	if err != nil {
		return apigen.ReleaseRequest{}, fmt.Errorf("api: append release.recorded: %w", err)
	}
	if s.producer == nil {
		return apigen.ReleaseRequest{}, fmt.Errorf("%w: queue producer is required for release approval", ErrInternal)
	}
	if _, err := s.producer.InsertTx(ctx, tx, flow.DecisionCombineArgs{
		Org:        p.Org,
		DecisionID: action.Decision,
		Trigger:    fmt.Sprintf("release:%d", relEv.Seq),
	}, nil); err != nil {
		return apigen.ReleaseRequest{}, fmt.Errorf("api: enqueue decision.combine: %w", err)
	}
	if err := recordIdempotency(ctx, tx, p.Org, idempotencyApproveReleaseRequest, idempotencyKey, hash, requestID, now); err != nil {
		return apigen.ReleaseRequest{}, err
	}
	view, err := s.loadReleaseRequestViewTx(ctx, tx, p.Org, requestID, now)
	if err != nil {
		return apigen.ReleaseRequest{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.ReleaseRequest{}, fmt.Errorf("api: commit release approval: %w", err)
	}
	return view, nil
}
