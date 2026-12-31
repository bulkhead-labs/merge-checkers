package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// maxStandingDenies is how many denies one person may sign for one commit, from
// all the PRs on it, before a release overrules them. It counts only that
// person's own, so nobody can use up another person's. At the limit their denies
// already count on the commit, so the refusal never takes their say away.
const maxStandingDenies = 64

// BeginDeny starts denying a PR: it builds the action for the PR's latest commit
// and returns what the person's key must sign. It writes nothing. No decision is
// needed, so a PR can be denied whatever its checks say. It replaces a deny this
// session began earlier.
func (s *Service) BeginDeny(ctx context.Context, p Principal, params GetPRParams, reason string) (apigen.DenyBeginResponse, error) {
	if err := authorizeSession(p); err != nil {
		return apigen.DenyBeginResponse{}, err
	}
	if err := checkDenyPath(p, params); err != nil {
		return apigen.DenyBeginResponse{}, err
	}
	if facts.ValidateDenyReason(reason) != nil {
		return apigen.DenyBeginResponse{}, ErrInvalidParameter
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.DenyBeginResponse{}, fmt.Errorf("api: begin deny: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.DenyBeginResponse{}, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	snap, err := denySnapshot(ctx, tx, p.Org, params)
	if err != nil {
		return apigen.DenyBeginResponse{}, err
	}
	policy, policyHash, err := denyPolicy(ctx, tx, p.Org)
	if err != nil {
		return apigen.DenyBeginResponse{}, err
	}
	// The initiator rule doesn't apply to a deny, because it only stops a change.
	if !slices.Contains(policy.Release.Approvers, p.PersonID) {
		return apigen.DenyBeginResponse{}, ErrForbidden
	}
	credentialIDs, err := denyKeys(ctx, tx, p, policy.Release, now)
	if err != nil {
		return apigen.DenyBeginResponse{}, err
	}
	if err := checkDenyRoom(ctx, tx, p, snap, policyHash, now); err != nil {
		return apigen.DenyBeginResponse{}, err
	}
	nonce, err := release.NewNonce()
	if err != nil {
		return apigen.DenyBeginResponse{}, err
	}
	key := snapshotKey(p.Org, snap, policyHash)
	action := engine.DenyAction{
		Action: engine.ActionDeny, Org: p.Org, Repo: snap.Repo, PR: snap.PR,
		Head: snap.Head, Base: snap.Base, BaseRef: snap.BaseRef,
		Decision: engine.DecisionID(key), PolicyHash: policyHash,
		Reason: reason, Nonce: nonce, Expires: now.Unix() + facts.DenyTTLSeconds,
	}
	if facts.ValidateDenyAction(action) != nil {
		// The rest is known to be well formed, so this is a snapshot without a base
		// branch, from before the gate stored it. The gate never passes one.
		return apigen.DenyBeginResponse{}, ErrInvalidState
	}
	digest, err := action.Digest()
	if err != nil {
		return apigen.DenyBeginResponse{}, fmt.Errorf("api: deny digest: %w", err)
	}
	denyID, err := action.ID()
	if err != nil {
		return apigen.DenyBeginResponse{}, fmt.Errorf("api: deny id: %w", err)
	}
	rp, err := facts.LatestRP(ctx, tx, p.Org)
	if err != nil {
		return apigen.DenyBeginResponse{}, mapRPError(err)
	}
	entry := pendingEntry[engine.DenyAction]{personID: p.PersonID, action: action, expiresAt: time.Unix(action.Expires, 0).UTC()}
	s.denies.put(p.SessionID, entry, now)
	return apigen.DenyBeginResponse{
		DenyId: denyID,
		Action: apigen.DenyAction{
			Action: apigen.DenyActionAction(action.Action), Org: action.Org, Repo: action.Repo, Pr: action.PR,
			Head: action.Head, Base: action.Base, BaseRef: action.BaseRef,
			Decision: action.Decision, PolicyHash: action.PolicyHash,
			Reason: action.Reason, Nonce: action.Nonce, Expires: action.Expires,
		},
		Display:   release.DisplayDeny(action),
		ExpiresAt: entry.expiresAt,
		Options: apigen.WebAuthnRequestOptions{
			Challenge:          base64.RawURLEncoding.EncodeToString(digest[:]),
			RpId:               rp.RPID,
			TimeoutMs:          60000,
			UserVerification:   apigen.WebAuthnRequestOptionsUserVerificationRequired,
			AllowCredentialIds: &credentialIDs,
		},
	}, nil
}

// FinishDeny verifies the signature over the deny this session began and records
// it: one credential.asserted, one deny.recorded and the deny.apply job in one
// transaction, or nothing. The caller sends only the assertion; what it signs is
// the stored action. The first attempt uses the begun deny up, right or wrong. A
// newer commit is fine, because a deny covers every commit of the PR.
func (s *Service) FinishDeny(ctx context.Context, p Principal, params GetPRParams, assertion facts.ReleaseAssertion) (apigen.DenyFinishResponse, error) {
	if err := authorizeSession(p); err != nil {
		return apigen.DenyFinishResponse{}, err
	}
	if err := checkDenyPath(p, params); err != nil {
		return apigen.DenyFinishResponse{}, err
	}
	decoded, err := decodeAssertionInput(assertion)
	if err != nil {
		return apigen.DenyFinishResponse{}, ErrInvalidParameter
	}
	if s.producer == nil {
		return apigen.DenyFinishResponse{}, fmt.Errorf("%w: queue producer is required for a deny", ErrInternal)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return apigen.DenyFinishResponse{}, fmt.Errorf("api: begin deny finish: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	now, err := s.lockOrgForSession(ctx, tx, p, authz.PermissionNone)
	if err != nil {
		return apigen.DenyFinishResponse{}, err
	}
	entry, ok := s.denies.take(p.SessionID)
	action := entry.action
	if !ok || !entry.expiresAt.After(now) || action.PR != params.Number || !strings.EqualFold(action.Repo, params.Repo) {
		return apigen.DenyFinishResponse{}, ErrDenyRestart
	}
	policy, policyHash, err := denyPolicy(ctx, tx, p.Org)
	if err != nil {
		return apigen.DenyFinishResponse{}, err
	}
	if policyHash != action.PolicyHash {
		return apigen.DenyFinishResponse{}, ErrConflict
	}
	if !slices.Contains(policy.Release.Approvers, p.PersonID) {
		return apigen.DenyFinishResponse{}, ErrForbidden
	}
	snap, err := denySnapshot(ctx, tx, p.Org, params)
	if err != nil {
		return apigen.DenyFinishResponse{}, err
	}
	if err := checkDenyRoom(ctx, tx, p, snap, policyHash, now); err != nil {
		return apigen.DenyFinishResponse{}, err
	}
	if err := recordDenyAssertion(ctx, tx, p, policy.Release, action, decoded, now); err != nil {
		// A counter regression also matches ErrForbidden. It is the one refusal
		// that must be committed, or its record is lost.
		if errors.Is(err, keys.ErrCounterRegression) {
			if err := tx.Commit(ctx); err != nil {
				return apigen.DenyFinishResponse{}, fmt.Errorf("api: commit deny credential.counter_regression: %w", err)
			}
			return apigen.DenyFinishResponse{}, ErrForbidden
		}
		return apigen.DenyFinishResponse{}, err
	}
	denyID, err := action.ID()
	if err != nil {
		return apigen.DenyFinishResponse{}, fmt.Errorf("api: deny id: %w", err)
	}
	ev, err := flow.RecordDeny(ctx, tx, release.NewLog(), s.producer, p.Org, actorApp, action, assertion, now)
	if err != nil {
		if errors.Is(err, release.ErrUnverified) {
			return apigen.DenyFinishResponse{}, ErrChainInvalid
		}
		return apigen.DenyFinishResponse{}, fmt.Errorf("api: record deny: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.DenyFinishResponse{}, fmt.Errorf("api: commit deny: %w", err)
	}
	return apigen.DenyFinishResponse{DenyId: denyID, Seq: ev.Seq, At: now}, nil
}

func checkDenyPath(p Principal, params GetPRParams) error {
	if params.Number < 1 || !ownerPattern.MatchString(params.Owner) || !repoPattern.MatchString(params.Repo) {
		return ErrInvalidParameter
	}
	if !strings.EqualFold(params.Owner, p.Org) {
		return ErrNotFound
	}
	return nil
}

// denySnapshot loads the PR's latest snapshot. A PR without one is ErrNotFound.
func denySnapshot(ctx context.Context, tx pgx.Tx, org string, params GetPRParams) (facts.PRSnapshot, error) {
	snap, _, err := facts.LatestSnapshotFoldWithSeq(ctx, tx, org, params.Repo, params.Number)
	switch {
	case err == nil:
		return snap, nil
	case errors.Is(err, facts.ErrNotFound):
		return facts.PRSnapshot{}, ErrNotFound
	case errors.Is(err, facts.ErrInvalid):
		return facts.PRSnapshot{}, ErrChainInvalid
	default:
		return facts.PRSnapshot{}, fmt.Errorf("api: load latest snapshot: %w", err)
	}
}

// denyPolicy loads the current policy. Without one nobody may deny.
func denyPolicy(ctx context.Context, tx pgx.Tx, org string) (engine.Policy, string, error) {
	policy, hash, err := facts.LatestPolicy(ctx, tx, org)
	switch {
	case err == nil:
		return policy, hash, nil
	case errors.Is(err, facts.ErrNotFound):
		return engine.Policy{}, "", ErrForbidden
	case errors.Is(err, facts.ErrInvalid):
		return engine.Policy{}, "", ErrChainInvalid
	default:
		return engine.Policy{}, "", fmt.Errorf("api: load latest policy: %w", err)
	}
}

// denyKeyKindAllowed reports whether the release rules accept this kind of key.
func denyKeyKindAllowed(rule engine.ReleaseRule, key facts.CredentialEnrolled) bool {
	return (!key.BackupEligible || rule.AllowSyncedPasskeys) &&
		(len(rule.AAGUIDs) == 0 || slices.Contains(rule.AAGUIDs, key.AAGUID))
}

// denyKeys returns the credential ids of the caller's own keys that the rules
// accept now. It is ErrDenyKeyWaiting when a key only has to wait, and
// ErrForbidden when none will do.
func denyKeys(ctx context.Context, tx pgx.Tx, p Principal, rule engine.ReleaseRule, now time.Time) ([]string, error) {
	own, err := ownKeys(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	var ids []string
	waiting := false
	for _, state := range own {
		switch {
		case !denyKeyKindAllowed(rule, state.Enrolled):
		case state.Enrolled.UsableAfter > now.Unix():
			waiting = true
		default:
			ids = append(ids, state.Enrolled.CredentialID)
		}
	}
	switch {
	case len(ids) > 0:
		return ids, nil
	case waiting:
		return nil, ErrDenyKeyWaiting
	default:
		return nil, ErrForbidden
	}
}

// ownKeys loads the caller's own keys that aren't revoked, each verified against
// the event log.
func ownKeys(ctx context.Context, tx pgx.Tx, p Principal) ([]facts.CredentialState, error) {
	rows, err := queries.New(tx).ListCredentialsByOrg(ctx, p.Org)
	if err != nil {
		return nil, fmt.Errorf("api: list credentials: %w", err)
	}
	var out []facts.CredentialState
	for _, row := range rows {
		if row.PersonID != p.PersonID {
			continue
		}
		state, err := facts.LoadCredentialState(ctx, tx, p.Org, row.CredentialID)
		if err != nil {
			if errors.Is(err, facts.ErrNotFound) || errors.Is(err, facts.ErrInvalid) {
				return nil, ErrChainInvalid
			}
			return nil, fmt.Errorf("api: load credential state: %w", err)
		}
		if err := checkCredentialProjection(p.Org, row, state); err != nil {
			return nil, err
		}
		if !state.Revoked {
			out = append(out, state)
		}
	}
	return out, nil
}

func snapshotKey(org string, snap facts.PRSnapshot, policyHash string) engine.Key {
	return engine.Key{Org: org, Repo: snap.Repo, Head: snap.Head, Base: snap.Base, BaseRef: snap.BaseRef, PolicyHash: policyHash}
}

// checkDenyRoom refuses a deny that would add nothing, because of the person's own
// denies that no release has overruled on the PR's latest commit: one is from this
// PR, or maxStandingDenies of them were signed for this commit. Denies of PRs that
// others pushed to this commit later don't count towards that limit, and neither
// do other people's.
func checkDenyRoom(ctx context.Context, tx pgx.Tx, p Principal, snap facts.PRSnapshot, policyHash string, now time.Time) error {
	views, err := newDenyViews(ctx, tx, p.Org, now)
	if err != nil {
		return err
	}
	view, err := views.commit(ctx, snapshotKey(p.Org, snap, policyHash))
	if err != nil {
		return err
	}
	denies, err := views.reader.Commit(ctx, snap.Repo, snap.Head)
	if err != nil {
		return denyError(err)
	}
	overruled := map[string]bool{}
	for _, d := range view.Items {
		overruled[d.DenyId] = d.Overruled
	}
	signed := 0
	for _, d := range denies {
		if d.Person != p.PersonID || overruled[d.ID] {
			continue
		}
		if d.Record.Action.PR == snap.PR {
			return ErrInvalidState
		}
		if d.Record.Action.Head == snap.Head {
			signed++
		}
	}
	if signed >= maxStandingDenies {
		return ErrInvalidState
	}
	return nil
}

// recordDenyAssertion verifies the signature over action with one of the
// caller's own keys and records it as credential.asserted with purpose deny. An
// error matching keys.ErrCounterRegression must be committed by the caller.
func recordDenyAssertion(ctx context.Context, tx pgx.Tx, p Principal, rule engine.ReleaseRule, action engine.DenyAction, decoded decodedReleaseAssertion, now time.Time) error {
	own, err := ownKeys(ctx, tx, p)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(own, func(state facts.CredentialState) bool {
		return state.Enrolled.CredentialID == decoded.CredentialID && denyKeyKindAllowed(rule, state.Enrolled)
	}) {
		return ErrForbidden
	}
	digest, err := action.Digest()
	if err != nil {
		return fmt.Errorf("api: deny digest: %w", err)
	}
	denyID, err := action.ID()
	if err != nil {
		return fmt.Errorf("api: deny id: %w", err)
	}
	return recordOwnAssertion(ctx, tx, p, facts.PurposeDeny, denyID, action.Nonce, digest, decoded, now)
}
