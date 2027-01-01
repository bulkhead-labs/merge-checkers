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
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// maxStandingDenies is how many of one person's denies may stand on one commit,
// from all the PRs on it, before they can't sign another. More can stand later:
// a release on another base or under other rules doesn't count, so denies it had
// overruled stand again. It counts only that person's own, so nobody can use up
// another person's. At the limit their denies already count on the commit, so the
// refusal never takes their say away.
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
	standing, err := loadDenyStanding(ctx, tx, p, nil, snap, policy, policyHash, now)
	if err != nil {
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
		// Not expected: loadDenyStanding checked the base branch, and the rest is
		// known to be well formed.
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
		Needed:    standing.needed,
		ExpiresAt: entry.expiresAt,
		Options: apigen.WebAuthnRequestOptions{
			Challenge:          base64.RawURLEncoding.EncodeToString(digest[:]),
			RpId:               rp.RPID,
			TimeoutMs:          60000,
			UserVerification:   apigen.WebAuthnRequestOptionsUserVerificationRequired,
			AllowCredentialIds: &standing.credentialIDs,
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
		return apigen.DenyFinishResponse{}, ErrDenyRulesChanged
	}
	if !slices.Contains(policy.Release.Approvers, p.PersonID) {
		return apigen.DenyFinishResponse{}, ErrDenyNotListed
	}
	snap, err := denySnapshot(ctx, tx, p.Org, params)
	if err != nil {
		return apigen.DenyFinishResponse{}, err
	}
	if _, err := checkDenyRoom(ctx, tx, p, nil, snap, policyHash, now); err != nil {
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

// denyStanding is what a person who may deny a PR now needs to know to do it.
type denyStanding struct {
	credentialIDs []string
	// needed is how many people it takes to stop the PR's latest commit.
	needed int
	// keyUsableAt is set only with ErrDenyKeyWaiting.
	keyUsableAt time.Time
}

// loadDenyStanding decides whether the caller may deny the PR at snap now, under
// policy. BeginDeny and the viewer_deny hint both ask it, so they agree on these
// checks. Only BeginDeny reads gate.rp_configured, so it can still fail when the
// hint says that the caller can deny.
// Each refusal is its own ErrDeny error. views is nil when the caller has none.
func loadDenyStanding(ctx context.Context, tx pgx.Tx, p Principal, views *denyViews, snap facts.PRSnapshot, policy engine.Policy, policyHash string, now time.Time) (denyStanding, error) {
	// The initiator rule doesn't apply to a deny, because it only stops a change.
	if !slices.Contains(policy.Release.Approvers, p.PersonID) {
		return denyStanding{}, ErrDenyNotListed
	}
	ids, usableAt, err := denyKeys(ctx, tx, p, policy.Release, now)
	if err != nil {
		return denyStanding{keyUsableAt: usableAt}, err
	}
	denies, err := checkDenyRoom(ctx, tx, p, views, snap, policyHash, now)
	if err != nil {
		return denyStanding{}, err
	}
	// A snapshot from before the gate stored the base branch. The gate never passes
	// one.
	if !checkname.ValidBaseRef(snap.BaseRef) {
		return denyStanding{}, ErrDenyNotReady
	}
	needed := policy.DeniesNeeded()
	for _, d := range denies {
		needed = min(needed, d.Needed)
	}
	return denyStanding{credentialIDs: ids, needed: needed}, nil
}

// viewerDeny is getPR's hint for the signed-in person: whether they could deny the PR
// now, by loadDenyStanding. It is nil for a bearer token and for a PR without a snapshot. Neither
// BeginDeny nor FinishDeny reads it. It loads the snapshot as BeginDeny does.
func viewerDeny(ctx context.Context, tx pgx.Tx, p Principal, params GetPRParams, views *denyViews, policy engine.Policy, policyHash string, now time.Time) (*apigen.ViewerDeny, error) {
	if p.Kind != KindSession {
		return nil, nil
	}
	snap, err := denySnapshot(ctx, tx, p.Org, params)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	standing, err := loadDenyStanding(ctx, tx, p, views, snap, policy, policyHash, now)
	out := &apigen.ViewerDeny{}
	switch {
	case err == nil:
		out.State = apigen.ViewerDenyCanDeny
	case errors.Is(err, ErrDenyNotListed):
		out.State = apigen.ViewerDenyNotOnReleaseList
	case errors.Is(err, ErrDenyKeyRefused):
		out.State = apigen.ViewerDenyKeyRefused
	case errors.Is(err, ErrDenyKeyWaiting):
		out.State, out.KeyUsableAt = apigen.ViewerDenyKeyWaiting, &standing.keyUsableAt
	case errors.Is(err, ErrDenyRepeated):
		out.State = apigen.ViewerDenyAlreadyDenied
	case errors.Is(err, ErrDenyLimit):
		out.State = apigen.ViewerDenyDenyLimit
	case errors.Is(err, ErrDenyNotReady):
		out.State = apigen.ViewerDenyNoBaseBranch
	default:
		return nil, err
	}
	return out, nil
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
// accept now. It is ErrDenyKeyWaiting, with the time the first key can be used, when
// a key only has to wait, and ErrDenyKeyRefused when none will do.
func denyKeys(ctx context.Context, tx pgx.Tx, p Principal, rule engine.ReleaseRule, now time.Time) ([]string, time.Time, error) {
	own, err := ownKeys(ctx, tx, p)
	if err != nil {
		return nil, time.Time{}, err
	}
	var ids []string
	var first int64
	for _, state := range own {
		switch {
		case !denyKeyKindAllowed(rule, state.Enrolled):
		case state.Enrolled.UsableAfter > now.Unix():
			if first == 0 || state.Enrolled.UsableAfter < first {
				first = state.Enrolled.UsableAfter
			}
		default:
			ids = append(ids, state.Enrolled.CredentialID)
		}
	}
	switch {
	case len(ids) > 0:
		return ids, time.Time{}, nil
	case first > 0:
		return nil, time.Unix(first, 0).UTC(), ErrDenyKeyWaiting
	default:
		return nil, time.Time{}, ErrDenyKeyRefused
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
// do other people's. Otherwise it returns everyone's denies on that commit that no
// release has overruled. views is nil when the caller has none.
func checkDenyRoom(ctx context.Context, tx pgx.Tx, p Principal, views *denyViews, snap facts.PRSnapshot, policyHash string, now time.Time) ([]release.CommitDeny, error) {
	if views == nil {
		var err error
		if views, err = newDenyViews(ctx, tx, p.Org, now); err != nil {
			return nil, err
		}
	}
	view, err := views.commit(ctx, snapshotKey(p.Org, snap, policyHash))
	if err != nil {
		return nil, err
	}
	denies, err := views.reader.Commit(ctx, snap.Repo, snap.Head)
	if err != nil {
		return nil, denyError(err)
	}
	overruled := map[string]bool{}
	for _, d := range view.Items {
		overruled[d.DenyId] = d.Overruled
	}
	denies = slices.DeleteFunc(denies, func(d release.CommitDeny) bool { return overruled[d.ID] })
	signed := 0
	for _, d := range denies {
		if d.Person != p.PersonID {
			continue
		}
		if d.Record.Action.PR == snap.PR {
			return nil, ErrDenyRepeated
		}
		if d.Record.Action.Head == snap.Head {
			signed++
		}
	}
	if signed >= maxStandingDenies {
		return nil, ErrDenyLimit
	}
	return denies, nil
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
